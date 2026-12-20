"""Local Google OAuth 2.0 (Desktop loopback + PKCE) for personal YouTube access.

Stores credentials in ``~/.config/youtube-mcp/`` by default with 0700 directory and
0600 file permissions:
* ``client_secret.json`` -- OAuth client JSON downloaded from Google Cloud Console
* ``token.json``         -- user access/refresh tokens obtained via ``youtube-mcp --login``

No extra OAuth library is required: everything runs over ``httpx`` and Python's stdlib.
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import html
import json
import logging
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

log = logging.getLogger(__name__)

YOUTUBE_SCOPE = "https://www.googleapis.com/auth/youtube.force-ssl"
DEFAULT_AUTH_URI = "https://accounts.google.com/o/oauth2/v2/auth"
DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"
REVOKE_URI = "https://oauth2.googleapis.com/revoke"


class AuthError(Exception):
    """Authentication problem to report cleanly to the user or MCP caller."""


@dataclass(frozen=True)
class ClientConfig:
    client_id: str
    client_secret: str
    auth_uri: str = DEFAULT_AUTH_URI
    token_uri: str = DEFAULT_TOKEN_URI


@dataclass
class TokenData:
    access_token: str
    refresh_token: str | None
    expires_at: float
    scope: str = YOUTUBE_SCOPE
    obtained_at: str | None = None

    def is_valid(self, margin_seconds: float = 60.0) -> bool:
        return bool(self.access_token) and (self.expires_at - margin_seconds > time.time())

    def to_dict(self) -> dict[str, Any]:
        return {
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "expires_at": self.expires_at,
            "scope": self.scope,
            "obtained_at": self.obtained_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TokenData:
        if not isinstance(data, dict):
            raise AuthError("Invalid token.json: expected a JSON object.")
        return cls(
            access_token=str(data.get("access_token") or ""),
            refresh_token=data.get("refresh_token") or None,
            expires_at=float(data.get("expires_at") or 0.0),
            scope=str(data.get("scope") or YOUTUBE_SCOPE),
            obtained_at=data.get("obtained_at"),
        )


def parse_client_secret(raw: Any) -> ClientConfig:
    """Parse a Google Cloud OAuth client JSON ('installed' Desktop or 'web' client)."""
    if not isinstance(raw, dict):
        raise AuthError("Invalid client_secret.json: expected a JSON object ('installed' or 'web' client).")
    section = raw.get("installed") or raw.get("web") or raw
    if not isinstance(section, dict):
        raise AuthError("Invalid client_secret.json: expected an 'installed' or 'web' JSON object.")
    client_id = (section.get("client_id") or "").strip()
    client_secret = (section.get("client_secret") or "").strip()
    if not client_id or not client_secret:
        raise AuthError("Invalid client_secret.json: missing 'client_id' or 'client_secret'.")
    return ClientConfig(
        client_id=client_id,
        client_secret=client_secret,
        auth_uri=(section.get("auth_uri") or DEFAULT_AUTH_URI).strip(),
        token_uri=(section.get("token_uri") or DEFAULT_TOKEN_URI).strip(),
    )


def _write_secret_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2) + "\n")
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def setup_client_secret(source: Path, dest: Path) -> ClientConfig:
    """Validate and copy a downloaded Google Cloud client_secret.json into place."""
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise AuthError(f"Client secret file not found: {source}") from exc
    except (OSError, ValueError) as exc:
        raise AuthError(f"Couldn't read {source}: {exc}") from exc
    cfg = parse_client_secret(raw)
    _write_secret_json(dest, raw)
    return cfg


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _open_browser_quietly(url: str) -> None:
    """Open a browser URL without letting child processes write to stdout (protects stdio MCP)."""
    try:
        if sys.platform == "darwin":
            cmd = ["open", url]
        elif sys.platform == "win32":
            cmd = ["cmd", "/c", "start", "", url]
        else:
            cmd = ["xdg-open", url]
        subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def _evaluate_callback(
    path: str,
    expected_state: str,
    result: dict[str, str | None],
    done: threading.Event,
    state_lock: threading.Lock,
) -> tuple[int, str]:
    """Process one OAuth loopback GET path; return (http_status, html_body)."""
    parsed = urlparse(path)
    if parsed.path != "/callback":
        return 404, ""
    qs = parse_qs(parsed.query)
    error = (qs.get("error") or [None])[0]
    state = (qs.get("state") or [None])[0]
    code = (qs.get("code") or [None])[0]

    # Ignore requests with a missing or mismatched state so a stray local request
    # cannot abort an in-progress login.
    if not state or not secrets.compare_digest(state, expected_state):
        return 400, "<h2>State mismatch</h2><p>Ignored invalid callback. Please complete sign-in from your terminal.</p>"

    with state_lock:
        if done.is_set():
            return 200, "<h2>Already completed</h2><p>You can close this tab.</p>"
        if error:
            result["error"] = f"Google authorization denied: {error}"
            body = f"<h2>Authorization failed</h2><p>{html.escape(error)}</p><p>You can close this tab.</p>"
            status = 400
        elif not code:
            result["error"] = "Missing authorization code in callback."
            body = "<h2>Missing code</h2><p>Please retry login from the terminal.</p>"
            status = 400
        else:
            result["code"] = code
            body = (
                "<h2>YouTube connected</h2>"
                "<p>Authorization complete. You can close this tab and return to your terminal.</p>"
            )
            status = 200
        done.set()
    return status, body


def _loopback_callback(
    auth_uri: str,
    auth_params: dict[str, str],
    expected_state: str,
    *,
    open_browser: bool,
    timeout: float = 300.0,
) -> tuple[str, str]:
    """Run a one-shot local loopback HTTP server and return (authorization_code, redirect_uri)."""
    done = threading.Event()
    state_lock = threading.Lock()
    result: dict[str, str | None] = {"code": None, "error": None}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            status, body = _evaluate_callback(self.path, expected_state, result, done, state_lock)
            if not body:
                self.send_response(status)
                self.end_headers()
                return
            self._send_html(status, body)

        def _send_html(self, status: int, body: str) -> None:
            payload = (
                f"<!doctype html><html><body style='font-family:sans-serif;padding:2rem'>{body}</body></html>"
            ).encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    redirect_uri = f"http://127.0.0.1:{port}/callback"
    full_url = f"{auth_uri}?{urlencode({**auth_params, 'redirect_uri': redirect_uri})}"

    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
    thread.start()
    try:
        print(f"Open this URL in your browser to authorize YouTube:\n\n  {full_url}\n", file=sys.stderr)
        if open_browser:
            _open_browser_quietly(full_url)
        if not done.wait(timeout):
            raise AuthError(f"Timed out after {int(timeout)}s waiting for Google sign-in callback.")
        if result["error"]:
            raise AuthError(result["error"])
        assert result["code"] is not None
        return result["code"], redirect_uri
    finally:
        server.shutdown()
        server.server_close()


def _file_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


class GoogleAuth:
    """Manages local OAuth tokens and automatic refreshing for stdio mode."""

    def __init__(self, client_secret_path: Path, token_path: Path, http: httpx.AsyncClient):
        self.client_secret_path = client_secret_path
        self.token_path = token_path
        self.http = http
        self._lock = asyncio.Lock()
        self._login_lock = asyncio.Lock()
        self._token: TokenData | None = None
        self._token_sig: tuple[int, int, int] | None = None

    def load_client(self) -> ClientConfig:
        try:
            raw = json.loads(self.client_secret_path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise AuthError(
                "No OAuth client_secret.json configured. "
                "Run: youtube-mcp --auth-setup /path/to/client_secret.json"
            ) from exc
        except (OSError, ValueError) as exc:
            raise AuthError(f"Couldn't read client secret file: {exc}") from exc
        return parse_client_secret(raw)

    def _read_token_if_changed(self) -> TokenData | None:
        sig = _file_sig(self.token_path)
        if sig is None:
            self._token = None
            self._token_sig = None
            return None
        if self._token is not None and sig == self._token_sig:
            return self._token
        try:
            data = json.loads(self.token_path.read_text(encoding="utf-8"))
            self._token = TokenData.from_dict(data)
            self._token_sig = sig
            return self._token
        except (OSError, ValueError, TypeError, AuthError) as exc:
            raise AuthError(f"Couldn't read saved YouTube token: {exc}. Re-run: youtube-mcp --login") from exc

    def _save_token(self, token: TokenData) -> None:
        _write_secret_json(self.token_path, token.to_dict())
        self._token = token
        self._token_sig = _file_sig(self.token_path)

    def is_logged_in(self) -> bool:
        try:
            tok = self._read_token_if_changed()
            return tok is not None and (tok.is_valid() or bool(tok.refresh_token))
        except AuthError:
            return False

    async def access_token(self, *, force_refresh: bool = False) -> str:
        tok = self._read_token_if_changed()
        if tok is None:
            raise AuthError(
                "YouTube personal account isn't logged in yet. "
                "Run in your terminal: youtube-mcp --login"
            )
        if not force_refresh and tok.is_valid():
            return tok.access_token
        async with self._lock:
            tok = self._read_token_if_changed()
            if tok is None:
                raise AuthError("YouTube personal account isn't logged in yet. Run: youtube-mcp --login")
            if not force_refresh and tok.is_valid():
                return tok.access_token
            if not tok.refresh_token:
                raise AuthError("Saved YouTube token has no refresh token. Re-run: youtube-mcp --login")
            cfg = self.load_client()
            refreshed = await self._refresh(cfg, tok)
            self._save_token(refreshed)
            return refreshed.access_token

    async def _refresh(self, cfg: ClientConfig, tok: TokenData) -> TokenData:
        try:
            resp = await self.http.post(
                cfg.token_uri,
                data={
                    "client_id": cfg.client_id,
                    "client_secret": cfg.client_secret,
                    "refresh_token": tok.refresh_token,
                    "grant_type": "refresh_token",
                },
                timeout=20,
            )
        except httpx.HTTPError as exc:
            raise AuthError(f"Couldn't reach Google to refresh YouTube token: {exc}") from exc
        body = safe_json(resp)
        if resp.status_code != 200 or not body.get("access_token"):
            err = body.get("error", f"HTTP {resp.status_code}")
            desc = body.get("error_description", "")
            if err == "invalid_grant":
                raise AuthError("Google revoked YouTube access or the refresh token expired. Re-run: youtube-mcp --login")
            raise AuthError(f"Failed to refresh YouTube token ({err}): {desc}".strip(": "))
        expires_in = float(body.get("expires_in") or 3600)
        return TokenData(
            access_token=str(body["access_token"]),
            refresh_token=body.get("refresh_token") or tok.refresh_token,
            expires_at=time.time() + expires_in,
            scope=str(body.get("scope") or tok.scope),
            obtained_at=dt.datetime.now(dt.timezone.utc).isoformat(),
        )

    async def login(self, *, scope: str = YOUTUBE_SCOPE, open_browser: bool = True, timeout: float = 300.0) -> TokenData:
        """Run the interactive loopback OAuth flow and persist token.json."""
        async with self._login_lock:
            cfg = self.load_client()
            verifier, challenge = _pkce_pair()
            state = secrets.token_urlsafe(24)
            auth_params = {
                "client_id": cfg.client_id,
                "response_type": "code",
                "scope": scope,
                "access_type": "offline",
                "prompt": "consent select_account",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": state,
            }

            code, redirect_uri = await asyncio.to_thread(
                _loopback_callback, cfg.auth_uri, auth_params, state, open_browser=open_browser, timeout=timeout
            )

            try:
                resp = await self.http.post(
                    cfg.token_uri,
                    data={
                        "client_id": cfg.client_id,
                        "client_secret": cfg.client_secret,
                        "code": code,
                        "code_verifier": verifier,
                        "redirect_uri": redirect_uri,
                        "grant_type": "authorization_code",
                    },
                    timeout=20,
                )
            except httpx.HTTPError as exc:
                raise AuthError(f"Couldn't exchange authorization code: {exc}") from exc
            body = safe_json(resp)
            if resp.status_code != 200 or not body.get("access_token"):
                err = body.get("error", f"HTTP {resp.status_code}")
                desc = body.get("error_description", "")
                raise AuthError(f"Token exchange failed ({err}): {desc}".strip(": "))

            granted_scope = str(body.get("scope") or "")
            if granted_scope and scope not in granted_scope.split():
                raise AuthError(
                    f"Required YouTube permission ({scope}) was not granted on the consent screen. "
                    "Please re-run login and approve YouTube access."
                )

            expires_in = float(body.get("expires_in") or 3600)
            tok = TokenData(
                access_token=str(body["access_token"]),
                refresh_token=body.get("refresh_token"),
                expires_at=time.time() + expires_in,
                scope=granted_scope or scope,
                obtained_at=dt.datetime.now(dt.timezone.utc).isoformat(),
            )
            self._save_token(tok)
            return tok

    async def logout(self) -> bool:
        """Revoke token with Google (best-effort) and delete token.json (even if corrupt)."""
        if not self.token_path.exists():
            self._token = None
            self._token_sig = None
            return False
        tok: TokenData | None = None
        try:
            tok = self._read_token_if_changed()
        except AuthError:
            tok = None
        if tok is not None:
            revoke_target = tok.refresh_token or tok.access_token
            if revoke_target:
                try:
                    await self.http.post(REVOKE_URI, data={"token": revoke_target}, timeout=10)
                except httpx.HTTPError:
                    pass
        self.token_path.unlink(missing_ok=True)
        self._token = None
        self._token_sig = None
        return True


def safe_json(resp: httpx.Response) -> dict[str, Any]:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}
