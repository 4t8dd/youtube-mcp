"""Entry point.

Stdio MCP (launched by agy / Claude Code):
    youtube-mcp --auth-setup ~/Downloads/client_secret.json  # save Desktop OAuth client JSON
    youtube-mcp --login                                      # sign in locally (stdio mode)
    youtube-mcp                                              # run stdio MCP server

Streamable HTTP MCP (with FastMCP GoogleProvider OAuth — each user signs in with their own Google account):
    youtube-mcp --http --allowed-emails you@example.com      # http://127.0.0.1:8000/mcp
    youtube-mcp --http --host 0.0.0.0 --port 8000 \\
        --base-url https://yt.example.com --allowed-emails you@example.com

Utilities:
    youtube-mcp --auth-status                                # verify stdio OAuth status
    youtube-mcp --sync-watchlist                             # pull YouTube subscriptions into watchlist
    youtube-mcp --subscribe @CleoAbram                       # subscribe on YouTube (+ add to watchlist)
    youtube-mcp --import ~/Downloads/subscriptions.csv       # seed/extend watchlist from CSV
    youtube-mcp --check                                      # fetch every RSS feed once and report
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import ipaddress
import json
import logging
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

import httpx

from . import __version__
from .account import YouTubeAccount, YouTubeAPIError
from .auth import AuthError, ClientConfig, GoogleAuth, parse_client_secret, setup_client_secret
from .feeds import FeedReader
from .server import build_google_provider, create_server
from .watchlist import CHANNEL_ID_RE, Channel, Watchlist, WatchlistError

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _xdg(var: str, fallback: str) -> Path:
    return Path(os.environ.get(var) or Path.home() / fallback) / "youtube-mcp"


def default_watchlist() -> Path:
    return _xdg("XDG_CONFIG_HOME", ".config") / "watchlist.json"


def default_client_secret() -> Path:
    return _xdg("XDG_CONFIG_HOME", ".config") / "client_secret.json"


def default_token() -> Path:
    return _xdg("XDG_CONFIG_HOME", ".config") / "token.json"


def _is_loopback_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if h in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _parse_csv_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def _parse_port(raw: str) -> int:
    try:
        port = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid port {raw!r}: must be an integer between 1 and 65535.") from exc
    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError(f"Invalid port {port}: must be between 1 and 65535.")
    return port


def _load_jwt_signing_key(key_file: str | None) -> str | None:
    if key_file:
        path = Path(key_file).expanduser()
        try:
            key = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise AuthError(f"Couldn't read JWT signing key file: {exc}") from exc
        if not key:
            raise AuthError("JWT signing key file is empty.")
        return key
    env_key = (os.environ.get("YOUTUBE_JWT_SIGNING_KEY") or "").strip()
    return env_key or None


def legacy_ids() -> dict[str, str]:
    """Channel IDs resolved by version 0.2.0, so importing doesn't re-fetch channel pages."""
    try:
        data = json.loads((_xdg("XDG_CACHE_HOME", ".cache") / "channel_ids.json").read_text())
        return {k: v for k, v in data.items() if isinstance(v, str) and CHANNEL_ID_RE.fullmatch(v)}
    except (OSError, ValueError):
        return {}


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(headers={"User-Agent": f"youtube-mcp/{__version__}"})


def load_oauth_client_config(client_secret_path: Path) -> ClientConfig:
    """Load Google OAuth client credentials from env vars or client_secret.json."""
    env_id = (os.environ.get("GOOGLE_OAUTH_CLIENT_ID") or os.environ.get("YOUTUBE_CLIENT_ID") or "").strip()
    env_secret = (os.environ.get("GOOGLE_OAUTH_CLIENT_SECRET") or "").strip()
    if env_id and env_secret:
        return ClientConfig(client_id=env_id, client_secret=env_secret)
    try:
        raw = json.loads(client_secret_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise AuthError(
            "No OAuth client configured (client_secret.json not found, and GOOGLE_OAUTH_CLIENT_ID / "
            "GOOGLE_OAUTH_CLIENT_SECRET env vars are not set). "
            "Run: youtube-mcp --auth-setup /path/to/client_secret.json"
        ) from exc
    except (OSError, ValueError) as exc:
        raise AuthError(f"Couldn't read client secret JSON file: {exc}") from exc
    return parse_client_secret(raw)


async def do_import(watchlist_path: Path, csv_path: Path) -> int:
    async with _client() as http:
        wl = Watchlist(watchlist_path, http)
        stats = await wl.import_csv(csv_path, known_ids=legacy_ids())
        _, unresolved = await wl.channels()
    print(
        f"Imported {stats['added']} new of {stats['in_file']} channels; watchlist now has "
        f"{stats['total']} ({len(unresolved)} without an ID yet) -> {watchlist_path}",
        file=sys.stderr,
    )
    return 0


async def do_check(watchlist_path: Path) -> int:
    async with _client() as http:
        resolved, unresolved = await Watchlist(watchlist_path, http).channels()
        print(f"{len(resolved)} channels, {len(unresolved)} without an ID", file=sys.stderr)
        for ch in unresolved:
            print(f"  no ID yet: {ch.title}  {ch.url}", file=sys.stderr)
        since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24)
        res = await FeedReader(http).recent_uploads(
            resolved, since=since, include_shorts=True, description_chars=0, limit=500
        )
        shorts = sum(1 for v in res["videos"] if v["is_short"])
        unknown = sum(1 for v in res["videos"] if v["is_short"] is None)
        print(
            f"last 24 h: {res['videos_found']} videos ({shorts} Shorts, {unknown} undetermined), "
            f"{len(res['failed_channels'])} feed failures",
            file=sys.stderr,
        )
        for f in res["failed_channels"]:
            print(f"  feed failed: {f['title']}: {f['error']}", file=sys.stderr)
        return 1 if unresolved or res["failed_channels"] else 0


async def do_login(client_secret_path: Path, token_path: Path, *, open_browser: bool) -> int:
    async with _client() as http:
        auth = GoogleAuth(client_secret_path, token_path, http)
        await auth.login(open_browser=open_browser)
        ch = await YouTubeAccount(auth, http).my_channel()
    label = f"{ch['title']} ({ch['handle'] or ch['channel_id']})" if ch.get("channel_id") else "Google account (no channel)"
    print(f"Logged in to YouTube as {label} -> {token_path}", file=sys.stderr)
    return 0


async def do_auth_status(client_secret_path: Path, token_path: Path) -> int:
    print(f"Client secret: {client_secret_path} ({'present' if client_secret_path.exists() else 'missing'})", file=sys.stderr)
    print(f"Token file:    {token_path} ({'present' if token_path.exists() else 'missing'})", file=sys.stderr)
    async with _client() as http:
        auth = GoogleAuth(client_secret_path, token_path, http)
        if not auth.is_logged_in():
            print("Status: not logged in. Run: youtube-mcp --login", file=sys.stderr)
            return 1
        ch = await YouTubeAccount(auth, http).my_channel()
    label = f"{ch['title']} ({ch['handle'] or ch['channel_id']})" if ch.get("channel_id") else "Google account (no channel)"
    print(f"Status: authenticated as {label}", file=sys.stderr)
    return 0


async def do_logout(client_secret_path: Path, token_path: Path) -> int:
    async with _client() as http:
        removed = await GoogleAuth(client_secret_path, token_path, http).logout()
    print("Logged out and removed saved token." if removed else "No saved token found.", file=sys.stderr)
    return 0


async def do_sync_watchlist(watchlist_path: Path, client_secret_path: Path, token_path: Path, *, prune: bool) -> int:
    async with _client() as http:
        auth = GoogleAuth(client_secret_path, token_path, http)
        subs, complete = await YouTubeAccount(auth, http).list_subscriptions(limit=None if prune else 500)
        if prune and not complete:
            raise YouTubeAPIError("Refusing to prune watchlist because subscription list was incomplete.")
        incoming = [
            Channel(
                title=s["title"],
                url=s["url"],
                channel_id=s["channel_id"],
                added_at=(s.get("subscribed_at") or "")[:10] or None,
            )
            for s in subs
        ]
        stats = await Watchlist(watchlist_path, http).sync_resolved(incoming, prune=prune)
    print(
        f"Synced {stats['in_account']} YouTube subscriptions: +{stats['added']} added, "
        f"-{stats['removed']} removed, {stats['total']} total -> {watchlist_path}",
        file=sys.stderr,
    )
    return 0


async def do_subscribe(watchlist_path: Path, client_secret_path: Path, token_path: Path, channel_ref: str) -> int:
    async with _client() as http:
        auth = GoogleAuth(client_secret_path, token_path, http)
        res = await YouTubeAccount(auth, http).subscribe(channel_ref)
        ch = res["channel"]
        await Watchlist(watchlist_path, http).add_resolved(ch["channel_id"], ch["title"], ch["url"])
    verb = "Already subscribed to" if res["already_subscribed"] else "Subscribed to"
    print(f"{verb} {ch['title']} ({ch['handle'] or ch['channel_id']})", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="youtube-mcp",
        description="YouTube MCP server (stdio and Streamable HTTP with FastMCP GoogleProvider OAuth)",
    )
    parser.add_argument(
        "--watchlist",
        default=os.environ.get("YOUTUBE_WATCHLIST") or str(default_watchlist()),
        help="The watchlist JSON file (default: ~/.config/youtube-mcp/watchlist.json)",
    )
    parser.add_argument(
        "--client-secret",
        default=os.environ.get("YOUTUBE_CLIENT_SECRET_FILE") or str(default_client_secret()),
        help="Path to Google Cloud OAuth client JSON file (env: YOUTUBE_CLIENT_SECRET_FILE)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("YOUTUBE_TOKEN") or str(default_token()),
        help="Saved local OAuth token JSON file for stdio mode (default: ~/.config/youtube-mcp/token.json)",
    )

    # Transport & Streamable HTTP options
    parser.add_argument(
        "--http",
        action="store_true",
        help="Run as a Streamable HTTP MCP server with FastMCP GoogleProvider OAuth",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "http"),
        default=os.environ.get("YOUTUBE_TRANSPORT", "stdio"),
        help="MCP transport: 'stdio' (default) or 'http' (Streamable HTTP)",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("YOUTUBE_HOST", "127.0.0.1"),
        help="Bind host for --http mode (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=_parse_port,
        default=_parse_port(os.environ.get("YOUTUBE_PORT", "8000")),
        help="Bind port for --http mode (default: 8000)",
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("YOUTUBE_BASE_URL"),
        help="Public base URL for OAuth callbacks in --http mode (required for non-loopback --host)",
    )
    parser.add_argument(
        "--mcp-path",
        default=os.environ.get("YOUTUBE_MCP_PATH", "/mcp"),
        help="Streamable HTTP MCP endpoint path (default: /mcp)",
    )
    parser.add_argument(
        "--jwt-signing-key-file",
        default=os.environ.get("YOUTUBE_JWT_SIGNING_KEY_FILE"),
        help="Path to file containing stable JWT signing key for FastMCP OAuth proxy (or use YOUTUBE_JWT_SIGNING_KEY env var)",
    )
    parser.add_argument(
        "--allowed-emails",
        default=os.environ.get("YOUTUBE_ALLOWED_EMAILS", ""),
        help="Comma-separated Google emails allowed in --http mode (env: YOUTUBE_ALLOWED_EMAILS)",
    )
    parser.add_argument(
        "--allowed-domains",
        default=os.environ.get("YOUTUBE_ALLOWED_DOMAINS", ""),
        help="Comma-separated Google email domains allowed in --http mode (env: YOUTUBE_ALLOWED_DOMAINS)",
    )
    parser.add_argument(
        "--allow-any-google-user",
        action="store_true",
        help="Explicitly allow any Google account on a non-loopback --http host (shares your project API quota)",
    )
    parser.add_argument(
        "--no-auth",
        action="store_true",
        help="Disable OAuth in --http mode (loopback only; exposes RSS watchlist tools only, no account tools)",
    )

    # Mutually exclusive one-shot CLI actions
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--auth-setup",
        metavar="FILE",
        help="Validate and copy a Google Cloud OAuth client_secret.json into place, then exit",
    )
    actions.add_argument("--login", action="store_true", help="Sign in locally for stdio mode via OAuth, then exit")
    actions.add_argument("--auth-status", action="store_true", help="Show local stdio OAuth status, then exit")
    actions.add_argument("--logout", action="store_true", help="Revoke and remove saved local OAuth tokens, then exit")
    actions.add_argument(
        "--sync-watchlist",
        action="store_true",
        help="Sync the local watchlist from your YouTube account subscriptions, then exit",
    )
    actions.add_argument(
        "--subscribe",
        metavar="CHANNEL",
        help="Subscribe your YouTube account to a channel (@handle, URL, or UC... ID), then exit",
    )
    actions.add_argument(
        "--import",
        dest="import_csv",
        metavar="CSV",
        help="Add the channels from a subscriptions CSV export to the watchlist, then exit",
    )
    actions.add_argument("--check", action="store_true", help="Fetch every feed once, report, then exit")

    # Action modifiers
    parser.add_argument("--no-browser", action="store_true", help="With --login, print URL without opening a browser")
    parser.add_argument(
        "--prune",
        action="store_true",
        help="With --sync-watchlist, remove channels no longer in your YouTube subscriptions",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.prune and not args.sync_watchlist:
        parser.error("--prune can only be used with --sync-watchlist")
    if args.no_browser and not args.login:
        parser.error("--no-browser can only be used with --login")

    # stdout carries the MCP protocol in stdio mode; logs must go to stderr.
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    watchlist_path = Path(args.watchlist).expanduser()
    client_secret_path = Path(args.client_secret).expanduser()
    token_path = Path(args.token).expanduser()

    try:
        if args.auth_setup:
            cfg = setup_client_secret(Path(args.auth_setup).expanduser(), client_secret_path)
            print(f"Saved OAuth client ({cfg.client_id[:20]}...) -> {client_secret_path}", file=sys.stderr)
            sys.exit(0)
        if args.login:
            sys.exit(asyncio.run(do_login(client_secret_path, token_path, open_browser=not args.no_browser)))
        if args.auth_status:
            sys.exit(asyncio.run(do_auth_status(client_secret_path, token_path)))
        if args.logout:
            sys.exit(asyncio.run(do_logout(client_secret_path, token_path)))
        if args.sync_watchlist:
            sys.exit(asyncio.run(do_sync_watchlist(watchlist_path, client_secret_path, token_path, prune=args.prune)))
        if args.subscribe:
            sys.exit(asyncio.run(do_subscribe(watchlist_path, client_secret_path, token_path, args.subscribe)))
        if args.import_csv:
            sys.exit(asyncio.run(do_import(watchlist_path, Path(args.import_csv).expanduser())))
        if args.check:
            sys.exit(asyncio.run(do_check(watchlist_path)))

        use_http = args.http or args.transport == "http"
        if use_http:
            is_loopback = _is_loopback_host(args.host)
            if args.no_auth:
                if not is_loopback:
                    raise AuthError("--no-auth is only allowed on loopback hosts (127.0.0.1 / localhost / ::1).")
                base_url = (args.base_url or f"http://{args.host}:{args.port}").rstrip("/")
                print(
                    f"Streamable HTTP MCP (RSS watchlist only, no auth) listening on {base_url}{args.mcp_path}",
                    file=sys.stderr,
                )
                server = create_server(
                    watchlist_path,
                    client_secret_path=client_secret_path,
                    token_path=token_path,
                    auth=None,
                    enable_account_tools=False,
                )
            else:
                allowed_emails = _parse_csv_list(args.allowed_emails)
                allowed_domains = _parse_csv_list(args.allowed_domains)
                if not is_loopback and not args.base_url:
                    raise AuthError(
                        f"--base-url (e.g. https://yt.example.com) is required when binding to non-loopback host {args.host!r}."
                    )
                if not is_loopback and not (allowed_emails or allowed_domains or args.allow_any_google_user):
                    raise AuthError(
                        "Refusing to start on a non-loopback host without --allowed-emails / --allowed-domains "
                        "(or explicit --allow-any-google-user)."
                    )
                base_url = (args.base_url or f"http://{args.host}:{args.port}").rstrip("/")
                parsed_base = urlparse(base_url)
                if not is_loopback and parsed_base.scheme != "https":
                    print(
                        f"WARNING: --base-url {base_url!r} is not HTTPS; use HTTPS in production.",
                        file=sys.stderr,
                    )
                cfg = load_oauth_client_config(client_secret_path)
                jwt_key = _load_jwt_signing_key(args.jwt_signing_key_file)
                auth_provider = build_google_provider(
                    cfg,
                    base_url=base_url,
                    jwt_signing_key=jwt_key,
                )
                print(
                    f"Streamable HTTP MCP listening on {base_url}{args.mcp_path}\n"
                    f"Google OAuth callback URI: {base_url}/auth/callback",
                    file=sys.stderr,
                )
                server = create_server(
                    watchlist_path,
                    client_secret_path=client_secret_path,
                    token_path=token_path,
                    auth=auth_provider,
                    enable_account_tools=True,
                    allowed_emails=allowed_emails,
                    allowed_domains=allowed_domains,
                )
            server.run(
                transport="streamable-http",
                host=args.host,
                port=args.port,
                path=args.mcp_path,
                show_banner=False,
            )
            return
    except (WatchlistError, AuthError, YouTubeAPIError, FileNotFoundError, PermissionError, httpx.HTTPError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)

    create_server(watchlist_path, client_secret_path=client_secret_path, token_path=token_path).run(
        transport="stdio",
        show_banner=False,
    )


if __name__ == "__main__":
    main()
