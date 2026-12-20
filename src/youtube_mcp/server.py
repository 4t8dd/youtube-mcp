"""FastMCP server for personal YouTube account management over Streamable HTTP or stdio.

* **Streamable HTTP (`--http`)**: Uses FastMCP's built-in ``GoogleProvider`` OAuth 2.1 proxy.
  Each user connects from ``agy``, Claude Code, or another MCP client and signs in with their
  own Google account; every tool call uses that user's upstream Google token via
  ``get_access_token()``.
* **Stdio (default)**: Runs locally with zero daemon using Desktop OAuth (``--login`` or
  ``login_youtube``).

No ``watchlist.json`` is needed: ``get_recent_uploads`` reads your live YouTube subscriptions
(1 quota unit per 50 subscriptions, cached 15 min) and fetches each channel's public RSS feed
(0 quota units).
"""

from __future__ import annotations

import datetime as dt
import logging
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

import httpx
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AuthProvider
from fastmcp.server.auth.providers.google import GoogleProvider
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware, MiddlewareContext
from mcp.types import ToolAnnotations
from pydantic import Field
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response

from . import __version__
from .account import YouTubeAccount, YouTubeAPIError
from .auth import YOUTUBE_SCOPE, AuthError, ClientConfig, GoogleAuth
from .feeds import FeedReader, parse_time

log = logging.getLogger(__name__)

GOOGLE_OAUTH_SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    YOUTUBE_SCOPE,
]

INSTRUCTIONS = """\
Personal YouTube account MCP server powered by the live YouTube Data API v3 and public RSS feeds:

* Subscriptions & feeds: list_subscriptions, get_recent_uploads (pulls your live subscriptions
  and reads each channel's zero-quota RSS feed; default last 24 hours, Shorts excluded),
  subscribe_channel, unsubscribe_channel.
* Discovery, playlists & ratings: search_youtube (100 quota units/call), list_playlists,
  list_playlist_items, create_playlist, add_to_playlist, remove_from_playlist, rate_video.
* Pass an explicit @handle, youtube.com channel URL, or UC... channel ID to subscribe_channel
  (1 + 1 + 50 quota units); use search_youtube only when you need to find an unknown channel.
"""

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
ADD = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True)
REMOVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True)


def _fastmcp_bearer_token() -> str | None:
    tok = get_access_token()
    return tok.token if tok and tok.token else None


def _fastmcp_user_key() -> str | None:
    tok = get_access_token()
    if not tok:
        return None
    claims = tok.claims if isinstance(tok.claims, dict) else {}
    return str(claims.get("sub") or tok.subject or claims.get("email") or "").strip() or None


class AllowlistMiddleware(Middleware):
    """Restricts HTTP MCP tool calls to allowlisted Google emails or Workspace domains."""

    def __init__(self, *, allowed_emails: Iterable[str] = (), allowed_domains: Iterable[str] = ()):
        self.allowed_emails = {e.strip().lower() for e in allowed_emails if e.strip()}
        self.allowed_domains = {d.strip().lower().lstrip("@") for d in allowed_domains if d.strip()}

    def _check_access(self) -> None:
        if not self.allowed_emails and not self.allowed_domains:
            return
        tok = get_access_token()
        claims = tok.claims if (tok and isinstance(tok.claims, dict)) else {}
        email = str(claims.get("email") or "").strip().lower()
        email_verified = claims.get("email_verified")
        if not email or email_verified is False:
            raise ToolError("A verified Google email address is required to access this server.")
        domain = email.rsplit("@", 1)[-1] if "@" in email else ""
        if email in self.allowed_emails or (domain and domain in self.allowed_domains):
            return
        raise ToolError("Your Google account is not authorized to use this server.")

    async def on_call_tool(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        self._check_access()
        return await call_next(context)


def build_google_provider(
    cfg: ClientConfig,
    *,
    base_url: str,
    redirect_path: str = "/auth/callback",
    jwt_signing_key: str | None = None,
    client_storage: Any | None = None,
    require_consent: bool | Literal["remember", "external"] = True,
) -> GoogleProvider:
    """Create a FastMCP GoogleProvider configured with YouTube management scopes."""
    return GoogleProvider(
        client_id=cfg.client_id,
        client_secret=cfg.client_secret,
        base_url=base_url.rstrip("/"),
        redirect_path=redirect_path,
        required_scopes=list(GOOGLE_OAUTH_SCOPES),
        client_storage=client_storage,
        jwt_signing_key=jwt_signing_key,
        require_authorization_consent=require_consent,
        extra_authorize_params={
            "access_type": "offline",
            "prompt": "consent select_account",
        },
    )


def match_subscriptions(
    subscriptions: list[dict[str, Any]], wanted: list[str]
) -> tuple[list[dict[str, Any]], list[str]]:
    """Match subscription entries by channel ID or case-insensitive title fragment."""
    picked: dict[str, dict[str, Any]] = {}
    unmatched: list[str] = []
    for raw in wanted:
        q = raw.strip()
        ql = q.lower().lstrip("@")
        if not q or not ql:
            unmatched.append(raw)
            continue
        hits = [
            s
            for s in subscriptions
            if s.get("channel_id") == q or ql in str(s.get("title") or "").lower()
        ]
        if not hits:
            unmatched.append(raw)
        for s in hits:
            picked[str(s["channel_id"])] = s
    return list(picked.values()), unmatched


def build_server(
    feeds: FeedReader,
    account: YouTubeAccount,
    *,
    auth: AuthProvider | None = None,
    expose_paths: bool = True,
    allowed_emails: Iterable[str] = (),
    allowed_domains: Iterable[str] = (),
    lifespan: Any | None = None,
) -> FastMCP:
    is_http_auth = auth is not None
    middlewares: list[Middleware] = []
    emails = [e for e in allowed_emails if e.strip()]
    domains = [d for d in allowed_domains if d.strip()]
    if emails or domains:
        middlewares.append(AllowlistMiddleware(allowed_emails=emails, allowed_domains=domains))

    server = FastMCP(
        name="youtube-mcp",
        instructions=INSTRUCTIONS,
        version=__version__,
        auth=auth,
        middleware=middlewares or None,
        lifespan=lifespan,
        mask_error_details=is_http_auth,
    )

    @server.custom_route("/healthz", methods=["GET"])
    async def healthz(_: Request) -> Response:
        return PlainTextResponse("ok")

    # -- Auth status & stdio login/logout ---------------------------------------

    @server.tool(title="Check YouTube account connection", annotations=READ_ONLY)
    async def account_status() -> dict[str, Any]:
        """Check whether personal YouTube OAuth is active and return the signed-in channel."""
        ctx_tok = get_access_token()
        if ctx_tok and ctx_tok.token:
            try:
                channel = await account.my_channel()
            except (YouTubeAPIError, AuthError) as exc:
                raise ToolError(str(exc)) from exc
            return {
                "authenticated": True,
                "auth_mode": "fastmcp-google-oauth",
                "email": ctx_tok.claims.get("email") if isinstance(ctx_tok.claims, dict) else None,
                "channel": channel,
            }

        if account.auth is None:
            return {
                "authenticated": False,
                "auth_mode": "fastmcp-google-oauth",
                "next_step": "Reconnect your MCP client to complete Google OAuth sign-in.",
            }

        client_configured = account.auth.client_secret_path.exists()
        if not account.auth.is_logged_in():
            out: dict[str, Any] = {
                "authenticated": False,
                "auth_mode": "local-oauth",
                "client_secret_configured": client_configured,
                "next_step": (
                    "Call login_youtube or run 'youtube-mcp --login' in your terminal."
                    if client_configured
                    else "Run 'youtube-mcp --auth-setup /path/to/client_secret.json' then 'youtube-mcp --login'."
                ),
            }
            if expose_paths:
                out["client_secret_path"] = str(account.auth.client_secret_path)
                out["token_path"] = str(account.auth.token_path)
            return out
        try:
            channel = await account.my_channel()
        except (YouTubeAPIError, AuthError) as exc:
            raise ToolError(str(exc)) from exc
        out = {
            "authenticated": True,
            "auth_mode": "local-oauth",
            "channel": channel,
        }
        if expose_paths:
            out["token_path"] = str(account.auth.token_path)
        return out

    if not is_http_auth and account.auth is not None:

        @server.tool(title="Sign in to a YouTube account (stdio mode)", annotations=WRITE)
        async def login_youtube(
            open_browser: Annotated[
                bool, Field(description="Automatically open the Google sign-in URL in the default browser")
            ] = False,
            timeout_seconds: Annotated[
                int, Field(ge=15, le=300, description="Seconds to wait for the browser sign-in callback")
            ] = 60,
        ) -> dict[str, Any]:
            """Start Google OAuth sign-in in stdio mode so the user can log into their own YouTube account."""
            assert account.auth is not None
            try:
                await account.auth.login(open_browser=open_browser, timeout=float(timeout_seconds))
                channel = await account.my_channel()
            except (AuthError, YouTubeAPIError) as exc:
                raise ToolError(str(exc)) from exc
            return {"authenticated": True, "auth_mode": "local-oauth", "channel": channel}

        @server.tool(title="Sign out of YouTube account (stdio mode)", annotations=REMOVE)
        async def logout_youtube() -> dict[str, Any]:
            """Revoke and delete the local stdio YouTube OAuth token so another account can sign in."""
            assert account.auth is not None
            try:
                removed = await account.auth.logout()
            except AuthError as exc:
                raise ToolError(str(exc)) from exc
            return {"logged_out": True, "token_removed": removed}

    # -- Subscriptions & live RSS uploads ---------------------------------------

    @server.tool(title="List YouTube account subscriptions", annotations=READ_ONLY)
    async def list_subscriptions(
        limit: Annotated[int, Field(ge=1, le=500, description="Maximum subscriptions to return")] = 200,
        refresh: Annotated[bool, Field(description="Bypass the 15-minute subscription cache")] = False,
    ) -> dict[str, Any]:
        """List channels the signed-in YouTube account is subscribed to (alphabetical)."""
        try:
            subs, complete = await account.list_subscriptions(limit=limit, refresh=refresh)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc
        return {"count": len(subs), "complete": complete, "subscriptions": subs}

    @server.tool(title="Get recent uploads from your YouTube subscriptions", annotations=READ_ONLY)
    async def get_recent_uploads(
        hours: Annotated[int, Field(ge=1, le=24 * 30, description="Look back this many hours (ignored if since is set)")] = 24,
        since: Annotated[str | None, Field(description="ISO 8601 time; only videos published at or after it")] = None,
        channels: Annotated[
            list[str] | None,
            Field(
                max_length=500,
                description="Only these subscribed channels: channel IDs or title fragments (default: all subscriptions)",
            ),
        ] = None,
        include_shorts: Annotated[bool, Field(description="Keep YouTube Shorts")] = False,
        description_chars: Annotated[int, Field(ge=0, le=5000, description="Truncate descriptions (0 = full)")] = 300,
        limit: Annotated[int, Field(ge=1, le=500, description="Maximum videos to return, newest first")] = 150,
        refresh: Annotated[bool, Field(description="Bypass 15-minute subscription and RSS feed caches")] = False,
    ) -> dict[str, Any]:
        """Recent videos from your live YouTube subscriptions using public RSS feeds (zero quota for feeds)."""
        if since:
            try:
                start = parse_time(since)
            except ValueError as exc:
                raise ToolError(f"since must be an ISO 8601 time, got {since!r}") from exc
        else:
            start = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)
        try:
            subs, _ = await account.list_subscriptions(limit=None, refresh=refresh)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc
        targets, unmatched = match_subscriptions(subs, channels) if channels else (subs, [])
        if channels and not targets:
            raise ToolError(f"No subscribed channel matches {channels}. Call list_subscriptions to see them.")
        result = await feeds.recent_uploads(
            targets,
            since=start,
            include_shorts=include_shorts,
            description_chars=description_chars,
            limit=limit,
            refresh=refresh,
        )
        if unmatched:
            result["unmatched_channels"] = unmatched
        return result

    @server.tool(title="Subscribe to a YouTube channel", annotations=ADD)
    async def subscribe_channel(
        channel: Annotated[
            str,
            Field(description="Explicit @handle (e.g. '@CleoAbram'), youtube.com channel URL, or UC... channel ID"),
        ],
    ) -> dict[str, Any]:
        """Subscribe the user's YouTube account to a channel (idempotent if already subscribed)."""
        try:
            return await account.subscribe(channel)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc

    @server.tool(title="Unsubscribe from a YouTube channel", annotations=REMOVE)
    async def unsubscribe_channel(
        channel: Annotated[
            str,
            Field(description="Channel UC... ID, @handle, youtube.com URL, exact title, or unique title fragment"),
        ],
    ) -> dict[str, Any]:
        """Unsubscribe the user's YouTube account from a channel."""
        try:
            return await account.unsubscribe(channel)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc

    # -- Search, playlists & video ratings --------------------------------------

    @server.tool(title="Search YouTube", annotations=READ_ONLY)
    async def search_youtube(
        query: Annotated[str, Field(min_length=1, description="Search query")],
        kind: Annotated[Literal["channel", "video", "playlist"], Field(description="Type of resource to search")] = "channel",
        limit: Annotated[int, Field(ge=1, le=25, description="Maximum results to return")] = 5,
    ) -> dict[str, Any]:
        """Search YouTube for channels, videos, or playlists (costs 100 quota units per call)."""
        try:
            items = await account.search(query, kind=kind, limit=limit)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc
        return {"query": query, "kind": kind, "count": len(items), "results": items}

    @server.tool(title="List YouTube playlists", annotations=READ_ONLY)
    async def list_playlists(
        limit: Annotated[int, Field(ge=1, le=200, description="Maximum playlists to return")] = 50,
    ) -> dict[str, Any]:
        """List playlists owned by the signed-in YouTube account."""
        try:
            items = await account.list_playlists(limit=limit)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc
        return {"count": len(items), "playlists": items}

    @server.tool(title="List videos in a playlist", annotations=READ_ONLY)
    async def list_playlist_items(
        playlist_id: Annotated[str, Field(min_length=1, description="YouTube playlist ID (e.g. PL...)")],
        limit: Annotated[int, Field(ge=1, le=200, description="Maximum items to return")] = 50,
    ) -> dict[str, Any]:
        """List videos inside a YouTube playlist, including each item's playlist_item_id."""
        try:
            items = await account.list_playlist_items(playlist_id, limit=limit)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc
        return {"playlist_id": playlist_id, "count": len(items), "items": items}

    @server.tool(title="Create a YouTube playlist", annotations=WRITE)
    async def create_playlist(
        title: Annotated[str, Field(min_length=1, description="Playlist title")],
        description: Annotated[str, Field(description="Playlist description")] = "",
        privacy: Annotated[Literal["private", "unlisted", "public"], Field(description="Privacy status")] = "private",
    ) -> dict[str, Any]:
        """Create a new YouTube playlist on the signed-in account."""
        try:
            return await account.create_playlist(title, description=description, privacy=privacy)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc

    @server.tool(title="Add a video to a playlist", annotations=WRITE)
    async def add_to_playlist(
        playlist_id: Annotated[str, Field(min_length=1, description="Destination YouTube playlist ID")],
        video: Annotated[str, Field(min_length=1, description="YouTube video URL or 11-character video ID")],
    ) -> dict[str, Any]:
        """Add a video to one of the user's YouTube playlists."""
        try:
            return await account.add_to_playlist(playlist_id, video)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc

    @server.tool(title="Remove an item from a playlist", annotations=REMOVE)
    async def remove_from_playlist(
        playlist_item_id: Annotated[
            str,
            Field(min_length=1, description="playlist_item_id returned by list_playlist_items or add_to_playlist"),
        ],
    ) -> dict[str, Any]:
        """Remove a single video entry from a YouTube playlist."""
        try:
            return await account.remove_from_playlist(playlist_item_id)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc

    @server.tool(title="Like or rate a YouTube video", annotations=WRITE)
    async def rate_video(
        video: Annotated[str, Field(min_length=1, description="YouTube video URL or 11-character video ID")],
        rating: Annotated[Literal["like", "dislike", "none"], Field(description="Rating to apply")] = "like",
    ) -> dict[str, Any]:
        """Apply a like, dislike, or remove rating ('none') on a YouTube video."""
        try:
            return await account.rate_video(video, rating)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc

    return server


def _new_http_client() -> httpx.AsyncClient:
    client = httpx.AsyncClient(headers={"User-Agent": f"youtube-mcp/{__version__}"})

    async def _clear_cookies(_resp: httpx.Response) -> None:
        client.cookies.clear()

    client.event_hooks["response"].append(_clear_cookies)
    return client


def create_server(
    http: httpx.AsyncClient | None = None,
    *,
    client_secret_path: Path | None = None,
    token_path: Path | None = None,
    auth: AuthProvider | None = None,
    allowed_emails: Iterable[str] = (),
    allowed_domains: Iterable[str] = (),
) -> FastMCP:
    """Create the FastMCP server.

    * When ``auth`` is provided (Streamable HTTP with ``GoogleProvider``), per-user tokens come
      exclusively from FastMCP's request auth context and local filesystem paths are hidden.
    * When ``auth`` is None (stdio mode), tools use ``GoogleAuth`` with local ``token.json``.
    """
    owns_http = http is None
    http_client = _new_http_client() if http is None else http
    is_http_auth = auth is not None

    local_auth = (
        None
        if is_http_auth
        else GoogleAuth(
            client_secret_path or (Path.home() / ".config" / "youtube-mcp" / "client_secret.json"),
            token_path or (Path.home() / ".config" / "youtube-mcp" / "token.json"),
            http_client,
        )
    )
    account = YouTubeAccount(
        local_auth,
        http_client,
        context_token_getter=_fastmcp_bearer_token,
        user_key_getter=_fastmcp_user_key,
    )

    lifespan = None
    if owns_http:

        @asynccontextmanager
        async def _lifespan(_server: FastMCP) -> AsyncIterator[None]:
            try:
                yield
            finally:
                await http_client.aclose()

        lifespan = _lifespan

    return build_server(
        FeedReader(http_client),
        account,
        auth=auth,
        expose_paths=not is_http_auth,
        allowed_emails=allowed_emails,
        allowed_domains=allowed_domains,
        lifespan=lifespan,
    )
