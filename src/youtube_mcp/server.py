"""FastMCP server supporting both stdio and Streamable HTTP (with GoogleProvider OAuth).

* **Streamable HTTP (`--http`)**: Uses FastMCP's built-in ``GoogleProvider`` OAuth 2.1 proxy.
  Any user connecting from ``agy``, Claude Code, or another MCP client signs in with their own
  Google account automatically; each tool call uses that user's upstream Google token via
  ``get_access_token()`` and gets an isolated per-user watchlist keyed on the user's verified
  Google ``sub`` claim.
* **Stdio (default)**: Runs locally with zero daemon. RSS watchlist tools work with zero API
  quota; personal YouTube account tools use local Desktop OAuth (``--login`` or ``login_youtube``).
"""

from __future__ import annotations

import datetime as dt
import hashlib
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
from .watchlist import Channel, Watchlist, WatchlistError

log = logging.getLogger(__name__)

GOOGLE_OAUTH_SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    YOUTUBE_SCOPE,
]

INSTRUCTIONS = """\
A YouTube MCP server combining a zero-quota RSS watchlist with personal YouTube account management:

1. Local RSS watchlist (zero API quota): list_channels, add_channel, remove_channel, and
   get_recent_uploads (default: last 24 hours, Shorts left out). Changing the local watchlist
   alone never subscribes or unsubscribes on YouTube.

2. Personal YouTube account management (YouTube Data API v3):
   account_status, list_subscriptions, subscribe_channel, unsubscribe_channel, sync_watchlist,
   search_youtube, list_playlists, list_playlist_items, create_playlist, add_to_playlist,
   remove_from_playlist, and rate_video.
   Use subscribe_channel / unsubscribe_channel when the user asks to subscribe or unsubscribe
   on their real YouTube account (also keeps the local watchlist in sync by default).
   Pass an explicit @handle, channel URL, or UC... channel ID to subscribe_channel (1 + 1 + 50
   quota units); use search_youtube (100 units) only when you need to find an unknown channel.
"""

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
ADD = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True)
REMOVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=True)


def _fastmcp_bearer_token() -> str | None:
    tok = get_access_token()
    return tok.token if tok and tok.token else None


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


class _WatchlistPool:
    """Resolves either a single local watchlist (stdio) or an isolated per-user watchlist (HTTP OAuth)."""

    def __init__(self, default_path: Path, http: httpx.AsyncClient, *, per_user: bool):
        self.default_path = default_path
        self.http = http
        self.per_user = per_user
        self._default = Watchlist(default_path, http)
        self._users: dict[str, Watchlist] = {}

    def current(self) -> Watchlist:
        if not self.per_user:
            return self._default
        tok = get_access_token()
        claims = tok.claims if (tok and isinstance(tok.claims, dict)) else {}
        user_key = str(claims.get("sub") or (tok.subject if tok else "") or claims.get("email") or "").strip()
        if not user_key:
            raise ToolError("Authenticated Google user identity unavailable. Reconnect your MCP client.")
        digest = hashlib.sha256(user_key.encode("utf-8")).hexdigest()[:16]
        wl = self._users.get(digest)
        if wl is None:
            wl = Watchlist(self.default_path.parent / "users" / digest / "watchlist.json", self.http)
            self._users[digest] = wl
        return wl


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


def match_channels(channels: list[Channel], wanted: list[str]) -> tuple[list[Channel], list[str]]:
    """Match each wanted entry by channel ID, @handle, or a case-insensitive title fragment."""
    picked: dict[str, Channel] = {}
    unmatched: list[str] = []
    for raw in wanted:
        q = raw.strip()
        ql = q.lower().lstrip("@")
        if not q or not ql:
            unmatched.append(raw)
            continue
        hits = [
            ch
            for ch in channels
            if ch.channel_id == q or (ch.handle or "").lower().lstrip("@") == ql or ql in ch.title.lower()
        ]
        if not hits:
            unmatched.append(raw)
        for ch in hits:
            picked[ch.channel_id or ch.url] = ch
    return list(picked.values()), unmatched


def build_server(
    watchlist: Watchlist | _WatchlistPool,
    feeds: FeedReader,
    account: YouTubeAccount | None,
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

    def _wl() -> Watchlist:
        return watchlist.current() if isinstance(watchlist, _WatchlistPool) else watchlist

    @server.custom_route("/healthz", methods=["GET"])
    async def healthz(_: Request) -> Response:
        return PlainTextResponse("ok")

    async def load() -> tuple[Watchlist, list[Channel], list[Channel]]:
        wl = _wl()
        try:
            resolved, unresolved = await wl.channels()
            return wl, resolved, unresolved
        except WatchlistError as exc:
            raise ToolError(str(exc)) from exc

    # -- Local / per-user RSS watchlist tools ------------------------------------

    @server.tool(title="List watched channels", annotations=READ_ONLY)
    async def list_channels() -> dict[str, Any]:
        """List the channels on the user's watchlist: title, URL, @handle, channel ID, date added."""
        wl, resolved, unresolved = await load()
        out: dict[str, Any] = {
            "count": len(resolved) + len(unresolved),
            "channels": [c.to_dict() for c in resolved],
            "unresolved": [c.to_dict() for c in unresolved],
        }
        if expose_paths:
            out["file"] = str(wl.path)
        return out

    @server.tool(title="Add a channel to the watchlist", annotations=ADD)
    async def add_channel(
        channel: Annotated[str, Field(description="An @handle, a youtube.com channel URL, or a UC... channel ID")],
    ) -> dict[str, Any]:
        """Add a YouTube channel to the RSS watchlist only (doesn't subscribe on YouTube)."""
        try:
            ch, added = await _wl().add(channel)
        except WatchlistError as exc:
            raise ToolError(str(exc)) from exc
        return {"added": added, "already_on_list": not added, "channel": ch.to_dict()}

    @server.tool(title="Remove a channel from the watchlist", annotations=REMOVE)
    async def remove_channel(
        channel: Annotated[str, Field(description="Channel ID, @handle, URL, exact title or a unique part of the title")],
    ) -> dict[str, Any]:
        """Remove one channel from the RSS watchlist only (doesn't unsubscribe on YouTube).
        If the text matches several channels, nothing is removed and the matches are listed."""
        try:
            ch = await _wl().remove(channel)
        except WatchlistError as exc:
            raise ToolError(str(exc)) from exc
        return {"removed": ch.to_dict()}

    @server.tool(title="Get recent uploads from watched channels", annotations=READ_ONLY)
    async def get_recent_uploads(
        hours: Annotated[int, Field(ge=1, le=24 * 30, description="Look back this many hours (ignored if since is set)")] = 24,
        since: Annotated[str | None, Field(description="ISO 8601 time; only videos published at or after it")] = None,
        channels: Annotated[
            list[str] | None,
            Field(
                max_length=500,
                description="Only these channels: channel IDs, @handles or title fragments (default: the whole watchlist)",
            ),
        ] = None,
        include_shorts: Annotated[bool, Field(description="Keep YouTube Shorts")] = False,
        description_chars: Annotated[int, Field(ge=0, le=5000, description="Truncate descriptions (0 = full)")] = 300,
        limit: Annotated[int, Field(ge=1, le=500, description="Maximum videos to return, newest first")] = 150,
        refresh: Annotated[bool, Field(description="Bypass the 15-minute feed cache")] = False,
    ) -> dict[str, Any]:
        """New videos from the watched channels: title, channel, publish time, views, likes,
        thumbnail, description excerpt and whether it's a Short."""
        if since:
            try:
                start = parse_time(since)
            except ValueError as exc:
                raise ToolError(f"since must be an ISO 8601 time, got {since!r}") from exc
        else:
            start = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)
        _, resolved, unresolved = await load()
        targets, unmatched = match_channels(resolved, channels) if channels else (resolved, [])
        if channels and not targets:
            raise ToolError(f"No watched channel matches {channels}. Call list_channels to see them.")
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
        if unresolved and not channels:
            result["unresolved_channels"] = [ch.title for ch in unresolved]
        return result

    if account is None:
        return server

    # -- Personal YouTube account tools (FastMCP OAuth or local stdio OAuth) ----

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

    # Register local stdio login/logout tools only when NOT using FastMCP HTTP OAuth.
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

    @server.tool(title="List YouTube account subscriptions", annotations=READ_ONLY)
    async def list_subscriptions(
        limit: Annotated[int, Field(ge=1, le=500, description="Maximum subscriptions to return")] = 200,
    ) -> dict[str, Any]:
        """List channels the signed-in YouTube account is subscribed to (alphabetical)."""
        try:
            subs, complete = await account.list_subscriptions(limit=limit)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc
        return {"count": len(subs), "complete": complete, "subscriptions": subs}

    @server.tool(title="Subscribe to a YouTube channel", annotations=ADD)
    async def subscribe_channel(
        channel: Annotated[
            str,
            Field(description="Explicit @handle (e.g. '@CleoAbram'), youtube.com channel URL, or UC... channel ID"),
        ],
        sync_watchlist: Annotated[
            bool,
            Field(description="Also add the subscribed channel to your RSS watchlist"),
        ] = True,
    ) -> dict[str, Any]:
        """Subscribe the user's real YouTube account to a channel (idempotent if already subscribed)."""
        try:
            res = await account.subscribe(channel)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc
        if sync_watchlist:
            ch = res["channel"]
            try:
                _, wl_added = await _wl().add_resolved(ch["channel_id"], ch["title"], ch["url"])
                res["watchlist_added"] = wl_added
            except (WatchlistError, OSError) as exc:
                res["watchlist_added"] = False
                res["watchlist_error"] = str(exc)
        return res

    @server.tool(title="Unsubscribe from a YouTube channel", annotations=REMOVE)
    async def unsubscribe_channel(
        channel: Annotated[
            str,
            Field(description="Channel UC... ID, @handle, youtube.com URL, exact title, or unique title fragment"),
        ],
        sync_watchlist: Annotated[
            bool,
            Field(description="Also remove the channel from your RSS watchlist if present"),
        ] = True,
    ) -> dict[str, Any]:
        """Unsubscribe the user's real YouTube account from a channel."""
        try:
            res = await account.unsubscribe(channel)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc
        if sync_watchlist:
            try:
                removed = await _wl().remove_by_channel_id(res["channel"]["channel_id"])
                res["watchlist_removed"] = removed is not None
            except (WatchlistError, OSError) as exc:
                res["watchlist_removed"] = False
                res["watchlist_error"] = str(exc)
        return res

    @server.tool(title="Sync watchlist from YouTube subscriptions", annotations=REMOVE)
    async def sync_watchlist(
        prune: Annotated[
            bool,
            Field(description="Remove channels from your watchlist that are no longer in YouTube subscriptions"),
        ] = False,
        limit: Annotated[
            int,
            Field(ge=1, le=2000, description="Maximum subscriptions to pull when prune=False (ignored when prune=True)"),
        ] = 500,
    ) -> dict[str, Any]:
        """Pull your real YouTube account subscriptions into your RSS watchlist.
        When prune=True, fetches all subscriptions before removing unsubscribed entries."""
        try:
            subs, complete = await account.list_subscriptions(limit=None if prune else limit)
        except YouTubeAPIError as exc:
            raise ToolError(str(exc)) from exc
        if prune and not complete:
            raise ToolError("Refusing to prune watchlist because the subscription list was incomplete.")
        incoming = [
            Channel(
                title=s["title"],
                url=s["url"],
                channel_id=s["channel_id"],
                added_at=(s.get("subscribed_at") or "")[:10] or None,
            )
            for s in subs
        ]
        wl = _wl()
        try:
            stats = await wl.sync_resolved(incoming, prune=prune)
        except (WatchlistError, OSError) as exc:
            raise ToolError(str(exc)) from exc
        stats["complete"] = complete
        if expose_paths:
            stats["file"] = str(wl.path)
        return stats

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
    watchlist_path: Path,
    http: httpx.AsyncClient | None = None,
    *,
    client_secret_path: Path | None = None,
    token_path: Path | None = None,
    auth: AuthProvider | None = None,
    enable_account_tools: bool = True,
    allowed_emails: Iterable[str] = (),
    allowed_domains: Iterable[str] = (),
) -> FastMCP:
    """Create the FastMCP server.

    * When ``auth`` is provided (Streamable HTTP with ``GoogleProvider``), per-user tokens come
      exclusively from FastMCP's request auth context, watchlists are isolated per verified Google
      user, and local filesystem paths are hidden from tool outputs.
    * When ``auth`` is None and ``enable_account_tools`` is True (stdio mode), tools use
      ``GoogleAuth`` with local ``token.json``.
    * When ``enable_account_tools`` is False (e.g. ``--http --no-auth``), only RSS watchlist
      tools are registered and no local OAuth credentials are loaded.
    """
    owns_http = http is None
    http_client = _new_http_client() if http is None else http
    cfg_dir = watchlist_path.parent
    is_http_auth = auth is not None

    account: YouTubeAccount | None = None
    if enable_account_tools:
        local_auth = (
            None
            if is_http_auth
            else GoogleAuth(
                client_secret_path or (cfg_dir / "client_secret.json"),
                token_path or (cfg_dir / "token.json"),
                http_client,
            )
        )
        account = YouTubeAccount(local_auth, http_client, context_token_getter=_fastmcp_bearer_token)

    wl_pool = _WatchlistPool(watchlist_path, http_client, per_user=is_http_auth)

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
        wl_pool,
        FeedReader(http_client),
        account,
        auth=auth,
        expose_paths=not is_http_auth,
        allowed_emails=allowed_emails,
        allowed_domains=allowed_domains,
        lifespan=lifespan,
    )
