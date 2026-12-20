"""Personal YouTube account management via YouTube Data API v3.

Supports both FastMCP HTTP OAuth (per-user upstream Google tokens from ``get_access_token()``)
and local stdio OAuth (``auth.GoogleAuth``).

Quota costs (default project quota is 10,000 units/day, reset at midnight Pacific time):
* ``channels.list`` / ``subscriptions.list`` / ``playlists.list``: 1 unit per call
* ``subscriptions.insert`` / ``delete``, ``playlists.insert``, ``playlistItems.insert`` / ``delete``,
  ``videos.rate``: 50 units per call
* ``search.list``: 100 units per call (only invoked explicitly via ``search``)
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import httpx

from .auth import AuthError, GoogleAuth, safe_json

log = logging.getLogger(__name__)

API_BASE = "https://www.googleapis.com/youtube/v3"
CHANNEL_ID_RE = re.compile(r"UC[0-9A-Za-z_-]{22}")
CHANNEL_PATH_RE = re.compile(r"/channel/(UC[0-9A-Za-z_-]{22})")
VIDEO_ID_RE = re.compile(r"[0-9A-Za-z_-]{11}")
SUBS_CACHE_SECONDS = 15 * 60
SUBS_CACHE_MAX_USERS = 100


class YouTubeAPIError(Exception):
    """YouTube Data API error formatted cleanly for the user or MCP caller."""


def is_youtube_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    return host == "youtube.com" or host.endswith(".youtube.com")


def normalize_url(url: str) -> str:
    url = url.strip()
    if url.startswith("http://"):
        url = "https://" + url[len("http://") :]
    if url.startswith("https://youtube.com/") or url.startswith("https://m.youtube.com/"):
        url = "https://www.youtube.com/" + url.split("/", 3)[3]
    return url.rstrip("/")


def extract_video_id(ref: str) -> str:
    """Extract an 11-character YouTube video ID from a URL or raw ID."""
    ref = ref.strip()
    if VIDEO_ID_RE.fullmatch(ref):
        return ref
    url = ref if "://" in ref else f"https://{ref}"
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host == "youtu.be":
        vid = parsed.path.lstrip("/").split("/")[0]
        if VIDEO_ID_RE.fullmatch(vid):
            return vid
    if is_youtube_host(host):
        qs_v = (parse_qs(parsed.query).get("v") or [None])[0]
        if qs_v and VIDEO_ID_RE.fullmatch(qs_v):
            return qs_v
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 2 and parts[0] in ("shorts", "embed", "live", "v") and VIDEO_ID_RE.fullmatch(parts[1]):
            return parts[1]
    raise YouTubeAPIError(f"Couldn't extract a YouTube video ID from {ref!r}.")


def _parse_channel_lookup(ref: str) -> tuple[str | None, str | None, str | None]:
    """Return (channel_id, handle_without_at, legacy_username) from user input."""
    raw = ref.strip()
    if CHANNEL_ID_RE.fullmatch(raw):
        return raw, None, None
    if raw.startswith("@") and len(raw) > 1:
        return None, raw[1:].split("/")[0], None
    if "youtube.com/" in raw.lower():
        url = normalize_url(raw if "://" in raw else "https://" + raw)
        parsed = urlparse(url)
        if not is_youtube_host(parsed.hostname or ""):
            return None, None, None
        m = CHANNEL_PATH_RE.search(parsed.path)
        if m:
            return m.group(1), None, None
        path = unquote(parsed.path)
        if path.startswith("/@"):
            handle = path[2:].split("/")[0]
            if handle:
                return None, handle, None
        parts = [p for p in path.split("/") if p]
        if len(parts) >= 2 and parts[0] == "user":
            return None, None, parts[1]
    return None, None, None


def _safe_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _shape_channel(item: dict[str, Any]) -> dict[str, Any]:
    cid = item.get("id") or ""
    sn = item.get("snippet") or {}
    custom = (sn.get("customUrl") or "").strip()
    handle = custom if custom.startswith("@") else (f"@{custom}" if custom else None)
    url = f"https://www.youtube.com/{handle}" if handle else f"https://www.youtube.com/channel/{cid}"
    out: dict[str, Any] = {
        "channel_id": cid,
        "title": sn.get("title") or cid,
        "handle": handle,
        "url": url,
        "description": (sn.get("description") or "")[:300],
    }
    stats = item.get("statistics")
    if isinstance(stats, dict):
        subs = _safe_int(stats.get("subscriberCount"))
        vids = _safe_int(stats.get("videoCount"))
        if subs is not None:
            out["subscribers"] = subs
        if vids is not None:
            out["videos"] = vids
    return out


class YouTubeAccount:
    """Async YouTube Data API v3 client supporting both FastMCP HTTP OAuth and local stdio OAuth."""

    def __init__(
        self,
        auth: GoogleAuth | None,
        http: httpx.AsyncClient,
        *,
        context_token_getter: Callable[[], str | None] | None = None,
        user_key_getter: Callable[[], str | None] | None = None,
    ):
        self.auth = auth
        self.http = http
        self._context_token_getter = context_token_getter
        self._user_key_getter = user_key_getter
        # Per-user short-lived cache of complete subscription lists: user_key -> (fetched_at, subs)
        self._subs_cache: OrderedDict[str, tuple[float, list[dict[str, Any]]]] = OrderedDict()

    async def _bearer_token(self, *, force_refresh: bool = False) -> tuple[str, bool]:
        """Return (access_token, can_retry_refresh)."""
        if self._context_token_getter is not None:
            ctx_token = self._context_token_getter()
            if ctx_token:
                return ctx_token, False
        if self.auth is not None:
            try:
                return await self.auth.access_token(force_refresh=force_refresh), True
            except AuthError as exc:
                raise YouTubeAPIError(str(exc)) from exc
        raise YouTubeAPIError(
            "Not authenticated with Google. Sign in via your MCP client's OAuth flow, "
            "or for stdio mode run: youtube-mcp --login"
        )

    async def _cache_key(self) -> str:
        if self._user_key_getter is not None:
            uk = self._user_key_getter()
            if uk:
                return "u:" + hashlib.sha256(uk.encode("utf-8")).hexdigest()[:16]
        token, _ = await self._bearer_token()
        return "t:" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]

    async def _invalidate_subs_cache(self) -> None:
        try:
            key = await self._cache_key()
            self._subs_cache.pop(key, None)
        except YouTubeAPIError:
            pass

    async def _request(
        self,
        method: str,
        endpoint: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        for attempt in range(2):
            token, can_refresh = await self._bearer_token(force_refresh=(attempt == 1))
            try:
                resp = await self.http.request(
                    method,
                    f"{API_BASE}/{endpoint}",
                    params=params,
                    json=json_body,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=20,
                )
            except httpx.HTTPError as exc:
                raise YouTubeAPIError(f"Couldn't reach YouTube Data API ({endpoint}): {exc}") from exc
            if resp.status_code == 401 and attempt == 0 and can_refresh:
                continue
            if resp.status_code == 204 or not resp.content:
                if resp.status_code >= 400:
                    raise YouTubeAPIError(f"YouTube API {endpoint} failed: HTTP {resp.status_code}")
                return {}
            data = safe_json(resp)
            if resp.status_code >= 400:
                raise YouTubeAPIError(_format_api_error(endpoint, resp.status_code, data, stdio_mode=can_refresh))
            return data
        raise AssertionError("unreachable")  # pragma: no cover

    # -- account & channel lookup ------------------------------------------------

    async def my_channel(self) -> dict[str, Any]:
        data = await self._request("GET", "channels", params={"part": "snippet,statistics", "mine": "true"})
        items = data.get("items") or []
        if not items:
            return {"channel_id": None, "title": None, "note": "Signed-in Google account has no YouTube channel yet."}
        return _shape_channel(items[0])

    async def resolve_channel(self, ref: str) -> dict[str, Any]:
        """Resolve an explicit UC... ID, @handle, or youtube.com channel/user URL via channels.list (1 unit)."""
        cid, handle, username = _parse_channel_lookup(ref)
        if cid:
            data = await self._request("GET", "channels", params={"part": "snippet,statistics", "id": cid})
            items = data.get("items") or []
            if not items:
                raise YouTubeAPIError(f"No YouTube channel found with ID {cid!r}.")
            return _shape_channel(items[0])

        if handle:
            data = await self._request("GET", "channels", params={"part": "snippet,statistics", "forHandle": handle})
            items = data.get("items") or []
            if not items:
                raise YouTubeAPIError(f"No YouTube channel found for handle @{handle}.")
            return _shape_channel(items[0])

        if username:
            data = await self._request(
                "GET", "channels", params={"part": "snippet,statistics", "forUsername": username}
            )
            items = data.get("items") or []
            if not items:
                raise YouTubeAPIError(f"No YouTube channel found for username {username!r}.")
            return _shape_channel(items[0])

        raise YouTubeAPIError(
            f"Please specify an explicit @handle (e.g. '@CleoAbram'), youtube.com channel URL, or UC... channel ID "
            f"instead of plain name {ref!r}. Use search_youtube(query={ref!r}, kind='channel') to confirm the exact channel first."
        )

    # -- subscriptions -----------------------------------------------------------

    async def list_subscriptions(
        self, *, limit: int | None = 200, refresh: bool = False
    ) -> tuple[list[dict[str, Any]], bool]:
        """Return (subscriptions, complete) where ``complete`` is True if all pages were fetched.

        Full subscription lists are cached per user for 15 minutes (invalidated on subscribe/unsubscribe).
        """
        cache_key = await self._cache_key()
        if not refresh:
            cached = self._subs_cache.get(cache_key)
            if cached and time.time() - cached[0] < SUBS_CACHE_SECONDS:
                self._subs_cache.move_to_end(cache_key)
                all_subs = cached[1]
                if limit is None or len(all_subs) <= limit:
                    return [dict(s) for s in all_subs], True
                return [dict(s) for s in all_subs[:limit]], False

        subs: list[dict[str, Any]] = []
        page_token: str | None = None
        complete = True
        while limit is None or len(subs) < limit:
            batch_size = 50 if limit is None else min(50, limit - len(subs))
            params: dict[str, Any] = {
                "part": "snippet",
                "mine": "true",
                "maxResults": batch_size,
                "order": "alphabetical",
            }
            if page_token:
                params["pageToken"] = page_token
            data = await self._request("GET", "subscriptions", params=params)
            for item in data.get("items") or []:
                sn = item.get("snippet") or {}
                rid = sn.get("resourceId") or {}
                cid = rid.get("channelId") or ""
                if not cid:
                    continue
                subs.append(
                    {
                        "subscription_id": item.get("id"),
                        "channel_id": cid,
                        "title": sn.get("title") or cid,
                        "url": f"https://www.youtube.com/channel/{cid}",
                        "description": (sn.get("description") or "")[:200],
                        "subscribed_at": sn.get("publishedAt"),
                    }
                )
            page_token = data.get("nextPageToken")
            if not page_token:
                complete = True
                break
            if limit is not None and len(subs) >= limit:
                complete = False
                break

        if complete:
            self._subs_cache[cache_key] = (time.time(), [dict(s) for s in subs])
            self._subs_cache.move_to_end(cache_key)
            while len(self._subs_cache) > SUBS_CACHE_MAX_USERS:
                self._subs_cache.popitem(last=False)

        return subs, complete

    async def find_subscription(self, channel_id: str) -> dict[str, Any] | None:
        data = await self._request(
            "GET",
            "subscriptions",
            params={"part": "snippet", "mine": "true", "forChannelId": channel_id, "maxResults": 1},
        )
        items = data.get("items") or []
        if not items:
            return None
        item = items[0]
        sn = item.get("snippet") or {}
        return {
            "subscription_id": item.get("id"),
            "channel_id": channel_id,
            "title": sn.get("title") or channel_id,
            "subscribed_at": sn.get("publishedAt"),
        }

    async def subscribe(self, ref: str) -> dict[str, Any]:
        ch = await self.resolve_channel(ref)
        cid = ch["channel_id"]
        existing = await self.find_subscription(cid)
        if existing:
            return {
                "subscribed": False,
                "already_subscribed": True,
                "subscription_id": existing["subscription_id"],
                "channel": ch,
            }
        data = await self._request(
            "POST",
            "subscriptions",
            params={"part": "snippet"},
            json_body={"snippet": {"resourceId": {"kind": "youtube#channel", "channelId": cid}}},
        )
        await self._invalidate_subs_cache()
        return {
            "subscribed": True,
            "already_subscribed": False,
            "subscription_id": data.get("id"),
            "channel": ch,
        }

    async def unsubscribe(self, ref: str) -> dict[str, Any]:
        cid, handle, username = _parse_channel_lookup(ref)
        sub: dict[str, Any] | None = None
        ch_info: dict[str, Any] | None = None

        if cid or handle or username:
            ch_info = await self.resolve_channel(ref)
            sub = await self.find_subscription(ch_info["channel_id"])
            if not sub:
                raise YouTubeAPIError(f"You aren't subscribed to {ch_info['title']} ({ch_info['channel_id']}).")
        else:
            q = ref.strip().lower()
            all_subs, _ = await self.list_subscriptions(limit=None)
            exact = [s for s in all_subs if s["title"].lower() == q]
            hits = exact or [s for s in all_subs if q and q in s["title"].lower()]
            if not hits:
                raise YouTubeAPIError(f"No current YouTube subscription matches {ref!r}.")
            if len(hits) > 1:
                names = ", ".join(f"{s['title']} ({s['channel_id']})" for s in hits[:10])
                raise YouTubeAPIError(f"{ref!r} matches {len(hits)} subscriptions: {names}. Be more specific.")
            sub = hits[0]
            ch_info = {
                "channel_id": sub["channel_id"],
                "title": sub["title"],
                "url": sub["url"],
            }

        await self._request("DELETE", "subscriptions", params={"id": sub["subscription_id"]})
        await self._invalidate_subs_cache()
        return {
            "unsubscribed": True,
            "subscription_id": sub["subscription_id"],
            "channel": ch_info,
        }

    # -- playlists & video actions -----------------------------------------------

    async def list_playlists(self, *, limit: int = 50) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page_token: str | None = None
        while len(out) < limit:
            params: dict[str, Any] = {
                "part": "snippet,contentDetails,status",
                "mine": "true",
                "maxResults": min(50, limit - len(out)),
            }
            if page_token:
                params["pageToken"] = page_token
            data = await self._request("GET", "playlists", params=params)
            for item in data.get("items") or []:
                pid = item.get("id") or ""
                sn = item.get("snippet") or {}
                cd = item.get("contentDetails") or {}
                st = item.get("status") or {}
                out.append(
                    {
                        "playlist_id": pid,
                        "title": sn.get("title") or pid,
                        "privacy": st.get("privacyStatus"),
                        "item_count": cd.get("itemCount"),
                        "url": f"https://www.youtube.com/playlist?list={pid}",
                        "description": (sn.get("description") or "")[:200],
                    }
                )
            page_token = data.get("nextPageToken")
            if not page_token:
                break
        return out

    async def list_playlist_items(self, playlist_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page_token: str | None = None
        while len(out) < limit:
            params: dict[str, Any] = {
                "part": "snippet,contentDetails",
                "playlistId": playlist_id.strip(),
                "maxResults": min(50, limit - len(out)),
            }
            if page_token:
                params["pageToken"] = page_token
            data = await self._request("GET", "playlistItems", params=params)
            for item in data.get("items") or []:
                sn = item.get("snippet") or {}
                rid = sn.get("resourceId") or {}
                vid = rid.get("videoId") or (item.get("contentDetails") or {}).get("videoId") or ""
                out.append(
                    {
                        "playlist_item_id": item.get("id"),
                        "video_id": vid,
                        "url": f"https://www.youtube.com/watch?v={vid}" if vid else None,
                        "title": sn.get("title") or "",
                        "channel_title": sn.get("videoOwnerChannelTitle") or sn.get("channelTitle") or "",
                        "position": sn.get("position"),
                        "added_at": sn.get("publishedAt"),
                    }
                )
            page_token = data.get("nextPageToken")
            if not page_token:
                break
        return out

    async def create_playlist(
        self, title: str, *, description: str = "", privacy: str = "private"
    ) -> dict[str, Any]:
        if privacy not in ("private", "unlisted", "public"):
            raise YouTubeAPIError("privacy must be 'private', 'unlisted', or 'public'.")
        data = await self._request(
            "POST",
            "playlists",
            params={"part": "snippet,status"},
            json_body={
                "snippet": {"title": title.strip(), "description": description},
                "status": {"privacyStatus": privacy},
            },
        )
        pid = data.get("id") or ""
        return {
            "playlist_id": pid,
            "title": (data.get("snippet") or {}).get("title") or title.strip(),
            "privacy": (data.get("status") or {}).get("privacyStatus") or privacy,
            "url": f"https://www.youtube.com/playlist?list={pid}",
        }

    async def add_to_playlist(self, playlist_id: str, video_ref: str) -> dict[str, Any]:
        vid = extract_video_id(video_ref)
        data = await self._request(
            "POST",
            "playlistItems",
            params={"part": "snippet"},
            json_body={
                "snippet": {
                    "playlistId": playlist_id.strip(),
                    "resourceId": {"kind": "youtube#video", "videoId": vid},
                }
            },
        )
        sn = data.get("snippet") or {}
        return {
            "playlist_item_id": data.get("id"),
            "playlist_id": playlist_id.strip(),
            "video_id": vid,
            "title": sn.get("title") or "",
            "url": f"https://www.youtube.com/watch?v={vid}",
        }

    async def remove_from_playlist(self, playlist_item_id: str) -> dict[str, Any]:
        await self._request("DELETE", "playlistItems", params={"id": playlist_item_id.strip()})
        return {"removed": True, "playlist_item_id": playlist_item_id.strip()}

    async def rate_video(self, video_ref: str, rating: str) -> dict[str, Any]:
        if rating not in ("like", "dislike", "none"):
            raise YouTubeAPIError("rating must be 'like', 'dislike', or 'none'.")
        vid = extract_video_id(video_ref)
        await self._request("POST", "videos/rate", params={"id": vid, "rating": rating})
        return {"video_id": vid, "url": f"https://www.youtube.com/watch?v={vid}", "rating": rating}

    async def search(self, query: str, *, kind: str = "channel", limit: int = 5) -> list[dict[str, Any]]:
        if kind not in ("channel", "video", "playlist"):
            raise YouTubeAPIError("kind must be 'channel', 'video', or 'playlist'.")
        data = await self._request(
            "GET",
            "search",
            params={
                "part": "snippet",
                "q": query.strip(),
                "type": kind,
                "maxResults": max(1, min(limit, 25)),
            },
        )
        results: list[dict[str, Any]] = []
        for item in data.get("items") or []:
            id_obj = item.get("id") or {}
            sn = item.get("snippet") or {}
            if kind == "channel":
                cid = id_obj.get("channelId") or ""
                results.append(
                    {
                        "channel_id": cid,
                        "title": sn.get("title") or "",
                        "url": f"https://www.youtube.com/channel/{cid}",
                        "description": (sn.get("description") or "")[:200],
                    }
                )
            elif kind == "video":
                vid = id_obj.get("videoId") or ""
                results.append(
                    {
                        "video_id": vid,
                        "title": sn.get("title") or "",
                        "channel_id": sn.get("channelId"),
                        "channel_title": sn.get("channelTitle"),
                        "published_at": sn.get("publishedAt"),
                        "url": f"https://www.youtube.com/watch?v={vid}",
                        "description": (sn.get("description") or "")[:200],
                    }
                )
            else:
                pid = id_obj.get("playlistId") or ""
                results.append(
                    {
                        "playlist_id": pid,
                        "title": sn.get("title") or "",
                        "channel_title": sn.get("channelTitle"),
                        "url": f"https://www.youtube.com/playlist?list={pid}",
                        "description": (sn.get("description") or "")[:200],
                    }
                )
        return results


def _format_api_error(endpoint: str, status: int, data: dict[str, Any], *, stdio_mode: bool) -> str:
    err = data.get("error") if isinstance(data.get("error"), dict) else {}
    message = err.get("message") or f"HTTP {status}"
    errors = err.get("errors") if isinstance(err.get("errors"), list) else []
    reason = errors[0].get("reason") if errors and isinstance(errors[0], dict) else None
    reauth_hint = "Re-run: youtube-mcp --login" if stdio_mode else "Reconnect your MCP client to sign in again."
    if reason == "quotaExceeded":
        return "YouTube Data API daily quota exceeded (resets at midnight Pacific time)."
    if reason == "subscriptionDuplicate":
        return "Already subscribed to this channel."
    if reason == "insufficientPermissions" or status == 401:
        return f"Missing or expired YouTube permissions. {reauth_hint}"
    if reason == "accessNotConfigured":
        return "YouTube Data API v3 isn't enabled on the configured Google Cloud project."
    return f"YouTube API {endpoint} failed ({reason or f'HTTP {status}'}): {message}"
