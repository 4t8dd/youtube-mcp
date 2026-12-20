"""The local list of channels to monitor.

The list is a JSON file you own (default ``~/.config/youtube-mcp/watchlist.json``).
It can be seeded from a subscriptions CSV export, synced from your YouTube account,
or edited via ``add_channel`` / ``remove_channel`` or by hand.

CSV formats understood for import:
* Google Takeout (YouTube and YouTube Music -> subscriptions): ``Channel Id,Channel Url,Channel Title``
* Third-party exports: ``Index,Channel Title,Channel URL`` (URLs usually ``@handle`` links)
"""

from __future__ import annotations

import asyncio
import contextlib
import csv
import datetime as dt
import json
import logging
import os
import re
import tempfile
import time
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlparse

import httpx

try:
    import fcntl
except ImportError:  # pragma: no cover (Windows)
    fcntl = None  # type: ignore[assignment]

log = logging.getLogger(__name__)

CHANNEL_ID_RE = re.compile(r"UC[0-9A-Za-z_-]{22}")
CHANNEL_PATH_RE = re.compile(r"/channel/(UC[0-9A-Za-z_-]{22})")
_CANONICAL_RE = re.compile(r'<link rel="canonical" href="https://www\.youtube\.com/channel/(UC[0-9A-Za-z_-]{22})"')
_EXTERNAL_ID_RE = re.compile(r'"externalId":"(UC[0-9A-Za-z_-]{22})"')
FEED_URL = "https://www.youtube.com/feeds/videos.xml"
ATOM = "{http://www.w3.org/2005/Atom}"

# YouTube answers bursts of page fetches with 403 / a "Sorry..." page; stay gentle and back off.
RESOLVE_CONCURRENCY = 3
RESOLVE_BACKOFF_SECONDS = (2.0, 6.0, 15.0)
UNRESOLVED_RETRY_SECONDS = 30 * 60

# A desktop browser UA and the consent cookie keep YouTube from serving its
# cookie-consent interstitial (common in the EU) instead of the channel page.
BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Accept-Language": "en",
    "Cookie": "SOCS=CAI",
}


class WatchlistError(Exception):
    """A problem to report to the user in plain words."""


def is_youtube_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    return host == "youtube.com" or host.endswith(".youtube.com")


@dataclass
class Channel:
    title: str
    url: str
    channel_id: str | None = None
    added_at: str | None = None

    @property
    def handle(self) -> str | None:
        path = unquote(urlparse(self.url).path)
        return path[1:].split("/")[0] if path.startswith("/@") else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "url": self.url,
            "channel_id": self.channel_id,
            "handle": self.handle,
            "added_at": self.added_at,
        }


def normalize_url(url: str) -> str:
    url = url.strip()
    if url.startswith("http://"):
        url = "https://" + url[len("http://") :]
    if url.startswith("https://youtube.com/") or url.startswith("https://m.youtube.com/"):
        url = "https://www.youtube.com/" + url.split("/", 3)[3]
    url = url.rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme == "https" and is_youtube_host(parsed.hostname or ""):
        path = unquote(parsed.path)
        if path.startswith("/@"):
            handle = path[2:].split("/")[0]
            if handle:
                return "https://www.youtube.com/@" + quote(handle, safe="")
    return url


def parse_csv(path: Path) -> list[Channel]:
    """Read either export format. Rows without a usable URL or ID are skipped."""
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            return []
        cols = {name.strip().lower(): name for name in reader.fieldnames}
        id_col, url_col, title_col = cols.get("channel id"), cols.get("channel url"), cols.get("channel title")
        if not (url_col or id_col):
            raise WatchlistError(
                f"{path} doesn't look like a subscriptions export: expected a 'Channel URL' or "
                f"'Channel Id' column, found {reader.fieldnames}"
            )
        channels: list[Channel] = []
        seen: set[str] = set()
        for row in reader:
            raw_id = (row.get(id_col) or "").strip() if id_col else ""
            url = normalize_url(row.get(url_col) or "") if url_col else ""
            title = (row.get(title_col) or "").strip() if title_col else ""
            channel_id = raw_id if CHANNEL_ID_RE.fullmatch(raw_id) else None
            if not channel_id and url:
                m = CHANNEL_PATH_RE.search(url)
                channel_id = m.group(1) if m else None
            if not url and channel_id:
                url = f"https://www.youtube.com/channel/{channel_id}"
            if not url:
                continue
            key = channel_id or url
            if key in seen:
                continue
            seen.add(key)
            channels.append(Channel(title=title or url, url=url, channel_id=channel_id))
        return channels


def extract_channel_id(page_html: str) -> str | None:
    m = _CANONICAL_RE.search(page_html) or _EXTERNAL_ID_RE.search(page_html)
    return m.group(1) if m else None


def parse_channel_ref(ref: str) -> tuple[str | None, str | None]:
    """Turn user input into (channel_id, page_url). One of them is set."""
    ref = ref.strip()
    if CHANNEL_ID_RE.fullmatch(ref):
        return ref, None
    if ref.startswith("@") and len(ref) > 1:
        return None, "https://www.youtube.com/@" + quote(ref[1:].split("/")[0], safe="")
    if "youtube.com/" in ref.lower():
        url = normalize_url(ref if "://" in ref else "https://" + ref)
        parsed = urlparse(url)
        if not is_youtube_host(parsed.hostname or ""):
            raise WatchlistError(f"Only youtube.com channel URLs are supported, got {ref!r}.")
        m = CHANNEL_PATH_RE.search(parsed.path)
        if m:
            return m.group(1), None
        parts = parsed.path.split("/")
        if len(parts) > 1 and parts[1]:
            return None, normalize_url(f"https://www.youtube.com/{parts[1]}")
    raise WatchlistError(
        f"Can't tell which channel {ref!r} is. Use an @handle, a channel URL or a UC... channel ID."
    )


class Watchlist:
    def __init__(self, path: Path, http: httpx.AsyncClient):
        self.path = path
        self.http = http
        self._sig: tuple[int, int, int] | None = None
        self._channels: list[Channel] = []
        self._retry_after: dict[str, float] = {}
        self._lock = asyncio.Lock()

    # -- file & inter-process locking --------------------------------------------

    def exists(self) -> bool:
        return self.path.exists()

    @contextlib.contextmanager
    def _file_lock(self) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if fcntl is None:
            yield
            return
        lock_path = self.path.with_name(f".{self.path.name}.lock")
        with lock_path.open("a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def _read(self) -> None:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            self._channels = []
            self._sig = None
            return
        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        if sig == self._sig:
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("expected top-level JSON object")
            raw_channels = data.get("channels", [])
            if not isinstance(raw_channels, list):
                raise ValueError("expected 'channels' to be a list")
            self._channels = [
                Channel(
                    title=c["title"],
                    url=normalize_url(c["url"]),
                    channel_id=c.get("channel_id"),
                    added_at=c.get("added_at"),
                )
                for c in raw_channels
            ]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise WatchlistError(f"Couldn't read watchlist: {exc}") from exc
        self._sig = sig

    def _write(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "about": "Channels youtube-mcp monitors. Edit through your MCP client or by hand.",
            "channels": [
                {"title": c.title, "url": c.url, "channel_id": c.channel_id, "added_at": c.added_at}
                for c in self._channels
            ],
        }
        fd, tmp_name = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.", suffix=".tmp")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
            os.replace(tmp, self.path)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        st = self.path.stat()
        self._sig = (st.st_mtime_ns, st.st_size, st.st_ino)

    # -- import ------------------------------------------------------------------

    async def import_csv(self, csv_path: Path, *, known_ids: dict[str, str] | None = None) -> dict[str, int]:
        """Create or extend the watchlist from an export. Existing entries are kept."""
        imported = parse_csv(csv_path)
        async with self._lock:
            with self._file_lock():
                self._read()
                have = {c.channel_id for c in self._channels if c.channel_id} | {c.url for c in self._channels}
                added = 0
                for ch in imported:
                    if not ch.channel_id and known_ids:
                        ch.channel_id = known_ids.get(ch.url)
                    if (ch.channel_id and ch.channel_id in have) or ch.url in have:
                        continue
                    ch.added_at = _today()
                    self._channels.append(ch)
                    have |= {ch.url} | ({ch.channel_id} if ch.channel_id else set())
                    added += 1
                self._write()
                total = len(self._channels)
        await self._resolve_pending()
        return {"in_file": len(imported), "added": added, "total": total}

    # -- reading -------------------------------------------------------------------

    async def channels(self) -> tuple[list[Channel], list[Channel]]:
        """Return (resolved, unresolved), re-reading the file if it was edited by hand."""
        async with self._lock:
            with self._file_lock():
                self._read()
                needs_resolve = any(
                    not c.channel_id and self._retry_after.get(c.url, 0) <= time.monotonic() for c in self._channels
                )
        if needs_resolve:
            await self._resolve_pending()
        async with self._lock:
            with self._file_lock():
                self._read()
                return (
                    [c for c in self._channels if c.channel_id],
                    [c for c in self._channels if not c.channel_id],
                )

    # -- editing -------------------------------------------------------------------

    async def add(self, ref: str) -> tuple[Channel, bool]:
        """Add a channel; returns (channel, newly_added)."""
        channel_id, page_url = parse_channel_ref(ref)
        async with self._lock:
            with self._file_lock():
                self._read()
                for c in self._channels:
                    if (channel_id and c.channel_id == channel_id) or (page_url and c.url == page_url):
                        return c, False

        # Perform network lookups outside the lock so concurrent reads/edits aren't blocked.
        if not channel_id:
            channel_id, status = await self._fetch_channel_id(page_url or "")
            if not channel_id:
                if status in (403, 429):
                    raise WatchlistError(
                        "YouTube is rate-limiting channel page lookups right now. Try again in a while, "
                        "or give the channel's /channel/UC... URL or ID instead."
                    )
                raise WatchlistError(f"No YouTube channel found at {page_url} (result: {status}).")
        title = await self._feed_title(channel_id)
        final_url = page_url or f"https://www.youtube.com/channel/{channel_id}"

        async with self._lock:
            with self._file_lock():
                self._read()
                for c in self._channels:
                    if c.channel_id == channel_id or c.url == final_url:
                        return c, False
                ch = Channel(title=title, url=final_url, channel_id=channel_id, added_at=_today())
                self._channels.append(ch)
                self._write()
                return ch, True

    async def remove(self, ref: str) -> Channel:
        """Remove one channel, matched by ID, @handle, URL, exact title or a unique title fragment."""
        q = ref.strip()
        ql = q.lower().lstrip("@")
        async with self._lock:
            with self._file_lock():
                self._read()
                exact = [
                    c
                    for c in self._channels
                    if c.channel_id == q
                    or normalize_url(q) == c.url
                    or (ql and (c.handle or "").lower().lstrip("@") == ql)
                    or (q and c.title.lower() == q.lower())
                ]
                hits = exact or [c for c in self._channels if ql and ql in c.title.lower()]
                if not hits:
                    raise WatchlistError(f"No channel in the watchlist matches {ref!r}.")
                if len(hits) > 1:
                    names = ", ".join(f"{c.title} ({c.handle or c.channel_id})" for c in hits[:10])
                    raise WatchlistError(f"{ref!r} matches {len(hits)} channels: {names}. Be more specific.")
                ch = hits[0]
                self._channels.remove(ch)
                self._write()
                return ch

    async def add_resolved(self, channel_id: str, title: str, url: str) -> tuple[Channel, bool]:
        """Add an already-resolved channel (e.g. from YouTube API) without scraping."""
        url = normalize_url(url)
        async with self._lock:
            with self._file_lock():
                self._read()
                for c in self._channels:
                    if c.channel_id == channel_id or c.url == url:
                        return c, False
                ch = Channel(title=title or channel_id, url=url, channel_id=channel_id, added_at=_today())
                self._channels.append(ch)
                self._write()
                return ch, True

    async def remove_by_channel_id(self, channel_id: str) -> Channel | None:
        """Remove a channel from the watchlist by its UC... ID if present."""
        async with self._lock:
            if not self.exists():
                return None
            with self._file_lock():
                self._read()
                for c in self._channels:
                    if c.channel_id == channel_id:
                        self._channels.remove(c)
                        self._write()
                        return c
                return None

    async def sync_resolved(self, incoming: list[Channel], *, prune: bool = False) -> dict[str, int]:
        """Merge resolved channels (e.g. from YouTube subscriptions) into the watchlist."""
        async with self._lock:
            with self._file_lock():
                self._read()
                by_id = {c.channel_id: c for c in self._channels if c.channel_id}
                by_url = {c.url: c for c in self._channels}
                added = 0
                changed = False
                incoming_ids: set[str] = set()
                for ch in incoming:
                    cid = ch.channel_id
                    norm_url = normalize_url(ch.url)
                    if cid:
                        incoming_ids.add(cid)
                    existing = (by_id.get(cid) if cid else None) or by_url.get(norm_url)
                    if existing:
                        if not existing.channel_id and cid:
                            existing.channel_id = cid
                            changed = True
                        continue
                    new_ch = Channel(
                        title=ch.title or cid or norm_url,
                        url=norm_url,
                        channel_id=cid,
                        added_at=ch.added_at or _today(),
                    )
                    self._channels.append(new_ch)
                    if cid:
                        by_id[cid] = new_ch
                    by_url[new_ch.url] = new_ch
                    added += 1
                    changed = True
                removed = 0
                if prune:
                    kept = [c for c in self._channels if not c.channel_id or c.channel_id in incoming_ids]
                    removed = len(self._channels) - len(kept)
                    if removed:
                        self._channels = kept
                        changed = True
                if changed or not self.exists():
                    self._write()
                return {"in_account": len(incoming), "added": added, "removed": removed, "total": len(self._channels)}

    # -- lookups ---------------------------------------------------------------------

    async def _resolve_pending(self) -> None:
        now = time.monotonic()
        async with self._lock:
            with self._file_lock():
                self._read()
                due_urls = [c.url for c in self._channels if not c.channel_id and self._retry_after.get(c.url, 0) <= now]
        if not due_urls:
            return

        sem = asyncio.Semaphore(RESOLVE_CONCURRENCY)
        resolved_map: dict[str, str] = {}

        async def one(url: str) -> None:
            async with sem:
                cid, _ = await self._fetch_channel_id(url)
            if cid:
                resolved_map[url] = cid
                self._retry_after.pop(url, None)
            else:
                self._retry_after[url] = time.monotonic() + UNRESOLVED_RETRY_SECONDS

        log.info("Looking up channel IDs for %d channel(s)", len(due_urls))
        await asyncio.gather(*(one(u) for u in due_urls))
        if not resolved_map:
            return

        # Re-read under lock before applying resolved IDs so hand edits aren't overwritten.
        async with self._lock:
            with self._file_lock():
                self._read()
                updated = False
                for ch in self._channels:
                    if not ch.channel_id and ch.url in resolved_map:
                        ch.channel_id = resolved_map[ch.url]
                        updated = True
                if updated:
                    self._write()

    async def _fetch_channel_id(self, url: str) -> tuple[str | None, int | str]:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not is_youtube_host(parsed.hostname or ""):
            log.warning("Refusing to fetch non-YouTube URL: %s", url)
            return None, "invalid_host"
        status: int | str = "?"
        for delay in (0, *RESOLVE_BACKOFF_SECONDS):
            if delay:
                await asyncio.sleep(delay)
            try:
                resp = await self.http.get(url, headers=BROWSER_HEADERS, follow_redirects=True, timeout=15)
            except httpx.HTTPError as exc:
                status = type(exc).__name__
                continue
            status = resp.status_code
            if resp.status_code == 200:
                cid = extract_channel_id(resp.text)
                if cid:
                    return cid, status
                if "<title>Sorry...</title>" in resp.text:  # Google's rate-limit page
                    status = 429
                    continue
                break  # page loaded but has no channel ID
            if resp.status_code not in (403, 429) and resp.status_code < 500:
                break  # 404 and the like won't change on retry
        log.warning("Couldn't find a channel ID at %s (last result: %s)", url, status)
        return None, status

    async def _feed_title(self, channel_id: str) -> str:
        """The channel's name from its public feed; also proves the channel exists."""
        try:
            resp = await self.http.get(FEED_URL, params={"channel_id": channel_id}, timeout=15)
        except httpx.HTTPError as exc:
            raise WatchlistError(f"Couldn't reach YouTube to check channel {channel_id}: {exc}") from exc
        if resp.status_code == 404:
            raise WatchlistError(f"Channel {channel_id} doesn't exist or has no public feed.")
        if resp.status_code != 200:
            raise WatchlistError(f"Checking channel {channel_id} failed: HTTP {resp.status_code}")
        try:
            title = ET.fromstring(resp.text).findtext(f"{ATOM}title") or ""
        except ET.ParseError:
            title = ""
        return title.strip() or channel_id


def _today() -> str:
    return dt.date.today().isoformat()
