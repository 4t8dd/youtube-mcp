"""Recent uploads from YouTube's public per-channel RSS feeds.

``https://www.youtube.com/feeds/videos.xml?channel_id=UC...`` costs zero API quota.
Each feed holds up to 15 newest uploads with title, publish time, description,
thumbnail, view count and like count. Shorts are detected by checking
``youtube.com/shorts/<id>`` (200 for a Short, redirect to ``/watch`` otherwise).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import time
import xml.etree.ElementTree as ET
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

import httpx

log = logging.getLogger(__name__)

FEED_URL = "https://www.youtube.com/feeds/videos.xml"
SHORTS_URL = "https://www.youtube.com/shorts/{}"
FEED_CACHE_SECONDS = 15 * 60
FEED_CACHE_MAX_ENTRIES = 1000
SHORTS_CACHE_MAX_ENTRIES = 5000
FEED_MAX_ITEMS = 15
FEED_CONCURRENCY = 10
NS = {
    "atom": "http://www.w3.org/2005/Atom",
    "yt": "http://www.youtube.com/xml/schemas/2015",
    "media": "http://search.yahoo.com/mrss/",
}

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Accept-Language": "en",
    "Cookie": "SOCS=CAI",
}


class FeedError(Exception):
    pass


def parse_time(value: str) -> dt.datetime:
    parsed = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    parsed = parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def parse_feed(xml_text: str) -> list[dict[str, Any]]:
    """Turn a channel RSS feed into video dicts (newest first, as YouTube orders them)."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise FeedError(f"feed isn't valid XML: {exc}") from exc
    channel_title = root.findtext("atom:title", default="", namespaces=NS)
    videos = []
    for entry in root.findall("atom:entry", NS):
        vid = entry.findtext("yt:videoId", namespaces=NS)
        published = entry.findtext("atom:published", namespaces=NS)
        if not vid or not published:
            continue
        try:
            published_iso = parse_time(published).isoformat()
        except ValueError:
            continue
        group = entry.find("media:group", NS)
        description = thumbnail = None
        views = likes = None
        if group is not None:
            description = group.findtext("media:description", default="", namespaces=NS)
            thumb = group.find("media:thumbnail", NS)
            thumbnail = thumb.get("url") if thumb is not None else None
            community = group.find("media:community", NS)
            if community is not None:
                stats = community.find("media:statistics", NS)
                rating = community.find("media:starRating", NS)
                views = _int(stats.get("views")) if stats is not None else None
                likes = _int(rating.get("count")) if rating is not None else None
        videos.append(
            {
                "video_id": vid,
                "url": f"https://www.youtube.com/watch?v={vid}",
                "title": entry.findtext("atom:title", default="", namespaces=NS),
                "channel_id": entry.findtext("yt:channelId", namespaces=NS),
                "channel_title": entry.findtext("atom:author/atom:name", default=channel_title, namespaces=NS),
                "published_at": published_iso,
                "views": views,
                "likes": likes,
                "thumbnail": thumbnail,
                "description": description or "",
            }
        )
    return videos


@dataclass
class _Cached:
    fetched_at: float
    videos: list[dict[str, Any]]


class FeedReader:
    def __init__(self, http: httpx.AsyncClient):
        self.http = http
        self._feeds: OrderedDict[str, _Cached] = OrderedDict()
        self._shorts: OrderedDict[str, bool] = OrderedDict()

    async def channel_feed(self, channel_id: str, *, refresh: bool = False) -> list[dict[str, Any]]:
        cached = self._feeds.get(channel_id)
        if cached and not refresh and time.time() - cached.fetched_at < FEED_CACHE_SECONDS:
            self._feeds.move_to_end(channel_id)
            return cached.videos
        try:
            resp = await self.http.get(FEED_URL, params={"channel_id": channel_id}, timeout=15)
        except httpx.HTTPError as exc:
            raise FeedError(f"couldn't fetch feed: {type(exc).__name__}") from exc
        if resp.status_code == 404:
            raise FeedError("feed not found: the channel was probably removed from YouTube")
        if resp.status_code != 200:
            raise FeedError(f"feed returned HTTP {resp.status_code}")
        videos = parse_feed(resp.text)
        self._feeds[channel_id] = _Cached(time.time(), videos)
        self._feeds.move_to_end(channel_id)
        while len(self._feeds) > FEED_CACHE_MAX_ENTRIES:
            self._feeds.popitem(last=False)
        return videos

    async def is_short(self, video_id: str) -> bool | None:
        """True for a Short, False for a normal video, None if it couldn't be told."""
        if video_id in self._shorts:
            self._shorts.move_to_end(video_id)
            return self._shorts[video_id]
        try:
            resp = await self.http.head(
                SHORTS_URL.format(video_id), headers=BROWSER_HEADERS, follow_redirects=False, timeout=8
            )
        except httpx.HTTPError:
            return None
        if resp.status_code == 200:
            result = True
        elif resp.status_code in (301, 302, 303, 307, 308) and "/watch" in resp.headers.get("location", ""):
            result = False
        else:
            return None
        self._shorts[video_id] = result
        self._shorts.move_to_end(video_id)
        while len(self._shorts) > SHORTS_CACHE_MAX_ENTRIES:
            self._shorts.popitem(last=False)
        return result

    async def recent_uploads(
        self,
        channels: list[dict[str, Any]],
        *,
        since: dt.datetime,
        include_shorts: bool,
        description_chars: int,
        limit: int,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """Fetch recent uploads for a list of subscription dicts (each with ``channel_id`` and ``title``)."""
        sem = asyncio.Semaphore(FEED_CONCURRENCY)

        async def fetch(ch: dict[str, Any]) -> list[dict[str, Any]]:
            async with sem:
                return await self.channel_feed(str(ch.get("channel_id") or ""), refresh=refresh)

        results = await asyncio.gather(*(fetch(ch) for ch in channels), return_exceptions=True)
        found: list[dict[str, Any]] = []
        failed: list[dict[str, str]] = []
        maybe_more: list[str] = []
        for ch, result in zip(channels, results):
            cid = str(ch.get("channel_id") or "")
            title = str(ch.get("title") or cid)
            if isinstance(result, BaseException):
                if not isinstance(result, FeedError):
                    raise result
                failed.append({"channel_id": cid, "title": title, "error": str(result)})
                continue
            recent = [dict(v) for v in result if parse_time(v["published_at"]) >= since]
            if len(result) >= FEED_MAX_ITEMS and len(recent) == len(result):
                maybe_more.append(title)
            found.extend(recent)

        async def label(v: dict[str, Any]) -> None:
            async with sem:
                v["is_short"] = await self.is_short(v["video_id"])

        await asyncio.gather(*(label(v) for v in found))

        kept = [v for v in found if include_shorts or v["is_short"] is not True]
        for v in kept:
            if description_chars > 0:
                v["description"] = v["description"][:description_chars]
        kept.sort(key=lambda v: parse_time(v["published_at"]), reverse=True)
        return {
            "since": since.isoformat(),
            "channels_checked": len(channels),
            "videos_found": len(found),
            "shorts_skipped": len(found) - len(kept),
            "truncated": len(kept) > limit,
            "failed_channels": failed,
            "channels_possibly_missing_older_uploads": maybe_more,
            "videos": kept[:limit],
        }
