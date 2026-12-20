"""Tests for the watchlist (import, add, remove), RSS parsing, Shorts filtering and the MCP tools.

YouTube is mocked with respx; no network access is needed.
"""

from __future__ import annotations

import datetime as dt
import json
import os

import httpx
import pytest
import respx
from fastmcp import Client

from youtube_mcp import watchlist as wl_mod
from youtube_mcp.feeds import FEED_URL, FeedReader, parse_feed
from youtube_mcp.server import create_server
from youtube_mcp.watchlist import Watchlist, WatchlistError, extract_channel_id, parse_channel_ref, parse_csv

NOW = dt.datetime.now(dt.timezone.utc)
ID_A = "UCaaaaaaaaaaaaaaaaaaaaaa"
ID_B = "UCbbbbbbbbbbbbbbbbbbbbbb"
ID_C = "UCcccccccccccccccccccccc"
ID_GONE = "UCgggggggggggggggggggggg"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True)
def no_backoff(monkeypatch):
    monkeypatch.setattr(wl_mod, "RESOLVE_BACKOFF_SECONDS", (0, 0))


def iso(hours_ago: float) -> str:
    return (NOW - dt.timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def feed_xml(channel_id: str, title: str, entries: list[tuple[str, str, float]]) -> str:
    items = "".join(
        f"""<entry><id>yt:video:{vid}</id><yt:videoId>{vid}</yt:videoId><yt:channelId>{channel_id}</yt:channelId>
        <title>{vtitle}</title><author><name>{title}</name></author><published>{iso(h)}</published>
        <media:group><media:title>{vtitle}</media:title><media:description>{"about " * 100}</media:description>
        <media:thumbnail url="https://i.ytimg.com/vi/{vid}/hqdefault.jpg" width="480" height="360"/>
        <media:community><media:starRating count="42" average="5.00" min="1" max="5"/>
        <media:statistics views="1234"/></media:community></media:group></entry>"""
        for vid, vtitle, h in entries
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?><feed xmlns:yt="http://www.youtube.com/xml/schemas/2015" '
        'xmlns:media="http://search.yahoo.com/mrss/" xmlns="http://www.w3.org/2005/Atom">'
        f"<title>{title}</title>{items}</feed>"
    )


FEEDS = {
    ID_A: feed_xml(ID_A, "Infra Talks", [("vidLong0001", "Cilium deep dive", 2), ("vidShort001", "Quick tip", 3),
                                         ("vidOld00001", "Old talk", 72)]),
    ID_B: feed_xml(ID_B, "Cosmo Lab", [("vidCosmo001", "Why the universe is flat", 10)]),
    ID_C: feed_xml(ID_C, "Veri Science", [("vidVeri0001", "Why ice is slippery", 5)]),
}
SHORTS = {"vidShort001"}


def page_with_id(cid: str) -> str:
    return f'<html><head><link rel="canonical" href="https://www.youtube.com/channel/{cid}"></head></html>'


@pytest.fixture
def yt():
    with respx.mock(assert_all_called=False) as router:
        def feed(request: httpx.Request) -> httpx.Response:
            cid = request.url.params["channel_id"]
            return httpx.Response(200, text=FEEDS[cid]) if cid in FEEDS else httpx.Response(404)

        def shorts(request: httpx.Request) -> httpx.Response:
            vid = request.url.path.rsplit("/", 1)[-1]
            if vid in SHORTS:
                return httpx.Response(200)
            return httpx.Response(303, headers={"location": f"https://www.youtube.com/watch?v={vid}"})

        router.get(FEED_URL).mock(side_effect=feed)
        router.head(url__regex=r"https://www\.youtube\.com/shorts/.+").mock(side_effect=shorts)
        router.get("https://www.youtube.com/@infratalks").mock(return_value=httpx.Response(200, text=page_with_id(ID_A)))
        router.get("https://www.youtube.com/@veri").mock(return_value=httpx.Response(200, text=page_with_id(ID_C)))
        router.get("https://www.youtube.com/@nobody").mock(return_value=httpx.Response(404))
        router.get("https://www.youtube.com/@busy").mock(
            return_value=httpx.Response(200, text="<html><title>Sorry...</title></html>"))
        yield router


@pytest.fixture
def csv_file(tmp_path):
    p = tmp_path / "subs.csv"
    p.write_text(
        "Index,Channel Title,Channel URL\n"
        '1,"Infra Talks","https://www.youtube.com/@infratalks"\n'
        f'2,"Cosmo Lab","https://www.youtube.com/channel/{ID_B}"\n'
        f'3,"Gone Channel","https://www.youtube.com/channel/{ID_GONE}"\n',
        encoding="utf-8",
    )
    return p


@pytest.fixture
async def watchlist(tmp_path, csv_file, yt):
    async with httpx.AsyncClient() as http:
        wl = Watchlist(tmp_path / "watchlist.json", http)
        await wl.import_csv(csv_file)
        yield wl


# -- CSV -----------------------------------------------------------------------

def test_parse_handle_export(csv_file):
    chans = parse_csv(csv_file)
    assert [c.title for c in chans] == ["Infra Talks", "Cosmo Lab", "Gone Channel"]
    assert chans[0].channel_id is None and chans[0].handle == "@infratalks"
    assert chans[1].channel_id == ID_B


def test_parse_takeout_export(tmp_path):
    p = tmp_path / "subscriptions.csv"
    p.write_text(
        "﻿Channel Id,Channel Url,Channel Title\n"
        f"{ID_A},http://www.youtube.com/channel/{ID_A},Infra Talks\n"
        f"{ID_A},http://www.youtube.com/channel/{ID_A},Infra Talks\n"  # duplicate row
        "\n",
        encoding="utf-8",
    )
    chans = parse_csv(p)
    assert len(chans) == 1
    assert chans[0].channel_id == ID_A and chans[0].url.startswith("https://")


def test_parse_rejects_other_csv(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("name,age\nbob,3\n")
    with pytest.raises(WatchlistError, match="subscriptions export"):
        parse_csv(p)


def test_unicode_handle(tmp_path):
    p = tmp_path / "s.csv"
    p.write_text('Index,Channel Title,Channel URL\n1,"左為","https://www.youtube.com/@%E5%B7%A6%E7%82%BA"\n')
    assert parse_csv(p)[0].handle == "@左為"


def test_extract_channel_id():
    assert extract_channel_id(page_with_id(ID_A)) == ID_A
    assert extract_channel_id(f'..."externalId":"{ID_B}",...') == ID_B
    assert extract_channel_id("<html>This channel is not available.</html>") is None


def test_parse_channel_ref():
    assert parse_channel_ref(ID_A) == (ID_A, None)
    assert parse_channel_ref("@veri") == (None, "https://www.youtube.com/@veri")
    assert parse_channel_ref("@左為") == (None, "https://www.youtube.com/@%E5%B7%A6%E7%82%BA")
    assert parse_channel_ref(f"youtube.com/channel/{ID_B}/videos") == (ID_B, None)
    assert parse_channel_ref("https://m.youtube.com/@veri/videos") == (None, "https://www.youtube.com/@veri")
    with pytest.raises(WatchlistError):
        parse_channel_ref("veritasium")


# -- import and the watchlist file ------------------------------------------------

@pytest.mark.anyio
async def test_import_creates_file_and_is_idempotent(watchlist, csv_file, yt):
    data = json.loads(watchlist.path.read_text())
    assert [c["channel_id"] for c in data["channels"]] == [ID_A, ID_B, ID_GONE]
    assert all(c["added_at"] for c in data["channels"])
    stats = await watchlist.import_csv(csv_file)
    assert stats == {"in_file": 3, "added": 0, "total": 3}


@pytest.mark.anyio
async def test_import_reuses_known_ids_without_fetching(tmp_path, csv_file):
    with respx.mock() as router:
        async with httpx.AsyncClient() as http:
            wl = Watchlist(tmp_path / "w.json", http)
            await wl.import_csv(csv_file, known_ids={"https://www.youtube.com/@infratalks": ID_A})
        assert len(router.calls) == 0
    assert {c.channel_id for c in (await wl.channels())[0]} == {ID_A, ID_B, ID_GONE}


@pytest.mark.anyio
async def test_lookup_retries_throttling(tmp_path, csv_file):
    with respx.mock() as router:
        route = router.get("https://www.youtube.com/@infratalks").mock(
            side_effect=[httpx.Response(403), httpx.Response(200, text=page_with_id(ID_A))]
        )
        async with httpx.AsyncClient() as http:
            wl = Watchlist(tmp_path / "w.json", http)
            await wl.import_csv(csv_file)
        assert route.call_count == 2
    assert json.loads(wl.path.read_text())["channels"][0]["channel_id"] == ID_A


@pytest.mark.anyio
async def test_unresolved_channel_is_not_refetched_every_call(tmp_path, csv_file):
    with respx.mock() as router:
        route = router.get("https://www.youtube.com/@infratalks").mock(return_value=httpx.Response(404))
        async with httpx.AsyncClient() as http:
            wl = Watchlist(tmp_path / "w.json", http)
            await wl.import_csv(csv_file)
            _, unresolved = await wl.channels()
            await wl.channels()
        assert [c.title for c in unresolved] == ["Infra Talks"]
        assert route.call_count == 1  # 404 isn't retried, and the cooldown holds


@pytest.mark.anyio
async def test_hand_edits_are_picked_up(watchlist):
    data = json.loads(watchlist.path.read_text())
    data["channels"] = data["channels"][1:2]
    watchlist.path.write_text(json.dumps(data))
    st = watchlist.path.stat()
    os.utime(watchlist.path, (st.st_atime, st.st_mtime + 5))
    assert [c.title for c in (await watchlist.channels())[0]] == ["Cosmo Lab"]


@pytest.mark.anyio
async def test_missing_watchlist_starts_empty_and_allows_add(tmp_path, yt):
    async with httpx.AsyncClient() as http:
        wl = Watchlist(tmp_path / "none.json", http)
        assert await wl.channels() == ([], [])
        ch, added = await wl.add("@veri")
        assert added and ch.channel_id == ID_C
        assert (tmp_path / "none.json").exists()


# -- add / remove -------------------------------------------------------------------

@pytest.mark.anyio
async def test_add_by_handle_and_by_id(watchlist):
    ch, added = await watchlist.add("@veri")
    assert added and ch.channel_id == ID_C and ch.title == "Veri Science" and ch.url == "https://www.youtube.com/@veri"
    again, added = await watchlist.add(ID_C)  # same channel by ID: no duplicate
    assert not added and again.channel_id == ID_C
    ch, added = await watchlist.add(f"https://www.youtube.com/channel/{ID_B}")
    assert not added  # already imported
    assert len((await watchlist.channels())[0]) == 4
    assert json.loads(watchlist.path.read_text())["channels"][-1]["title"] == "Veri Science"


@pytest.mark.anyio
async def test_add_errors(watchlist):
    with pytest.raises(WatchlistError, match="No YouTube channel"):
        await watchlist.add("@nobody")
    with pytest.raises(WatchlistError, match="rate-limiting"):
        await watchlist.add("@busy")
    with pytest.raises(WatchlistError, match="doesn't exist"):
        await watchlist.add("UCzzzzzzzzzzzzzzzzzzzzzz")
    assert len((await watchlist.channels())[0]) == 3


@pytest.mark.anyio
async def test_remove(watchlist):
    assert (await watchlist.remove("gone")).channel_id == ID_GONE  # unique title fragment
    assert (await watchlist.remove("@InfraTalks")).channel_id == ID_A  # handle, any case
    with pytest.raises(WatchlistError, match="No channel"):
        await watchlist.remove("@InfraTalks")
    assert [c.title for c in (await watchlist.channels())[0]] == ["Cosmo Lab"]


@pytest.mark.anyio
async def test_remove_ambiguous_removes_nothing(watchlist):
    await watchlist.add("@veri")
    with pytest.raises(WatchlistError, match="matches 2 channels"):
        await watchlist.remove("o")  # in "Cosmo Lab" and "Gone Channel"
    assert len((await watchlist.channels())[0]) == 4


# -- feeds ---------------------------------------------------------------------

def test_parse_feed():
    v = parse_feed(FEEDS[ID_A])[0]
    assert v["video_id"] == "vidLong0001" and v["title"] == "Cilium deep dive"
    assert v["channel_title"] == "Infra Talks" and v["channel_id"] == ID_A
    assert v["views"] == 1234 and v["likes"] == 42
    assert v["url"] == "https://www.youtube.com/watch?v=vidLong0001"
    assert v["thumbnail"].endswith("hqdefault.jpg")


@pytest.mark.anyio
async def test_recent_uploads_filters_and_reports(watchlist, yt):
    chans, _ = await watchlist.channels()
    res = await FeedReader(watchlist.http).recent_uploads(
        chans, since=NOW - dt.timedelta(hours=24), include_shorts=False, description_chars=50, limit=10
    )
    assert [v["title"] for v in res["videos"]] == ["Cilium deep dive", "Why the universe is flat"]
    assert res["shorts_skipped"] == 1 and res["videos_found"] == 3
    assert all(v["is_short"] is False for v in res["videos"])
    assert len(res["videos"][0]["description"]) == 50
    assert [f["title"] for f in res["failed_channels"]] == ["Gone Channel"]
    assert res["channels_possibly_missing_older_uploads"] == []  # feeds had < 15 entries


@pytest.mark.anyio
async def test_undetermined_short_is_kept(watchlist, yt):
    yt.head(url__regex=r"https://www\.youtube\.com/shorts/.+").mock(return_value=httpx.Response(429))
    chans, _ = await watchlist.channels()
    res = await FeedReader(watchlist.http).recent_uploads(
        chans, since=NOW - dt.timedelta(hours=24), include_shorts=False, description_chars=0, limit=10
    )
    assert res["shorts_skipped"] == 0 and {v["is_short"] for v in res["videos"]} == {None}


# -- MCP tools -----------------------------------------------------------------

@pytest.mark.anyio
async def test_tools_end_to_end(watchlist, yt):
    async with httpx.AsyncClient() as http:
        server = create_server(watchlist.path, http)
        async with Client(server) as client:
            tools = {t.name: t for t in await client.list_tools()}
            assert {"list_channels", "add_channel", "remove_channel", "get_recent_uploads"} <= set(tools)
            assert {
                "account_status",
                "login_youtube",
                "logout_youtube",
                "list_subscriptions",
                "subscribe_channel",
                "unsubscribe_channel",
                "sync_watchlist",
                "search_youtube",
                "list_playlists",
                "list_playlist_items",
                "create_playlist",
                "add_to_playlist",
                "remove_from_playlist",
                "rate_video",
            } <= set(tools)
            assert tools["get_recent_uploads"].annotations.read_only_hint
            assert not tools["add_channel"].annotations.read_only_hint
            assert tools["remove_channel"].annotations.destructive_hint
            assert tools["unsubscribe_channel"].annotations.destructive_hint
            assert tools["sync_watchlist"].annotations.destructive_hint

            listed = (await client.call_tool("list_channels", {})).structured_content
            assert listed["count"] == 3 and listed["channels"][0]["handle"] == "@infratalks"

            res = await client.call_tool("get_recent_uploads", {"hours": 24})
            assert not res.is_error
            assert [v["title"] for v in res.structured_content["videos"]] == ["Cilium deep dive", "Why the universe is flat"]

            res = (await client.call_tool("add_channel", {"channel": "@veri"})).structured_content
            assert res["added"] and res["channel"]["title"] == "Veri Science"
            res = (await client.call_tool("remove_channel", {"channel": "cosmo"})).structured_content
            assert res["removed"]["channel_id"] == ID_B
            res = await client.call_tool("get_recent_uploads", {"hours": 24})
            assert [v["title"] for v in res.structured_content["videos"]] == ["Cilium deep dive", "Why ice is slippery"]

            res = await client.call_tool("get_recent_uploads", {"hours": 24, "include_shorts": True,
                                                                 "channels": ["@InfraTalks", "nope"]})
            sc = res.structured_content
            assert [v["title"] for v in sc["videos"]] == ["Cilium deep dive", "Quick tip"]
            assert sc["unmatched_channels"] == ["nope"] and sc["channels_checked"] == 1

            res = await client.call_tool("remove_channel", {"channel": "nothing-like-this"}, raise_on_error=False)
            assert res.is_error and "No channel" in res.content[0].text
            res = await client.call_tool("add_channel", {"channel": "not a channel"}, raise_on_error=False)
            assert res.is_error and "@handle" in res.content[0].text
            res = await client.call_tool("get_recent_uploads", {"since": "yesterday"}, raise_on_error=False)
            assert res.is_error and "ISO 8601" in res.content[0].text


@pytest.mark.anyio
async def test_missing_watchlist_returns_empty_list(tmp_path):
    async with httpx.AsyncClient() as http:
        server = create_server(tmp_path / "missing.json", http)
        async with Client(server) as client:
            res = (await client.call_tool("list_channels", {})).structured_content
            assert res["count"] == 0 and res["channels"] == []
