"""Tests for personal OAuth token management, YouTube Data API v3 account tools,
and FastMCP Streamable HTTP security (per-user isolation, allowlists, --no-auth).

All HTTP calls to Google OAuth and YouTube Data API v3 are mocked with respx.
"""

from __future__ import annotations

import json
import stat
import threading
import time
from pathlib import Path

import httpx
import pytest
import respx
from fastmcp import Client
from fastmcp.server.auth.auth import AccessToken
from key_value.aio.stores.memory import MemoryStore
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

from youtube_mcp.__main__ import main as cli_main
from youtube_mcp.account import API_BASE, YouTubeAccount, YouTubeAPIError, extract_video_id
from youtube_mcp.auth import (
    DEFAULT_TOKEN_URI,
    REVOKE_URI,
    AuthError,
    ClientConfig,
    GoogleAuth,
    TokenData,
    _evaluate_callback,
    setup_client_secret,
)
from youtube_mcp.server import build_google_provider, create_server
from youtube_mcp.watchlist import WatchlistError, parse_channel_ref

ID_CLEO = "UC415bOPUcGSktuz4MgbhNZA"
ID_VERI = "UCHnyfMqiRRG1u-2MsSQLbXA"
ID_MINE = "UCmmmmmmmmmmmmmmmmmmmmmm"

CLIENT_SECRET_PAYLOAD = {
    "installed": {
        "client_id": "123456.apps.googleusercontent.com",
        "client_secret": "GOCSPX-test-secret",
        "auth_uri": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_uri": DEFAULT_TOKEN_URI,
    }
}


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def auth_paths(tmp_path: Path) -> tuple[Path, Path, Path]:
    wl = tmp_path / "watchlist.json"
    cs = tmp_path / "client_secret.json"
    tok = tmp_path / "token.json"
    cs.write_text(json.dumps(CLIENT_SECRET_PAYLOAD), encoding="utf-8")
    return wl, cs, tok


def write_token(path: Path, *, access: str = "valid-token", refresh: str = "ref-1", expires_in: float = 3600) -> None:
    tok = TokenData(access_token=access, refresh_token=refresh, expires_at=time.time() + expires_in)
    path.write_text(json.dumps(tok.to_dict()), encoding="utf-8")


# -- auth & helpers --------------------------------------------------------------


def test_setup_client_secret_validates_and_sets_0600(tmp_path: Path):
    src = tmp_path / "download.json"
    dst = tmp_path / "cfg" / "client_secret.json"
    src.write_text(json.dumps(CLIENT_SECRET_PAYLOAD), encoding="utf-8")
    cfg = setup_client_secret(src, dst)
    assert cfg.client_id == "123456.apps.googleusercontent.com"
    assert stat.S_IMODE(dst.stat().st_mode) == 0o600
    assert stat.S_IMODE(dst.parent.stat().st_mode) == 0o700

    bad = tmp_path / "bad.json"
    bad.write_text('{"installed": {}}', encoding="utf-8")
    with pytest.raises(AuthError, match="missing"):
        setup_client_secret(bad, dst)


def test_extract_video_id_and_strict_host_check():
    assert extract_video_id("dQw4w9WgXcQ") == "dQw4w9WgXcQ"
    assert extract_video_id("https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=10") == "dQw4w9WgXcQ"
    assert extract_video_id("https://youtu.be/dQw4w9WgXcQ?si=abc") == "dQw4w9WgXcQ"
    assert extract_video_id("https://www.youtube.com/shorts/dQw4w9WgXcQ") == "dQw4w9WgXcQ"
    with pytest.raises(YouTubeAPIError, match="video ID"):
        extract_video_id("not a valid video")
    with pytest.raises(YouTubeAPIError, match="video ID"):
        extract_video_id("https://evilyoutube.com/watch?v=dQw4w9WgXcQ")
    with pytest.raises(WatchlistError, match="youtube.com"):
        parse_channel_ref("https://evilyoutube.com/@cleo")


def test_loopback_ignores_mismatched_state_until_valid_code():
    done = threading.Event()
    lock = threading.Lock()
    result: dict[str, str | None] = {"code": None, "error": None}

    # 1. Wrong path returns 404 without finishing
    status, _ = _evaluate_callback("/favicon.ico", "expected-state", result, done, lock)
    assert status == 404 and not done.is_set()

    # 2. Bad state returns 400 and does NOT abort the login server
    status, _ = _evaluate_callback("/callback?state=wrong&code=evil", "expected-state", result, done, lock)
    assert status == 400 and not done.is_set() and result["code"] is None

    # 3. Valid state succeeds and records the code
    status, _ = _evaluate_callback("/callback?state=expected-state&code=good-code", "expected-state", result, done, lock)
    assert status == 200 and done.is_set() and result["code"] == "good-code"

    # 4. Subsequent replay cannot overwrite the recorded code
    status, _ = _evaluate_callback("/callback?state=expected-state&code=late-code", "expected-state", result, done, lock)
    assert status == 200 and result["code"] == "good-code"


@pytest.mark.anyio
async def test_token_auto_refresh_0600_and_corrupt_logout(auth_paths):
    _, cs, tok = auth_paths
    write_token(tok, access="expired", refresh="ref-1", expires_in=-10)
    with respx.mock() as router:
        router.post(DEFAULT_TOKEN_URI).mock(
            return_value=httpx.Response(200, json={"access_token": "fresh-token", "expires_in": 3600})
        )
        revoke = router.post(REVOKE_URI).mock(return_value=httpx.Response(200))
        async with httpx.AsyncClient() as http:
            auth = GoogleAuth(cs, tok, http)
            assert await auth.access_token() == "fresh-token"
            assert stat.S_IMODE(tok.stat().st_mode) == 0o600
            saved = json.loads(tok.read_text())
            assert saved["access_token"] == "fresh-token"
            assert saved["refresh_token"] == "ref-1"
            assert await auth.logout() is True
            assert not tok.exists()
            assert revoke.called

            # Corrupt token.json can still be cleaned up via logout()
            tok.write_text("{corrupt json", encoding="utf-8")
            assert await auth.logout() is True
            assert not tok.exists()


@pytest.mark.anyio
async def test_token_refresh_revoked_raises_clear_error(auth_paths):
    _, cs, tok = auth_paths
    write_token(tok, access="expired", refresh="bad-ref", expires_in=-10)
    with respx.mock() as router:
        router.post(DEFAULT_TOKEN_URI).mock(
            return_value=httpx.Response(400, json={"error": "invalid_grant", "error_description": "Token revoked"})
        )
        async with httpx.AsyncClient() as http:
            with pytest.raises(AuthError, match="youtube-mcp --login"):
                await GoogleAuth(cs, tok, http).access_token()


@pytest.mark.anyio
async def test_401_triggers_forced_refresh_retry(auth_paths):
    _, cs, tok = auth_paths
    write_token(tok, access="stale-token", refresh="ref-1", expires_in=3600)
    with respx.mock() as router:
        router.post(DEFAULT_TOKEN_URI).mock(
            return_value=httpx.Response(200, json={"access_token": "new-token", "expires_in": 3600})
        )
        chan_route = router.get(f"{API_BASE}/channels").mock(
            side_effect=[
                httpx.Response(401, json={"error": {"message": "Invalid Credentials"}}),
                httpx.Response(
                    200,
                    json={"items": [{"id": ID_MINE, "snippet": {"title": "My Channel", "customUrl": "@me"}}]},
                ),
            ]
        )
        async with httpx.AsyncClient() as http:
            acct = YouTubeAccount(GoogleAuth(cs, tok, http), http)
            me = await acct.my_channel()
            assert me["channel_id"] == ID_MINE
            assert chan_route.call_count == 2
            assert chan_route.calls[1].request.headers["authorization"] == "Bearer new-token"


# -- MCP account tools end-to-end (stdio mode) ----------------------------------


@pytest.mark.anyio
async def test_account_status_when_not_logged_in(auth_paths):
    wl, cs, tok = auth_paths
    async with httpx.AsyncClient() as http:
        server = create_server(wl, http, client_secret_path=cs, token_path=tok)
        async with Client(server) as client:
            res = (await client.call_tool("account_status", {})).structured_content
            assert res["authenticated"] is False
            assert res["client_secret_configured"] is True
            assert "--login" in res["next_step"]


@pytest.mark.anyio
async def test_subscribe_unsubscribe_and_sync_watchlist(auth_paths):
    wl, cs, tok = auth_paths
    write_token(tok)
    subscribed: dict[str, dict] = {}

    with respx.mock(assert_all_called=False) as router:
        def channels_handler(req: httpx.Request) -> httpx.Response:
            p = req.url.params
            if p.get("mine") == "true":
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "id": ID_MINE,
                                "snippet": {"title": "Personal Account", "customUrl": "@personal"},
                                "statistics": {"subscriberCount": "12", "videoCount": "0"},
                            }
                        ]
                    },
                )
            if p.get("forHandle") in ("CleoAbram", "cleoabram") or p.get("id") == ID_CLEO:
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "id": ID_CLEO,
                                "snippet": {"title": "Cleo Abram", "customUrl": "@CleoAbram", "description": "Huge if true"},
                                "statistics": {"subscriberCount": "5000000", "videoCount": "200"},
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"items": []})

        def subs_get(req: httpx.Request) -> httpx.Response:
            cid = req.url.params.get("forChannelId")
            if cid:
                items = [subscribed[cid]] if cid in subscribed else []
                return httpx.Response(200, json={"items": items})
            return httpx.Response(200, json={"items": list(subscribed.values())})

        def subs_post(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content)
            cid = body["snippet"]["resourceId"]["channelId"]
            item = {
                "id": f"sub_{cid}",
                "snippet": {
                    "title": "Cleo Abram" if cid == ID_CLEO else "Other",
                    "description": "",
                    "publishedAt": "2026-12-20T00:00:00Z",
                    "resourceId": {"kind": "youtube#channel", "channelId": cid},
                },
            }
            subscribed[cid] = item
            return httpx.Response(200, json=item)

        def subs_delete(req: httpx.Request) -> httpx.Response:
            sub_id = req.url.params["id"]
            for k, v in list(subscribed.items()):
                if v["id"] == sub_id:
                    del subscribed[k]
                    return httpx.Response(204)
            return httpx.Response(404)

        router.get(f"{API_BASE}/channels").mock(side_effect=channels_handler)
        router.get(f"{API_BASE}/subscriptions").mock(side_effect=subs_get)
        router.post(f"{API_BASE}/subscriptions").mock(side_effect=subs_post)
        router.delete(f"{API_BASE}/subscriptions").mock(side_effect=subs_delete)

        async with httpx.AsyncClient() as http:
            server = create_server(wl, http, client_secret_path=cs, token_path=tok)
            async with Client(server) as client:
                status = (await client.call_tool("account_status", {})).structured_content
                assert status["authenticated"] is True
                assert status["channel"]["title"] == "Personal Account"

                # Plain-name subscribe is rejected to avoid subscribing to handle squatters
                plain = await client.call_tool("subscribe_channel", {"channel": "Cleo Abram"}, raise_on_error=False)
                assert plain.is_error and "@handle" in plain.content[0].text

                # Explicit @handle succeeds and syncs watchlist
                sub1 = (await client.call_tool("subscribe_channel", {"channel": "@CleoAbram"})).structured_content
                assert sub1["subscribed"] is True
                assert sub1["already_subscribed"] is False
                assert sub1["channel"]["channel_id"] == ID_CLEO
                assert sub1["watchlist_added"] is True

                # Idempotent re-subscribe
                sub2 = (await client.call_tool("subscribe_channel", {"channel": ID_CLEO})).structured_content
                assert sub2["subscribed"] is False
                assert sub2["already_subscribed"] is True
                assert sub2["watchlist_added"] is False

                # List subscriptions
                listed = (await client.call_tool("list_subscriptions", {})).structured_content
                assert listed["count"] == 1 and listed["complete"] is True
                assert listed["subscriptions"][0]["channel_id"] == ID_CLEO

                # Sync watchlist with another subscription added on YouTube
                subscribed[ID_VERI] = {
                    "id": f"sub_{ID_VERI}",
                    "snippet": {
                        "title": "Veritasium",
                        "description": "",
                        "publishedAt": "2026-01-01T00:00:00Z",
                        "resourceId": {"kind": "youtube#channel", "channelId": ID_VERI},
                    },
                }
                synced = (await client.call_tool("sync_watchlist", {})).structured_content
                assert synced["in_account"] == 2 and synced["added"] == 1 and synced["total"] == 2

                # Unsubscribe by title fragment
                unsub = (await client.call_tool("unsubscribe_channel", {"channel": "cleo"})).structured_content
                assert unsub["unsubscribed"] is True
                assert unsub["watchlist_removed"] is True

                wl_data = json.loads(wl.read_text())
                assert [c["channel_id"] for c in wl_data["channels"]] == [ID_VERI]


@pytest.mark.anyio
async def test_sync_watchlist_prune_fetches_all_pages(auth_paths):
    wl, cs, tok = auth_paths
    write_token(tok)

    with respx.mock() as router:
        def paginated_subs(req: httpx.Request) -> httpx.Response:
            page = req.url.params.get("pageToken")
            if not page:
                return httpx.Response(
                    200,
                    json={
                        "nextPageToken": "p2",
                        "items": [
                            {
                                "id": "s1",
                                "snippet": {
                                    "title": "Cleo Abram",
                                    "resourceId": {"channelId": ID_CLEO},
                                },
                            }
                        ],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "s2",
                            "snippet": {
                                "title": "Veritasium",
                                "resourceId": {"channelId": ID_VERI},
                            },
                        }
                    ]
                },
            )

        router.get(f"{API_BASE}/subscriptions").mock(side_effect=paginated_subs)
        async with httpx.AsyncClient() as http:
            server = create_server(wl, http, client_secret_path=cs, token_path=tok)
            async with Client(server) as client:
                partial = (await client.call_tool("list_subscriptions", {"limit": 1})).structured_content
                assert partial["count"] == 1 and partial["complete"] is False

                # Even with limit=1, prune=True fetches ALL pages so page 2 isn't pruned
                synced = (await client.call_tool("sync_watchlist", {"prune": True, "limit": 1})).structured_content
                assert synced["complete"] is True and synced["in_account"] == 2 and synced["total"] == 2


@pytest.mark.anyio
async def test_playlists_rate_and_search(auth_paths):
    wl, cs, tok = auth_paths
    write_token(tok)

    with respx.mock() as router:
        router.get(f"{API_BASE}/playlists").mock(
            return_value=httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "PL123",
                            "snippet": {"title": "Watch Later Custom", "description": "Saved"},
                            "contentDetails": {"itemCount": 1},
                            "status": {"privacyStatus": "private"},
                        }
                    ]
                },
            )
        )
        router.post(f"{API_BASE}/playlists").mock(
            return_value=httpx.Response(
                200,
                json={"id": "PL999", "snippet": {"title": "AI Talks"}, "status": {"privacyStatus": "unlisted"}},
            )
        )
        router.post(f"{API_BASE}/playlistItems").mock(
            return_value=httpx.Response(200, json={"id": "PLI1", "snippet": {"title": "Quantum Video"}})
        )
        router.get(f"{API_BASE}/playlistItems").mock(
            return_value=httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "PLI1",
                            "snippet": {
                                "title": "Quantum Video",
                                "videoOwnerChannelTitle": "Cleo Abram",
                                "position": 0,
                                "resourceId": {"videoId": "dQw4w9WgXcQ"},
                            },
                        }
                    ]
                },
            )
        )
        router.delete(f"{API_BASE}/playlistItems").mock(return_value=httpx.Response(204))
        router.post(f"{API_BASE}/videos/rate").mock(return_value=httpx.Response(204))
        router.get(f"{API_BASE}/search").mock(
            return_value=httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": {"channelId": ID_CLEO},
                            "snippet": {"title": "Cleo Abram", "description": "Tech optimism"},
                        }
                    ]
                },
            )
        )

        async with httpx.AsyncClient() as http:
            server = create_server(wl, http, client_secret_path=cs, token_path=tok)
            async with Client(server) as client:
                pls = (await client.call_tool("list_playlists", {})).structured_content
                assert pls["count"] == 1 and pls["playlists"][0]["playlist_id"] == "PL123"

                created = (
                    await client.call_tool("create_playlist", {"title": "AI Talks", "privacy": "unlisted"})
                ).structured_content
                assert created["playlist_id"] == "PL999"

                added = (
                    await client.call_tool(
                        "add_to_playlist", {"playlist_id": "PL999", "video": "https://youtu.be/dQw4w9WgXcQ"}
                    )
                ).structured_content
                assert added["playlist_item_id"] == "PLI1" and added["video_id"] == "dQw4w9WgXcQ"

                items = (await client.call_tool("list_playlist_items", {"playlist_id": "PL999"})).structured_content
                assert items["count"] == 1 and items["items"][0]["video_id"] == "dQw4w9WgXcQ"

                removed = (await client.call_tool("remove_from_playlist", {"playlist_item_id": "PLI1"})).structured_content
                assert removed["removed"] is True

                rated = (
                    await client.call_tool("rate_video", {"video": "dQw4w9WgXcQ", "rating": "like"})
                ).structured_content
                assert rated["rating"] == "like"

                found = (await client.call_tool("search_youtube", {"query": "Cleo Abram"})).structured_content
                assert found["count"] == 1 and found["results"][0]["channel_id"] == ID_CLEO


# -- FastMCP Streamable HTTP + GoogleProvider OAuth security tests ---------------


@pytest.mark.anyio
async def test_streamable_http_oauth_discovery_and_401(auth_paths):
    wl, cs, tok = auth_paths
    cfg = ClientConfig(client_id="123456.apps.googleusercontent.com", client_secret="GOCSPX-test-secret")
    provider = build_google_provider(cfg, base_url="http://127.0.0.1:8000", client_storage=MemoryStore())
    async with httpx.AsyncClient() as http:
        server = create_server(wl, http, client_secret_path=cs, token_path=tok, auth=provider)
        app = server.http_app(path="/mcp", transport="streamable-http")

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            health = await client.get("/healthz")
            assert health.status_code == 200 and health.text == "ok"

            meta = await client.get("/.well-known/oauth-authorization-server")
            assert meta.status_code == 200
            body = meta.json()
            assert body["authorization_endpoint"].endswith("/authorize")
            assert body["token_endpoint"].endswith("/token")
            assert body["registration_endpoint"].endswith("/register")

            unauth = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            assert unauth.status_code == 401
            assert "bearer" in unauth.headers.get("www-authenticate", "").lower()


@pytest.mark.anyio
async def test_http_mode_isolates_watchlists_per_user_and_hides_paths(auth_paths):
    wl, cs, tok = auth_paths
    write_token(tok, access="local-stdio-token")
    cfg = ClientConfig(client_id="123456.apps.googleusercontent.com", client_secret="GOCSPX-test-secret")
    provider = build_google_provider(cfg, base_url="http://127.0.0.1:8000", client_storage=MemoryStore())

    with respx.mock(assert_all_called=False) as router:
        chan_route = router.get(f"{API_BASE}/channels").mock(
            return_value=httpx.Response(
                200,
                json={"items": [{"id": ID_CLEO, "snippet": {"title": "Cleo Abram", "customUrl": "@CleoAbram"}}]},
            )
        )
        router.get(f"{API_BASE}/subscriptions").mock(return_value=httpx.Response(200, json={"items": []}))
        router.post(f"{API_BASE}/subscriptions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "id": "sub_1",
                    "snippet": {"title": "Cleo Abram", "resourceId": {"channelId": ID_CLEO}},
                },
            )
        )

        async with httpx.AsyncClient() as http:
            server = create_server(wl, http, client_secret_path=cs, token_path=tok, auth=provider)

            # login_youtube / logout_youtube are not registered in HTTP OAuth mode
            async with Client(server) as client:
                tool_names = {t.name for t in await client.list_tools()}
                assert "login_youtube" not in tool_names and "logout_youtube" not in tool_names

            # User A signs in and subscribes (also adding to User A's isolated watchlist)
            tok_a = AccessToken(
                token="upstream-google-token-a",
                client_id="mcp-client-1",
                scopes=["openid", "https://www.googleapis.com/auth/youtube.force-ssl"],
                claims={"sub": "google-user-a", "email": "alice@example.com", "email_verified": True},
            )
            reset_a = auth_context_var.set(AuthenticatedUser(tok_a))
            try:
                async with Client(server) as client:
                    status = (await client.call_tool("account_status", {})).structured_content
                    assert status["auth_mode"] == "fastmcp-google-oauth"
                    assert status["email"] == "alice@example.com"
                    assert "token_path" not in status and "client_secret_path" not in status
                    assert chan_route.calls[0].request.headers["authorization"] == "Bearer upstream-google-token-a"

                    await client.call_tool("subscribe_channel", {"channel": "@CleoAbram"})
                    a_list = (await client.call_tool("list_channels", {})).structured_content
                    assert a_list["count"] == 1
                    assert "file" not in a_list
            finally:
                auth_context_var.reset(reset_a)

            # User B signs in: must NOT see User A's watchlist and pruning cannot affect User A
            tok_b = AccessToken(
                token="upstream-google-token-b",
                client_id="mcp-client-2",
                scopes=["openid", "https://www.googleapis.com/auth/youtube.force-ssl"],
                claims={"sub": "google-user-b", "email": "bob@example.com", "email_verified": True},
            )
            reset_b = auth_context_var.set(AuthenticatedUser(tok_b))
            try:
                async with Client(server) as client:
                    b_list = (await client.call_tool("list_channels", {})).structured_content
                    assert b_list["count"] == 0
                    assert "file" not in b_list
                    await client.call_tool("sync_watchlist", {"prune": True})
            finally:
                auth_context_var.reset(reset_b)

            # Verify User A's watchlist is still intact
            reset_a2 = auth_context_var.set(AuthenticatedUser(tok_a))
            try:
                async with Client(server) as client:
                    a_list_after = (await client.call_tool("list_channels", {})).structured_content
                    assert a_list_after["count"] == 1
            finally:
                auth_context_var.reset(reset_a2)


@pytest.mark.anyio
async def test_http_allowlist_enforces_email_and_domain(auth_paths):
    wl, cs, tok = auth_paths
    cfg = ClientConfig(client_id="123456.apps.googleusercontent.com", client_secret="GOCSPX-test-secret")
    provider = build_google_provider(cfg, base_url="http://127.0.0.1:8000", client_storage=MemoryStore())

    async with httpx.AsyncClient() as http:
        server = create_server(
            wl,
            http,
            client_secret_path=cs,
            token_path=tok,
            auth=provider,
            allowed_emails=["alice@example.com"],
            allowed_domains=["trusted.org"],
        )

        # Unauthorized user is blocked
        tok_bob = AccessToken(
            token="t-bob",
            client_id="c1",
            scopes=["openid"],
            claims={"sub": "bob", "email": "bob@other.com", "email_verified": True},
        )
        reset = auth_context_var.set(AuthenticatedUser(tok_bob))
        try:
            async with Client(server) as client:
                res = await client.call_tool("list_channels", {}, raise_on_error=False)
                assert res.is_error and "not authorized" in res.content[0].text
        finally:
            auth_context_var.reset(reset)

        # Unverified email is blocked even if address matches
        tok_unverified = AccessToken(
            token="t-unv",
            client_id="c1",
            scopes=["openid"],
            claims={"sub": "alice", "email": "alice@example.com", "email_verified": False},
        )
        reset = auth_context_var.set(AuthenticatedUser(tok_unverified))
        try:
            async with Client(server) as client:
                res = await client.call_tool("list_channels", {}, raise_on_error=False)
                assert res.is_error and "verified" in res.content[0].text
        finally:
            auth_context_var.reset(reset)

        # Verified allowlisted domain succeeds
        tok_org = AccessToken(
            token="t-org",
            client_id="c1",
            scopes=["openid"],
            claims={"sub": "carol", "email": "carol@trusted.org", "email_verified": True},
        )
        reset = auth_context_var.set(AuthenticatedUser(tok_org))
        try:
            async with Client(server) as client:
                res = await client.call_tool("list_channels", {})
                assert not res.is_error and res.structured_content["count"] == 0
        finally:
            auth_context_var.reset(reset)


@pytest.mark.anyio
async def test_no_auth_mode_disables_account_tools(auth_paths):
    wl, cs, tok = auth_paths
    write_token(tok, access="owner-secret-token")
    async with httpx.AsyncClient() as http:
        server = create_server(wl, http, client_secret_path=cs, token_path=tok, auth=None, enable_account_tools=False)
        async with Client(server) as client:
            tool_names = {t.name for t in await client.list_tools()}
            assert tool_names == {"list_channels", "add_channel", "remove_channel", "get_recent_uploads"}


def test_cli_security_guardrails(capsys):
    # --http --no-auth on non-loopback is rejected
    with pytest.raises(SystemExit) as e1:
        cli_main(["--http", "--no-auth", "--host", "0.0.0.0"])
    assert e1.value.code == 2
    assert "loopback" in capsys.readouterr().err

    # --http on non-loopback without --base-url is rejected
    with pytest.raises(SystemExit) as e2:
        cli_main(["--http", "--host", "0.0.0.0"])
    assert e2.value.code == 2
    assert "--base-url" in capsys.readouterr().err

    # --http on non-loopback without allowlist is rejected
    with pytest.raises(SystemExit) as e3:
        cli_main(["--http", "--host", "0.0.0.0", "--base-url", "https://yt.example.com"])
    assert e3.value.code == 2
    assert "--allowed-emails" in capsys.readouterr().err

    # --prune without --sync-watchlist is rejected by argparse
    with pytest.raises(SystemExit) as e4:
        cli_main(["--prune"])
    assert e4.value.code == 2
