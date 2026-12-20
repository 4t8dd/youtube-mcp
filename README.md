# youtube-mcp

A FastMCP server supporting **both Streamable HTTP (with Google OAuth) and stdio**, combining:
1. **A zero-quota RSS watchlist** to monitor channels and read recent uploads.
2. **Personal YouTube account management** via the YouTube Data API v3 (subscribe/unsubscribe,
   sync watchlist, playlists, likes, search), where each user signs in with their own Google account.

## Tools

### RSS watchlist (no Google sign-in or quota)

| Tool | What it does |
| - | - |
| `list_channels` | List watched channels: title, URL, `@handle`, channel ID, date added |
| `add_channel` | Add a channel to the RSS watchlist only (doesn't subscribe on YouTube) |
| `remove_channel` | Remove one channel from the RSS watchlist only |
| `get_recent_uploads` | New videos since a time (default: last 24 h), newest first, Shorts left out unless `include_shorts` is set |

### Personal YouTube account (OAuth + YouTube Data API v3)

| Tool | What it does |
| - | - |
| `account_status` | Check personal YouTube OAuth connection and signed-in channel |
| `login_youtube` / `logout_youtube` | Sign in or switch Google accounts in stdio mode (omitted in HTTP mode, which uses native MCP OAuth) |
| `list_subscriptions` | List your real YouTube account subscriptions (returns `complete` flag) |
| `subscribe_channel` | Subscribe your YouTube account by explicit `@handle`, URL, or `UC…` ID (syncs watchlist by default) |
| `unsubscribe_channel` | Unsubscribe your YouTube account (removes from watchlist by default) |
| `sync_watchlist` | Pull your real YouTube subscriptions into your watchlist (`prune: true` fetches all pages before pruning) |
| `search_youtube` | Search YouTube for channels, videos, or playlists (100 quota units/call) |
| `list_playlists` / `list_playlist_items` | List your playlists and their videos |
| `create_playlist` / `add_to_playlist` / `remove_from_playlist` | Manage your YouTube playlists |
| `rate_video` | Like, dislike, or remove rating on a video |

## Prerequisites (Google Cloud Console)

1. Create a Google Cloud project (no billing account required — YouTube Data API v3 is free with a
   default quota of **10,000 units/day**).
2. Enable **YouTube Data API v3**.
3. Configure the **OAuth consent screen** (Audience: **External** for personal `@gmail.com` accounts;
   add your Google account(s) under **Test users**).
   - *Note:* Google Cloud apps in **Testing** status issue refresh tokens that expire after **7 days**
     (causing `invalid_grant` weekly until you re-login or publish the app).
4. Create an OAuth 2.0 Client ID:
   - **For Streamable HTTP (`--http`)**: choose **Web application** and add
     `http://127.0.0.1:8000/auth/callback` (or `https://<your-domain>/auth/callback`) as an
     Authorized Redirect URI.
   - **For stdio (`--login`)**: choose **Desktop app**.
   - *Note:* Web and Desktop OAuth clients cannot share one `client_secret.json` because Google rejects
     dynamic loopback ports on Web clients. Use `--client-secret` to point to separate files if you use both modes.

## Setup

### 1. Install
```sh
uv venv --python 3.13 .venv && VIRTUAL_ENV=.venv uv pip install -e .
```

### 2. Streamable HTTP mode (FastMCP `GoogleProvider` OAuth)
```sh
# Save your Web OAuth client JSON (or export GOOGLE_OAUTH_CLIENT_ID / GOOGLE_OAUTH_CLIENT_SECRET)
.venv/bin/youtube-mcp --auth-setup ~/Downloads/client_secret_web.json

# Localhost (each user signs in with their own Google account)
.venv/bin/youtube-mcp --http --allowed-emails you@example.com

# Non-loopback / hosted (requires --base-url and --allowed-emails / --allowed-domains or --allow-any-google-user)
.venv/bin/youtube-mcp --http --host 0.0.0.0 --port 8000 \
  --base-url https://yt.example.com --allowed-emails you@example.com

# Register in agy or Claude Code:
agy mcp add youtube http://127.0.0.1:8000/mcp
claude mcp add -s user --transport http youtube http://127.0.0.1:8000/mcp
```

### 3. Stdio mode (no background daemon)
```sh
.venv/bin/youtube-mcp --auth-setup ~/Downloads/client_secret_desktop.json
.venv/bin/youtube-mcp --login
.venv/bin/youtube-mcp --sync-watchlist   # seed/sync watchlist directly from your YouTube subscriptions

agy mcp add youtube "$PWD/.venv/bin/youtube-mcp"
claude mcp add -s user youtube -- "$PWD/.venv/bin/youtube-mcp"
```

## Security & privacy model

- **Per-user isolation (HTTP mode):** Each authenticated user gets their own isolated watchlist under
  `<config-dir>/users/<sha256(sub)[:16]>/watchlist.json` and calls YouTube exclusively with their own
  upstream Google OAuth token. Server filesystem paths are omitted from tool responses.
- **Access control & shared quota:** All HTTP users share the server operator's Google Cloud project
  quota (10,000 units/day). Always configure `--allowed-emails` or `--allowed-domains` when exposing
  HTTP mode beyond localhost (non-loopback binds refuse to start without an allowlist unless
  `--allow-any-google-user` is explicitly passed).
- **Token storage:**
  - In **HTTP mode**, FastMCP's `GoogleProvider` persists encrypted OAuth state and upstream Google
    refresh tokens in its platform data directory (derived via `platformdirs`), deriving a stable
    signing/encryption key from `YOUTUBE_JWT_SIGNING_KEY` (or `client_secret` if unset).
  - In **stdio mode**, `client_secret.json` and `token.json` live in `~/.config/youtube-mcp/` (`0700`
    directory, `0600` files).
- **`--http --no-auth`:** Restricted to loopback hosts (`127.0.0.1` / `localhost` / `::1`) and
  exposes **RSS watchlist tools only** — personal YouTube account tools are disabled and local
  `token.json` is never read.
- **Untrusted feed content:** Video titles and descriptions from public RSS feeds are untrusted
  third-party text returned alongside write tools (`subscribe_channel`, `rate_video`, etc.). Keep
  your MCP client's tool confirmation prompts enabled for write/destructive tools.

## The watchlist file

`~/.config/youtube-mcp/watchlist.json` (in stdio mode; per-user under `users/<hash>/watchlist.json` in HTTP mode).
It's plain JSON and safe to edit by hand; the server uses file locking and re-reads when modified.

```json
{"channels": [{"title": "Veritasium", "url": "https://www.youtube.com/@veritasium",
               "channel_id": "UCHnyfMqiRRG1u-2MsSQLbXA", "added_at": "2026-12-20"}]}
```

## Limits of RSS

Feeds carry no durations, and each holds at most a channel's 15 newest uploads. Channels with a full
15-entry feed whose entries all fall inside the window are listed in `channels_possibly_missing_older_uploads`.
Shorts are detected by requesting `youtube.com/shorts/<id>`: a Short answers 200, a normal video redirects
to `/watch`. Feeds are cached in a bounded LRU cache for 15 minutes (`refresh: true` bypasses it).

## Options & environment variables

| Flag | Environment variable | Default | Meaning |
| - | - | - | - |
| `--http` / `--transport` | `YOUTUBE_TRANSPORT` | `stdio` | Transport (`stdio` or `http` Streamable HTTP) |
| `--host` | `YOUTUBE_HOST` | `127.0.0.1` | Bind host for `--http` mode |
| `--port` | `YOUTUBE_PORT` | `8000` | Bind port for `--http` mode |
| `--base-url` | `YOUTUBE_BASE_URL` | `http://<host>:<port>` | Public base URL for OAuth callbacks (required for non-loopback) |
| `--mcp-path` | `YOUTUBE_MCP_PATH` | `/mcp` | Streamable HTTP endpoint path |
| `--allowed-emails` | `YOUTUBE_ALLOWED_EMAILS` | | Comma-separated allowlisted Google emails (`--http`) |
| `--allowed-domains` | `YOUTUBE_ALLOWED_DOMAINS` | | Comma-separated allowlisted email domains (`--http`) |
| `--allow-any-google-user` | | `false` | Allow any Google account on non-loopback `--http` host |
| `--no-auth` | | `false` | Loopback-only HTTP mode with RSS watchlist tools only |
| `--jwt-signing-key-file` | `YOUTUBE_JWT_SIGNING_KEY` / `YOUTUBE_JWT_SIGNING_KEY_FILE` | | Stable JWT signing key for FastMCP OAuth proxy |
| `--client-secret` | `YOUTUBE_CLIENT_SECRET_FILE` | `~/.config/youtube-mcp/client_secret.json` | OAuth client JSON file (or set `GOOGLE_OAUTH_CLIENT_ID` + `GOOGLE_OAUTH_CLIENT_SECRET`) |
| `--token` | `YOUTUBE_TOKEN` | `~/.config/youtube-mcp/token.json` | Saved local OAuth token file (stdio mode) |
| `--watchlist` | `YOUTUBE_WATCHLIST` | `~/.config/youtube-mcp/watchlist.json` | Watchlist JSON file |
| `--auth-setup FILE` | | | Validate and copy `client_secret.json` into place, then exit |
| `--login` (`--no-browser`) | | | Sign in locally for stdio mode, then exit |
| `--auth-status` / `--logout` | | | Check stdio auth status or revoke/delete local token |
| `--sync-watchlist` (`--prune`) | | | Sync watchlist from YouTube subscriptions, then exit |
| `--subscribe CHANNEL` | | | Subscribe on YouTube (`@handle`, URL, or `UC…` ID), then exit |
| `--import CSV` | | | Add channels from a subscriptions CSV export, then exit |
| `--check` | | | Fetch every feed once, print summary, then exit |
| | `LOG_LEVEL` | `INFO` | Logs go to stderr; stdout carries stdio MCP protocol |

## Tests

```sh
VIRTUAL_ENV=.venv uv pip install -e '.[test]' && .venv/bin/pytest -q
```

All tests mock YouTube and Google OAuth with `respx` and require no network.

## History

* 0.1: hosted connector with custom OAuth proxy and YouTube Data API.
* 0.2: local stdio server reading a subscriptions CSV and public RSS feeds.
* 0.3: CSV became a one-time import into a local watchlist.
* 0.4: FastMCP server supporting both Streamable HTTP (with `GoogleProvider` OAuth and per-user watchlist isolation) and stdio mode, plus personal YouTube Data API v3 account management tools.
