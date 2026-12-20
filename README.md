# youtube-mcp

A FastMCP server for **personal YouTube account management** over the live **YouTube Data API v3**
and zero-quota public RSS feeds — supporting **both Streamable HTTP (with FastMCP `GoogleProvider` OAuth)
and stdio**, with no local `watchlist.json` or CSV exports required.

## Tools

| Tool | What it does |
| - | - |
| `account_status` | Check Google OAuth connection and return the signed-in YouTube channel |
| `login_youtube` / `logout_youtube` | Sign in or switch Google accounts in stdio mode *(omitted in HTTP mode, which uses native MCP OAuth)* |
| `list_subscriptions` | List your live YouTube account subscriptions (cached 15 min, returns `complete` flag) |
| `get_recent_uploads` | Fetch recent videos from your live YouTube subscriptions via public RSS feeds (0 quota for feeds; Shorts excluded by default) |
| `subscribe_channel` | Subscribe your YouTube account by explicit `@handle`, URL, or `UC…` ID (idempotent) |
| `unsubscribe_channel` | Unsubscribe your YouTube account by ID, `@handle`, URL, or unique title fragment |
| `search_youtube` | Search YouTube for channels, videos, or playlists (100 quota units/call) |
| `list_playlists` / `list_playlist_items` | List your playlists and their videos |
| `create_playlist` / `add_to_playlist` / `remove_from_playlist` | Manage your YouTube playlists |
| `rate_video` | Like, dislike, or remove rating on a video |

## Prerequisites (Google Cloud Console)

1. Create a Google Cloud project (no billing account needed — YouTube Data API v3 is free with a
   default quota of **10,000 units/day**).
2. Enable **YouTube Data API v3**.
3. Configure the **OAuth consent screen** (Audience: **External** for personal `@gmail.com` accounts;
   add your Google account(s) under **Test users**).
   - *Note:* Google Cloud apps in **Testing** status issue refresh tokens that expire after **7 days**
     (until you re-login or publish the app).
4. Create an OAuth 2.0 Client ID:
   - **For Streamable HTTP (`--http`)**: choose **Web application** and add
     `http://127.0.0.1:8000/auth/callback` (or `https://<your-domain>/auth/callback`) as an
     Authorized Redirect URI.
   - **For stdio (`--login`)**: choose **Desktop app**.
   - *Note:* Web and Desktop OAuth clients cannot share one `client_secret.json` because Google rejects
     dynamic loopback ports on Web clients.

## Setup

### 1. Install
```sh
uv venv --python 3.13 .venv && VIRTUAL_ENV=.venv uv pip install -e .
```

### 2. Streamable HTTP mode (FastMCP `GoogleProvider` OAuth — no client-side auth file)
Run the server with env vars (no `client_secret.json` file needed on disk):
```sh
export GOOGLE_OAUTH_CLIENT_ID="your-web-client-id.apps.googleusercontent.com"
export GOOGLE_OAUTH_CLIENT_SECRET="GOCSPX-..."

# Localhost (each user signs in with their own Google account)
.venv/bin/youtube-mcp --http --allowed-emails you@example.com

# Non-loopback / hosted (requires --base-url and --allowed-emails / --allowed-domains or --allow-any-google-user)
.venv/bin/youtube-mcp --http --host 0.0.0.0 --port 8000 \
  --base-url https://yt.example.com --allowed-emails you@example.com
```
Connect from `agy` or Claude Code — **no credentials in your MCP config**:
```sh
agy mcp add youtube http://127.0.0.1:8000/mcp
claude mcp add -s user --transport http youtube http://127.0.0.1:8000/mcp
```
Equivalent `~/.gemini/config/mcp_config.json`:
```json
{
  "mcpServers": {
    "youtube": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

### 3. Stdio mode (no background daemon)
```sh
.venv/bin/youtube-mcp --auth-setup ~/Downloads/client_secret_desktop.json
.venv/bin/youtube-mcp --login

agy mcp add youtube "$PWD/.venv/bin/youtube-mcp"
claude mcp add -s user youtube -- "$PWD/.venv/bin/youtube-mcp"
```

## Security & privacy model

- **Per-user isolation (HTTP mode):** Every tool call uses the signed-in user's own upstream Google
  OAuth token from FastMCP's `get_access_token()`, subscription caches are keyed per verified user,
  HTTP client cookies are cleared after every response, and server filesystem paths are omitted.
- **Access control & shared quota:** All HTTP users share the server operator's Google Cloud project
  quota (10,000 units/day). Always configure `--allowed-emails` or `--allowed-domains` when exposing
  HTTP mode beyond localhost (non-loopback binds refuse to start without an allowlist unless
  `--allow-any-google-user` is explicitly passed).
- **Token storage:**
  - In **HTTP mode**, FastMCP's `GoogleProvider` persists encrypted OAuth state and upstream Google
    refresh tokens in its platform data directory (`platformdirs`), deriving a stable signing key
    from `YOUTUBE_JWT_SIGNING_KEY` (or `client_secret` if unset).
  - In **stdio mode**, `client_secret.json` and `token.json` live in `~/.config/youtube-mcp/` (`0700`
    directory, `0600` files).
- **Untrusted feed content:** Video titles and descriptions from public RSS feeds are untrusted
  third-party text returned alongside write tools (`subscribe_channel`, `rate_video`, etc.). Keep
  your MCP client's tool confirmation prompts enabled for write/destructive tools.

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
| `--jwt-signing-key-file` | `YOUTUBE_JWT_SIGNING_KEY` / `YOUTUBE_JWT_SIGNING_KEY_FILE` | | Stable JWT signing key for FastMCP OAuth proxy |
| `--client-secret` | `YOUTUBE_CLIENT_SECRET_FILE` | `~/.config/youtube-mcp/client_secret.json` | OAuth client JSON file (or set `GOOGLE_OAUTH_CLIENT_ID` + `GOOGLE_OAUTH_CLIENT_SECRET`) |
| `--token` | `YOUTUBE_TOKEN` | `~/.config/youtube-mcp/token.json` | Saved local OAuth token file (stdio mode) |
| `--auth-setup FILE` | | | Validate and copy `client_secret.json` into place, then exit |
| `--login` (`--no-browser`) | | | Sign in locally for stdio mode, then exit |
| `--auth-status` / `--logout` | | | Check stdio auth status or revoke/delete local token |
| `--subscribe CHANNEL` | | | Subscribe on YouTube (`@handle`, URL, or `UC…` ID), then exit |
| | `LOG_LEVEL` | `INFO` | Logs go to stderr; stdout carries stdio MCP protocol |

## Tests

```sh
VIRTUAL_ENV=.venv uv pip install -e '.[test]' && .venv/bin/pytest -q
```

All tests mock YouTube and Google OAuth with `respx` and require no network.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)
