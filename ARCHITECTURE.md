# Fast.io CLI Architecture

## Overview

The `fastio` CLI is a Rust application providing direct access to the Fast.io REST API (`https://api.fast.io/current`). It operates in two modes:

1. **CLI mode** (default) — interactive commands for humans and scripts
2. **MCP mode** (`fastio mcp`) — Model Context Protocol server over stdio for AI agents

Both modes share a common API layer, ensuring zero code duplication.

## Layer Diagram

```
+-----------------------------------------------------------------+
|  main.rs                                                        |
|  Entry point, CLI parsing, command dispatch, MCP mode routing   |
+-----------------------------------------------------------------+
        |                    |                         |
        v                    v                         v
+----------------+   +------------------+     +------------------+
|  cli.rs        |   |  commands/       |     |  mcp/            |
|  Clap derive   |   |  42 command      |     |  MCP server      |
|  definitions   |   |  modules         |     |  29 action-      |
+----------------+   +------------------+     |  routed tools    |
                                              +------------------+
                          |         |               |
                    +-----+         +--------+      |
                    v                        v      |
            +-------------+          +------+------+
            |  api/       |          |  output/    |
            |  34 endpoint|          |  JSON,Table,|
            |  modules    |          |  CSV, MD    |
            +-------------+          +-------------+
                    |
                    v
            +-------------+
            |  client.rs  |
            |  HTTP client|
            |  + envelope |
            |  + rate lim |
            +-------------+
                    |
                    v
            +-------------+
            |  auth/      |
            |  Token,     |
            |  PKCE,      |
            |  Credentials|
            +-------------+
                    |
                    v
            +-------------+
            |  config.rs  |
            |  profiles   |
            +-------------+
```

## Module Responsibilities

### `main.rs`
- Tokio async entry point
- MCP mode detection — routes to MCP server before tracing init (to avoid corrupting stdio)
- CLI mode: parses args via clap, initializes tracing (stderr), loads config, dispatches to commands
- `watch listen` and `webhook listen` (both `commands/watch_listen.rs`, verifier in `commands/watch_verify.rs`) are dispatched right after tracing init, before config load and token refresh: they need no login and make no outbound request
- Error interception with colored output and suggestions via `cli_error_render()`, which renders the anyhow chain through `render_chain_dedup()` (collapsing the `#[from]` forward-to-source duplicate `thiserror` generates for `CliError::Api`) and appends the `CliError`'s own `suggestion()` as a `hint:` line

### `cli.rs`
- Defines `Cli` struct with `#[derive(Parser)]`
- Global flags: `--format`, `--fields`, `--no-color`, `--quiet`, `--verbose`, `--profile`, `--token`, `--api-base`
- `Commands` enum with one variant per top-level command (`sign` is hidden)
- Nested subcommand enums for complex groups (org billing, org members, share files, etc.)

### `error.rs`
- `CliError` enum using `thiserror` with variants: `Api`, `Auth`, `Config`, `Io`, `Http`, `Parse`, `RateLimit`, `ArtifactNotReady`, `InvalidHeaderValue` (secret can't form an HTTP header), `MappedApi` (command-layer hint override wrapper), `VersionConflict` (CAS write-back conflict), `FeatureDisabled`, `OutcomeUnknown` (a request sent once whose result is not known)
- `ApiError` struct: `code`, `error_code`, `message`, `http_status`, `details`
- `suggestion()` methods providing actionable hints based on error codes and HTTP status (`ArtifactNotReady` returns the poll-and-retry hint instead of the generic-404 wording)
- `render_stderr()` for colored error display of a bare `CliError`; the `main.rs` interception now renders through `cli_error_render()` + `render_chain_dedup()` (chain-aware, byte-identical to `render_stderr` for a bare `CliError`)

### `config.rs`
- Manages `config.json` in the platform config directory (`~/.config/fastio-cli` on Linux, `~/Library/Application Support/fastio-cli` on macOS, `%APPDATA%\fastio-cli` on Windows)
- `Config` struct with `default_profile` and `profiles` map
- `Profile` struct with `api_base` and `auth_method`
- Auto-creates defaults on first run
- Profile switching via `fastio configure`

### `client.rs`
- `ApiClient` struct wrapping `reqwest::Client`
- Methods: `get()`, `get_with_auth()`, `get_no_auth_with_params()`, `post()`, `post_no_auth()`, `post_json()`, `delete()`, `delete_with_form()`
- Automatic `Authorization: Bearer` header injection
- API response envelope unwrapping (`result: "yes"/"no"`)
- Rate limit header detection — warns on low remaining, returns `CliError::RateLimit` on HTTP 429
- User-Agent: `fastio-cli/<version>`
- 120-second request timeout (supports event long-polling)
- `get_token()` accessor for MCP mode token forwarding
- **Link-password header seam (File Shares).** `get_with_password` / `post_with_password` / `download_file_stream_with_password` attach the link password in the `x-ve-password` header (set sensitive, added to `SECRET_LOG_KEYS` so it is redacted from traces) and route through a **no-redirect** client whenever a password is present — reqwest 0.13 does NOT strip custom headers on a cross-origin 3xx, so a redirect-following client would replay the password to the `Location` target. `post_sensitive_form` is the FORM-FIELD sibling: it protects a sensitive FORM value (the password sent as a `password=…` form field on management create/update), failing closed on any 3xx so the body is never replayed — NOT a header-password path. The preview path (`download_preview_following_redirect`) follows at most ONE redirect MANUALLY, re-issuing the follow GET WITHOUT `Authorization` or `x-ve-password` (the embedded download token authorizes it) and failing closed on a second redirect

### `auth/`

#### `credentials.rs`
- `StoredCredentials` with token, refresh_token, api_key, expires_at, user_id, email, auth_method,
  scopes (the granted entity-scope list echoed by token exchange/refresh, stored verbatim as the
  server's JSON-encoded string; absent on profiles written before it existed)
- `CredentialsFile` managing `credentials.json` in the same directory as `config.json`
- Per-profile credential storage with load/save/remove

#### `token.rs`
- Token resolution precedence:
  1. `--token` flag
  2. `FASTIO_TOKEN` env var
  3. `FASTIO_API_KEY` env var
  4. Stored credentials of the active profile only (API key preferred over JWT)
- Token expiration checking

#### `pkce.rs`
- RFC 7636 PKCE S256 implementation
- CSPRNG via `getrandom` crate for code_verifier and state
- Client id and the legacy fixed redirect constant (code + `state` extraction and CSRF validation
  live in `loopback.rs`)
- `--no-browser` variant: fixed legacy redirect `http://localhost:19836/callback`, `display_code=true`,
  user pastes the displayed code back

#### `loopback.rs`
- One-shot RFC 8252 ("OAuth 2.0 for Native Apps") loopback callback listener for the browser PKCE flow
- Binds `127.0.0.1:0` (OS-assigned ephemeral port) before the authorize request, so the `redirect_uri`
  is known up front
- Completes on the first valid callback (a matching `state`, or `error=access_denied` with no
  `state`, treated as a deny; a different `state` is refused), refusing invalid requests while it
  waits, then shuts down — bounded by a 10-minute timeout

### `api/` — 36 Modules

Count convention: **34 endpoint modules** = `src/api/*.rs` excluding `mod.rs` (declarations) and `types.rs` (shared structs; the `—` table row). The table below lists representative modules, not all 34.

Each module contains typed functions mapping to Fast.io REST endpoints:

| Module | Description |
|--------|-------------|
| `auth.rs` | Login, 2FA, API keys, OAuth sessions (incl. scope narrowing), PKCE |
| `user.rs` | Profile, search, assets, invitations |
| `org.rs` | CRUD, billing, members, transfer, discovery, assets |
| `workspace.rs` | CRUD, metadata, notes, archiving |
| `storage.rs` | File/folder CRUD, folder counts (paced by the server through `poll_job_paced` in `export.rs`), versions, locks, search, extracted-text reads (`/content/` single-file windows and the workspace-only multi-file relevance read) |
| `upload.rs` | Sessions, chunks, finalize, web import, limits |
| `download.rs` | Token-based downloads, ZIP |
| `share.rs` | CRUD, storage, members, password |
| `search.rs` | Unified grouped-bucket search (`/search/`) — one query across a workspace or share, returned as `files` / `metadata` / `comments` buckets. The primary search surface; `storage.rs`'s `search_files` is the flat filename/content leg |
| `ai.rs` | Chat CRUD, messages (search is NOT here — see `search.rs`) |
| `comment.rs` | CRUD, reactions |
| `event.rs` | Search, summarize, details, polling, and the change feeds (`changes` for org / workspace / share scopes, `org_changes`) |
| `watch.rs` | Workspace Watch: watch and destination routes, request validation (strict id charsets before any request), secret-bearing response parsing with redacting `Debug` wrappers, refusal mapping |
| `webhook.rs` | Webhook endpoints at org, workspace or share scope: create/list/events/limits/details/update/delete, verify (re-send or `--code` paste-back), rotate-secret, test, pause/resume, and the delivery log (list/stats/details/resend). Reuses `watch.rs`'s secret-bearing parsing; secret-minting and other one-shot calls are never retried |
| `role.rs` | Organization roles. `RoleList` covers the seven list routes; `RoleChange` is one validated access change, from which both its preview and its write are built. The `plan_token` is a form field on a POST and a query parameter on a DELETE; writes are sent once and never redirected (`post_once_no_redirect`, `delete_once_no_redirect`). `map_role_error` keys hints on `params.reason` |
| `member.rs` | Add, remove, transfer, leave, join; relays the access left after a removal or a leave |
| `apps.rs` | List the app installations registered to the account |
| `import.rs` | Providers, identities, sources, jobs, writebacks |
| `locking.rs` | Acquire, heartbeat, status, release |
| `signing.rs` | E-signature (SignEnvelope) — workspace-only CRUD/lifecycle, document/preview/signed/audit download paths. Disabled — no command reaches these. |
| `fileshare.rs` | File Shares — durable single-file link shares (replacing the retired QuickShare): management create/list/update/delete + grants, password-capable anonymous consumption (details/versions), write-back path builders, websocket-auth token, named-key extractors |
| `types.rs` | Shared response structs |

### `commands/` — 43 Modules

Count convention: the heading counts all 43 `src/bin/fastio/commands/*.rs` files, as the `api/` heading does; **42 command modules** = those excluding `mod.rs` (declarations); there is no `types.rs` here. (Note: `secret_output.rs` is a shared HELPER module, not a command group — it is counted here because the convention counts every `*.rs` under `commands/` except `mod.rs`.) The table below lists representative modules, not all 42.

Each module handles one command group, orchestrating API calls and output rendering:

| Module | Description |
|--------|-------------|
| `auth.rs` | Login, 2FA, API keys, OAuth sessions, scopes |
| `user.rs` | Profile, search, assets, invitations |
| `org.rs` | Full org management with nested billing/members/invitations/transfer/assets |
| `workspace.rs` | CRUD, background job status, search |
| `files.rs` | Storage operations, locking, `count` (everything below a folder, waits until ready), `content` (extracted-text chunk reads) |
| `upload.rs` | Chunked upload with progress bars, session management |
| `download.rs` | Streaming download with progress bars |
| `share.rs` | Share management with nested files/members |
| `search.rs` | Unified search across a workspace or share, with a client-side `--only` bucket filter |
| `ai.rs` | Chat with async polling, message management |
| `comment.rs` | Comments, reactions |
| `event.rs` | Activity events and polling, `changes` (one feed page) and `watch` (JSONL feed follower) |
| `watch.rs` | Watch management (create/list/info/pause/resume/delete); explicit row rendering shared with `destination.rs` |
| `destination.rs` | Watch destinations; webhook secrets shown once or written to a new file (0600 on Unix; no access restriction is applied on Windows); Anthropic key read only from a file (owner-only enforced on Unix) or piped stdin |
| `webhook.rs` | Webhook endpoint management (`webhook create` … `deliveries resend`); scope is exactly one of `--org` / `--workspace` / `--share`; secrets shown once or written to a new file through `secret_output.rs` |
| `watch_listen.rs` | `watch listen` and `webhook listen`: one hyper HTTP/1 receiver bound to 127.0.0.1, dispatched before config load (no login), with a `ListenMode` selecting the differences. Per request: capped body read → signature check → `webhook-id` dedupe → compact JSON line through a single stdout writer → 204 only after the write is flushed (503 if it fails). Webhook mode parses the body right after the signature check and answers a signed `endpoint.verification` at once with 200 `{"challenge": …}` (never deduped, not waiting for stdout; its line is printed best-effort); its dedupe window is 4 days (`--dedupe-ttl`) instead of 20 minutes |
| `watch_verify.rs` | Private Standard Webhooks verifier: exact body bytes, each header exactly once, ±300 s timestamp, any `v1` signature against any configured secret, constant-time compare |
| `role.rs` | Organization roles. Every access change runs through one function that previews (`--preview`), applies a previewed token (`--plan-token`), or does both (`--yes`, which stops before the write when a member limit would be exceeded and never re-previews after `stale_plan`). Preview totals go to stderr so stdout stays structured |
| `member.rs` | Member management |
| `invitation.rs` | Invitation management |
| `preview.rs` | Preview URLs and transforms |
| `asset.rs` | Asset management |
| `apps.rs` | App integration |
| `import.rs` | Cloud import/sync |
| `lock.rs` | File locking |
| `sign.rs` | E-signature — disabled: every command is refused (envelope create/list/get/update/send/void, document download/preview/signed, audit download) |
| `fileshare.rs` | File Shares: create/list/info/update/delete, grants list/add/remove, download/versions/preview, upload (write-back, CAS), activity, ws-token. `map_fileshare_error` + anonymous-capable consumption client |
| `secret_output.rs` | Shared helper (not a command group): `extract_secret` / `write_secret_file` (0600 on Unix) / `redact_secret_field` for realtime / ws tokens (used by `fileshare`); the secret-once helpers shared by `service-account` and `destination` (`refuse_secret_suppressing_output`, `print_secret_once`, `mint_outcome_unknown`); and `ReservedSecretFile`, which creates a NEW `--secret-file` before the minting request and removes it again if nothing is written |
| `configure.rs` | CLI configuration |
| `mod.rs` | Module declarations |

### `mcp/` — MCP Server

#### `mod.rs`
- `FastioMcpServer` implementing rmcp `ServerHandler` trait
- Stdio transport via `rmcp::transport::stdio`
- `--tools` allow-list: a validated set (unknown names warned to stderr and ignored; an all-unknown list is a fail-fast error) threaded into `ToolRouter` and enforced in BOTH `list_tools` (advertised set) and `call_tool` (callable set), so the two never diverge; `None` = all tools. Hidden aliases (`ai`→`ripley`, `how-to`→`howto`) are gated by their canonical name
- `list_tools` also filters out the `import` tool when the cloud-import kill-switch is off (read once at `ToolRouter` construction); the intro `instructions` enumerate only the visible tools. `import` requires BOTH the cloud-import flag AND allow-list inclusion
- Auth resolved at startup from credential chain; without a session, the stored credentials are read again on the next call; a stored browser sign-in is renewed before a tool call when it is about to expire, or has expired, but only while the profile still holds that login: another login is used after `signout` or a restart
- In-session token updates via `auth` tool's `login-start`/`login-status` actions; API keys are created only by the CLI and given to the server as `FASTIO_API_KEY`
- Tracing disabled to keep stdout clean for JSON-RPC

#### `tools.rs`
- 31 action-routed tools in `TOOL_DEFS`; 29 are advertised on a default server, because `import` (cloud-import kill-switch off) and `sign` (e-signatures disabled) are filtered from `list_tools`. Each multiplexes many actions via its `action` parameter
- Each tool has an `action` parameter for routing (mirrors the remote MCP server pattern)
- All handlers call existing `src/api/` functions — zero duplicated API logic
- Returns MCP text content blocks with markdown-formatted data,
  byte-equivalent to the server-side `?output=markdown` contract
  (implementation in `output/markdown.rs`).
  Callers that need JSON can invoke `fastio <command> --format json` from
  the CLI side instead of the MCP path

#### `local_files.rs`
- Which local paths tools may read and write: allowed directories (extended by `FASTIO_MCP_FILE_DIRS`), no hidden components, links resolved first, existing files never replaced

#### `person.rs`
- Which tool calls need the person's own agreement, and the question they are asked (`elicitation/create`). It runs before every tool call, and refuses the call when the client cannot ask

#### `resources.rs`
- `session://status` — whether this process holds a credential (`authenticated`, `api_base`,
  and a `hint`). A purely LOCAL read: it never calls the API, and it makes no claim about
  what the credential is allowed to do — the hint points at the `auth` tool's `scopes`
  action for the live view
- `skill://guide` — the contents of `AGENTS.md`

#### `prompts.rs`
- `get-started` — first-time setup guidance

### `output/`

#### `mod.rs`
- `OutputFormat` enum: Json, Table, Csv, Markdown
- `OutputConfig`: format, fields filter, no_color, quiet
- Auto-detection: table for TTY, markdown for piped output (was JSON before
  2026-04-15; markdown is roughly 3–5× more token-efficient for LLM consumers)

#### `json.rs`
- Pretty-printed JSON via `serde_json`

#### `markdown.rs`
- GitHub-flavored Markdown renderer byte-equivalent to the server-side
  `?output=markdown` contract (see
  `https://api.fast.io/current/llms/full/` for the public spec).
- Emits the `**Result:** success|failure` preamble from a scalar
  `result` field, promotes an object-valued `error` to a leading
  `# Error` section, and emits each remaining top-level key as an H1
  section in insertion order.
- Arrays of associative records render as GFM pipe tables with
  insertion-order column union (requires the
  `serde_json/preserve_order` feature); scalar lists render as
  bulleted lists; mixed lists render as bulleted lists with maps
  inlined as `**k:** v; **k:** v`.
- Value/body text is NOT escaped — the renderer takes a light-touch
  approach matching the server contract. HTML-sanitization is the
  responsibility of downstream consumers that render to HTML. Table
  cells escape only `|`, `\`, `` ` ``, and newlines; HTML-like /
  multiline cell content is wrapped in inline-code fences.
- Runtime safety rails orthogonal to the server contract: 4 MiB
  output cap, 64-frame recursion cap, 256-column table cap, and
  stripping of C0/C1 controls plus Unicode bidi / zero-width / BOM
  code points (Trojan-Source / homoglyph defense).
- The markdown path in `OutputConfig::render` does NOT go through
  `flatten_response` (unlike table/CSV) — the renderer needs the
  full envelope including `result` to produce the preamble.
- Consumers include the MCP tool-response path (markdown is the MCP
  default) and the top-level `--format markdown` CLI flag.

#### `table.rs`
- Table rendering via `comfy-table` with dynamic columns and color support

#### `csv_output.rs`
- CSV output with header row from JSON keys

#### `format.rs`
- `filter_fields()` for `--fields` support across all formats

## API Response Handling

The Fast.io API returns responses in an envelope:

```json
{
  "result": "yes" | "no",
  "response": { ... },
  "error": { "code": 1650, "error_code": 154689, "message": "..." }
}
```

Before `handle_response()`, the client:
1. Checks rate-limit headers (`x-ve-limit-avail`, `x-ve-limit-max`, `x-ve-limit-expires`, falling back to the legacy `X-Rate-Limit-Available` / `-Max` / `-Expiry` for older deployments)
2. Returns `CliError::RateLimit` on HTTP 429 with retry-after (an account lockout is returned as `CliError::Api`)

Then `ApiClient::handle_response()`:
1. Parses response body as JSON
2. Checks `result` field (supports `"yes"`/`"no"` strings and `true`/`false` booleans)
3. On failure: extracts `ApiError` with code, error_code, message, and HTTP status
4. On success: unwraps the `response` object and deserializes to target type

## Authentication Flows

Password sign-in has moved out of the CLI entirely — it, and 2FA, now happen on the browser-hosted
sign-in page. `auth login` always drives the PKCE flow below, in either its browser or `--no-browser`
variant.

### PKCE Browser Flow
1. Generate code_verifier (32 random bytes via `getrandom`, base64url)
2. Derive code_challenge (SHA-256, base64url)
3. Generate random state parameter
4. Bind a one-shot loopback listener on `127.0.0.1:0` (OS-assigned ephemeral port) — see
   `auth/loopback.rs`
5. GET `/oauth/authorize/` with challenge, state, client_id, the loopback `redirect_uri` — plus
   `access_mode` (`r`/`rwa`, from `--read-only`/`--admin`) and `account_settings=1` when requested;
   both are a CEILING the consent page may narrow
6. Open the browser to the server-returned `login_url`
7. User signs in (including 2FA, if enrolled) on that page; await the callback on the loopback
   listener, verifying the `state` (CSRF protection) with a 10-minute timeout
8. POST `/oauth/token/` to exchange code + verifier for tokens, using the same `redirect_uri` as step 5
9. Store access_token, refresh_token, and the granted `scopes` echoed by the exchange

### PKCE `--no-browser` Variant
1. Same as steps 1-3 and 5 above (no listener is bound), but the authorize request sets
   `display_code=true` and uses the legacy fixed redirect `http://localhost:19836/callback` instead of an ephemeral loopback port
2. The CLI prints the `login_url` instead of opening it, for the user to open on any device
3. The user signs in there and is shown a short code
4. The user pastes that code back into the CLI prompt, which the CLI exchanges for tokens
5. Store access_token, refresh_token, and the granted `scopes`, same as the browser flow

### API Key
1. Create via `fastio auth api-key create --name "..."`
2. Scope it with the structured selectors — `--org` / `--workspace` / `--share` (repeatable) and
   `--all` pick the entities, `--admin` / `--read-only` pick the access mode, `--account-settings`
   appends `userdetails:*:rw`. A shared resolver (`api::auth::resolve_key_scopes`, also used by
   `api-key update` and `oauth narrow`) turns them into the `scopes` JSON array the API expects.
   It is fail-closed: it returns nothing only when no structured flag was given, and errors on
   partial intent rather than widening. Raw `--scopes <json>` bypasses it and conflicts with it
3. Set it as the `FASTIO_API_KEY` env var
4. Used as Bearer token directly — no expiration client-side

## Error Strategy

- **Module level**: `thiserror` for structured `CliError` variants
- **Command level**: `anyhow` with `.context()` for user-friendly messages
- **API errors**: Parsed from response envelope into `ApiError` with error_code
- **Suggestions**: Context-aware hints (e.g., "Run `fastio auth login`" for 401, "Run `fastio auth verify`" for error 10587)
- **Display**: Colored output — red for errors, yellow for warnings
- **Output routing**: Errors to stderr, structured data to stdout

## Key Design Decisions

1. **Direct REST API** — calls `api.fast.io` directly, not through the MCP server, for single-hop latency
2. **Shared API layer** — both CLI and MCP modes use the same `src/api/` functions (not every CLI command has an MCP tool)
3. **Action-based MCP tools** — mirrors the remote MCP server's consolidated tool pattern (31 registered action-routed tools, 29 advertised by default since `import` and `sign` are filtered, rather than one tool per individual action)
4. **Form-encoded POST bodies** — matches the Fast.io API convention (not JSON, unless specifically required)
5. **Cursor-based pagination** — for storage endpoints; offset-based for other list endpoints
6. **CSPRNG for PKCE** — `getrandom` crate, not `HashMap::RandomState`
7. **120s HTTP timeout** — supports event long-polling (up to 95s server-side)
8. **Workspace Watch consumers write through one stdout owner** — `event watch` and `watch listen` each route every line through a single writer task, so lines are never torn; `watch listen` acknowledges a delivery only after its line is flushed, and binds loopback only (no `--bind`) — public exposure is the operator's own HTTPS tunnel or reverse proxy
