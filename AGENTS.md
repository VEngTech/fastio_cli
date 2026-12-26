# Fast.io CLI — Agent Guide

Use this guide when interacting with the Fast.io platform via the `fastio` CLI
(and its built-in MCP server, `fastio mcp`).

## Offload to Ripley first

Fast.io ships a delegated subagent — **Ripley**, Fast.io's AI agent. Before
firing a long chain of low-level primitives, consider asking Ripley to find or
do the multi-step work for you. Ripley acts **on the user's behalf** (it carries
the caller's JWT and runs in a sandbox), so it can search, read, summarize, and
chain operations across a workspace or share that would otherwise take many
round-trips.

```bash
# Ask Ripley a question and get the answer (creates a chat, waits for the result)
fastio ripley ask --workspace WS_ID "Which contracts mention auto-renewal?"

# Same, scoped to a share
fastio ripley ask --share SHARE_ID "Summarize the latest revision of the proposal"
```

Heuristics for agents:

- **Prefer one `ripley ask` over many primitives** when the task is "find/answer/
  summarize across content." Reserve the raw `files`/`storage`/`search` commands
  for deterministic, single-shot operations where you already know the IDs.
- **Poll activity, not detail.** For anything that runs asynchronously (a Ripley
  answer, a metadata extraction job), watch the activity/state endpoint with a
  bounded wait — do **not** tight-loop a `--detail full` read. The `ask` and
  `metadata extract --wait` paths already do bounded activity-polling for you.
- **Pick the reply effort per message.** `--effort normal` (default) or
  `--effort high` on `ripley ask` / `ripley chat` (MCP: `effort` on `ask`,
  `chat-create`, `message-send`). `high` reasons more deeply with no per-reply
  step limit, but is slower and uses more credits. Effort applies to one
  message — pass it again on each follow-up that should use it. During a
  trial, `high` is accepted but the message runs as `normal`.
- **`turn_limit_reached: true` means "continue", not "failed".** A `normal`
  reply that used up its per-reply step budget wraps up early and may be
  incomplete; the chat is intact. Send an ordinary follow-up such as
  `Continue` in the same chat (`fastio ripley chat --workspace WS_ID
  --chat-id CHAT_ID "Continue"`, or MCP `message-send` with
  `query_text="Continue"`) and the new reply picks up where it left off.

`ripley` is the former `ai` group — **`ai` still works as a hidden alias** (CLI
and MCP) for backward compatibility, but new code should use `ripley`.

> **Deferred / pending.** The Ripley delegated-**job** lifecycle
> (`ripley delegate` / `run` / `status` / `logs` / `cancel-job`) is **not yet
> available** — it is pending the server-side delegation contract, which has not
> been finalized. Those verbs are hidden stubs that call no endpoint and exit
> with a "not yet available" message. Until the contract ships, delegate work via
> `ripley ask` / `ripley chat`, which run today.

## Authentication

Authenticate before using any command. Two methods:

```bash
# Option 1: API key (best for agents/automation)
fastio --token YOUR_API_KEY auth check

# Option 2: browser login (interactive)
fastio auth login
# Opens a URL → sign in (including 2FA, if enrolled) in the browser → done

# No browser available? Print the URL, sign in elsewhere, paste the code back
fastio auth login --no-browser
```

For automation, pass `--token` on every command or set `FASTIO_TOKEN`:

```bash
export FASTIO_TOKEN=your_api_key
fastio org list
```

### Scopes and access modes

Every credential carries a list of **entity scopes**, each written
`entity_type:entity_id:access_mode` — for example `org:1234567890123456789:rw`,
`workspace:9876543210987654321:r`, or `user:*:rwa` for the whole account. The
access mode is one of:

- `r` — read only
- `rw` — read and write (the default mode once an entity is selected)
- `rwa` — read, write, and **administrative** operations on that entity

`rwa` is an access mode, not a role. Holding it does not change who the human
is, and it never grants more than the account already has — the user's own
permissions still apply on top of it.

### Requesting admin as a ceiling

`--admin` asks for the `rwa` access mode. It is a **ceiling, not a grant** — it
is the most the resulting credential may be given. What happens to a request
that reaches for more than it may have depends on where it is issued, and the
two rules are different:

- **`fastio auth login` — consent may narrow it.** The ceiling is what the
  browser session asks for; the consent page may approve less, and the
  credential ends up with whatever was approved. So the result can be smaller
  than the request.
- **`api-key create` / `api-key update` / `oauth narrow` — the issuer contains
  it.** The request is sent exactly as written, and the server **rejects** it
  when it is wider than the credential doing the issuing. It is never quietly
  trimmed: the call either fails, or returns precisely the scopes you asked for.

Either way, confirm what you actually got:

```bash
fastio auth login --admin    # request an admin ceiling, approve it in the browser
fastio auth scopes           # live view of what the credential may now do
```

`--read-only` is the same idea in the other direction: it asks for `r`. The two
are mutually exclusive, and both apply to `auth login` (browser/PKCE login
only), `auth api-key create`, `auth api-key update`, and `auth oauth narrow`.

**Selectors choose *what* the scopes cover; the access mode chooses *how much*.**
`--org`, `--workspace` and `--share` each take an entity id and may be repeated;
`--all` selects the whole account (`user:*`). Once at least one selector is
given, the access mode defaults to `rw` unless `--admin` or `--read-only` says
otherwise, and it applies to every entity in that request. **Give no selector at
all** — no `--org` / `--workspace` / `--share` / `--all`, no `--account-settings`
and no raw `--scopes` — and no scope list is sent: the credential is
**unscoped**, covering the whole account with read and write but **not**
administrative access. `rw` is the default *mode*, not what an unscoped
credential is written as.

### Account settings are a separate scope

Changing the account itself — password, email address, enrolling a second
factor (`auth 2fa setup` / `auth 2fa verify-setup`), and invalidating every
session — needs the `userdetails:*:rw` scope, requested with
`--account-settings`. **`rwa` does not grant it.** Administrative access to
organizations and account-settings access are orthogonal; ask for each one
explicitly. 2FA during `auth login` itself happens on the browser sign-in
page, not through the CLI, so it is unaffected by this scope; `auth 2fa send`
/ `auth 2fa verify` manage a pending 2FA code outside of login and are also
not gated by it.

Pass account passwords in the environment, not as arguments, which `ps` and
your shell history show: `FASTIO_NEW_PASSWORD` and `FASTIO_CURRENT_PASSWORD`.
`user update` reads the new password only when no other setting is given.
`user email-change confirm` reads its token from `FASTIO_EMAIL_CHANGE_TOKEN`,
and `lock release` / `lock heartbeat` theirs from `--lock-token-file` or
`FASTIO_LOCK_TOKEN`.

### Issuing and narrowing credentials

```bash
# A key that administers one org (structured flags share one access mode)
fastio auth api-key create --name "release bot" \
  --org 1234567890123456789 --admin

# Mixed access modes need the raw form: admin on one org, read on one workspace
fastio auth api-key create --name "release bot" \
  --scopes '["org:1234567890123456789:rwa","workspace:9876543210987654321:r"]'

# Give up authority on an existing login session
fastio auth oauth narrow SESSION_ID --org 1234567890123456789 --read-only
```

Points that bite agents:

- **An `api-key update` REPLACES the key's entire scope set.** There is no
  "add one scope" call. Run `fastio auth api-key get <key-id>` first, then
  re-state every scope the key should keep alongside the new one.
- **Empty scopes and a blank expiry are refused.** `--scopes "$SCOPES"` with an
  unset variable is an error, not a full-access key. Use `--all` for the whole
  account, and `--expires null` on an update to remove an expiry.
- **Key changes apply immediately; OAuth narrowing applies at the session's
  next token refresh.** An access token already issued keeps its original
  scopes until then.
- **`auth oauth narrow` can only give up authority**, never add it — the server
  refuses anything wider than the session already holds. To widen, sign in
  again with the ceiling you need.
- **Raw `--scopes '<json array>'` still works** for anything the structured
  flags do not express, and is mutually exclusive with them.
- **Keys issued before scopes existed** (no scope list at all) behave as
  `user:*:rw`: full read and write, **not** administrative, and **not** able to
  change account settings. Re-issue them with the access they need.
- **`full_access` does not imply admin.** It means the credential covers the
  whole account with write access rather than being narrowed to particular
  entities. The access mode is reported separately — read it there.

### Seeing what a credential may do

- `fastio auth scopes` asks the server. Authoritative and current — use this.
- `fastio auth status` shows the scopes cached locally when the profile signed
  in, so it can be stale if the grant has been narrowed since.

### When a call is refused for scope

Scope refusals are HTTP `403` carrying a machine-readable reason, and the CLI
prints a specific remedy for each. Repeating the *same* request with the same
credential never helps — something has to change: either the credential is
re-issued or re-consented with the access it lacks, or the request itself is
narrowed to something that credential can already satisfy.

- **`scope_admin_required`** — the credential covers the entity but without
  `rwa`. For an API key, read it with `api-key get`, then run `api-key update`
  re-stating its scopes plus `--admin`, from a credential that already holds
  that access. If those scopes do not all share one access mode, re-state them
  with the raw `--scopes '[...]'` form instead: `--admin` applies to every
  entity in the request, so a blanket flag would escalate a read-only scope
  along with the one you meant to raise. For a login or a web session, run
  `fastio auth login --admin` and approve admin access on the consent page.
- **`scope_exceeds_issuer`** / **`access_mode_exceeds_initiate`** — you asked
  to mint something broader than the credential doing the minting. Narrow the
  request, or issue it from a credential that already holds the access you
  asked for: a web session, or a fresh login with the ceiling you need.
- **`userdetails_scope_required`** — an account-settings operation from a
  credential without `userdetails:*:rw`. Run
  `fastio auth login --account-settings`, or add `--account-settings` when
  re-issuing the key (remembering that a key update replaces the whole scope
  set). `--admin` is not the fix here.
- **`scope_write_required`** — every access mode on the credential is `r`, so
  it is read-only and cannot perform account operations (creating an org,
  updating the user, revoking sessions, signing out). Sign in again *without*
  `--read-only`, or re-issue the key read-write (again: an update replaces the
  whole scope set, so read it back with `api-key get` first). Write is not
  admin — `--admin` asks for a higher ceiling than this needs and is not the
  fix. Sign-out is the one special case: `fastio auth signout` still works with
  a stored read-only credential and exits `0`. It revokes a stored browser
  sign-in without needing write access, and then reports
  `oauth_refresh_revoked: true`, plus `server_signout_completed: true` if its
  access token had not expired yet.
  When there is nothing it can revoke (a read-only API key), or the revocation
  fails, it only discards the credential locally and reports `false`.

Changing a credential's scopes is a compare-and-swap: `auth api-key update` and
`auth oauth narrow` write against the set they read, so a concurrent change
returns HTTP `409`. Do not retry the same request — re-read the credential
(`auth api-key get <key-id>` or `auth oauth details <session-id>`) and resend
the full intended set, because an update replaces the whole set and a narrow is
measured against what the session holds now.

Full endpoint reference: <https://api.fast.io/current/llms/full/>.

## Output Format and verbosity

Two orthogonal knobs control output:

- `--format` controls **client-side rendering**: `table` (human), `json`
  (programmatic), `csv` (spreadsheets), `markdown`/`md` (GitHub-flavored).
  Default is `table` for a TTY and `markdown` for pipes (changed from `json` on
  2026-04-15 to benefit LLM consumers; pass `--format json` for the old shape).
- `--detail terse|standard|full` controls **server-side verbosity** by passing
  `?output=<detail>` on supported endpoints — i.e. how much data the API returns.
  It is independent of `--format`. Omitting it uses the server's `full` shape.

```bash
fastio org list --format json
fastio files list --workspace WS_ID --detail terse --format json
```

In CSV, text that a spreadsheet would run as a formula (such as `=SUM(A1)` or
`@SUM(A1)`) is prefixed with `'`. Use `--format json` for exact values.

Use `--quiet` to suppress output (useful for write operations where you only
care about the exit code).

### Viewing markdown

`fastio view <workspace_id> <node_id>` renders a markdown note (or a `.md`
file) in the terminal. It emits rendered markdown, the unstyled source with
`--raw` or `--no-color`, or the exact bytes when piped, and ignores
`--format`/`--fields`. On a terminal, control characters are removed.
Only note nodes and markdown files are supported; other file types are rejected.
Add `--include-suggestions` (notes only, not combinable with `--raw`) to also
get the note's pending suggested edits. With `--format json` or `markdown` the
note `content` and its `suggestions` come back together as structured output.
With `table`, the note is printed as plain `view` prints it, then the
suggestions table. With `csv`, only the suggestion rows are emitted (a stderr
note points to json/markdown for the note text).

### Inspecting identifiers (offline)

`fastio id info <ID>...` classifies one or more Fast.io `OpaqueId`s **offline**
(no auth, no network) so you know what an id refers to before acting on it —
handy when an id arrives in a webhook, event, or payload. It reads the
self-describing length and type prefix: 1-char-type ids are 29 chars; 2-char-type
ids are 30 chars (the legacy workflow types, retired 2026-07 but still decodable
for ids minted before the sunset, plus non-workflow types such as Task, Comment
and Watch `ww`/`wx`/`wy`; a leading `w` is not itself workflow). It reports the
`entity_type`, `family`, `surfacing` tier, and a `recognized` flag. Output is
always an array of records, so `--format json|table|csv|markdown` and `--fields`
all apply.

```bash
fastio id info 2abcd-efghj-kmnpq-rstuv-wxyz3-4567 NODE_ID2    # → StorageNode (hyphens OK)
```

Over MCP this is the `id` tool (`action: "info"`, params `id` or `ids`). A
29-char id whose 1-char code is unmapped is reported `unknown` (it may be a
transitional code pending reassignment), never guessed.

## Important: Deep Indexing Setting

Workspaces have a Deep Indexing toggle (`--deep-indexing`). When **ON**,
documents are indexed with embeddings for AI-powered search, chat, and
summarization. When **OFF** the workspace is pure storage. A new workspace takes
the platform default (on) unless you pass `--deep-indexing false`. Ingestion is
expensive (per-page cost), so turn it off on workspaces you do not intend to
query.

```bash
# Storage-only
fastio workspace create "File Storage" --org ORG_ID --deep-indexing false

# AI/RAG use case (platform default)
fastio workspace create "Knowledge Base" --org ORG_ID

# Toggle Deep Indexing on an existing workspace
fastio workspace update WS_ID --deep-indexing true

# Keep Deep Indexing but stop extracting metadata from new uploads
fastio workspace update WS_ID --metadata-extraction false
```

`share create` and `share update` accept the same `--deep-indexing` flag;
`share create` sends `false` when it is omitted.

`--metadata-extraction` is a separate opt-OUT layered under Deep Indexing: it
can withhold automatic extraction from newly uploaded files, but it can never
enable extraction where the Deep Indexing setting or the plan does not allow it.
It defaults to on, it deletes nothing, and explicit per-file extraction requests
are unaffected. It is accepted on `workspace create`, `workspace update` and
`org create-workspace`.

Deep Indexing also powers the AI sentences in the Knowledge Map (see "Knowledge map"
below); `--knowledge true|false` on `workspace update` switches the map itself.


## Core Workflows

### Organizations, workspaces, files

```bash
fastio org list --format json
fastio workspace list --org ORG_ID --format json

fastio files list --workspace WS_ID --folder NODE_ID --format json
fastio files search --workspace WS_ID --limit 25 "query" --format json
fastio files create-folder --workspace WS_ID --parent NODE_ID "My Folder"
fastio files delete --workspace WS_ID NODE_ID        # → trash
fastio files purge  --workspace WS_ID NODE_ID --yes  # permanent

# Copy into another workspace (the original stays); --parent defaults to root
fastio files transfer --workspace WS_ID NODE_ID --to-workspace OTHER_WS_ID --parent FOLDER_NODE_ID

# A file's EXTRACTED TEXT (what search and AI indexed), not its raw bytes
fastio files content --workspace WS_ID NODE_ID --query "termination clause"
fastio files content --workspace WS_ID NODE_ID --chunk-from 40 --chunk-to 42

# How many files are in here? Everything below a folder, at every depth
fastio files count --workspace WS_ID --format json              # the whole workspace
fastio files count FOLDER_NODE_ID --share SHARE_ID --timeout 120
```

**Transferring.** `files transfer` is sent once and never repeated, because a
repeat can leave a second copy. When it says the outcome is unknown, check the
destination folder before you run it again.

**Counting files.** Use `files count` (MCP: `files` action `count`), never a
walk over `files list`.

- The command waits until the count is ready. It exits non-zero when the count
  fails or is not ready within `--timeout`, and stops early when the server asks
  for a longer wait than is left. The numbers in a timeout message, or
  under `progress` with `--no-wait`, are **not an answer**.
- `complete: false` means the folder was too large to finish and the numbers
  are a minimum: say "at least", never "exactly".
- A result is reused for a few minutes; `counted_at` says when it was taken.
- Only one of your counts runs at a time. To count several folders, wait for
  each before starting the next.
- Over MCP one call waits up to 25 seconds. While `state` is `counting`, call it
  again with the same arguments.

### Members and access

```bash
fastio org members invite ORG_ID someone@example.com --role member   # --role is required
fastio member add    --workspace WS_ID someone@example.com --role guest
fastio member info   --workspace WS_ID USER_ID --format json
fastio member remove --workspace WS_ID USER_ID --format json
fastio share members remove SHARE_ID USER_ID --format json
fastio share members leave SHARE_ID
```

Someone can have direct access, access through an organization role, or both.

- **Removing someone, or leaving, drops direct access only.** `permissions`,
  `direct_permission` and `via_roles` in the output are the access that is
  left, and a warning on stderr names it. `"status": "removed"` alone does not
  mean the person has no access.
- `permissions: null` means no access is left. **Missing fields mean the server
  did not report it**, not that there is none.
- **Updating someone's level sets the direct level only.** When a role gives a
  higher level, `permissions` stays at it, and a note on stderr says so.
- In member details, `permissions` is the effective level. `expires` is absent
  while a role gives access; the end of the direct access is in
  `direct_expires`.
- `email_address` is `null` for service accounts and agents.
- **Adding someone who is already a member never changes their role.** When you
  sent another role, a note on stderr says it was not changed; use the update
  command instead. A new person added without `--role` becomes a member.

### Upload / download

```bash
fastio upload file --workspace WS_ID --folder FOLDER_NODE_ID ./path/to/file
fastio upload text --workspace WS_ID --name "notes.txt" "File content here"
fastio upload url  --workspace WS_ID --name "file.pdf" "https://example.com/file.pdf"

fastio download file   --workspace WS_ID NODE_ID
fastio download folder --workspace WS_ID FOLDER_NODE_ID   # ZIP
```

### Shares (data rooms)

```bash
fastio share list --format json
fastio share create "Share Name" --workspace WS_ID
fastio share info SHARE_ID --format json
fastio share guest-auth SHARE_ID
FASTIO_SHARE_PASSWORD=... fastio share create "Share Name" --workspace WS_ID \
  --share-type send --access-options "Anyone with the link"
```

- **Passwords.** `FASTIO_SHARE_PASSWORD` is read when no password is given, so
  the password stays out of `ps` and your shell history. `share create` and
  `share update` use it when `--access-options` is `Anyone with the link`,
  `share update` also when no other setting is given, and `share password-auth`
  always.
- **A password works only with `Anyone with the link`,** without comments and
  with `--notify never`. A command that asks for both is refused before anything
  is sent.
- **When you set an access level or a password, the share is read back.** The
  command exits non-zero when the access is not the one you asked for, or could
  not be checked. The share exists at that point: check it with `share info`
  before you give anyone the link, and do not create it again.
- `share update --name` and `--title` are the same setting; pass one.

### Ripley (AI agent)

Requires Deep Indexing enabled on the workspace for content-aware queries.

```bash
fastio ripley ask --workspace WS_ID "your question"      # headline verb
fastio ripley ask --workspace WS_ID --effort high "a harder question"
fastio ripley chat --workspace WS_ID --chat-id CHAT_ID "Continue"   # follow-up
fastio ripley list --workspace WS_ID --kind all          # chats
fastio ripley details CHAT_ID --workspace WS_ID
fastio ripley messages CHAT_ID --workspace WS_ID
fastio ripley chat --workspace WS_ID "What does this say?" --attach-local ./report.pdf
fastio ripley chat --workspace WS_ID --chat-id CHAT_ID "And now?" --attachment ATTACHMENT_ID
fastio ripley attachment promote ATTACHMENT_ID --workspace WS_ID --parent root
fastio ripley attachment download ATTACHMENT_ID --workspace WS_ID -o ./report.pdf
```

`--attach-local` (repeatable, workspace chats only) sends a local file with the
message without adding it to the workspace: pdf, png, jpg, jpeg, gif, webp, txt,
md, csv, docx or xlsx, at most 50 MB each. The attachment stays with the chat and
is deleted with it; `ripley attachment promote` saves a copy into the workspace,
and `remove`, `download`, `link` and `claim` manage attachments directly.
`--attachment ID` (repeatable) sends an existing attachment by id: a claimed
draft, or one already sent earlier in the same chat. Attachments and workspace
file references share the 20-file limit per message.

`ripley list`, `ripley messages` and `ripley history` return at most 150 items
per page (MCP: `chat-list`, `message-list`). When more may exist, a line on
stderr (MCP: an entry in `warnings`) gives the next `--offset`. With `--kind all`
the server drops internal chats from each page of 150, so a page can hold fewer
and still not be the last: follow the offsets until a page is empty. A page cut by
`--limit` has no next offset then. Because a page of only internal chats is empty
too, list `--kind user` and `--kind agent` separately when every chat matters.
Deleted chats cannot be paged.

When sending a question with `ripley ask` or `ripley chat` fails, the error gives
an `--idempotency-key=KEY` (MCP: `idempotency_key`), since an earlier automatic
attempt may have been accepted. To send the same question again, repeat the same
command with it: the turn is returned if it exists, instead of a
second one being created and billed. `ripley autotitle` has no such key and is
sent once: check the share's title before running it again.

### Unified search

`fastio search` runs one query across grouped result buckets (files, metadata,
comments) for a workspace or share:

```bash
fastio search workspace WS_ID "query" --format json
fastio search share SHARE_ID "query" --only files,comments
```

`fastio files search` remains the targeted file-only search. Add `--details` to
either form to attach extracted metadata facts to file and note hits in the
files bucket (workspace only; a share accepts the flag and returns no facts).

### Watching an org for storage changes

`fastio event changes` reads one page of the org-wide storage change feed: one
call and one cursor cover every workspace and share of the org you can read.
It is a single call — loop it yourself:

```bash
# 1. Bootstrap: no cursor. Returns no changes, a head cursor, and profiles.items.
fastio event changes --org-id ORG_ID --format json
# 2. Immediately list every workspace/share in profiles.items in full.
# 3. Follow: send the returned cursor back unchanged.
fastio event changes --org-id ORG_ID --cursor CURSOR --format json
```

- `has_more: true` → call again now. `has_more: true` with the SAME cursor you
  sent → the newest changes are still settling; wait ~10 seconds first.
  `has_more: false` → caught up; poll again later. An empty page with
  `has_more: true` is not the end.
- Dedupe by `event_id`; a row can be redelivered and the latest copy wins.
- `profiles.version` changed → re-list `profiles.items`. An expired or invalid
  cursor → re-bootstrap and re-list.
- Reconcile with a periodic full listing: the feed has no purge events, reports
  a rename as `_updated`, can miss some share-only operations and very late
  commits, and never covers user-owned shares.

Over MCP this is the `event` tool's `changes` action (exactly one of `org_id`,
`workspace_id` or `share_id`).

### Watching a workspace or share

The same feed exists per workspace and per share, and watches can push it to
you.

**Pull one page:** `fastio event changes --workspace WS_ID` (or
`--share SHARE_ID`), optionally with `--folder NODE_ID` (only changes under
that folder) and `--wait 0-25` (hold the request until a change arrives). The
bootstrap / follow / dedupe rules above apply.

**Follow continuously:** `fastio event watch` runs the loop and writes JSONL to
stdout:

```bash
fastio event watch --workspace WS_ID [--folder NODE_ID] [--cursor CURSOR] \
  [--max-events N] [--timeout SECONDS]
```

- Records: `{"type":"change",…}` per row; `{"type":"checkpoint","cursor":…,
  "has_more":…}` after each page, EXCEPT an empty page whose cursor did not
  move and a page cut short by `--max-events`; `{"type":"gap",…}` when the
  cursor expired, then exit `6`.
- First run (no `--cursor`): bootstrap first — keep the first checkpoint, THEN
  list the workspace or share in full, then process the stream. Listing first
  loses the changes made in between.
- Resume with `--cursor <last checkpoint's cursor>`: nothing after it is
  skipped, but rows can arrive again (a held page can redeliver rows), so
  dedupe on `event_id`.
- After a `gap` nothing is re-bootstrapped for you: restart without `--cursor`
  and re-list. `--quiet` is refused.

**Push (watches and destinations):** a watch sends a notification to a
destination when matching files change.

```bash
# A webhook destination. The signing secret is shown ONCE:
fastio destination create --org-id ORG_ID --type webhook --name hooks \
  --url https://hooks.example.com/fastio --secret-file ./whsec.txt
# A watch on a workspace (or --share), optionally under one folder:
fastio watch create --workspace WS_ID --destination DEST_ID --events added,updated
fastio watch list --workspace WS_ID    # also: info, pause, resume, delete
```

- `destination create|list|info|update|pause|resume|rotate|replace-key|test|delete`.
  `create --type webhook` and `rotate` print the `whsec_` secret once: last on
  stdout, or into `--secret-file` (a new file; an existing path is refused
  before anything is sent). On Unix the file is created 0600; on Windows the
  CLI cannot restrict access, so put it in a directory only you can read.
  `--quiet` / `--fields` are refused
  there, and `list` / `info` show only a masked secret. After `rotate`, the old
  secret keeps signing alongside the new one for 24 hours.
- `--type anthropic_session` and `replace-key` read the Anthropic API key only
  from `--anthropic-key-file <file|->` (a file, or piped stdin), never from the
  command line or the environment. On Unix the file must not be readable by
  group or others; on Windows keep it in a directory only you can read.
- `destination test` sends a test delivery and exits non-zero when it was not
  delivered.
- Create, rotate, replace-key and test are sent once and never retried. If the
  response is lost, the error says what to do:
  - create → don't re-run it blindly: `fastio destination list`; if the name
    is listed, rotate its secret (webhook) or use it (Anthropic session), or
    delete it;
  - rotate → rotate again to get a secret you hold (the receiver's current
    secret keeps verifying for 24 hours);
  - replace-key → `fastio destination info` and check `key_last4`;
  - test → check your receiver before testing again.
- `--folder` matches changes up to 20 folder levels below the folder. Moving a
  file out of a folder share produces no event on that share's feed (the
  workspace feed has it).

**Receive webhooks locally:** `fastio watch listen` verifies each delivery's
Standard Webhooks signature and prints it to stdout as one JSON line:

```bash
fastio watch listen --port 8787 --secret-file ./whsec.txt \
  [--secret-file ./previous-whsec.txt]
```

- Binds 127.0.0.1 only and needs no login. The platform refuses private
  addresses, so put your own HTTPS tunnel or reverse proxy in front of the port
  and register that public URL as the destination.
- Output is always one JSON line per delivery: `--format` / `--fields` do not
  apply and `--quiet` is refused. On Unix a stdout that cannot be written
  (for example opened read-only) is refused at startup. On Windows it refuses to
  start when stdout has no handle (a detached process); run it with stdout
  attached to a console, file or pipe.
- Ctrl-C stops accepting, lets in-flight deliveries finish, and exits 0. A
  second Ctrl-C exits at once (130) and may cut off a response in progress
  (the sender retries it).
- Answers 204 only after the line is written and flushed. Refusals: 400 for
  malformed headers, trailers or a non-JSON body; 401 for a bad signature or
  a timestamp more than 5 minutes off; 405 for anything but POST; 408 when the
  body arrives too slowly; 413 over 256 KiB; 431 for an oversized request
  head (or the connection is reset if the client is still sending the head);
  503 while the same `webhook-id` is already being written, and 503 if
  stdout fails (the sender retries either way). After a stdout failure the
  receiver exits non-zero.
- A delivery's `webhook-id` is its `eventId`, the same on every retry. The
  receiver remembers up to 50,000 recent ids for about 20 minutes and drops
  repeats among them; dedupe on `eventId` yourself as well (and across
  restarts).
- A delivery carries `eventId`, `name`, `timestamp`, `data` (including
  `from_cursor`) and `cursor`. Control messages such as `gap` and
  `terminated` are emitted as received (they are webhook messages, not the
  `event watch` gap record). On a `gap`, or to recover anything missed, pull
  the scoped feed from `data.from_cursor` with the watch's own scope AND
  folder — the cursor is bound to both, and leaving out `--folder` gets
  `cursor_invalid`:
  `fastio event changes --workspace|--share ID [--folder DATA_SCOPE_FOLDER_ID]
  --cursor FROM_CURSOR`, with a credential that can read that workspace or
  share (`--folder` is `data.scope.folder_id` when it is set). With no usable
  `from_cursor`, re-bootstrap the scoped feed and reconcile with a full
  listing.

Over MCP, the `watch` tool covers `create`, `list`, `details`, `pause`,
`resume`, `delete` (requires `confirm_delete=true`) and `destinations` (list
only). Destinations cannot be
created or changed over MCP, and no URL, secret or key is accepted or
returned; use the CLI for those.

### Webhooks (events from an org, workspace or share)

A webhook endpoint receives signed event deliveries (file, folder, comment,
member, share, portal and other events) at your own public HTTPS URL. It lives
at one scope: pass exactly one of `--org ORG_ID`, `--workspace WS_ID` or
`--share SHARE_ID` to every `webhook` command except `listen`. It receives the
events it subscribes to from that scope and everything inside it.

```bash
fastio webhook limits --workspace WS_ID   # may you create one here, and usage
fastio webhook events --workspace WS_ID   # event types and wildcards offered here
fastio webhook create --workspace WS_ID --url https://hooks.example.com/fastio \
  --events 'file.uploaded,comment.*' --secret-file ./whsec.txt
fastio webhook listen --port 8787 --secret-file ./whsec.txt  # behind your HTTPS tunnel
fastio webhook details WEBHOOK_ID --workspace WS_ID  # pending_verification → active
```

- Whether webhooks are available, and how many endpoints a scope may have,
  depend on the org's plan. Read them with `fastio webhook limits --org
  <id>|--workspace <id>|--share <id>` rather than assuming; a refusal names
  its reason (for example `plan_required` or `webhook_limit_reached`).
- `--events` takes exact types and/or prefix wildcards such as `file.*`. A
  wildcard matches at delivery time, so it also picks up event types added to
  that family later; list exact types if you need a fixed set. There is no
  bare `*`. `fastio webhook events` shows what the scope offers.
- Payloads carry IDs, names and actor details (a guest actor's email), plus
  the comment text (possibly truncated) for comment events (`comment.resolved`
  carries the comment and target IDs and who resolved it), and the member's
  email for membership events: never file contents, download URLs, share or
  portal links, or extracted metadata values. Use the IDs in the event to
  fetch anything else.
- The `whsec_` signing secret is printed ONCE, by `create` and
  `rotate-secret`: last on stdout, or into `--secret-file` (a new file; 0600 on
  Unix). Without `--secret-file`, `--quiet` / `--fields` are refused there;
  with it, the secret goes only to the file. `list` / `details` show only
  `secret_masked`. After `rotate-secret` the previous secret keeps signing
  alongside the new one for 24 hours: run `listen` with both `--secret-file`s
  meanwhile. Rotating again during that overlap revokes the pending secret
  (the one the earlier rotation issued) immediately, and the secret from
  before the first rotation of the overlap keeps its original expiry rather
  than a new 24 hours: check `secret_rotating_until` in `details`.
- **Verification.** A new endpoint, and any URL change, receives no events
  until it proves it owns the URL. Fastio sends it a signed
  `endpoint.verification` request whose `data.challenge` is valid for 24
  hours. Either the receiver answers 200 with `{"challenge": "<value>"}`
  (`fastio webhook listen` does this automatically), or you paste the value
  back: `fastio webhook verify <endpoint-id> --org <id>|--workspace
  <id>|--share <id> --code=<challenge>` (for receivers that cannot answer,
  such as no-code catch hooks; `listen` also prints the request so you can
  copy it). `<endpoint-id>` is the endpoint's ID from `webhook create` /
  `webhook list`, NOT the delivery's `webhook-id` header
  (`msg_verification_…`). `verify` without `--code` asks for a new
  verification request and returns before the receiver answers; check
  `details` for the state.
- Delivery is at-least-once, unordered, one event per request, signed with
  Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`).
  Retryable failures (network errors, timeouts, 408, 429, 5xx, …) are
  retried for about 3 days. An endpoint becomes active after verification
  succeeds, or a resume that returns it to `active`, and also on its own
  when an endpoint paused for plan reasons has its org entitled and within
  its limits again, or when a delivered `test` resumes an endpoint paused
  for failing. It receives only events that happen
  after it most recently became active: events from while it was unverified
  or paused are never delivered later, so there is no backlog. The `webhook-id`
  equals the event's `id` and is the same on every retry: dedupe on it.
- Also: `update`, `delete` (purges the delivery log), `test` (only a verified
  endpoint; exits non-zero when not delivered), `pause` / `resume`, and
  `deliveries list|stats|details|resend` (the log is kept 30 days).
  `deliveries resend` reuses the original `webhook-id`, so a receiver that
  already stored the event drops it as a duplicate (`listen` too, within its
  dedupe window): resend is for receivers that never stored it. A resend is
  ONE delivery attempt and does not start a new automatic retry schedule.
  Test and verification deliveries cannot be resent.
- `create`, `update`, `verify`, `rotate-secret`, `test` and `resend` are sent
  once and never retried. If the outcome is unknown, check `list` /
  `details` (or `deliveries list`) before repeating.

**Receive locally:** `fastio webhook listen --port PORT --secret-file FILE
[--secret-file PREVIOUS] [--dedupe-ttl 4d]` is the same receiver as
`watch listen` above (127.0.0.1 only, no login, the same signature checks,
output and refusals), with these differences:

- A signed `endpoint.verification` is answered at once with 200 and the
  challenge. It is never deduped and does not wait for stdout; its line is
  printed when stdout can take it.
- Every other event is printed as one JSON line and answered 204 once the line
  is flushed. An event id printed within `--dedupe-ttl` (default 4 days, which
  covers the retry schedule) is acknowledged without printing it again. The
  ids are kept in memory only, so they are lost on restart, and when the
  receiver's memory budget is full the oldest are forgotten first: very
  high-volume endpoints may see a rare duplicate. Dedupe on `webhook-id` in
  your own store as well.

The built-in MCP server (`fastio mcp`) has two webhook tools. `webhook` is
read-only: list, details, events, limits, deliveries, delivery-stats and
delivery-details. `webhook_manage` changes endpoints: create, update, delete
(requires `confirm_delete=true`), verify (with an optional `code`), rotate-secret, test, pause, resume and
resend. Every action except `describe` needs exactly one of `org_id`,
`workspace_id` or `share_id`. `create` and `rotate-secret` return the
`whsec_` secret once, in that result only, so store it straight away. No
other tool or error ever shows it. There is no `listen` over MCP: run
`fastio webhook listen` in a terminal.

### Reading a document's text (locate and quote)

`fastio files read` returns a file's raw bytes. `fastio files content` returns
its **extracted text** as ordered chunks — the same text the platform indexed
for search and AI — so it is what actually reads a PDF's words. Each chunk
carries a `position`, which is its address.

To find a passage and quote it accurately:

```bash
# 1. Locate it. The hit carries best_chunk.position and best_chunk.indexed_version_id.
fastio files search --workspace WS_ID "termination clause" --detail standard --format json

# 2. Read that passage in context (P-1 .. P+1 around best_chunk.position P).
fastio files content --workspace WS_ID NODE_ID --chunk-from 39 --chunk-to 41 --format json

# 3. Confirm the response's indexed_version_id MATCHES the search hit's before
#    quoting. If it differs the file was re-indexed — re-run the search.
#    A hit whose best_chunk.position is null has no address — use --query
#    on that file instead of a chunk range.
```

When `best_chunk.same_as_snippet` is true its `text` is null at
`--detail terse`/`standard`; read `content_snippet` on the hit instead.
`--detail terse` on `files content` returns the chunk map with no text.

```bash
# Score up to 10 candidate files against one question in a single request
# (workspace only; scores are comparable only within one file, never across files).
fastio files content --workspace WS_ID --nodes NODE_A,NODE_B,NODE_C --query "renewal terms"

# Walk a whole file: pass the previous response's next_cursor back verbatim,
# and stop when it is null.
fastio files content --workspace WS_ID NODE_ID --cursor "NEXT_CURSOR"
```

`indexed: false` is a normal answer, not a failure — that version has no
extracted text yet, or carries none at all.

## Saved filters and reports

A saved filter is a named, workspace-shared query over extracted metadata. It
has a **predicate** and an optional **projection**; running it gives a report.

- **Predicate**: a JSON array of at most 5 AND-ed `{field, operator, value}`
  clauses. Operators: `=`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `includes`,
  `exists`, `not_exists`, `confidence_gte`. Use `includes` to match one element
  of a list-valued field; `contains` is not accepted. `[]` matches every
  prepared file. The server checks structure on save; unknown fields and
  operator/type mismatches show up when the filter runs.
- **Projection**: `columns` (ordered `{field, visible?}`, at most 50 visible),
  `scope` (`{"folder_id": ...}`, which includes subfolders) and a saved `sort`
  (`{axis?, field, dir?}`).

```bash
fastio metadata filters create --workspace WS_ID --name "Signer A contracts" \
  --predicate '[{"field":"signers","operator":"includes","value":"Signer A"}]' \
  --projection '{"columns":[{"field":"signers"}],"scope":{"folder_id":"FOLDER_ID"}}'
fastio metadata filters list --workspace WS_ID
fastio metadata filters get FILTER_ID --workspace WS_ID
fastio metadata filters update FILTER_ID --workspace WS_ID --name "Renamed"
fastio metadata filters delete FILTER_ID --workspace WS_ID --yes
```

The server replaces the whole filter on update, but the CLI reads the current
definition first and sends it back with your changes, so anything you do not
pass (predicate, projection, description) is kept. The projection is kept or
replaced as a whole: omit `--projection` / `--projection-file` to leave it
unchanged; supplying one REPLACES the entire projection, so include `scope`,
`sort`, `columns` and any other keys you want to keep (read the current one
first with `filters get`). Use `--clear-description` / `--clear-projection` to
remove them on purpose. Both `--predicate` and `--projection` have `-file`
variants; `--projection` takes a JSON object (an empty projection may come
back from the server as `[]`, which is also accepted). A plan limit on saved
filters answers HTTP 401; that is a quota, not a sign-in problem.

### Running a report

```bash
fastio metadata filters run FILTER_ID --workspace WS_ID                  # rows, 100 per page
fastio metadata filters run FILTER_ID --workspace WS_ID --page-size 0    # count only
fastio metadata filters run FILTER_ID --workspace WS_ID --group-by status --metric amount
fastio metadata filters run FILTER_ID --workspace WS_ID --sort-field updated --sort-dir desc
```

- **Paging**: follow `--cursor` until `has_more` is false. A page can hold
  fewer rows than `--page-size` for wide reports, so a short page does not
  mean the end. Restart from page 1 without `--cursor` only when the cursor is
  expired or stale.
- **Row caps**: the plan caps how many rows a report returns. `total`, `cap`,
  `capped`, `has_more`, `cursor` and `evaluated_at` print on stderr for
  table/csv output and stay in the body for `--format json|markdown`. If
  `capped` is true the result is truncated at `cap`; do not treat it as the
  full set.
- **Groups**: `--group-by FIELD` returns value/count (plus sum/min/max with
  `--metric`, which needs a numeric field and requires `--group-by`).

### Exporting a report

```bash
fastio metadata filters export FILTER_ID --workspace WS_ID --to ./report.csv
fastio metadata filters export FILTER_ID --workspace WS_ID --to ./report.jsonl --report-format jsonl
```

`--report-format` is `csv` (default), `tsv` or `jsonl`. The CLI checks the
download against the server's completion marker and strips it, so the saved
file holds only your data, and an incomplete download is never left at `--to`.
It waits and retries while the organization's export slots are busy or the
report is still being prepared. An export is also limited by the plan's row
cap; when it was capped, the CLI says so.

## Knowledge map

The Knowledge Map is a precomputed, per-workspace orientation map: what a
workspace holds without listing it. It is built in the background and reading
it is free. It has four parts: an **overview** (short summary sentences), a
**census** (file counts and kinds), a **vocabulary** (the metadata fields in
use) and **shelves** (groups of similar files, each with a short summary card).
Shelves drill down into their files.

```bash
fastio knowledge map --workspace WS_ID                    # header, overview, census, shelf table
fastio knowledge map --workspace WS_ID --section vocabulary
fastio knowledge shelves --workspace WS_ID
fastio knowledge shelf-info SHELF_ID --workspace WS_ID    # label, card, profile
fastio knowledge shelf SHELF_ID --workspace WS_ID --all   # every file on the shelf
fastio knowledge status --workspace WS_ID
```

- **States are not errors.** `off`, `building`, `blocked` and `stale` are
  printed as notes and the command exits 0. Pass `--fail-on-stale` (on `map`,
  `shelves`, `shelf-info` and `shelf`) to exit non-zero for a stale or
  unreadable map, a switched-off Knowledge, or a `shelf --all` listing that
  ended early — a blocked or unavailable later page, or the page limit reached
  with pages left (it also warns on stderr, naming the `--cursor` to continue
  from) — e.g. in CI.
- **Shelves**: `knowledge shelf` returns one page (`--limit 1-100`, `--cursor`);
  `--all` follows every page. Shelf IDs change when the map regenerates, so
  re-list with `knowledge shelves` if one stops resolving; a cursor expires
  the same way, so start again without it.
- **Switch**: `knowledge status` shows the setting and what it depends on
  (Knowledge, Deep Indexing, metadata extraction, the metadata feature).
  `knowledge enable` / `knowledge disable` and
  `fastio workspace update WS_ID --knowledge true|false` turn it on or off
  (workspace admin only; `disable` needs `--yes` when not interactive). Off
  deletes the stored map on the next background pass.
- **AI sentences** need Deep Indexing and are billed to the organization's AI
  credits. Without it, or without the organization's agent AI policy for a
  token or API key, you still get deterministic labels and counts.

## Comment threads and suggested edits

A root comment and its replies form a **thread**, which can be resolved,
reopened, and assigned to one person. `--entity-type` is `workspace`, `share`,
or `fileshare`; `--entity-id` is the ID of that workspace, share or File Share.
`comment list-all` takes only `workspace` or `share`; for a File Share use
`comment list NODE_ID --entity-type fileshare --entity-id FS_ID`.

```bash
# Open threads assigned to you or mentioning you (--for-me=agents: assigned through one of your agents)
fastio comment list-all --entity-type workspace --entity-id WS_ID --status open --for-me --threads

fastio comment resolve COMMENT_ID [--if-state-version N]   # root comments only; repeating is harmless
fastio comment reopen  COMMENT_ID [--if-state-version N]
fastio comment assign  COMMENT_ID --self                   # or --ripley, or --user-id USER_ID
fastio comment unassign COMMENT_ID
fastio comment reply COMMENT_ID "Done" --node-id NODE_ID \
  --entity-type workspace --entity-id WS_ID --reopen       # --reopen also reopens a resolved thread
```

- **List filters** (`comment list` and `comment list-all`): `--status
  open|resolved|all`, `--for-me` (or `--for-me=agents`), `--kind
  comment|suggestion|all`, `--include-suggestions` (suggestion threads are
  hidden unless asked for), and `--threads` (each root with its replies
  embedded, plus `counts` and `limits`). With `--format table|csv` the
  `counts`/`limits` summary goes to one stderr line; json and markdown show it
  inline.
- **`assign`** takes exactly one of `--self`, `--ripley`, or `--user-id`
  (optionally `--agent-name NAME --credential-type oauth|api_key|platform
  [--credential-id ID]` to assign through one of that user's agents). Tip: an
  agent using its own credential can simply use `--self` — the server records
  the agent.
- `--if-state-version` is a compare-and-swap: if the thread changed since you
  read it, the command exits `3`. Re-read the thread and decide again.

### Anchoring to a quoted passage

`comment create` and `suggestion create` anchor to a passage of a note with
`--quote "<exact text>"`, written as it reads (not as markdown). The CLI reads
the note and derives a short prefix/suffix context for you; `--prefix` /
`--suffix` give it explicitly, and `--occurrence N` (1-based) picks one match.

```bash
fastio comment create NODE_ID "Is this date right?" \
  --entity-type workspace --entity-id WS_ID --quote "March 3, 2026"
```

- If prefix + quote + suffix occurs **more than once** in the note, the command
  refuses — add context or `--occurrence N`.
- If it occurs **zero** times the anchor is still sent, with a stderr warning
  (the stored note text can lag the live note).
- Limits: quote ≤ 500 characters, prefix and suffix ≤ 100 each, whole anchor
  ≤ 2048 bytes. On `comment create`, `--quote` and `--reference` are mutually
  exclusive.

### Suggested edits

A suggestion proposes replacing or deleting a quoted passage of a note; someone
with edit rights accepts or rejects it.

```bash
fastio suggestion create NODE_ID --entity-type workspace --entity-id WS_ID \
  --quote "net 30" --replacement "net 45" --note "Matches the signed terms"
fastio suggestion create NODE_ID --entity-type workspace --entity-id WS_ID --quote "draft" --delete
fastio suggestion list [NODE_ID] --entity-type workspace --entity-id WS_ID --status open
fastio suggestion reply SUGGESTION_ID "Updated" --node-id NODE_ID --entity-type workspace --entity-id WS_ID
fastio suggestion edit SUGGESTION_ID --replacement "net 60"     # your own pending suggestion
fastio suggestion withdraw SUGGESTION_ID                        # your own; cannot be undone here
fastio suggestion accept SUGGESTION_ID                          # rewrites the note text
fastio suggestion reject SUGGESTION_ID                          # the note is not changed
```

- `suggestion list` without a node lists across the whole workspace or share.
- `accept` applies the edit without the note open in an editor. It sends the
  request once; it is retried once automatically (after 10 seconds) only on a
  409 `suggestion_needs_editor` with `retryable: true`, or a 503
  `suggestion_apply_unknown` (a repeat accept never applies twice).
- `accept` exits `5` when the suggestion cannot be accepted with the note
  closed. The hint says which case it is: open the note in the editor to
  accept it (hand it to a person); or the note is busy, so try again shortly;
  or an earlier accept's outcome is unknown, so re-read the note and the
  suggestion's state before doing anything else.
- `accept` and `withdraw` are destructive.

### Tips for agents working on threads

- When you pick up an assigned thread, consider publishing an intent with
  topic `comment:<root_comment_id>` so peers can see it:

  ```bash
  fastio intents allocate --workspace WS_ID --node-id NODE_ID     # returns id and version
  fastio intents fill INTENT_ID --workspace WS_ID --version VERSION --topic "comment:COMMENT_ID"
  ```

- Reply with a short summary of what you did, and leave resolving the thread
  to a person.
- For a review request, prefer proposing a suggestion over editing the note
  directly.
- Leave accepting your own suggestions to someone else.

Over MCP these are `comment` tool actions: `resolve`, `reopen`, `assign`,
`unassign`, `suggestion-add`, `suggestion-list`, `suggestion-edit`,
`suggestion-withdraw`, `suggestion-accept`, `suggestion-reject`. `list` and
`list-all` take `status`, `for_me`, `kind`, `include_suggestions`, and
`group=threads`; `add` is an alias for `create` and takes the quote params
`exact`, `prefix`, `suffix`, `occurrence`; `reply` takes `reopen`. The
`workspace` tool's `read-note` takes `include_suggestions`.

Unlike the CLI, MCP `suggestion-accept` sends the accept ONCE and never
retries it. On a retryable `suggestion_needs_editor` or a
`suggestion_apply_unknown`, re-read the note and the suggestion's state before
accepting again (a repeat accept never applies twice).

## Exporting notes

`fastio export` converts a note to `pdf`, `docx`, `odt`, `html`, `txt`, or `md`
(`--to`; the global `--format` still controls how the command's own output is
rendered).

```bash
# Download the finished file
fastio export NODE_ID --workspace WS_ID --to pdf --comments margin --output ./note.pdf

# Save the export into the workspace instead (next to the note, or into --folder)
fastio export NODE_ID --workspace WS_ID --to docx --comments native --tracked-changes --save-copy

# Start it and return at once, then collect it later
fastio export NODE_ID --workspace WS_ID --to odt --no-wait
fastio export status EXPORT_ID --output ./note.odt
```

Options: `--comments none|margin|native|endnotes`, `--include-resolved`,
`--tracked-changes`, `--version VERSION_ID`, `--page-size letter|a4`,
`--margins narrow|normal|wide`, `--name FILE_NAME`, `--folder FOLDER_NODE_ID`
(with `--save-copy`), `--no-wait`, `--timeout SECONDS`.

- Defaults: no comments, letter page size, normal margins, resolved threads
  excluded. Page size and margins matter for the paged formats (pdf, docx,
  odt).
- Comment modes: `margin` (PDF margin column and annotations), `native`
  (DOCX/ODT native comment threads), `endnotes` (an appendix; the reliable mode
  for complete thread text), `none`.
- `--tracked-changes` exports pending suggestions as native tracked changes;
  docx and odt only.
- Exactly one of `--output PATH` or `--save-copy` is required unless
  `--no-wait`. `--output` writes atomically — an existing file is only replaced
  by a complete download. `--save-copy` prints the new node's id; with
  `--to md` the copy is a new note, not a file.
- By default the command waits, polling with backoff (1 s growing to 10 s) up
  to `--timeout` (default 600 s, at most 86400). On timeout it exits non-zero
  and prints the export id with a `fastio export status EXPORT_ID` hint.
  `export status --timeout 0` does a single check, which can still take up to
  30 seconds if the server is slow.
- A failed job exits non-zero with a hint for its reason and is never
  re-submitted automatically. If an export was too large and the server says
  dropping comments would fit, the hint suggests retrying with `--comments
  none` and without `--tracked-changes`.
- The export `report` (pages for PDF, comment threads or suggestions that could
  not be placed, missing images, dropped items, a truncated flag) is always
  shown: inline for json/markdown, as one stderr line for table/csv.
- Each run sends one idempotency key, reused on automatic network retries, so
  a retried request never starts a second export.
- The file is downloaded with your credentials directly from the API, and the
  download never follows a redirect. Exported files expire on the server after
  24 hours.

Over MCP, the `workspace` tool's `export-note` action (`workspace_id`,
`node_id`, `format`, `comments`, `include_resolved`, `suggestions none|native`,
`version_id`, `page_size`, `margins`, `file_name`, `destination
download|workspace` — default `workspace`; an `md` copy is a new note — and
`parent_id`) starts the job and, once the server has accepted it, waits up to
about 25 seconds. It returns `status`, `export_id`, `output`, and `report`, or
`queued`/`running` with the `export_id` if it is not done yet. If checking the
job fails, the error still carries the `export_id`: call `export-status` with
it rather than starting another export. `export-status` (`export_id`, optional
local `output_path`) is a single check that returns the status and report;
given `output_path` and a finished `download`-destination export, it saves the
file locally (see *Local files over MCP* for the paths allowed). A failed export is returned as an error result, with its record
and hint. Neither action returns credentials or a download URL.

## Converting files

`fastio convert` converts a workspace file on the server. Subcommands:
`rotate` (`--degrees 90|180|270`), `flip` (`--axis horizontal|vertical`),
`image` (`--to jpg|png`), `to-pdf`, `pages` (`--action keep|remove|rotate`
with `--pages SPEC`; `--degrees` only for rotate), `clip` (`--start S --end E`
in seconds, at most 30 minutes, optional `--to`), and `media`
(`--to mp4|m4a|wav|mp3`). The output format flag is `--to`; the global
`--format` still controls how the command's own output is rendered.

```bash
# Keep pages 1-3 of a PDF and download the result
fastio convert pages NODE_ID --workspace WS_ID --action keep --pages 1-3 --wait --output ./excerpt.pdf

# Rotate an image as a new version (the default for rotate)
fastio convert rotate NODE_ID --workspace WS_ID --degrees 90 --wait

# Submit a document as a download and return at once, then collect it later
fastio convert to-pdf NODE_ID --workspace WS_ID --destination download
fastio convert status CONVERSION_ID
fastio convert download CONVERSION_ID --output ./result.pdf

# Video and audio results are saved in the workspace (never a download)
fastio convert media NODE_ID --workspace WS_ID --to mp3 --wait
```

- `--destination new_file|new_version|download` (omit for the operation's
  default), `--parent FOLDER_ID` (new files only), `--name NAME`,
  `--idempotency-key KEY` (generated per run when omitted).
- Video and audio (`clip`, `media`) never offer `download`; `to-pdf` cannot be
  a `new_version`.
- Without `--wait` the command prints the conversion and exits 0. With
  `--wait` it polls (backing off to 5 s, or 10 s for video and audio) up to
  `--timeout` (default 3600 s), then downloads a `download` result to
  `--output` (default: the result's name in the current directory) or prints
  where the result was saved. An existing file is never overwritten.
- A failed conversion exits non-zero with its reason; on timeout the command
  exits non-zero and prints the conversion id.
- `pages` keep/remove is not redaction: images, fonts, attachments and
  metadata shared with the remaining pages can still be in the result.
- A successful conversion consumes credits; the `billing` field shows what it
  used. Downloads stay available for 24 hours, to the requester only.

## File Shares

`fastio fileshare` creates **durable, link-shareable views of a SINGLE workspace
file** — the replacement for the retired **QuickShare** (the legacy QuickShare
surface has been fully removed from this CLI). A File Share binds one file node
and serves it via a stable link with an optional password, an access option, an
expiry, and per-user grants (`view < download < edit`).

```bash
fastio fileshare create --workspace WS_ID --node NODE_ID --title "Q3 Report" --access-option anyone_with_link
fastio fileshare list   --workspace WS_ID
fastio fileshare info   FS_ID                       # details + effective_capability (anonymous-capable)
fastio fileshare update FS_ID --title "..." --clear-password --clear-expires
fastio fileshare grants list  FS_ID
fastio fileshare grants add   FS_ID --user USER_ID --capability download   # exactly one of --user / --email
fastio fileshare grants remove FS_ID --email someone@example.com --yes
fastio fileshare download FS_ID -o ./file.pdf [--version VID] [--password PW]
fastio fileshare versions FS_ID
fastio fileshare preview  FS_ID --type thumbnail -o ./thumb.jpg            # PRIMARY asset only
fastio fileshare upload   FS_ID ./new-version.pdf [--if-version VID] --yes  # write-back: NEW VERSION
fastio fileshare activity FS_ID                     # single activity poll (members only)
fastio fileshare ws-token FS_ID --token-file ./ws.token                    # realtime token (0600)
fastio fileshare delete   FS_ID --yes
```

- **Anonymous consumption.** `info` / `download` / `versions` / `preview` may be
  used **without auth** on a public (`anyone_with_link`) share. A protected link
  needs the password (next bullet). An **expired stored-profile** credential
  falls back to anonymous for these reads (with one stderr warning); an explicit
  `--token`/env token that fails stays a hard error; management / `upload` /
  `ws-token` / `activity` always require auth.
- **Password discipline.** A link password comes from `--password` **or** the
  `FASTIO_FILESHARE_PASSWORD` env var (the flag wins; prefer the env var so the
  value stays out of `ps` and shell history). It travels **only** in the
  `x-ve-password` header and is never logged. On `update`, pass
  `--clear-password` to remove it (don't also pass `--password`). A `1650`/`401`
  on a consumption read means the link password is missing or wrong (not an
  account-login problem).
- **Write-back (CAS).** `fileshare upload` pushes a **new version** of the bound
  file (the previous version is retained in history) and needs an `edit` grant.
  Pass `--if-version VID` for optimistic concurrency: the precondition is
  **server-enforced** — when the server detects a version conflict it reports
  `CONFLICT_VERSION_MISMATCH:{vid}` and the CLI surfaces it as a version-conflict
  error. On that conflict, re-download the current bytes, re-apply your change,
  and retry with `--if-version {vid}`. Files ≤ 4 MB go single-shot; larger files
  chunk + complete + poll.
- **`ws-token`** mints a realtime WebSocket token; it is **redacted from stdout**
  and only written (0600) to `--token-file <path>`. There is no in-CLI WebSocket
  client (token mint only).

### Over MCP

The `fileshare` MCP tool exposes **read + drive** actions: `create`, `list`,
`info`, `update`, `grants-list`, `grants-add`, `versions`, `download`, `preview`,
`activity`, `describe`. The four LINK-ACCESS reads (`info`, `download`,
`versions`, `preview`) run **anonymously** when the server holds no token — the
same anonymous-consumption path as the CLI (a `named_people` / `any_registered`
share then returns the uniform unavailable/auth error). The other actions
require auth. The destructive actions are **confirm-gated**: `delete` requires
`confirm_delete=true` and `grants-remove` requires `confirm_revoke=true`
(rejected **before auth and arg extraction**, so even an unauthenticated /
arg-less probe gets the gate message, mirroring the CLI `--yes`). The
`password` arg must be a **string**; a non-string value (or `password` together
with `clear_password=true` on `update`) is rejected explicitly. Two actions are
**CLI-binary-only** and NOT routable over MCP:

- **`upload`** (write-back) — it needs the local file bytes and is destructive;
  run `fastio fileshare upload …`.
- **`ws-token`** (realtime mint) — the token is a secret that must not
  be parked in an MCP transcript (the CLI redacts it and writes 0600); run
  `fastio fileshare ws-token … --token-file <path>`.

`download` / `preview` write bytes to the agent's local filesystem (default: a free
name under `.fastio/downloads/`, created 0700) and return a path + byte count; see
*Local files over MCP* for the paths `output_path` may name. The
`password` arg authorizes a protected link (x-ve-password; never echoed).

## Service accounts

A service account is a non-human member of ONE workspace that signs in only with
API keys — for CI jobs, scripts, and agents that should not borrow a person's
account.

Roles: `viewer` (read, download, search, AI chat) or `editor` (viewer plus upload, edit, move, rename, trash, metadata, comments).

**Managing them is CLI-only and needs a person's credential** — a workspace
admin or owner, signed in as themselves. There is no MCP tool for it, and a
service account key cannot manage service accounts or mint keys.

```bash
fastio service-account list --workspace WS_ID            # alias: fastio sa …
fastio sa create --workspace WS_ID --name ci-bot --role editor [--key-expires 1w|30d|90d|1y|never] [--key-memo TEXT]
fastio sa info SA_ID --workspace WS_ID                   # the account and its keys
fastio sa update SA_ID --workspace WS_ID [--name NEW] [--role viewer|editor]
fastio sa disable SA_ID --workspace WS_ID                # every key stops at once; reversible
fastio sa enable SA_ID --workspace WS_ID
fastio sa delete SA_ID --workspace WS_ID --yes           # deletes its keys and closes it
fastio sa key list SA_ID --workspace WS_ID
fastio sa key create SA_ID --workspace WS_ID [--expires 1w|30d|90d|1y|never] [--memo TEXT]
fastio sa key revoke SA_ID KEY_ID --workspace WS_ID --yes
```

- `create` (which also issues the first key) and `key create` print the key's
  **secret once**; it can never be retrieved again. Both refuse `--quiet` and
  `--fields`, which would discard it. Key expiry defaults to 90 days.
- If a create fails with a network or 5xx error, do NOT just re-run it: the
  account or key may already exist. Check with `list` / `key list`, revoke any
  key whose secret you do not hold, and create a new one.
- A role change applies to every existing key of the account. `disable` is the
  reversible stop; `delete` and `key revoke` are permanent.
- An account's activity: `fastio event list --workspace WS_ID --calling-user-id SA_ID`.

**Running the CLI as a service account** — use the secret like any API key:

```bash
export FASTIO_API_KEY=fio_sa_...      # or --token, or a profile
fastio auth status                    # shows account_type: service_account, its name, workspace, role
```

- The key is always limited to its one workspace (`workspace:<id>:r` for a
  viewer, `:rw` for an editor) and cannot be widened with `auth api-key update`.
- It works over plain REST only (no realtime/websocket tokens); poll for changes.
  The built-in `fastio mcp` server works with it for everything its role
  allows.
- Management and sharing operations (members, invitations, creating shares, File Shares, imports, org changes, permanently purging files or emptying the trash, key/account management) return HTTP `403` with reason `service_account_not_permitted`. Identity reads (`auth status`, `auth check`, `workspace list`) work, and public share links behave as if the request were anonymous.
  Repeating a refused call with the same key never helps — it needs a person's
  credential.
- **Never paste a service account secret into an MCP tool argument** or any
  other transcript; set it in the environment of the process that needs it.

## Organization roles

A **role** is a named group of organization members, such as "Design". Assign it
to a workspace or share at a level (`admin`, `member`, `guest` or `view`) and
everyone in it gets that level there. Access adds up: a person's level is the
highest of their direct level and their roles' levels. This is not the `--role`
option of `member` or `share members`, which sets one person's own level.

```bash
fastio role list --org ORG_ID                     # all roles, with role_count / role_limit
fastio role list --workspace WS_ID                # roles assigned here (or --share SHARE_ID)
fastio role available --workspace WS_ID           # roles not assigned here yet
fastio role create --org ORG_ID --name Design     # no people and no places yet
fastio role members list ROLE_ID --org ORG_ID     # who is in it, and how they got in
fastio role assignments ROLE_ID --org ORG_ID      # every place it is assigned to
fastio role locations --org ORG_ID                # every workspace with its roles
```

**Changing who has access takes two steps.** `members add`, `members remove`,
`link-group`, `unlink-group`, `delete`, `assign` and `unassign` need exactly one
of `--preview`, `--plan-token` or `--yes`:

```bash
# 1. Preview: who gains or loses access, seats, member limits. Changes nothing.
fastio role assign ROLE_ID --level member --workspace WS_ID --preview --format json
# 2. Show the outcome to the person. Once they agree, apply exactly that.
fastio role assign ROLE_ID --level member --workspace WS_ID --plan-token=TOKEN
```

- The preview's totals, and the exact command that applies it, are on stderr.
  With `--format json` or `markdown`, stdout is the response (`plan_token`,
  `totals`, `seat_delta`, `limits`, `people`, …). With `table` or `csv`, stdout
  is only the `people` rows; name the other fields with `--fields` to add them.
  There `totals` is one column per number: name `totals_new`, `totals_lost` and
  so on, not `totals`. The result of `--yes` has the same columns.
- Totals cover everyone, but one page of `people` may not: compare it with
  `pagination.total` and read every page with `--limit` / `--offset`. If a page
  returns a different `plan_token`, something changed: start again from offset 0.
- For a share, the levels shown are the access given on the share itself.
  Someone who is an Admin of it through its workspace stays an Admin only while
  they keep that workspace access. `shares_as_admin` and
  `shares_no_longer_admin` count the shares where someone becomes an Admin or
  stops being one.
- The command that applies it repeats `--profile` and `--api-base` when they are
  needed. When a value cannot be printed exactly or holds a password, the note
  says what to add. A token or API key is never printed: pass one again.
- Apply signed in as the same person, with a credential that can make changes. A
  read-only one can only preview.
- `role groups --format csv` (or `table`) has `sync_connected` and `last_sync`
  only when `--fields` names them, and no `last_sync` column while it is null.
- When `exceeds_limit` is true the change cannot be applied.
- `--yes` previews and applies in one go, stops before applying when a member
  limit would be exceeded, and reports the preview's totals. Use it only when
  the person has already agreed to whatever the outcome is.
- `stale_plan` means the outcome is no longer the one that was previewed, or the
  token expired. Nothing was changed. Preview again and show the new outcome;
  the CLI never does that by itself.
- Writes are sent once and never retried. When the outcome is unknown, the error
  names the command that shows the current state: run it before trying again.
- `members add` takes 1 to 1000 user IDs (`--user-ids ID,ID`), all members of
  the organization. `members remove` takes one.
- A person who is in a role only through a synced directory group cannot be
  removed here (`directory_managed_member`): change the group in the directory.
- Removing a member, or leaving, is refused with `role_access_only` when the
  access comes only from a role. The error names the roles.

The built-in MCP server has two role tools. `role` is read-only: list,
available, details, members, groups, assignments, locations and preview (with
`change`: add-members, remove-member, link-group, unlink-group, delete, assign
or unassign). `role_manage` holds create, update and those changes. Each change
requires the `plan_token` of its preview, and there is no equivalent of `--yes`:
show the person the preview's outcome first.

## Billing

Org billing lives under `fastio org billing`:

```bash
fastio org billing plans
fastio org billing subscribe ORG_ID --plan PLAN_ID --yes
fastio org billing reactivate ORG_ID         # re-enable a scheduled cancel
fastio org billing cancel ORG_ID --yes       # schedule cancel at period end
fastio org billing usage ORG_ID              # credit usage
fastio org billing meters ORG_ID --meter METER [--workspace-id ID | --share-id ID]
fastio org billing invoices ORG_ID [--starting-after CURSOR]
fastio org billing details ORG_ID
fastio org billing payment-method ORG_ID     # card on file (read only)
fastio org billing members ORG_ID
```

`payment-method` shows the card or Link account the next charge uses, and whether
it can be replaced (`can_replace`, `reason`). Replacing it needs a payment form in
a browser, so that is done in the web app. When `reason` is `payment_due`, use
`payment_recovery` from `org billing details` instead.

**`subscribe` also changes the plan of an organization that already pays, and
can charge the card at once.** Get the person's agreement first. Without `--yes`
the command asks in a terminal and refuses anywhere else; `org transfer`,
`share members transfer` and `files purge` do the same. When a payment still has to be completed, a note on stderr says so, and
the plan is not active, or not changed, until then.

`cancel` takes effect at the end of the billing period, except for a past-due
subscription, which ends immediately and cannot be reactivated.

A `402` / billing error surfaces an actionable hint pointing at
`fastio org billing plans` / `subscribe`.

## ID Formats

- **Organization / Workspace / Share IDs**: 19-digit numeric strings
  (e.g. `1234567890123456789`)
- **Node IDs** (files/folders): opaque alphanumeric with hyphens
  (e.g. `2abcd-efghj-kmnpq-rstuv-wxyz3-4567`)
- **Root folder**: the literal string `root`
- **Trash**: the literal string `trash`

## Pagination

Storage endpoints (files) use cursor-based pagination:

```bash
fastio files list --workspace WS_ID --page-size 100 --cursor NEXT_CURSOR
```

Other endpoints use offset-based pagination (and a few — e.g. invoices — use
cursor / `--starting-after`):

```bash
fastio org members list ORG_ID --limit 50 --offset 0
```

When more pages follow, `table` and `csv` output print one line on stderr with
the flag for the next page. JSON and markdown keep the paging fields in the
body, also under `--fields`.

## Error Handling

- Exit code `0` = success
- Exit code `1` = error (check stderr). This includes `ripley ask` / `ripley chat`
  when the wait ends before the answer: the turn may still finish, and the
  message gives the command to re-check it
- Exit code `2` = invalid arguments (clap parsing error)
- Exit code `3` = a compare-and-swap conflict (the version or thread state you
  sent is no longer current) — re-read, then decide again
- Exit code `5` = the suggestion could not be accepted with the note closed —
  open the note to accept it, or follow the hint (try again shortly when the
  note is busy; re-read first when an earlier attempt's outcome is unknown)
- Exit code `6` = `event watch` stopped on an expired cursor (a `gap` record
  was written) — re-bootstrap and re-list

Common errors:

- `authentication required` → set `--token` or run `fastio auth login`
- `workspace ID must not be empty` → missing required ID
- `invalid page size` → must be 100, 250, or 500
- a `402` billing error → run `fastio org billing plans` / `subscribe`

## MCP Server

The CLI includes a built-in MCP server for direct agent integration:

```bash
fastio mcp
```

It speaks MCP over stdio and exposes the CLI's operations as action-routed tools
(`ripley`, `fileshare`, `files`, `org`, `workspace`, …). The `files`
tool mirrors the three ways to reach a file's words: `read` for raw bytes,
`content` for one file's extracted text as addressed chunks, and `content-many`
to score up to 10 files against one question in a single call. Its `count` action
counts everything below a folder.

Some actions are refused, before anything is sent, until you confirm them:
`org` `billing-subscribe` needs `confirm_subscribe=true`, `org` `transfer` and
`member` `transfer-ownership` need `confirm_transfer=true`, and `files` `purge`
needs `confirm_purge=true`.

**Some actions need the person's own yes.** The server asks them through the MCP
client (elicitation) and sends nothing until they agree; no argument replaces
that. These are: invitations and adding members, role changes (all of
`role_manage` except `create` and `update`), ownership transfers, opening a
share or File Share to people outside the organization, removing the password of
a link, changing when a share or File Share expires, `share` `unarchive`,
`workspace` `import-share`, `org` `update` with `perm_authorized_domains`, File
Share grants, copying to another workspace, and deleting an organization. When
the client cannot ask, the call is refused and names the CLI command, for the
person to run themselves. After a no, do not try again unless they ask for it.

`files` `transfer` copies only to a workspace, not to a share. `role_manage`
`add-members` takes at most 25 people at a time, so that the question can show
all of them. The server leaves out a `message` of `share` `members-add` that has
fewer than 10 or more than 255 characters.

The `share` tool refuses parameters an action does
not take and values of the wrong type.

Tool results are
rendered as GitHub-flavored Markdown for compact, high-signal consumption. This
same guide is available as the `skill://guide` MCP resource and via
`fastio skill`.

Auth and backend follow the standard CLI precedence: the server honors the
global `--token` / `--profile` / `--api-base` flags (and `FASTIO_TOKEN` /
`FASTIO_API_KEY` env), so `fastio --profile staging mcp` or
`fastio --api-base <url> mcp` point it at a non-default backend. A server without
a credential uses the profile's stored one as soon as there is one, so
`fastio auth login` in a terminal needs no restart. A browser sign-in stored in the
profile is renewed before it expires; a `--token` or environment credential is used
as given. When another account signs in to the same profile, a running server does
not switch to it: it keeps its own login until that expires, then says so. The `auth`
tool's `signout`, or a restart, switches to the new login.

The `auth` tool lists, updates and deletes API keys but does not create them: run
`fastio auth api-key create` in a terminal. To use a key, start the server with the
`FASTIO_API_KEY` environment variable set.

`signout` ends only the server's own login. `fastio auth invalidate-all` ends all of
your website sessions and the browser sign-in stored in the profile it runs with (not
with a `--token` or environment credential); it needs a sign-in made with
`fastio auth login --account-settings`. API keys and other connected apps stay valid,
including `fastio` on other computers: `fastio auth oauth revoke-all` ends the apps.

The `upload` tool's `text`, `stream` and `stream-send` actions wait up to about 25
seconds for the file to be stored and return the `upload_id`. `still processing`
means the bytes were sent: check with `status`, do not upload again. An error that
says the file may have been stored names the `upload_id` too: check that upload first.

### Local files over MCP

Tool parameters that name a local file (`output_path`, and `file` / `output` of the
`user` tool) must stay inside one of these directories:

- `.fastio/downloads` in the server's working directory; a bare file name goes there
- `~/Downloads`
- the system temp directory
- the directories in the `FASTIO_MCP_FILE_DIRS` environment variable (absolute
  paths, separated like `PATH`)

Hidden files and folders are refused, symbolic links cannot lead outside, and an
existing file is never replaced: choose another name. The rest of the working
directory is not writable unless it is listed in `FASTIO_MCP_FILE_DIRS`.

`user` `asset-upload` takes only a PNG, JPEG, GIF or WebP image of up to 25 MB. It
may also read from the working directory, unless that is `/`, the home directory,
or a directory that contains it.
