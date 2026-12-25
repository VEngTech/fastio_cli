#![allow(clippy::missing_errors_doc)]

/// AI API endpoints for the Fast.io REST API.
///
/// Maps to endpoints documented at `/current/workspace/{id}/ai/`.
/// Supports chat creation and message send/read. Search is NOT an
/// AI endpoint — see [`crate::api::search`] for the unified `/search/` family.
use std::collections::HashMap;

use serde_json::Value;

use crate::client::{ApiClient, unparseable_response_status};
use crate::error::{ApiError, CliError};

/// Optional scope/attachment parameters shared by chat create and follow-up
/// message sends.
///
/// These fields carry the caller-facing CSV inputs (still populated from the
/// `--files-scope` / `--folders-scope` / `--files-attach` flags and the MCP
/// args of the same names):
/// - `files_scope` — comma-separated file `nodeId:versionId` pairs → SCOPE file
///   items in the `references` array (context the message text discusses).
/// - `files_attach` — comma-separated file `nodeId:versionId` pairs → ATTACHED
///   file items in the SEPARATE `subjects` array (the platform's focus surface
///   for attachments); same item shape as a reference.
/// - `folders_scope` — comma-separated `nodeId:depth` folder pairs. The depth
///   half is **dropped** (the migrated contract has no folder-depth field); only
///   the node id survives, as a FOLDER reference item.
///
/// The wire contract is NOT these three fields. [`apply_scope`] emits two
/// structured JSON arrays: [`build_references`] converts `files_scope` +
/// `folders_scope` into the `references` field, and [`build_subjects`] converts
/// `files_attach` into the SEPARATE `subjects` field (the legacy
/// `files_scope`/`folders_scope`/`files_attach` form fields are dead on
/// `/ai/agent/` — the backend silently drops unknown keys). See
/// [`build_ref_array`] for the exact item shapes; an empty/absent version
/// resolves to `"version_id": ""`, which the backend auto-resolves to the
/// current version.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct ChatScope {
    /// Comma-separated file `nodeId:versionId` scope pairs → FILE references.
    pub files_scope: Option<String>,
    /// Comma-separated `nodeId:depth` folder pairs → FOLDER references (depth
    /// is dropped).
    pub folders_scope: Option<String>,
    /// Comma-separated file `nodeId:versionId` attachment pairs → FILE items in
    /// the SEPARATE `subjects` array (same item shape as a reference).
    pub files_attach: Option<String>,
    /// Chat attachment ids (from [`claim_attachment`], NOT upload session ids)
    /// → the workspace-only `uploads` array. See [`build_uploads`].
    pub uploads: Vec<String>,
}

/// Optional create-time chat parameters beyond the required `type`/`question`.
///
/// Mirrors the `/ai/agent/` create contract in the published API docs.
/// `privacy`/`kind` are workspace-only — share chats reject them; the caller
/// is responsible for not populating them in a share context.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct ChatCreateOptions {
    /// `private` or `public` (workspace-only; share chats are always private).
    pub privacy: Option<String>,
    /// Chat display name (auto-generated from the question if omitted).
    pub name: Option<String>,
    /// `concise` or `detailed`. **Dead on `/ai/agent/`** — retained for
    /// signature/back-compat but no longer sent (see [`create_chat`]).
    pub personality: Option<String>,
    /// `user` or `agent` (workspace-only; immutable after creation).
    pub kind: Option<String>,
    /// File/folder scope and attachment parameters.
    pub scope: ChatScope,
    /// Replay guard for the FIRST turn of the chat.
    ///
    /// `None` makes one up; see [`new_idempotency_key`] for why the client
    /// generates it rather than letting the server.
    pub idempotency_key: Option<String>,
    /// Reply effort for the FIRST turn — one of [`EFFORT_VALUES`]. `None`
    /// omits the field (the server default, `normal`). See [`insert_effort`].
    pub effort: Option<String>,
}

/// The reply-effort values the `/ai/agent/` create and send-message endpoints
/// accept. `normal` is the server default; `high` reasons more deeply with no
/// per-reply step budget, at the cost of slower replies and more credits.
pub const EFFORT_VALUES: [&str; 2] = ["normal", "high"];

/// Insert the per-turn `effort` field when the caller chose one.
///
/// Effort is per MESSAGE, not per chat: the server does not remember it, so a
/// caller that wants `high` for a follow-up must send it again on that
/// follow-up. `None` omits the field, which the server treats as `normal`.
pub fn insert_effort<S: std::hash::BuildHasher>(
    form: &mut HashMap<String, String, S>,
    effort: Option<&str>,
) {
    if let Some(e) = effort {
        form.insert("effort".to_owned(), e.to_owned());
    }
}

/// Mint a per-turn idempotency key.
///
/// An idempotency key is always sent: without one, the retry advice on a
/// `SEQUENCE_FAILURE` — "retry the SAME idempotency key" — cannot be followed,
/// because there never was one, and the retry creates a **second billable
/// turn** instead of returning the first.
///
/// The published API docs allow the key to be omitted "to have one generated",
/// but a server-generated key is useless as a replay guard: the client cannot
/// re-send a key it never saw. Generating here is what makes the retry actually
/// replay.
///
/// 16 random bytes, base64url — 22 characters, well inside the documented
/// 64-character ceiling. Uses the same `getrandom` + base64url pairing as the
/// PKCE verifier in `auth::pkce`.
#[must_use]
pub fn new_idempotency_key() -> String {
    use base64::Engine as _;
    let mut buf = [0u8; 16];
    if getrandom_crate::fill(&mut buf).is_err() {
        // Randomness is unavailable — extremely unlikely, and NOT worth failing
        // the request over. Returning an empty key omits the field, which is the
        // documented "let the server generate one" behaviour: no replay guard,
        // but no worse than not sending the field at all.
        return String::new();
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

/// Create a new AI chat session.
///
/// `POST /workspace/{workspace_id}/ai/agent/` (or the share variant via the
/// `ai_api*` path builders). The body is **form-encoded** per the
/// `/ai/agent/` contract in the published API docs. File/folder context is
/// carried by the single structured `references` form field (see
/// [`ChatScope`] / [`build_references`]); the legacy JSON
/// `nodes`/`folder_id`/`intelligence` fields AND the flat
/// `files_scope`/`folders_scope`/`files_attach`/`type`/`personality` form
/// fields are dead on the migrated agent endpoint.
pub async fn create_chat(
    client: &ApiClient,
    workspace_id: &str,
    question: &str,
    chat_type: &str,
    options: &ChatCreateOptions,
) -> Result<Value, CliError> {
    // `chat_type` is dead on /ai/agent; kept for signature compat.
    let _ = chat_type;
    let mut form = HashMap::new();
    form.insert("question".to_owned(), question.to_owned());
    if let Some(p) = &options.privacy {
        form.insert("privacy".to_owned(), p.clone());
    }
    if let Some(n) = &options.name {
        form.insert("name".to_owned(), n.clone());
    }
    // `personality` is dead on /ai/agent; the field is kept on
    // `ChatCreateOptions` for signature compat but no longer sent.
    let _ = &options.personality;
    if let Some(k) = &options.kind {
        form.insert("kind".to_owned(), k.clone());
    }
    apply_scope(&mut form, &options.scope);
    insert_idempotency_key(&mut form, options.idempotency_key.as_deref());
    insert_effort(&mut form, options.effort.as_deref());
    let path = format!("/workspace/{}/ai/agent/", urlencoding::encode(workspace_id),);
    client.post(&path, &form).await
}

/// Insert the structured `references` and `subjects` fields into a form body.
///
/// On the migrated `/ai/agent/` endpoint file context is carried by TWO distinct
/// structured arrays (the legacy `files_scope`/`folders_scope`/`files_attach`
/// form fields are dead — the backend drops unknown keys):
/// - `references` (SCOPE) — from `files_scope` + `folders_scope`. The platform
///   routes it to the gRPC `ChatQuery.content[]` (inline "pill at end of the
///   message").
/// - `subjects` (ATTACH) — from `files_attach`. The platform routes it to the
///   gRPC `ChatQuery.focus.subjects[]`, the intended surface for ATTACHED files.
///
/// Each field is omitted when it resolves to no items.
fn apply_scope(form: &mut HashMap<String, String>, scope: &ChatScope) {
    if let Some(references) = build_references(scope) {
        form.insert("references".to_owned(), references);
    }
    if let Some(subjects) = build_subjects(scope) {
        form.insert("subjects".to_owned(), subjects);
    }
    if let Some(uploads) = build_uploads(&scope.uploads) {
        form.insert("uploads".to_owned(), uploads);
    }
}

/// Build the `/ai/agent/` **`uploads`** field — chat attachments sent with the
/// turn — as the JSON array `[{"upload_id":"<attachment id>"}]`.
///
/// The ids are attachment ids returned by [`claim_attachment`], not upload
/// session ids. Entries are trimmed, empties skipped and duplicates dropped
/// (first occurrence wins); `None` when nothing remains, so the field is
/// omitted. Workspace chats only — a share chat rejects a non-empty array.
#[must_use]
pub fn build_uploads(attachment_ids: &[String]) -> Option<String> {
    let mut seen: Vec<&str> = Vec::new();
    let mut items: Vec<Value> = Vec::new();
    for id in attachment_ids {
        let id = id.trim();
        if id.is_empty() || seen.contains(&id) {
            continue;
        }
        seen.push(id);
        items.push(serde_json::json!({ "upload_id": id }));
    }
    if items.is_empty() {
        return None;
    }
    Some(serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_owned()))
}

/// Refusals of a chat publish because publishing is disabled platform-wide
/// (HTTP 403), in a workspace and in a share. Other 403s come from access rules.
pub const PUBLISH_DISABLED_CODES: [u32; 2] = [135_600, 126_328];

/// Refuse a comma-separated scope value with an entry that has no node ID. The
/// question would otherwise be asked, and billed, without that file or folder.
///
/// # Errors
///
/// [`CliError::Parse`] naming `label` and the value.
pub fn check_scope_entries(label: &str, value: &str) -> Result<(), CliError> {
    let node = |entry: &str| entry.split(':').next().unwrap_or_default().trim().len();
    if value.split(',').any(|entry| node(entry) == 0) {
        return Err(CliError::Parse(format!(
            "{label}: \"{value}\" has an entry with no node ID. Leave the option \
             out to ask without it."
        )));
    }
    Ok(())
}

/// Build a `/ai/agent/` structured reference array — the shared JSON shape used
/// by BOTH the `references` and `subjects` form fields — from CSV inputs.
///
/// Each `file_csvs` entry is a comma-separated list of file `nodeId` /
/// `nodeId:versionId` → FILE items
/// `{"type":"file","id":<node>,"file_details":{"node_id":<node>,"version_id":<ver or "">}}`
/// (empty/absent version → `""`, which the backend auto-resolves to the current
/// version). `folder_csv` is a comma-separated list of folder `nodeId` /
/// `nodeId:depth` (depth dropped) → FOLDER items
/// `{"type":"folder","id":<node>,"folder_details":{"node_id":<node>}}`.
///
/// Entries are trimmed; empty entries skipped; exact repeats dropped. The same
/// file with another version is kept: the API settles or refuses it. Returns `None` when no items result (so the caller
/// omits the field). `serde_json::to_string` of a `Vec<Value>` never fails, so
/// the fallback arm only satisfies the type.
fn build_ref_array(file_csvs: &[Option<&str>], folder_csv: Option<&str>) -> Option<String> {
    let mut items: Vec<Value> = Vec::new();
    let mut seen: Vec<(&'static str, String)> = Vec::new();

    for csv in file_csvs.iter().copied().flatten() {
        for entry in csv.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            // `nodeId` or `nodeId:versionId` — empty/absent version → "".
            let (node, version) = match entry.split_once(':') {
                Some((n, v)) => (n.trim(), v.trim()),
                None => (entry, ""),
            };
            if node.is_empty() {
                continue;
            }
            let pinned = format!("{node}:{version}");
            if seen.iter().any(|(t, id)| *t == "file" && *id == pinned) {
                continue;
            }
            seen.push(("file", pinned));
            items.push(serde_json::json!({
                "type": "file",
                "id": node,
                "file_details": { "node_id": node, "version_id": version },
            }));
        }
    }

    // Folders from `folder_csv`; the `:depth` half (if any) is dropped.
    if let Some(csv) = folder_csv {
        for entry in csv.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let node = match entry.split_once(':') {
                Some((n, _depth)) => n.trim(),
                None => entry,
            };
            if node.is_empty() {
                continue;
            }
            if seen.iter().any(|(t, id)| *t == "folder" && id == node) {
                continue;
            }
            seen.push(("folder", node.to_owned()));
            items.push(serde_json::json!({
                "type": "folder",
                "id": node,
                "folder_details": { "node_id": node },
            }));
        }
    }

    if items.is_empty() {
        return None;
    }
    Some(serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_owned()))
}

/// Build the `/ai/agent/` **`references`** field (SCOPE — context the message
/// text discusses) from a [`ChatScope`]: `files_scope` (files) + `folders_scope`
/// (folders). ATTACHED files go to `subjects` instead (see [`build_subjects`]).
/// The platform routes `references` to the gRPC `ChatQuery.content[]`.
#[must_use]
pub fn build_references(scope: &ChatScope) -> Option<String> {
    build_ref_array(
        &[scope.files_scope.as_deref()],
        scope.folders_scope.as_deref(),
    )
}

/// Build the `/ai/agent/` **`subjects`** field (ATTACHED subject files) from a
/// [`ChatScope`]'s `files_attach`. The platform routes `subjects` to the gRPC
/// `ChatQuery.focus.subjects[]` — the intended surface for attachments — whereas
/// `references` becomes inline `content[]`. Same item shape as a reference
/// (see [`build_ref_array`]); folders are not attachable, so files only.
#[must_use]
pub fn build_subjects(scope: &ChatScope) -> Option<String> {
    build_ref_array(&[scope.files_attach.as_deref()], None)
}

/// Send a message to an existing AI chat.
///
/// `POST /workspace/{workspace_id}/ai/agent/{chat_id}/message/`. The body is
/// **form-encoded** per the `/ai/agent/` contract in the published API docs.
/// The chat type is inherited from the chat, so `type` is not resent;
/// `personality` is dead on the migrated endpoint and also not sent.
/// File/folder context uses the single structured `references` field (see
/// [`ChatScope`] / [`build_references`]). `effort` is per message — see
/// [`insert_effort`].
#[allow(clippy::too_many_arguments)]
pub async fn send_message(
    client: &ApiClient,
    workspace_id: &str,
    chat_id: &str,
    question: &str,
    personality: Option<&str>,
    scope: &ChatScope,
    idempotency_key: Option<&str>,
    effort: Option<&str>,
) -> Result<Value, CliError> {
    // `personality` is dead on /ai/agent; the param is kept for signature
    // compat (callers still pass it) but no longer inserted into the form.
    let _ = personality;
    let mut form = HashMap::new();
    form.insert("question".to_owned(), question.to_owned());
    apply_scope(&mut form, scope);
    insert_idempotency_key(&mut form, idempotency_key);
    insert_effort(&mut form, effort);
    let path = format!(
        "/workspace/{}/ai/agent/{}/message/",
        urlencoding::encode(workspace_id),
        urlencoding::encode(chat_id),
    );
    client.post(&path, &form).await
}

/// The idempotency key to send: the caller's exactly as given, since a changed
/// key names another turn, or a new one when it is absent or blank. The server
/// would take a blank string as a real key, and every blank request would then
/// collide with every other one.
#[must_use]
pub fn idempotency_key_or_new(key: Option<&str>) -> String {
    key.filter(|k| !k.trim().is_empty())
        .map_or_else(new_idempotency_key, str::to_owned)
}

/// Insert `idempotency_key`; see [`idempotency_key_or_new`].
fn insert_idempotency_key(form: &mut HashMap<String, String>, key: Option<&str>) {
    let key = idempotency_key_or_new(key);
    if !key.is_empty() {
        form.insert("idempotency_key".to_owned(), key);
    }
}

/// Build the path for the AI chat cancel endpoint.
///
/// `/{context_type}/{context_id}/ai/agent/{chat_id}/cancel/`
///
/// `context_type` must be either `workspace` or `share`. Per the
/// `/ai/agent/` contract in the published API docs the path carries a
/// **trailing slash**. Both segment values are URL-encoded; higher-level
/// validation (whitelist on `context_type`, non-empty IDs) is the caller's
/// responsibility — see `cancel_message`.
fn build_cancel_path(context_type: &str, context_id: &str, chat_id: &str) -> String {
    format!(
        "/{}/{}/ai/agent/{}/cancel/",
        urlencoding::encode(context_type),
        urlencoding::encode(context_id),
        urlencoding::encode(chat_id),
    )
}

/// Defensive 2xx-with-error guard for the cancel endpoint.
///
/// The cancel endpoint's HTTP 200 success bodies are
/// `{"success": true, "message": {...}}` or
/// `{"success": true, "no_pending_message": true}` — neither carries a
/// `result` field, so they pass through unchanged. Wire errors (HTTP 406
/// with the flat `{"result": false, "error_message": "...",
/// "error_id": ...}` shape) are converted into `CliError::Api` upstream
/// by `handle_response_raw` + `extract_error`'s flat-envelope fallback,
/// so this function does not normally see them.
///
/// This guard exists for the (currently undocumented) edge case where
/// the server returns HTTP 200 with `result: false` — we recognize all
/// three forms the standard envelope uses (`Bool(false)`, `String("no")`,
/// `Number(0)`) and surface the same `CliError::Api` we'd raise on the
/// wire path, so a future server-side normalization toward the standard
/// envelope cannot silently leak an error body to the renderer as if it
/// were a successful cancel.
fn parse_cancel_response(body: Value) -> Result<Value, CliError> {
    let signals_failure = match body.get("result") {
        Some(Value::Bool(false)) => true,
        Some(Value::String(s)) => s == "no",
        Some(Value::Number(n)) => {
            n.as_u64() == Some(0) || n.as_i64() == Some(0) || n.as_f64() == Some(0.0)
        }
        _ => false,
    };
    if !signals_failure {
        return Ok(body);
    }

    let message = body
        .get("error_message")
        .and_then(Value::as_str)
        .unwrap_or("AI chat cancel rejected by server")
        .to_owned();
    // `error_id` is documented as a numeric ID; accept either a number
    // or a numeric string for forward-compatibility.
    let code = body
        .get("error_id")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0);
    Err(CliError::Api(ApiError {
        code,
        error_code: None,
        message,
        http_status: 406,
        details: None,
    }))
}

/// Cancel an in-progress AI chat message.
///
/// `POST /workspace/{workspace_id}/ai/agent/{chat_id}/cancel/`
/// `POST /share/{share_id}/ai/agent/{chat_id}/cancel/`
///
/// `context_type` must be either `"workspace"` or `"share"`; any other
/// value is rejected before a request is issued so a typo cannot mis-route
/// and silently hit the wrong endpoint. All three IDs are trimmed of
/// surrounding whitespace and rejected if empty after trimming. The
/// endpoint is idempotent — when no non-terminal message exists the
/// server still returns HTTP 200 with `no_pending_message: true` (success
/// from the user's perspective, not an error), and that success body is
/// returned to the caller verbatim.
pub async fn cancel_message(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    chat_id: &str,
) -> Result<Value, CliError> {
    if !matches!(context_type, "workspace" | "share") {
        return Err(CliError::Parse(format!(
            "context_type must be \"workspace\" or \"share\", got {context_type:?}",
        )));
    }
    let context_id = context_id.trim();
    let chat_id = chat_id.trim();
    if context_id.is_empty() {
        return Err(CliError::Parse("context_id must not be empty".to_owned()));
    }
    if chat_id.is_empty() {
        return Err(CliError::Parse("chat_id must not be empty".to_owned()));
    }
    let path = build_cancel_path(context_type, context_id, chat_id);
    // The cancel endpoint's body is documented as **Empty**, so send a
    // body-less POST rather than a JSON `{}` — `post_empty_raw` sets
    // no `Content-Type` and no payload. Its HTTP-200 success bodies don't
    // carry a `result` field, so the standard envelope-unwrap (`post_json` →
    // `handle_response`) would reject them as errors. The raw helper returns
    // the body verbatim on 2xx and routes non-2xx through `extract_error`
    // (which also recognizes the cancel endpoint's flat
    // `error_message` / `error_id` shape).
    let body: Value = client.post_empty_raw(&path).await?;
    parse_cancel_response(body)
}

/// Get message details (used for polling).
///
/// `GET /workspace/{workspace_id}/ai/agent/{chat_id}/message/{message_id}/details/`
pub async fn get_message_details(
    client: &ApiClient,
    workspace_id: &str,
    chat_id: &str,
    message_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/workspace/{}/ai/agent/{}/message/{}/details/",
        urlencoding::encode(workspace_id),
        urlencoding::encode(chat_id),
        urlencoding::encode(message_id),
    );
    client.get(&path).await
}

/// Most chats or messages the server returns in one page.
pub const LIST_PAGE_SIZE: usize = 150;

/// What follows a [`ListPage`], as far as the response shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NextPage {
    /// Nothing was cut and the page was not full.
    None,
    /// More may follow, starting at this offset.
    Offset(u64),
    /// More may exist, but this list accepts no offset.
    Unreachable,
    /// More exist, but the response does not show at which offset.
    UnknownOffset,
}

/// One page of chats or messages.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ListPage {
    /// The response body, with its items cut to the requested limit.
    pub body: Value,
    /// Whether more may follow.
    pub next: NextPage,
}

impl ListPage {
    /// Cut `body[collection].items` to `limit` and work out what follows.
    ///
    /// The server has no `limit` and reports neither a total nor whether more
    /// follow, so a full page is the only sign that the list may go on.
    /// `offset` is `None` for a list that cannot be paged.
    fn new(mut body: Value, collection: &str, limit: Option<u32>, offset: Option<u32>) -> Self {
        let (received, kept) = Self::cut(&mut body, collection, limit);
        let next = if kept > 0 && (kept < received || received >= LIST_PAGE_SIZE) {
            offset.map_or(NextPage::Unreachable, |o| {
                NextPage::Offset(u64::from(o).saturating_add(kept as u64))
            })
        } else {
            NextPage::None
        };
        Self { body, next }
    }

    /// [`Self::new`] for chats of every kind.
    ///
    /// The server takes [`LIST_PAGE_SIZE`] chats from `offset` and then drops
    /// internal ones, so a short page need not be the last, and the next page
    /// starts a whole page size on. Where the last shown chat of a cut page
    /// stands is known only when the page was full, so that none was dropped.
    fn all_kinds(mut body: Value, limit: Option<u32>, offset: Option<u32>) -> Self {
        let (received, kept) = Self::cut(&mut body, "chats", limit);
        let next = match offset {
            _ if kept == 0 => NextPage::None,
            None => NextPage::Unreachable,
            Some(o) if kept < received && received == LIST_PAGE_SIZE => {
                NextPage::Offset(u64::from(o).saturating_add(kept as u64))
            }
            Some(_) if kept < received => NextPage::UnknownOffset,
            Some(o) => NextPage::Offset(u64::from(o).saturating_add(LIST_PAGE_SIZE as u64)),
        };
        Self { body, next }
    }

    /// Cut `body[collection].items` to `limit`. Returns how many items the
    /// server sent and how many are left.
    fn cut(body: &mut Value, collection: &str, limit: Option<u32>) -> (usize, usize) {
        let Some(list) = body.get_mut(collection).and_then(Value::as_object_mut) else {
            return (0, 0);
        };
        let Some(items) = list.get_mut("items").and_then(Value::as_array_mut) else {
            return (0, 0);
        };
        let received = items.len();
        if let Some(limit) = limit {
            items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        }
        let kept = items.len();
        if kept < received {
            // `count` is the number of items returned.
            list.insert("count".to_owned(), Value::from(kept));
        }
        (received, kept)
    }

    /// One line saying that more may exist and how to get it, or `None`.
    /// `offset_arg` is how the caller spells the offset, up to its value
    /// (`--offset ` or `offset=`).
    #[must_use]
    pub fn notice(&self, offset_arg: &str) -> Option<String> {
        match self.next {
            NextPage::None => None,
            NextPage::Offset(next) => Some(format!(
                "more results may exist; next page: {offset_arg}{next}"
            )),
            NextPage::Unreachable => Some(format!(
                "more results may exist; this list shows at most {LIST_PAGE_SIZE} and cannot be \
                 paged"
            )),
            NextPage::UnknownOffset => Some(
                "more results exist, but a list of kind `all` that was cut by a limit has no \
                 known next offset; leave out the limit, or list the kinds `user` and `agent` \
                 separately"
                    .to_owned(),
            ),
        }
    }
}

/// Append a page offset to a list path. The offset is a **path segment**: the
/// list endpoints ignore an `?offset=` query parameter and answer page 1.
fn with_offset(base: String, offset: Option<u32>) -> String {
    match offset {
        // The bare path is page 1.
        None | Some(0) => base,
        Some(o) => format!("{base}{o}"),
    }
}

/// List messages in a chat, oldest first, up to [`LIST_PAGE_SIZE`] a page.
///
/// `GET /{context_type}/{context_id}/ai/agent/{chat_id}/messages/list/[{offset}]`
///
/// `limit` is applied here, to the returned items: the endpoint has none.
pub async fn list_messages(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    chat_id: &str,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<ListPage, CliError> {
    let sub = messages_list_path(chat_id, offset);
    let body = ai_api(client, context_type, context_id, &sub, "GET", None, None).await?;
    Ok(ListPage::new(
        body,
        "messages",
        limit,
        Some(offset.unwrap_or(0)),
    ))
}

/// The list-messages path below `/ai/`.
fn messages_list_path(chat_id: &str, offset: Option<u32>) -> String {
    with_offset(
        format!("agent/{}/messages/list/", urlencoding::encode(chat_id)),
        offset,
    )
}

/// Optional filters for [`list_chats`].
///
/// Mirrors the `/ai/agent/list/` query surface in the published API docs:
/// - `kind` — `user` (default), `agent`, or `all`.
/// - `deleted` — when `true`, the `/deleted` path variant is requested
///   instead.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct ListChatsOptions {
    /// Maximum number of chats to return, applied to the returned page.
    pub limit: Option<u32>,
    /// Number of chats to skip. Not available with `deleted`.
    pub offset: Option<u32>,
    /// Filter by chat kind: `user`, `agent`, or `all`. `None` defers to the
    /// server default (`user`).
    pub kind: Option<String>,
    /// List soft-deleted chats via the `/deleted` path variant.
    pub deleted: bool,
}

impl ListChatsOptions {
    /// Construct options carrying only `limit`/`offset` (no `kind` filter,
    /// not deleted). Provided because the `#[non_exhaustive]` attribute
    /// prevents struct-literal construction from other crates.
    #[must_use]
    pub fn paged(limit: Option<u32>, offset: Option<u32>) -> Self {
        Self {
            limit,
            offset,
            kind: None,
            deleted: false,
        }
    }
}

/// List the chats of a workspace or share, up to [`LIST_PAGE_SIZE`] a page.
///
/// `GET /{context_type}/{context_id}/ai/agent/list/[{offset}]`, or
/// `.../ai/agent/list/deleted` when `options.deleted` is set. Both use the same
/// path segment, so an offset with `deleted` is refused before any request.
/// `kind` (`user`/`agent`/`all`) is a query parameter.
pub async fn list_chats(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    options: &ListChatsOptions,
) -> Result<ListPage, CliError> {
    let paged = options.offset.is_some_and(|o| o > 0);
    if options.deleted && paged {
        return Err(CliError::Parse(
            "deleted chats cannot be paged: leave out the offset".to_owned(),
        ));
    }
    let sub = if options.deleted {
        "agent/list/deleted".to_owned()
    } else {
        with_offset("agent/list/".to_owned(), options.offset)
    };
    let params = options
        .kind
        .as_ref()
        .map(|k| HashMap::from([("kind".to_owned(), k.clone())]));
    let body = ai_api(
        client,
        context_type,
        context_id,
        &sub,
        "GET",
        None,
        params.as_ref(),
    )
    .await?;
    let offset = (!options.deleted).then(|| options.offset.unwrap_or(0));
    Ok(if options.kind.as_deref() == Some("all") {
        ListPage::all_kinds(body, options.limit, offset)
    } else {
        ListPage::new(body, "chats", options.limit, offset)
    })
}

/// List AI token-usage transactions for a workspace.
///
/// `GET /workspace/{workspace_id}/ai/transactions/`
///
/// Returns up to 40 most-recent transactions. **Workspace-only** — the
/// published API docs list no share equivalent; the caller is responsible for
/// rejecting a share context before calling this.
pub async fn transactions(client: &ApiClient, workspace_id: &str) -> Result<Value, CliError> {
    let path = format!(
        "/workspace/{}/ai/transactions/",
        urlencoding::encode(workspace_id),
    );
    client.get(&path).await
}

/// AI-generate a title, description, and display type for a share.
///
/// `POST /share/{share_id}/ai/autotitle/`
///
/// **Share-only** per the published API docs; the caller must reject a
/// workspace context before calling this. The optional `user_context` form
/// field guides generation. Generated values are applied directly to the
/// share server-side, and each call runs the model again, so the request is
/// sent once.
pub async fn autotitle(
    client: &ApiClient,
    share_id: &str,
    user_context: Option<&str>,
) -> Result<Value, CliError> {
    let path = format!("/share/{}/ai/autotitle/", urlencoding::encode(share_id),);
    let mut form = HashMap::new();
    if let Some(c) = user_context {
        form.insert("user_context".to_owned(), c.to_owned());
    }
    client
        .post_no_replay(
            &path,
            &form,
            "Check the share's title and description before you retry: they may already have been \
             generated, and every run uses credits.",
        )
        .await
}

/// Get full details (and history) for a single chat.
///
/// `GET /{context_type}/{context_id}/ai/agent/{chat_id}/details/`
///
/// `context_type` must be `workspace` or `share`; any other value is rejected
/// before a request is issued so a typo cannot mis-route.
pub async fn chat_details(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    chat_id: &str,
) -> Result<Value, CliError> {
    let path = agent_chat_path(context_type, context_id, chat_id, "details/")?;
    client.get(&path).await
}

/// Rename a chat.
///
/// `POST /{context_type}/{context_id}/ai/agent/{chat_id}/update/` with a
/// **form-encoded** `name` field. The chat `kind` is immutable and any `kind`
/// in the body is ignored server-side.
pub async fn update_chat(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    chat_id: &str,
    name: &str,
) -> Result<Value, CliError> {
    let path = agent_chat_path(context_type, context_id, chat_id, "update/")?;
    let mut form = HashMap::new();
    form.insert("name".to_owned(), name.to_owned());
    client.post(&path, &form).await
}

/// Publish a private chat (make it public).
///
/// `POST /{context_type}/{context_id}/ai/agent/{chat_id}/publish/`. The body
/// is empty — an empty form is sent.
pub async fn publish_chat(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    chat_id: &str,
) -> Result<Value, CliError> {
    let path = agent_chat_path(context_type, context_id, chat_id, "publish/")?;
    let form: HashMap<String, String> = HashMap::new();
    client.post(&path, &form).await
}

/// Soft-delete a chat.
///
/// `DELETE /{context_type}/{context_id}/ai/agent/{chat_id}/`. Deleted chats
/// can still be listed via the `/deleted` list variant.
pub async fn delete_chat(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    chat_id: &str,
) -> Result<Value, CliError> {
    let path = agent_chat_path(context_type, context_id, chat_id, "")?;
    client.delete(&path).await
}

/// Build a `/{context_type}/{context_id}/ai/agent/{chat_id}/{suffix}` path.
///
/// `context_type` is whitelisted to `workspace`/`share` so a typo cannot
/// mis-route to an unintended endpoint; the IDs are trimmed and rejected if
/// empty, then URL-encoded. `suffix` is appended verbatim (already a trusted
/// literal at every call site, e.g. `details/`, `update/`, `publish/`, or
/// `""` for the bare chat path).
fn agent_chat_path(
    context_type: &str,
    context_id: &str,
    chat_id: &str,
    suffix: &str,
) -> Result<String, CliError> {
    if !matches!(context_type, "workspace" | "share") {
        return Err(CliError::Parse(format!(
            "context_type must be \"workspace\" or \"share\", got {context_type:?}",
        )));
    }
    let context_id = context_id.trim();
    let chat_id = chat_id.trim();
    if context_id.is_empty() {
        return Err(CliError::Parse("context_id must not be empty".to_owned()));
    }
    if chat_id.is_empty() {
        return Err(CliError::Parse("chat_id must not be empty".to_owned()));
    }
    Ok(format!(
        "/{}/{}/ai/agent/{}/{suffix}",
        urlencoding::encode(context_type),
        urlencoding::encode(context_id),
        urlencoding::encode(chat_id),
    ))
}

// ─── Chat attachments (workspace chats only) ────────────────────────────────
//
// A file from outside the workspace is uploaded with no storage destination
// (see `crate::api::upload::UploadTarget::Unplaced`), claimed here as an unsent
// draft attachment, then sent on a turn in the `uploads` array (see
// [`build_uploads`]). Contract: "Chat Attachments (Uploaded Files)" in the
// published API reference, https://api.fast.io/current/llms/full/.

/// File extensions a chat attachment may have (compared case-insensitively).
/// The server takes the type from the extension.
pub const CHAT_ATTACHMENT_EXTENSIONS: [&str; 11] = [
    "pdf", "png", "jpg", "jpeg", "gif", "webp", "txt", "md", "csv", "docx", "xlsx",
];

/// Largest chat attachment, in bytes (50 MB). The organization's own per-file
/// upload limit can be lower; the server enforces that one.
pub const CHAT_ATTACHMENT_MAX_BYTES: u64 = 50 * 1024 * 1024;

/// Most files one turn may carry. Attachments share this budget with
/// workspace file references, so the server can still refuse a smaller set.
pub const CHAT_ATTACHMENT_MAX_PER_TURN: usize = 20;

/// How many files a turn carries toward the per-turn limit, as far as the
/// client can tell: the distinct file node ids in `files_scope` and
/// `files_attach`, the distinct attachment ids in `uploads`, and
/// `extra_attachments` files not yet uploaded. Folder references are not
/// counted (their contents are resolved by the server), so the server can
/// still refuse a turn this count allows.
#[must_use]
pub fn turn_file_count(scope: &ChatScope, extra_attachments: usize) -> usize {
    let mut files: Vec<&str> = Vec::new();
    for csv in [scope.files_scope.as_deref(), scope.files_attach.as_deref()]
        .into_iter()
        .flatten()
    {
        for entry in csv.split(',') {
            let node = entry.split_once(':').map_or(entry, |(n, _)| n).trim();
            if !node.is_empty() && !files.contains(&node) {
                files.push(node);
            }
        }
    }
    let mut uploads: Vec<&str> = Vec::new();
    for id in &scope.uploads {
        let id = id.trim();
        if !id.is_empty() && !uploads.contains(&id) {
            uploads.push(id);
        }
    }
    files.len() + uploads.len() + extra_attachments
}

/// Check a local file's name and size against the chat attachment rules
/// before anything is uploaded.
///
/// # Errors
/// A user-facing message naming the rule the file breaks.
pub fn check_chat_attachment(filename: &str, size: u64) -> Result<(), String> {
    let ext = std::path::Path::new(filename)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .map(str::to_ascii_lowercase);
    let allowed = ext
        .as_deref()
        .is_some_and(|e| CHAT_ATTACHMENT_EXTENSIONS.contains(&e));
    if !allowed {
        return Err(format!(
            "{filename}: this file type cannot be attached to a chat. Allowed types: {}",
            CHAT_ATTACHMENT_EXTENSIONS.join(", ")
        ));
    }
    if size > CHAT_ATTACHMENT_MAX_BYTES {
        return Err(format!(
            "{filename}: {size} bytes is larger than the 50 MB chat attachment limit"
        ));
    }
    Ok(())
}

/// `/workspace/{ws}/ai/agent/uploads/{attachment_id}/{suffix}`, or the bare
/// collection path when `attachment_id` is `None`. Ids are trimmed, rejected
/// when empty, and URL-encoded.
fn attachment_path(
    workspace_id: &str,
    attachment_id: Option<&str>,
    suffix: &str,
) -> Result<String, CliError> {
    let workspace_id = workspace_id.trim();
    if workspace_id.is_empty() {
        return Err(CliError::Parse("workspace id must not be empty".to_owned()));
    }
    let base = format!(
        "/workspace/{}/ai/agent/uploads/",
        urlencoding::encode(workspace_id)
    );
    let Some(id) = attachment_id else {
        return Ok(base);
    };
    let id = id.trim();
    if id.is_empty() {
        return Err(CliError::Parse(
            "attachment id must not be empty".to_owned(),
        ));
    }
    Ok(format!("{base}{}/{suffix}", urlencoding::encode(id)))
}

/// Recovery hint for a chat attachment error code.
///
/// Applied ONLY to responses from the attachment routes and to turns that
/// actually sent `uploads`, so a six-digit code reused elsewhere by the
/// platform cannot pick up this wording.
#[must_use]
pub fn chat_attachment_hint(code: u32) -> Option<&'static str> {
    use crate::error as e;
    match code {
        187_126 => Some(e::HINT_ATTACHMENT_UPLOAD_NOT_FOUND),
        113_755 => Some(e::HINT_ATTACHMENT_UPLOAD_NOT_COMPLETE),
        154_078 => Some(e::HINT_ATTACHMENT_UPLOAD_HAS_DESTINATION),
        194_751 => Some(e::HINT_ATTACHMENT_UPLOAD_WRONG_ORG),
        119_410 => Some(e::HINT_ATTACHMENT_UPLOAD_EXPIRED),
        183_587 => Some(e::HINT_ATTACHMENT_UPLOAD_TOO_LARGE_TO_CLAIM),
        185_401 => Some(e::HINT_ATTACHMENT_TOO_LARGE),
        165_586 => Some(e::HINT_ATTACHMENT_OVER_PLAN),
        177_608 => Some(e::HINT_ATTACHMENT_TYPE),
        118_953 => Some(e::HINT_ATTACHMENT_UNAVAILABLE),
        105_884 => Some(e::HINT_ATTACHMENT_SEND_NOT_FOUND),
        193_858 => Some(e::HINT_ATTACHMENT_OTHER_CHAT),
        127_688 => Some(e::HINT_ATTACHMENT_TURN_LIMIT),
        140_994 => Some(e::HINT_ATTACHMENT_REFERENCES),
        196_878 => Some(e::HINT_ATTACHMENT_MALFORMED),
        138_530 => Some(e::HINT_ATTACHMENT_LOAD_RETRY),
        138_458 | 108_629 => Some(e::HINT_ATTACHMENT_CHANGED_DURING_SEND),
        157_519 => Some(e::HINT_ATTACHMENT_SHARE_CHAT),
        173_179 => Some(e::HINT_ATTACHMENT_NOT_FOUND),
        164_095 => Some(e::HINT_ATTACHMENT_ALREADY_SENT),
        110_152 | 171_351 | 135_510 | 122_250 => Some(e::HINT_ATTACHMENT_PROMOTE_DESTINATION),
        _ => None,
    }
}

/// Re-hint an attachment-route error with [`chat_attachment_hint`]; any other
/// error passes through unchanged.
#[must_use]
pub fn map_chat_attachment_error(err: CliError) -> CliError {
    match err {
        CliError::Api(api) => match chat_attachment_hint(api.code) {
            Some(hint) => CliError::MappedApi {
                api,
                hint: Some(hint),
            },
            None => CliError::Api(api),
        },
        other => other,
    }
}

/// Claim a completed, destination-less upload session as a chat attachment
/// (an unsent draft visible only to the caller). Idempotent per session.
///
/// `POST /workspace/{workspace_id}/ai/agent/uploads/` with form `upload_id`.
/// Must run within about three minutes of the upload completing.
pub async fn claim_attachment(
    client: &ApiClient,
    workspace_id: &str,
    upload_id: &str,
) -> Result<Value, CliError> {
    let upload_id = upload_id.trim();
    if upload_id.is_empty() {
        return Err(CliError::Parse("upload id must not be empty".to_owned()));
    }
    let path = attachment_path(workspace_id, None, "")?;
    let mut form = HashMap::new();
    form.insert("upload_id".to_owned(), upload_id.to_owned());
    client
        .post(&path, &form)
        .await
        .map_err(map_chat_attachment_error)
}

/// The attachment id in a claim response (`attachment.id`).
#[must_use]
pub fn claimed_attachment_id(resp: &Value) -> Option<String> {
    resp.get("attachment")
        .or_else(|| resp.get("response").and_then(|r| r.get("attachment")))
        .and_then(|a| a.get("id"))
        .and_then(|id| match id {
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
}

/// Remove one of the caller's unsent draft attachments.
///
/// `DELETE /workspace/{workspace_id}/ai/agent/uploads/{attachment_id}/`
pub async fn remove_attachment(
    client: &ApiClient,
    workspace_id: &str,
    attachment_id: &str,
) -> Result<Value, CliError> {
    let path = attachment_path(workspace_id, Some(attachment_id), "")?;
    client
        .delete(&path)
        .await
        .map_err(map_chat_attachment_error)
}

/// Save a copy of an attachment into a workspace folder (`root` for the top
/// level) as an ordinary file.
///
/// `POST /workspace/{workspace_id}/ai/agent/uploads/{attachment_id}/promote/`
/// with form `parent_id`.
///
/// Not idempotent: every promote that reaches the server saves another copy
/// (renamed on a name clash). So this is exactly one request on the wire — no
/// retry and no redirect — and a transport failure, a 5xx or an unfollowed
/// redirect leaves the outcome unknown to the caller.
pub async fn promote_attachment(
    client: &ApiClient,
    workspace_id: &str,
    attachment_id: &str,
    parent_id: &str,
) -> Result<Value, CliError> {
    let parent_id = parent_id.trim();
    if parent_id.is_empty() {
        return Err(CliError::Parse(
            "parent folder must not be empty".to_owned(),
        ));
    }
    let path = attachment_path(workspace_id, Some(attachment_id), "promote/")?;
    let mut form = HashMap::new();
    form.insert("parent_id".to_owned(), parent_id.to_owned());
    client
        .post_once_no_redirect(&path, &form)
        .await
        .map_err(map_chat_attachment_error)
}

/// Download an attachment's bytes to `output_path`.
///
/// `GET /workspace/{workspace_id}/ai/agent/uploads/{attachment_id}/read/` with
/// the bearer token, on a client that never follows a redirect and refuses a
/// JSON body in place of the file. A failed download leaves no partial file,
/// and an existing file at `output_path` is never replaced (an `AlreadyExists`
/// I/O error instead).
pub async fn download_attachment(
    client: &ApiClient,
    workspace_id: &str,
    attachment_id: &str,
    output_path: &std::path::Path,
) -> Result<u64, CliError> {
    let path = attachment_path(workspace_id, Some(attachment_id), "read/")?;
    client
        .download_file_stream_strict_no_clobber(&path, output_path)
        .await
        .map_err(map_chat_attachment_error)
}

/// Request a two-hour read token for an attachment, for a plain browser link.
///
/// `GET /workspace/{workspace_id}/ai/agent/uploads/{attachment_id}/requestread/`
pub async fn request_attachment_read(
    client: &ApiClient,
    workspace_id: &str,
    attachment_id: &str,
) -> Result<Value, CliError> {
    let path = attachment_path(workspace_id, Some(attachment_id), "requestread/")?;
    client.get(&path).await.map_err(map_chat_attachment_error)
}

/// The browser link for an attachment read token: the `read/` route with
/// `token` (and `inline=1` when asked) in the query string.
///
/// # Errors
/// When either id is empty or is not a valid path segment.
pub fn attachment_read_url(
    api_base: &str,
    workspace_id: &str,
    attachment_id: &str,
    token: &str,
    inline: bool,
) -> Result<String, CliError> {
    let path = attachment_path(workspace_id, Some(attachment_id), "read/")?;
    let mut url = crate::request_path::request_url(
        api_base,
        &format!("{path}?token={}", urlencoding::encode(token)),
    )?;
    if inline {
        url.push_str("&inline=1");
    }
    Ok(url)
}

// There is intentionally NO search builder in this module. Search is not an AI
// endpoint: the unified grouped-bucket search (`api::search`, `/search/`) is
// the primary surface, and `api::storage::search_files` is the flat
// filename/content leg. Do not add a third one here.

/// Generic AI API call that supports both workspace and share context.
///
/// Routes to `/{context_type}/{context_id}/ai/{sub_path}`. POST bodies sent
/// through this helper are **JSON**; the `/ai/agent/` create/send
/// endpoints require form encoding, so those callers must use
/// [`ai_api_form`] instead. This helper remains for the GET/DELETE actions
/// (list/details/messages/delete) and the genuinely-JSON-free POSTs
/// (publish/autotitle) where the server tolerates an empty/JSON body.
#[allow(clippy::implicit_hasher)]
pub async fn ai_api(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    sub_path: &str,
    method: &str,
    body: Option<&Value>,
    params: Option<&HashMap<String, String>>,
) -> Result<Value, CliError> {
    let path = format!(
        "/{}/{}/ai/{}",
        urlencoding::encode(context_type),
        urlencoding::encode(context_id),
        sub_path,
    );
    match method {
        "POST" => {
            if let Some(b) = body {
                client.post_json(&path, b).await
            } else {
                client.post_json(&path, &serde_json::json!({})).await
            }
        }
        "DELETE" => client.delete(&path).await,
        _ => {
            if let Some(p) = params {
                client.get_with_params(&path, p).await
            } else {
                client.get(&path).await
            }
        }
    }
}

/// Form-encoded POST variant of [`ai_api`] for the workspace/share-context
/// `/ai/agent/` create + follow-up message endpoints, which read
/// `application/x-www-form-urlencoded` bodies per the published API docs.
#[allow(clippy::implicit_hasher)]
pub async fn ai_api_form(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    sub_path: &str,
    form: &HashMap<String, String>,
) -> Result<Value, CliError> {
    let path = format!(
        "/{}/{}/ai/{}",
        urlencoding::encode(context_type),
        urlencoding::encode(context_id),
        sub_path,
    );
    client.post(&path, form).await
}

/// Per-call-site `error.code` values the agent send/create endpoints return
/// when the conversation exceeds the size cap (`Result::STATE_TOO_LARGE` →
/// `APP_CONFLICT` → HTTP 409): workspace continue-message, workspace
/// new-thread, share continue-message, share new-thread. All four are HTTP 409
/// (source: the Ripley SSE wire contract, §4). Shared by the CLI
/// `map_ai_send_error` and the MCP `ai_send_error_text` so the two
/// error-mapping paths cannot drift out of sync.
pub const CONVERSATION_TOO_LARGE_CODES: [u32; 4] = [168_116, 153_795, 148_135, 144_657];

/// Whether a failed create or message send may still have created the turn, so
/// that only a retry with the same idempotency key avoids a second one.
///
/// Such a send is repeated automatically, so the last failure says nothing
/// about the earlier attempts: a rate limit or a refused connection counts too.
/// A 4xx answer, or a request that could not be built, does not.
#[must_use]
pub fn send_outcome_unknown(err: &CliError) -> bool {
    match err {
        CliError::Http(e) => !e.is_builder(),
        // Such as a 4xx page from a gateway.
        CliError::Parse(_) => !unparseable_response_status(err)
            .is_some_and(|status| (400..500).contains(&status) && !matches!(status, 408 | 429)),
        CliError::RateLimit { .. } | CliError::OutcomeUnknown { .. } => true,
        CliError::Api(api) => match api.http_status {
            // A success status whose body is not a valid answer.
            200..=299 => api.code == 0 && api.error_code.is_none(),
            408 | 429 => true,
            status => status >= 500,
        },
        _ => false,
    }
}

/// Whether a failed create or message send went out at all, so that an earlier
/// automatic attempt may have created the turn whatever the last answer says.
/// Only an error from before the first attempt rules that out.
#[must_use]
pub fn send_was_attempted(err: &CliError) -> bool {
    match err {
        CliError::Http(e) => !e.is_builder(),
        CliError::Auth(_)
        | CliError::Config(_)
        | CliError::Io(_)
        | CliError::InvalidHeaderValue { .. } => false,
        _ => true,
    }
}

/// Return the message-detail object inside a message-details body, handling
/// BOTH the workspace `message` wrapper and the share `turn` wrapper.
///
/// A workspace ask returns `{message: {state, text, response, actions, …}}`
/// while a SHARE ask returns `{turn: {state, …}}`; the published API docs
/// state: "The message detail is returned under a `message` object (a `turn`
/// object on the share endpoint)." When neither wrapper is present (an
/// already-unwrapped or bare detail) the top-level body is returned unchanged.
/// Centralizing the wrapper rule here keeps the CLI `ask`/render and MCP `ask`
/// paths from each re-deriving — and drifting on — it; without it a share
/// `needs_input` turn's `state` is never read (no `message` key), so the wait
/// loop polls to a misleading timeout and the clarification is missed.
#[must_use]
pub fn message_detail(msg_data: &Value) -> &Value {
    msg_data
        .get("message")
        .or_else(|| msg_data.get("turn"))
        .unwrap_or(msg_data)
}

/// Is an agent TURN `status` terminal (the poll/wait loop should stop)?
///
/// **Turn statuses only.** The name says `turn` deliberately: `errored` below is
/// tolerated here, and `errored` is a metadata-job status that the published API
/// docs describe as *sometimes non-terminal* — a retryable extract-all failure
/// publishes `errored` with a `completed_at` and then resumes under the same
/// `job_id`. This predicate is safe only because its callers are the two AI wait
/// loops; pointing it at a job poll would be wrong.
///
/// The documented set is `pending` / `running` (non-terminal) and `complete`,
/// `failed`, `cancelled`, `lost`, `needs_input` (terminal). Plus `errored`,
/// which is NOT a documented turn status; see the match body.
///
/// **Terminal does not mean successful.** Four of the six terminal values
/// carry no answer. A caller that maps every terminal status onto a
/// "here is your answer" rendering will present `{"response": ""}` as a finished
/// reply. Pair this with [`is_failed_state`].
#[must_use]
pub fn is_terminal_turn_status(state: &str) -> bool {
    matches!(
        state,
        // The documented set: `pending`/`running` are non-terminal, the rest
        // are terminal.
        "complete" | "failed" | "cancelled" | "lost" | "needs_input"
        // NOT a documented turn status — `errored` belongs to metadata jobs.
        // Retained deliberately: treating it as terminal can only end a poll
        // early for a value the server does not send, whereas dropping it
        // could poll a real one to a timeout if some deployment still emits
        // it.
        | "errored"
    )
}

/// Is a terminal turn status one that carries **no answer**?
///
/// `failed`, `cancelled` and `lost` are documented terminal statuses that end
/// a turn without producing a reply; `errored` is included for the same reason
/// [`is_terminal_turn_status`] tolerates it.
/// `needs_input` is deliberately **excluded** — it is a non-answer too, but it
/// carries a clarifying question and already has its own rendering.
///
/// Exists because "terminal" and "successful" are not the same question, and
/// conflating them is how a cancelled turn renders as an empty success.
#[must_use]
pub fn is_failed_state(state: &str) -> bool {
    matches!(state, "failed" | "cancelled" | "lost" | "errored")
}

/// Read a turn's processing status from a message-detail object.
///
/// **The field is `status`, not `state`.** The published API docs are explicit:
/// "There is no `state`, `personality`, `response`, `author_name`, or top-level
/// `text`/`citations`/`events` field … the processing state is `status`."
///
/// A client that reads `state` instead sees `""` on every poll, so
/// [`is_terminal_turn_status`] never matches and **every `ripley ask` runs its
/// full wait budget and reports a timeout even for an answer that finished in
/// seconds**.
///
/// `state` is still accepted as a legacy fallback — it costs nothing and keeps
/// an older deployment working — but `status` wins when both are present.
///
/// Accepts a **string or a numeric** JSON value, because the platform returns
/// some scalars either way. Both the CLI wait loop and the MCP one call this, so
/// the two stay in lockstep by construction rather than by two helpers that have
/// to be kept matching.
#[must_use]
pub fn turn_status(msg: &Value) -> String {
    fn scalar(v: &Value) -> Option<String> {
        match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        }
    }
    msg.get("status")
        .and_then(scalar)
        .or_else(|| msg.get("state").and_then(scalar))
        .unwrap_or_default()
}

/// The status of the turn in the reply to a chat create, when that turn has
/// already ended: a repeated idempotency key returns the original turn.
#[must_use]
pub fn ended_turn_status(create_reply: &Value) -> Option<String> {
    let status = turn_status(message_detail(create_reply));
    is_terminal_turn_status(&status).then_some(status)
}

/// Extract the answer text from a completed turn.
///
/// The answer lives at **`result.answer`** — the published API docs describe
/// `result` as the "Decompressed answer blob: `answer`, `references`,
/// `citations`, `truncated`". The `text`, `response.text` and bare `text`
/// locations probed by older clients do not exist on this contract, so a wait
/// loop that reads only those renders an empty answer.
///
/// `result.answer` is an ordered array of content parts — text segments
/// `{type: "text", value}` and inline reference pills
/// `{type: "reference", reference_type, id, text}` — which are joined in order,
/// each pill rendered as its display text. A plain-string `answer` (older
/// deployments) is still accepted, and the legacy locations are retained as
/// fallbacks after `result.answer`.
#[must_use]
pub fn extract_answer_text(msg_data: &Value, msg: &Value) -> String {
    let answer = msg.get("result").and_then(|r| r.get("answer"));
    if let Some(parts) = answer.and_then(Value::as_array) {
        return answer_parts_text(parts);
    }
    answer
        .and_then(Value::as_str)
        .or_else(|| msg_data.get("text").and_then(Value::as_str))
        .or_else(|| {
            msg.get("response")
                .and_then(|r| r.get("text"))
                .and_then(Value::as_str)
        })
        .or_else(|| msg.get("text").and_then(Value::as_str))
        .unwrap_or_default()
        .to_owned()
}

/// Join `result.answer` content parts into plain text: a text segment
/// contributes its `value`, a reference pill its display `text`, and any other
/// part type is skipped.
fn answer_parts_text(parts: &[Value]) -> String {
    let mut out = String::new();
    for part in parts {
        let piece = match part.get("type").and_then(Value::as_str) {
            Some("text") => part.get("value").and_then(Value::as_str),
            Some("reference") => part.get("text").and_then(Value::as_str),
            _ => None,
        };
        if let Some(piece) = piece {
            out.push_str(piece);
        }
    }
    out
}

/// Whether the server marked the answer as truncated (`result.truncated`).
///
/// The published API docs say to surface this so users know the answer is
/// incomplete.
#[must_use]
pub fn answer_was_truncated(msg: &Value) -> bool {
    msg.get("result")
        .and_then(|r| r.get("truncated"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Whether the reply stopped at its per-reply step budget
/// (`result.turn_limit_reached`).
///
/// Only a `normal`-effort reply can set it. The answer may be incomplete, but
/// the chat is intact: an ordinary follow-up message in the same chat (e.g.
/// `Continue`) lets the assistant pick up where it left off. Missing or
/// non-boolean reads as `false` (turns created before the field existed).
#[must_use]
pub fn turn_limit_reached(msg: &Value) -> bool {
    msg.get("result")
        .and_then(|r| r.get("turn_limit_reached"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// The effort a turn was sent with (`query.effort`), when the server echoed one.
#[must_use]
pub fn turn_effort(msg: &Value) -> Option<&str> {
    msg.get("query")
        .and_then(|q| q.get("effort"))
        .and_then(Value::as_str)
        .filter(|e| !e.is_empty())
}

/// Extract the clarifying question from a `needs_input` agent message-details
/// body, if present.
///
/// A `needs_input` turn carries a single clarifying question instead of a full
/// answer. The question lives in a `clarification` object
/// (`{type, question}`), present at one of several locations checked in
/// priority order:
/// 1. the envelope-unwrapped top level (`clarification`),
/// 2. the message-detail object — `message` (workspace) or `turn` (share), via
///    [`message_detail`] — at `.clarification`,
/// 3. the service-level `result.clarification` REST-detail recovery path
///    (the Ripley SSE contract §2 — distinct from the
///    `{result:"yes"|"no"}` envelope the client already unwraps),
/// 4. the detail's `response.clarification`,
/// 5. a bare `question` field on the turn (top level or nested) — the share
///    `turn` may carry the clarifying question this way.
///
/// Returns the first non-empty `question` string, or `None` when none is
/// present.
///
/// Note: `message.text` is deliberately NOT consulted — that is the user's
/// ORIGINAL question, not the assistant's clarifying question.
#[must_use]
pub fn extract_clarification_question(msg_data: &Value) -> Option<String> {
    /// Pull a non-empty `clarification.question` string off a JSON object.
    fn clarification_q(v: &Value) -> Option<&str> {
        v.get("clarification")
            .and_then(|c| c.get("question"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    }
    /// Pull a non-empty bare `question` string off a JSON object.
    fn bare_q(v: &Value) -> Option<&str> {
        v.get("question")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    }

    let msg = message_detail(msg_data);
    // The documented location is probed first: with the legacy candidates
    // ahead of it, a payload carrying both a stale top-level `clarification`
    // and the current `result.clarification` returns the stale one. Correct
    // precedence is documented-then-legacy, not the order the probes were
    // historically added in.
    msg.get("result")
        .and_then(clarification_q)
        .or_else(|| msg_data.get("result").and_then(clarification_q))
        .or_else(|| clarification_q(msg_data))
        .or_else(|| clarification_q(msg))
        .or_else(|| msg.get("response").and_then(clarification_q))
        // Fallback: a bare `question` field on the turn (top level or nested).
        .or_else(|| bare_q(msg_data))
        .or_else(|| bare_q(msg))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {

    /// The key must be unique, non-empty, and inside the documented ceiling.
    ///
    /// The published API docs cap it at 64 characters. A generator that
    /// repeated itself would be worse than none: every turn would collide with
    /// the previous one and the server would replay an unrelated answer.
    #[test]
    fn idempotency_keys_are_unique_and_within_the_documented_limit() {
        let keys: std::collections::HashSet<String> =
            (0..64).map(|_| super::new_idempotency_key()).collect();
        assert_eq!(keys.len(), 64, "keys must not repeat");
        for k in &keys {
            assert!(!k.is_empty(), "a key must not be empty");
            assert!(k.len() <= 64, "key exceeds the 64-char ceiling: {k}");
            assert!(
                k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "key must be URL-safe: {k}"
            );
        }
    }

    #[test]
    fn effort_is_sent_only_when_chosen() {
        let mut form = std::collections::HashMap::new();
        super::insert_effort(&mut form, None);
        assert!(!form.contains_key("effort"), "absent ⇒ server default");
        super::insert_effort(&mut form, Some("high"));
        assert_eq!(form.get("effort").map(String::as_str), Some("high"));
    }

    #[test]
    fn turn_limit_and_effort_are_read_from_the_documented_locations() {
        use serde_json::json;
        let msg = json!({"query": {"text": "q", "effort": "normal"},
                         "result": {"answer": "a", "turn_limit_reached": true}});
        assert!(super::turn_limit_reached(&msg));
        assert_eq!(super::turn_effort(&msg), Some("normal"));
        // Older turns: no flag, no effort ⇒ false / None.
        let old = json!({"query": {"text": "q"}, "result": {"answer": "a"}});
        assert!(!super::turn_limit_reached(&old));
        assert_eq!(super::turn_effort(&old), None);
        assert!(!super::turn_limit_reached(
            &json!({"result": {"turn_limit_reached": 1}})
        ));
    }

    /// An explicitly-supplied key wins; a blank one does NOT become a blank
    /// field, because the server would take "" as a real key and every blank
    /// request would then replay the same turn.
    #[test]
    fn supplied_idempotency_key_wins_and_blank_is_not_sent_as_blank() {
        let mut form = std::collections::HashMap::new();
        super::insert_idempotency_key(&mut form, Some("  reuse-me  "));
        assert_eq!(
            form.get("idempotency_key").map(String::as_str),
            Some("  reuse-me  "),
            "a changed key would name another turn"
        );

        let mut blank = std::collections::HashMap::new();
        super::insert_idempotency_key(&mut blank, Some("   "));
        let generated = blank.get("idempotency_key").expect("a key is still sent");
        assert!(
            !generated.trim().is_empty(),
            "a blank key must be replaced, not sent"
        );
    }

    /// The offset is a path segment: the server ignores `?offset=`.
    #[test]
    fn messages_list_offset_is_a_path_segment() {
        let path = super::messages_list_path;
        assert_eq!(path("chat1", Some(50)), "agent/chat1/messages/list/50");
        assert_eq!(path("chat1", None), "agent/chat1/messages/list/");
        assert_eq!(path("chat1", Some(0)), "agent/chat1/messages/list/");
        assert_eq!(path("c d", Some(7)), "agent/c%20d/messages/list/7");
    }

    fn page_of(n: usize) -> Value {
        let items: Vec<Value> = (0..n).map(|i| json!({"seq": i})).collect();
        json!({"messages": {"count": n, "items": items}})
    }

    #[test]
    fn a_limit_cuts_items_and_count_and_gives_the_next_offset() {
        let page = ListPage::new(page_of(3), "messages", Some(2), Some(10));
        assert_eq!(
            page.body["messages"]["items"],
            json!([{"seq": 0}, {"seq": 1}])
        );
        assert_eq!(page.body["messages"]["count"], json!(2));
        assert_eq!(page.next, NextPage::Offset(12));

        for limit in [None, Some(3), Some(9)] {
            let page = ListPage::new(page_of(3), "messages", limit, Some(0));
            assert_eq!(page.body, page_of(3));
            assert_eq!(page.next, NextPage::None);
        }
        let odd = json!({"unexpected": true});
        let page = ListPage::new(odd.clone(), "messages", Some(1), Some(0));
        assert_eq!((page.body, page.next), (odd, NextPage::None));
    }

    #[test]
    fn a_full_page_says_more_may_exist() {
        let page = ListPage::new(page_of(150), "messages", None, Some(150));
        assert_eq!(
            page.notice("--offset ").as_deref(),
            Some("more results may exist; next page: --offset 300")
        );
        let page = ListPage::new(page_of(149), "messages", None, Some(0));
        assert_eq!(page.notice("--offset "), None);
        // A list without an offset never names one.
        let page = ListPage::new(page_of(150), "messages", None, None);
        let notice = page.notice("offset=").unwrap_or_default();
        assert!(notice.contains("cannot be paged"), "{notice}");
        assert!(!notice.contains("offset="), "{notice}");
    }

    #[test]
    fn a_page_of_every_kind_steps_by_the_server_page_size() {
        let chats = |n: usize| json!({"chats": {"count": n, "items": vec![json!({}); n]}});
        let next = |n, limit, offset| ListPage::all_kinds(chats(n), limit, offset).next;
        assert_eq!(next(149, None, Some(0)), NextPage::Offset(150));
        assert_eq!(next(80, Some(80), Some(150)), NextPage::Offset(300));
        assert_eq!(next(0, None, Some(300)), NextPage::None);
        assert_eq!(next(3, None, None), NextPage::Unreachable);
        assert_eq!(next(9, Some(5), Some(0)), NextPage::UnknownOffset);
        assert_eq!(next(150, Some(5), Some(150)), NextPage::Offset(155));

        let page = ListPage::all_kinds(chats(9), Some(5), Some(0));
        assert_eq!(page.body["chats"]["count"], json!(5));
        let notice = page.notice("--offset ").unwrap_or_default();
        assert!(notice.contains("more results exist"), "{notice}");
        assert!(!notice.contains("--offset"), "{notice}");
    }

    #[test]
    fn only_a_refused_send_has_a_known_outcome() {
        let api = |code, status| CliError::Api(ApiError::new(code, None, "x".to_owned(), status));
        for err in [
            api(0, 502),
            api(1, 500),
            api(0, 200),
            CliError::Parse("cut off".to_owned()),
            CliError::RateLimit {
                retry_after_secs: 1,
            },
        ] {
            assert!(send_outcome_unknown(&err), "{err:?}");
        }
        for err in [api(1, 402), api(1, 406), api(1, 409), api(1, 200)] {
            assert!(!send_outcome_unknown(&err), "{err:?}");
        }
    }

    use super::{
        CONVERSATION_TOO_LARGE_CODES, ChatCreateOptions, ChatScope, ListPage, NextPage,
        agent_chat_path, answer_was_truncated, build_cancel_path, build_references, build_subjects,
        extract_answer_text, extract_clarification_question, is_terminal_turn_status,
        message_detail, parse_cancel_response, send_outcome_unknown, turn_status,
    };
    use crate::error::{ApiError, CliError};
    use serde_json::{Value, json};

    #[test]
    fn is_terminal_turn_status_includes_needs_input() {
        // The documented terminal set. `failed`/`cancelled`/`lost` must be
        // included: a cancelled turn — which is exactly what `ripley cancel`
        // produces — otherwise polls to a misleading timeout. `errored` is not
        // a documented turn status but is tolerated.
        for s in [
            "complete",
            "failed",
            "cancelled",
            "lost",
            "needs_input",
            "errored",
        ] {
            assert!(is_terminal_turn_status(s), "{s} must be terminal");
        }
        // `pending`/`running` are the documented NON-terminal pair.
        for s in [
            "pending",
            "running",
            "ready",
            "in_progress",
            "processing",
            "",
        ] {
            assert!(!is_terminal_turn_status(s), "{s} must NOT be terminal");
        }
    }

    /// The regression this test guards.
    ///
    /// A realistic completed turn as the platform actually sends it: `status`,
    /// no `state`, the answer under `result.answer`, no top-level `text`. A
    /// client that reads `state` (absent ⇒ `""` ⇒ never terminal) and probes
    /// `text`/`response.text` for the answer (also absent) **runs its full
    /// ~300s budget and then reports a timeout for an answer that was already
    /// sitting there**.
    ///
    /// This body contains none of the fields those legacy locations use, which
    /// is the point — it fails against that shape and passes against this one.
    #[test]
    fn a_completed_turn_as_the_platform_sends_it_is_terminal_and_yields_its_answer() {
        let body = json!({
            "message": {
                "id": "am_aBcDeFgH",
                "status": "complete",
                "result": {
                    "answer": "The contract terminates on 30 days' notice.",
                    "citations": [{"node_id": "n1"}],
                    "truncated": false
                }
            }
        });
        let msg = message_detail(&body);

        let status = turn_status(msg);
        assert_eq!(status, "complete", "the field is `status`, not `state`");
        assert!(
            is_terminal_turn_status(&status),
            "a completed turn must end the wait loop"
        );
        assert_eq!(
            extract_answer_text(&body, msg),
            "The contract terminates on 30 days' notice.",
            "the answer lives at result.answer"
        );
        assert!(!answer_was_truncated(msg));
    }

    /// `status` wins over a legacy `state`, and `state` alone still works so an
    /// older deployment is not broken by the fix.
    #[test]
    fn turn_status_prefers_status_and_falls_back_to_state() {
        assert_eq!(turn_status(&json!({"status": "complete"})), "complete");
        assert_eq!(turn_status(&json!({"state": "complete"})), "complete");
        assert_eq!(
            turn_status(&json!({"status": "running", "state": "complete"})),
            "running",
            "`status` is the real field and must win when both are present"
        );
        assert_eq!(turn_status(&json!({})), "");
    }

    /// `result.truncated` means the answer is incomplete and the published API
    /// docs say to surface it; without it a clipped answer is presented as a
    /// whole one.
    #[test]
    fn a_truncated_answer_is_detected() {
        let msg = json!({"result": {"answer": "partial…", "truncated": true}});
        assert!(answer_was_truncated(&msg));
        assert!(!answer_was_truncated(&json!({"result": {"answer": "x"}})));
        assert!(!answer_was_truncated(&json!({})));
    }

    /// The old locations still resolve, after the real one — a deployment that
    /// has not migrated keeps rendering rather than going blank.
    #[test]
    fn legacy_answer_locations_still_resolve_behind_the_real_one() {
        let msg = json!({"response": {"text": "legacy"}});
        assert_eq!(extract_answer_text(&json!({}), &msg), "legacy");
        // But `result.answer` outranks them all.
        let both = json!({"result": {"answer": "current"}, "response": {"text": "legacy"}});
        assert_eq!(extract_answer_text(&json!({}), &both), "current");
    }

    /// The current contract: `result.answer` is an array of content parts.
    /// Text segments and reference pills join in order; unknown parts are
    /// skipped rather than breaking the render.
    #[test]
    fn answer_content_parts_are_joined_in_order() {
        let msg = json!({"result": {"answer": [
            {"type": "text", "value": "See "},
            {"type": "reference", "reference_type": 5, "id": "abc", "text": "report.pdf"},
            {"type": "text", "value": " for details."},
            {"type": "future_kind", "value": "ignored"}
        ]}});
        assert_eq!(
            extract_answer_text(&json!({}), &msg),
            "See report.pdf for details."
        );
        // An empty parts array is an empty answer, not a fallback to legacy.
        let empty = json!({"result": {"answer": []}, "response": {"text": "legacy"}});
        assert_eq!(extract_answer_text(&json!({}), &empty), "");
    }

    #[test]
    fn clarification_from_top_level_object() {
        // The contract's `result.clarification = {type, question}` lands at the
        // envelope-unwrapped top level.
        let body = json!({
            "message": {"state": "needs_input"},
            "clarification": {"type": "clarification", "question": "Which workspace?"},
        });
        assert_eq!(
            extract_clarification_question(&body).as_deref(),
            Some("Which workspace?")
        );
    }

    #[test]
    fn clarification_from_nested_message_object() {
        // A share `turn`/`message`-nested clarification is also found.
        let body = json!({
            "message": {
                "state": "needs_input",
                "clarification": {"question": "Which file version?"},
            },
        });
        assert_eq!(
            extract_clarification_question(&body).as_deref(),
            Some("Which file version?")
        );
    }

    #[test]
    fn clarification_bare_question_fallback() {
        // The turn may carry a bare `question` field (no clarification object).
        let body = json!({"message": {"state": "needs_input"}, "question": "Clarify scope?"});
        assert_eq!(
            extract_clarification_question(&body).as_deref(),
            Some("Clarify scope?")
        );
    }

    #[test]
    fn clarification_ignores_user_question_text_and_returns_none() {
        // `message.text` is the USER's original question, never the clarifying
        // question — it must NOT be surfaced as a clarification.
        let body = json!({
            "message": {"state": "needs_input", "text": "What were Q3 figures?"},
        });
        assert!(extract_clarification_question(&body).is_none());
    }

    #[test]
    fn message_detail_unwraps_message_turn_and_bare() {
        // Workspace detail → `message`; share detail → `turn`; an already
        // unwrapped/bare detail falls back to the top-level body itself.
        let ws = json!({"message": {"state": "complete", "text": "ws"}});
        assert_eq!(
            message_detail(&ws),
            &json!({"state": "complete", "text": "ws"})
        );

        let share = json!({"turn": {"state": "needs_input"}});
        assert_eq!(message_detail(&share), &json!({"state": "needs_input"}));

        // `message` wins over a stray `turn` if (improbably) both are present.
        let both = json!({"message": {"state": "complete"}, "turn": {"state": "x"}});
        assert_eq!(message_detail(&both), &json!({"state": "complete"}));

        let bare = json!({"state": "errored"});
        assert_eq!(message_detail(&bare), &bare);
    }

    #[test]
    fn share_turn_needs_input_is_detected_terminal_via_helpers() {
        // The exact combination the CLI + MCP wait loops compute: unwrap the
        // share `turn` wrapper, then classify its `state`. A share
        // `{turn:{state:"needs_input"}}` must be TERMINAL — without the
        // `message_detail` unwrap, `state` reads empty and the loop polls to a
        // misleading timeout.
        let body = json!({"turn": {"status": "needs_input"}});
        let detail = message_detail(&body);
        // Use the SAME helper the wait loops use: reading `state` off the
        // detail by hand would exercise a path production does not take.
        let state = turn_status(detail);
        assert_eq!(state, "needs_input");
        assert!(
            is_terminal_turn_status(&state),
            "a share needs_input turn must terminate the wait loop"
        );
    }

    /// The contract puts the clarification on the DETAIL's `result`
    /// (`message.result.clarification` / `turn.result.clarification`), not only
    /// on the top-level `result`. A probe that checks the top level alone
    /// discards a real clarifying question and reports that none was included.
    #[test]
    fn clarification_is_found_at_the_documented_detail_result_location() {
        let ws = json!({
            "message": {"status": "needs_input",
                        "result": {"clarification": {"type": "q", "question": "Which quarter?"}}}
        });
        assert_eq!(
            extract_clarification_question(&ws).as_deref(),
            Some("Which quarter?"),
            "workspace: message.result.clarification.question"
        );
        let share = json!({
            "turn": {"status": "needs_input",
                     "result": {"clarification": {"question": "Which contract?"}}}
        });
        assert_eq!(
            extract_clarification_question(&share).as_deref(),
            Some("Which contract?"),
            "share: turn.result.clarification.question"
        );
    }

    #[test]
    fn clarification_from_share_turn_wrapper() {
        // SHARE asks return the detail under a `turn` object; the clarification
        // nested there must be found just like the `message` case.
        let body = json!({
            "turn": {
                "state": "needs_input",
                "clarification": {"type": "clarification", "question": "Which share folder?"},
            },
        });
        assert_eq!(
            extract_clarification_question(&body).as_deref(),
            Some("Which share folder?")
        );
    }

    #[test]
    fn clarification_from_share_turn_bare_question() {
        // A share `turn` may carry a bare `question` rather than a clarification
        // object — still surfaced.
        let body = json!({"turn": {"state": "needs_input", "question": "Clarify the scope?"}});
        assert_eq!(
            extract_clarification_question(&body).as_deref(),
            Some("Clarify the scope?")
        );
    }

    #[test]
    fn clarification_from_service_level_result_object() {
        // REST-detail recovery path: the service-level `result.clarification`
        // (the Ripley SSE contract §2), distinct from the `{result:"yes"|"no"}`
        // transport envelope the client already unwraps.
        let body = json!({
            "turn": {"state": "needs_input"},
            "result": {"clarification": {"type": "clarification", "question": "Which document?"}},
        });
        assert_eq!(
            extract_clarification_question(&body).as_deref(),
            Some("Which document?")
        );
    }

    #[test]
    fn clarification_empty_question_is_skipped() {
        // An empty `question` string is not a usable clarification — fall
        // through to the next location (here, the bare `question`).
        let body = json!({
            "message": {
                "state": "needs_input",
                "clarification": {"question": ""},
                "question": "Real follow-up?",
            },
        });
        assert_eq!(
            extract_clarification_question(&body).as_deref(),
            Some("Real follow-up?")
        );
    }

    #[test]
    fn conversation_too_large_codes_are_the_four_call_sites() {
        // The shared const is the single source of truth for both the CLI and
        // MCP send-error mappers (the Ripley SSE contract §4).
        assert_eq!(
            CONVERSATION_TOO_LARGE_CODES,
            [168_116, 153_795, 148_135, 144_657]
        );
    }

    #[test]
    fn agent_chat_path_builds_details_with_trailing_slash() {
        let p = agent_chat_path("workspace", "WS1", "C1", "details/").expect("valid");
        assert_eq!(p, "/workspace/WS1/ai/agent/C1/details/");
    }

    #[test]
    fn agent_chat_path_bare_delete_path() {
        // `delete_chat` passes an empty suffix → bare `/ai/agent/{id}/`.
        let p = agent_chat_path("share", "S1", "C1", "").expect("valid");
        assert_eq!(p, "/share/S1/ai/agent/C1/");
    }

    #[test]
    fn agent_chat_path_rejects_bad_context_type() {
        let err = agent_chat_path("org", "O1", "C1", "details/").expect_err("must reject");
        assert!(matches!(err, CliError::Parse(_)));
    }

    #[test]
    fn agent_chat_path_rejects_empty_ids() {
        assert!(agent_chat_path("workspace", "  ", "C1", "update/").is_err());
        assert!(agent_chat_path("workspace", "WS1", "", "update/").is_err());
    }

    #[test]
    fn agent_chat_path_url_encodes_segments() {
        let p = agent_chat_path("workspace", "ws id", "c/2", "publish/").expect("valid");
        assert_eq!(p, "/workspace/ws%20id/ai/agent/c%2F2/publish/");
    }

    #[test]
    fn cancel_path_workspace_scope_uses_agent_with_trailing_slash() {
        // Migrated path: /ai/chat/ -> /ai/agent/, AND a trailing slash on
        // cancel per the published API docs.
        let p = build_cancel_path("workspace", "4687730903718774523", "AIC_abc123");
        assert_eq!(
            p,
            "/workspace/4687730903718774523/ai/agent/AIC_abc123/cancel/"
        );
    }

    #[test]
    fn cancel_path_share_scope_uses_agent_with_trailing_slash() {
        let p = build_cancel_path("share", "S_xyz", "AIC_abc123");
        assert_eq!(p, "/share/S_xyz/ai/agent/AIC_abc123/cancel/");
    }

    #[test]
    fn cancel_path_url_encodes_segments() {
        // Chat IDs are opaque strings — defensively encode any caller-supplied
        // value so a stray reserved character can't break the path or smuggle
        // extra segments past the router.
        let p = build_cancel_path("workspace", "ws id", "chat/with slash");
        assert_eq!(p, "/workspace/ws%20id/ai/agent/chat%2Fwith%20slash/cancel/");
    }

    #[test]
    fn cancel_path_url_encodes_bidi_and_control_chars() {
        // RLO (U+202E) and newline must encode rather than land in the path
        // verbatim — Trojan-Source / smuggling defense.
        let p = build_cancel_path("workspace", "ws", "chat\u{202E}\nrest");
        assert_eq!(p, "/workspace/ws/ai/agent/chat%E2%80%AE%0Arest/cancel/");
    }

    #[test]
    fn create_chat_form_carries_references_not_legacy_scope_or_type() {
        // On the migrated /ai/agent/ contract the form carries thread-level
        // fields (`question`/`privacy`/`name`/`kind`) plus the SINGLE structured
        // `references` field — NOT the retired `type`/`personality` or the flat
        // `files_scope`/`folders_scope`/`files_attach` form fields, and not the
        // older `nodes`/`folder_id`/`intelligence` fields.
        let mut form = std::collections::HashMap::new();
        form.insert("question".to_owned(), "hi".to_owned());
        let opts = ChatCreateOptions {
            privacy: Some("private".to_owned()),
            name: Some("My chat".to_owned()),
            personality: Some("detailed".to_owned()),
            kind: Some("user".to_owned()),
            scope: ChatScope {
                files_scope: Some("n1:".to_owned()),
                folders_scope: Some("f1:10".to_owned()),
                files_attach: None,
                uploads: Vec::new(),
            },
            idempotency_key: None,
            effort: None,
        };
        super::apply_scope(&mut form, &opts.scope);
        if let Some(p) = &opts.privacy {
            form.insert("privacy".to_owned(), p.clone());
        }
        if let Some(n) = &opts.name {
            form.insert("name".to_owned(), n.clone());
        }
        if let Some(k) = &opts.kind {
            form.insert("kind".to_owned(), k.clone());
        }
        // Thread-level + references fields present.
        for key in ["question", "privacy", "name", "kind", "references"] {
            assert!(form.contains_key(key), "missing {key}");
        }
        // Retired thread fields AND the flat scope fields must be absent.
        for key in [
            "type",
            "personality",
            "files_scope",
            "folders_scope",
            "files_attach",
            "nodes",
            "folder_id",
            "intelligence",
        ] {
            assert!(!form.contains_key(key), "should not emit {key}");
        }
        // The references array collapses `n1:` (empty version → "") into a file
        // item and `f1:10` (depth dropped) into a folder item.
        let refs: Value = serde_json::from_str(form.get("references").expect("references present"))
            .expect("json");
        assert_eq!(
            refs,
            json!([
                {"type": "file", "id": "n1", "file_details": {"node_id": "n1", "version_id": ""}},
                {"type": "folder", "id": "f1", "folder_details": {"node_id": "f1"}},
            ])
        );
    }

    #[test]
    fn build_references_file_with_version() {
        let scope = ChatScope {
            files_scope: Some("n1:v9".to_owned()),
            ..ChatScope::default()
        };
        let refs: Value =
            serde_json::from_str(&build_references(&scope).expect("some")).expect("json");
        assert_eq!(
            refs,
            json!([
                {"type": "file", "id": "n1", "file_details": {"node_id": "n1", "version_id": "v9"}},
            ])
        );
    }

    #[test]
    fn build_references_file_empty_version_becomes_empty_string() {
        // Both a trailing-colon (`abc:`) and a bare id (`abc`) yield `""`, which
        // the backend auto-resolves to the current version.
        for input in ["abc:", "abc"] {
            let scope = ChatScope {
                files_scope: Some(input.to_owned()),
                ..ChatScope::default()
            };
            let refs: Value =
                serde_json::from_str(&build_references(&scope).expect("some")).expect("json");
            assert_eq!(
                refs,
                json!([
                    {"type": "file", "id": "abc", "file_details": {"node_id": "abc", "version_id": ""}},
                ]),
                "input {input:?}"
            );
        }
    }

    #[test]
    fn two_versions_of_one_file_are_both_sent() {
        let scope = ChatScope {
            files_scope: Some("n1:v1,n1:v2,n1:v1".to_owned()),
            ..ChatScope::default()
        };
        let refs: Value =
            serde_json::from_str(&build_references(&scope).expect("some")).expect("json");
        assert_eq!(refs.as_array().map(Vec::len), Some(2), "{refs}");
        assert_eq!(refs[1]["file_details"]["version_id"], "v2");
    }

    #[test]
    fn build_references_folder_drops_depth() {
        let scope = ChatScope {
            folders_scope: Some("f1:7".to_owned()),
            ..ChatScope::default()
        };
        let refs: Value =
            serde_json::from_str(&build_references(&scope).expect("some")).expect("json");
        // No depth field on the folder item.
        assert_eq!(
            refs,
            json!([{"type": "folder", "id": "f1", "folder_details": {"node_id": "f1"}}])
        );
    }

    #[test]
    fn build_references_and_subjects_are_separate_arrays() {
        // files_scope → references; files_attach → subjects. They are DISTINCT
        // arrays (no cross-merge/dedup), so a node named in both appears in each
        // with its own version.
        let scope = ChatScope {
            files_scope: Some("n1:v1, n2:v2".to_owned()),
            files_attach: Some("n1:vX, n3".to_owned()),
            ..ChatScope::default()
        };
        let refs: Value =
            serde_json::from_str(&build_references(&scope).expect("some")).expect("json");
        assert_eq!(
            refs,
            json!([
                {"type": "file", "id": "n1", "file_details": {"node_id": "n1", "version_id": "v1"}},
                {"type": "file", "id": "n2", "file_details": {"node_id": "n2", "version_id": "v2"}},
            ]),
            "references carries files_scope only"
        );
        let subs: Value =
            serde_json::from_str(&build_subjects(&scope).expect("some")).expect("json");
        assert_eq!(
            subs,
            json!([
                {"type": "file", "id": "n1", "file_details": {"node_id": "n1", "version_id": "vX"}},
                {"type": "file", "id": "n3", "file_details": {"node_id": "n3", "version_id": ""}},
            ]),
            "subjects carries files_attach only (n1 keeps its own vX — no cross-dedup)"
        );
    }

    #[test]
    fn build_references_empty_is_none() {
        // No scope at all, and all-whitespace/empty entries, both yield None so
        // the caller omits the `references` field entirely.
        assert!(build_references(&ChatScope::default()).is_none());
        let scope = ChatScope {
            files_scope: Some("  , ,".to_owned()),
            folders_scope: Some(String::new()),
            files_attach: Some("   ".to_owned()),
            uploads: Vec::new(),
        };
        assert!(build_references(&scope).is_none());
    }

    #[test]
    fn build_references_files_and_folders_subjects_separate() {
        // files_scope + folders_scope → references; files_attach → subjects.
        let scope = ChatScope {
            files_scope: Some("f1:v1".to_owned()),
            folders_scope: Some("d1:3,d2".to_owned()),
            files_attach: Some("f2".to_owned()),
            uploads: Vec::new(),
        };
        let refs: Value =
            serde_json::from_str(&build_references(&scope).expect("some")).expect("json");
        assert_eq!(
            refs,
            json!([
                {"type": "file", "id": "f1", "file_details": {"node_id": "f1", "version_id": "v1"}},
                {"type": "folder", "id": "d1", "folder_details": {"node_id": "d1"}},
                {"type": "folder", "id": "d2", "folder_details": {"node_id": "d2"}},
            ])
        );
        let subs: Value =
            serde_json::from_str(&build_subjects(&scope).expect("some")).expect("json");
        assert_eq!(
            subs,
            json!([{"type": "file", "id": "f2", "file_details": {"node_id": "f2", "version_id": ""}}])
        );
    }

    #[test]
    fn build_subjects_only_from_files_attach() {
        // subjects come ONLY from files_attach; files_scope/folders_scope do not
        // feed subjects, and no files_attach → None.
        assert!(build_subjects(&ChatScope::default()).is_none());
        let scope_only_scope = ChatScope {
            files_scope: Some("n1:v1".to_owned()),
            folders_scope: Some("d1".to_owned()),
            files_attach: None,
            uploads: Vec::new(),
        };
        assert!(build_subjects(&scope_only_scope).is_none());
        let scope_attach = ChatScope {
            files_attach: Some("a1:v1".to_owned()),
            ..ChatScope::default()
        };
        let subs: Value =
            serde_json::from_str(&build_subjects(&scope_attach).expect("some")).expect("json");
        assert_eq!(
            subs,
            json!([{"type": "file", "id": "a1", "file_details": {"node_id": "a1", "version_id": "v1"}}])
        );
    }

    #[test]
    fn cancel_response_pending_message_returned_verbatim() {
        let body = json!({"success": true, "message": {"id": "AIJ_abc"}});
        let parsed = parse_cancel_response(body.clone()).expect("should parse");
        assert_eq!(parsed, body);
    }

    #[test]
    fn cancel_response_no_pending_message_returned_verbatim() {
        // The most important test: this body has NO `result` field. The
        // generic `handle_response` envelope-unwrap would reject it; the
        // raw path + `parse_cancel_response` must return it as success.
        let body = json!({"success": true, "no_pending_message": true});
        let parsed = parse_cancel_response(body.clone()).expect("should parse");
        assert_eq!(parsed, body);
    }

    #[test]
    fn cancel_response_flat_error_envelope_surfaces_server_message() {
        let body = json!({
            "result": false,
            "error_message": "Chat not found",
            "error_id": 12_345,
        });
        let err = parse_cancel_response(body).expect_err("should be Err");
        match err {
            CliError::Api(api) => {
                assert_eq!(api.message, "Chat not found");
                assert_eq!(api.code, 12_345);
                assert_eq!(api.http_status, 406);
            }
            other => panic!("expected CliError::Api, got {other:?}"),
        }
    }

    #[test]
    fn cancel_response_error_with_string_id_is_parsed() {
        // Forward-compat: accept numeric strings for `error_id`.
        let body = json!({
            "result": false,
            "error_message": "permission denied",
            "error_id": "67890",
        });
        let err = parse_cancel_response(body).expect_err("should be Err");
        match err {
            CliError::Api(api) => {
                assert_eq!(api.code, 67_890);
                assert_eq!(api.message, "permission denied");
            }
            other => panic!("expected CliError::Api, got {other:?}"),
        }
    }

    #[test]
    fn cancel_response_error_without_message_falls_back_to_default() {
        let body = json!({"result": false});
        let err = parse_cancel_response(body).expect_err("should be Err");
        match err {
            CliError::Api(api) => {
                assert_eq!(api.message, "AI chat cancel rejected by server");
                assert_eq!(api.code, 0);
            }
            other => panic!("expected CliError::Api, got {other:?}"),
        }
    }

    #[test]
    fn cancel_response_recognizes_string_no_as_failure() {
        // Defense-in-depth: if a future server-side normalization sends
        // the standard envelope's `result: "no"` instead of `false`, the
        // 2xx-with-error guard must still classify it as a failure.
        let body = json!({"result": "no", "error_message": "rejected"});
        let err = parse_cancel_response(body).expect_err("should be Err");
        match err {
            CliError::Api(api) => assert_eq!(api.message, "rejected"),
            other => panic!("expected CliError::Api, got {other:?}"),
        }
    }

    #[test]
    fn cancel_response_recognizes_numeric_zero_as_failure() {
        let body = json!({"result": 0, "error_message": "rejected"});
        let err = parse_cancel_response(body).expect_err("should be Err");
        match err {
            CliError::Api(api) => assert_eq!(api.message, "rejected"),
            other => panic!("expected CliError::Api, got {other:?}"),
        }
    }

    #[test]
    fn cancel_response_string_yes_envelope_passes_through() {
        // If a future server normalization wraps the body as the standard
        // `{"result": "yes", ...}` envelope, the 2xx-with-error guard
        // must NOT treat it as failure — the renderer can still pull out
        // `success`/`message`/`no_pending_message`.
        let body = json!({
            "result": "yes",
            "success": true,
            "no_pending_message": true,
        });
        let parsed = parse_cancel_response(body.clone()).expect("should parse");
        assert_eq!(parsed, body);
    }

    // ─── Chat attachments ───────────────────────────────────────────────────

    #[test]
    fn uploads_field_is_a_json_array_of_upload_id_objects() {
        let ids = vec![
            " at1 ".to_owned(),
            "at2".to_owned(),
            String::new(),
            "at1".to_owned(),
        ];
        let raw = super::build_uploads(&ids).expect("some");
        // Exact wire shape: only `upload_id`, trimmed, deduped, empties dropped.
        assert_eq!(raw, r#"[{"upload_id":"at1"},{"upload_id":"at2"}]"#);
        assert!(super::build_uploads(&[]).is_none());
        assert!(super::build_uploads(&["  ".to_owned()]).is_none());
    }

    #[test]
    fn apply_scope_adds_uploads_beside_references_and_subjects() {
        let mut form = std::collections::HashMap::new();
        let scope = ChatScope {
            files_scope: Some("n1".to_owned()),
            files_attach: Some("n2".to_owned()),
            uploads: vec!["at9".to_owned()],
            ..ChatScope::default()
        };
        super::apply_scope(&mut form, &scope);
        assert!(form.contains_key("references"));
        assert!(form.contains_key("subjects"));
        assert_eq!(
            form.get("uploads").map(String::as_str),
            Some(r#"[{"upload_id":"at9"}]"#)
        );

        let mut form = std::collections::HashMap::new();
        super::apply_scope(&mut form, &ChatScope::default());
        assert!(!form.contains_key("uploads"), "no attachments → no field");
    }

    #[test]
    fn chat_attachment_type_check_is_case_insensitive_and_strict() {
        for ok in [
            "a.pdf", "B.PDF", "c.Png", "d.jpg", "e.jpeg", "f.gif", "g.webp", "h.txt", "i.md",
            "j.csv", "k.docx", "l.XLSX",
        ] {
            assert!(
                super::check_chat_attachment(ok, 10).is_ok(),
                "{ok} should be allowed"
            );
        }
        for bad in [
            "a.exe",
            "b.doc",
            "c.zip",
            "noext",
            "d.pdf.exe",
            ".pdf",
            "e.",
        ] {
            let err = super::check_chat_attachment(bad, 10).expect_err(bad);
            assert!(err.contains("cannot be attached"), "{bad}: {err}");
        }
    }

    #[test]
    fn chat_attachment_size_limit_is_50_mb_inclusive() {
        let max = super::CHAT_ATTACHMENT_MAX_BYTES;
        assert_eq!(max, 50 * 1024 * 1024);
        assert!(super::check_chat_attachment("a.pdf", max).is_ok());
        let err = super::check_chat_attachment("a.pdf", max + 1).expect_err("over the limit");
        assert!(err.contains("50 MB"), "{err}");
    }

    #[test]
    fn attachment_paths_are_encoded_and_reject_empty_ids() {
        assert_eq!(
            super::attachment_path("123", None, "").expect("ok"),
            "/workspace/123/ai/agent/uploads/"
        );
        assert_eq!(
            super::attachment_path(" 123 ", Some(" a/b "), "promote/").expect("ok"),
            "/workspace/123/ai/agent/uploads/a%2Fb/promote/"
        );
        assert!(super::attachment_path("", None, "").is_err());
        assert!(super::attachment_path("123", Some("  "), "read/").is_err());
        assert_eq!(
            super::attachment_read_url("http://h/api/", "1", "a", "t k", true).expect("ok"),
            "http://h/api/workspace/1/ai/agent/uploads/a/read/?token=t%20k&inline=1"
        );
    }

    #[test]
    fn claimed_attachment_id_reads_wrapped_and_unwrapped_bodies() {
        let flat = serde_json::json!({"attachment": {"id": "at1", "filename": "x.pdf"}});
        let wrapped = serde_json::json!({"response": {"attachment": {"id": "at2"}}});
        assert_eq!(super::claimed_attachment_id(&flat).as_deref(), Some("at1"));
        assert_eq!(
            super::claimed_attachment_id(&wrapped).as_deref(),
            Some("at2")
        );
        assert!(super::claimed_attachment_id(&serde_json::json!({"attachment": {}})).is_none());
    }

    #[test]
    fn turn_file_count_dedupes_files_and_attachments() {
        let scope = ChatScope {
            files_scope: Some("n1:v1, n2 ,,n1".to_owned()),
            folders_scope: Some("d1,d2".to_owned()),
            files_attach: Some("n2:v9,n3".to_owned()),
            uploads: vec!["at1".to_owned(), " at1 ".to_owned(), "at2".to_owned()],
        };
        // n1, n2, n3 + at1, at2 + 4 local files; folders are not counted.
        assert_eq!(super::turn_file_count(&scope, 4), 9);
        assert_eq!(super::turn_file_count(&ChatScope::default(), 0), 0);
    }

    #[test]
    fn claim_size_and_reference_codes_have_their_own_hints() {
        use crate::error as e;
        // 183587 is "too large to attach in one request", not an expiry.
        assert_ne!(
            super::chat_attachment_hint(183_587),
            super::chat_attachment_hint(119_410)
        );
        // 140994 covers invalid references as well as the combined limit.
        let hint = super::chat_attachment_hint(140_994).expect("hinted");
        assert_eq!(hint, e::HINT_ATTACHMENT_REFERENCES);
        for needle in ["malformed", "wrong node type", "20 files", "100 references"] {
            assert!(hint.contains(needle), "{needle}: {hint}");
        }
        assert_ne!(hint, e::HINT_ATTACHMENT_TURN_LIMIT);
    }

    #[test]
    fn attachment_errors_get_their_hint_and_others_pass_through() {
        use crate::error::{ApiError, CliError};
        let mapped = super::map_chat_attachment_error(CliError::Api(ApiError::new(
            173_179,
            None,
            "not found".to_owned(),
            404,
        )));
        assert_eq!(
            mapped.suggestion(),
            Some(crate::error::HINT_ATTACHMENT_NOT_FOUND)
        );
        for (code, hint) in [
            (187_126, crate::error::HINT_ATTACHMENT_UPLOAD_NOT_FOUND),
            (
                154_078,
                crate::error::HINT_ATTACHMENT_UPLOAD_HAS_DESTINATION,
            ),
            (119_410, crate::error::HINT_ATTACHMENT_UPLOAD_EXPIRED),
            (185_401, crate::error::HINT_ATTACHMENT_TOO_LARGE),
            (196_878, crate::error::HINT_ATTACHMENT_MALFORMED),
            (105_884, crate::error::HINT_ATTACHMENT_SEND_NOT_FOUND),
            (193_858, crate::error::HINT_ATTACHMENT_OTHER_CHAT),
            (127_688, crate::error::HINT_ATTACHMENT_TURN_LIMIT),
            (140_994, crate::error::HINT_ATTACHMENT_REFERENCES),
            (
                183_587,
                crate::error::HINT_ATTACHMENT_UPLOAD_TOO_LARGE_TO_CLAIM,
            ),
            (138_530, crate::error::HINT_ATTACHMENT_LOAD_RETRY),
            (138_458, crate::error::HINT_ATTACHMENT_CHANGED_DURING_SEND),
            (108_629, crate::error::HINT_ATTACHMENT_CHANGED_DURING_SEND),
        ] {
            assert_eq!(super::chat_attachment_hint(code), Some(hint), "code {code}");
        }
        let other = super::map_chat_attachment_error(CliError::Api(ApiError::new(
            1,
            None,
            "x".to_owned(),
            404,
        )));
        assert!(
            matches!(other, CliError::Api(_)),
            "unrelated codes keep their own hint"
        );
    }
}
