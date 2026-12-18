#![allow(clippy::missing_errors_doc)]

/// Event and activity API endpoints for the Fast.io REST API.
///
/// Maps to endpoints for event search, details, and activity polling.
use std::collections::HashMap;

use serde_json::Value;

use crate::client::ApiClient;
use crate::error::CliError;

/// Parameters for [`search_events`].
///
/// Covers the documented audit/event-search filters (events.txt). One of
/// `workspace_id` / `share_id` / `user_id` / `org_id` / `parent_event_id` is
/// required by the server; `parent_event_id` cannot combine with filters other
/// than `acknowledged` / `limit` / `offset` (the server enforces this).
#[derive(Default)]
pub struct SearchEventsParams<'a> {
    /// Scope results to a specific workspace.
    pub workspace_id: Option<&'a str>,
    /// Scope results to a specific share.
    pub share_id: Option<&'a str>,
    /// Narrow by user profile. **Not the actor** (that is `calling_user_id`)
    /// and not a reliable identity: the column is derived rather than emitted,
    /// so treat it as an opaque narrowing filter only.
    pub user_id: Option<&'a str>,
    /// Filter events by organization.
    pub org_id: Option<&'a str>,
    /// Exact event type to match (e.g. `file.upload`).
    pub event: Option<&'a str>,
    /// Top-level event category filter.
    pub category: Option<&'a str>,
    /// Second-level event subcategory filter.
    pub subcategory: Option<&'a str>,
    /// Drill into a serial/batch parent event's children.
    pub parent_event_id: Option<&'a str>,
    /// Filter by the user who triggered the event (distinct from `user_id`).
    pub calling_user_id: Option<&'a str>,
    /// Filter by related object (file/folder) ID.
    pub object_id: Option<&'a str>,
    /// Audit-log read filter: `external_audit_log` or `external`.
    pub visibility: Option<&'a str>,
    /// Filter by acknowledgment status (forwarded as `true`/`false`).
    pub acknowledged: Option<bool>,
    /// Lower bound for event creation time (`created-min`).
    pub created_min: Option<&'a str>,
    /// Upper bound for event creation time (`created-max`).
    pub created_max: Option<&'a str>,
    /// Maximum number of events to return.
    pub limit: Option<u32>,
    /// Number of events to skip for pagination.
    pub offset: Option<u32>,
}

/// Build the query map for [`search_events`].
///
/// Extracted as a pure function so the parameter wiring — including the
/// hyphenated `created-min` / `created-max` keys and the `acknowledged`
/// boolean→string mapping — is testable without a network round-trip.
fn build_search_query(params: &SearchEventsParams<'_>) -> HashMap<String, String> {
    let mut query = HashMap::new();
    if let Some(v) = params.workspace_id {
        query.insert("workspace_id".to_owned(), v.to_owned());
    }
    if let Some(v) = params.share_id {
        query.insert("share_id".to_owned(), v.to_owned());
    }
    if let Some(v) = params.user_id {
        query.insert("user_id".to_owned(), v.to_owned());
    }
    if let Some(v) = params.org_id {
        query.insert("org_id".to_owned(), v.to_owned());
    }
    if let Some(v) = params.event {
        query.insert("event".to_owned(), v.to_owned());
    }
    if let Some(v) = params.category {
        query.insert("category".to_owned(), v.to_owned());
    }
    if let Some(v) = params.subcategory {
        query.insert("subcategory".to_owned(), v.to_owned());
    }
    if let Some(v) = params.parent_event_id {
        query.insert("parent_event_id".to_owned(), v.to_owned());
    }
    if let Some(v) = params.calling_user_id {
        query.insert("calling_user_id".to_owned(), v.to_owned());
    }
    if let Some(v) = params.object_id {
        query.insert("object_id".to_owned(), v.to_owned());
    }
    if let Some(v) = params.visibility {
        query.insert("visibility".to_owned(), v.to_owned());
    }
    if let Some(b) = params.acknowledged {
        query.insert("acknowledged".to_owned(), b.to_string());
    }
    if let Some(v) = params.created_min {
        query.insert("created-min".to_owned(), v.to_owned());
    }
    if let Some(v) = params.created_max {
        query.insert("created-max".to_owned(), v.to_owned());
    }
    if let Some(l) = params.limit {
        query.insert("limit".to_owned(), l.to_string());
    }
    if let Some(o) = params.offset {
        query.insert("offset".to_owned(), o.to_string());
    }
    query
}

/// Search audit/event logs.
///
/// `GET /events/search/`
pub async fn search_events(
    client: &ApiClient,
    params: &SearchEventsParams<'_>,
) -> Result<Value, CliError> {
    let query = build_search_query(params);
    if query.is_empty() {
        client.get("/events/search/").await
    } else {
        client.get_with_params("/events/search/", &query).await
    }
}

/// Get event details.
///
/// `GET /event/{event_id}/details/`
pub async fn get_event_details(client: &ApiClient, event_id: &str) -> Result<Value, CliError> {
    let path = format!("/event/{}/details/", urlencoding::encode(event_id),);
    client.get(&path).await
}

/// Poll for activity on a workspace or share.
///
/// `GET /activity/poll/{entity_id}/`
///
/// When `updated` is `true`, the server returns only events newer than `lastactivity`
/// (used by activity-list incremental polling).
pub async fn poll_activity(
    client: &ApiClient,
    entity_id: &str,
    lastactivity: Option<&str>,
    wait: Option<u32>,
    updated: bool,
) -> Result<Value, CliError> {
    let mut params = HashMap::new();
    if let Some(v) = lastactivity {
        params.insert("lastactivity".to_owned(), v.to_owned());
    }
    if let Some(v) = wait {
        params.insert("wait".to_owned(), v.to_string());
    }
    if updated {
        params.insert("updated".to_owned(), "1".to_owned());
    }
    let path = format!("/activity/poll/{}/", urlencoding::encode(entity_id),);
    if params.is_empty() {
        client.get(&path).await
    } else {
        client.get_with_params(&path, &params).await
    }
}

/// Acknowledge an event.
///
/// `POST /event/{event_id}/ack/`
pub async fn acknowledge_event(client: &ApiClient, event_id: &str) -> Result<Value, CliError> {
    let path = format!("/event/{}/ack/", urlencoding::encode(event_id));
    let mut body = HashMap::new();
    body.insert("event_id".to_owned(), event_id.to_owned());
    client.post(&path, &body).await
}

/// Parameters for [`summarize_events`].
///
/// The summarize endpoint accepts every filter that `/events/search/` does
/// (events.txt) plus the summarize-only `user_context`. The shared filters
/// mirror [`SearchEventsParams`] so the query is built by the same
/// [`build_search_query`] builder rather than a divergent copy.
#[derive(Default)]
pub struct SummarizeEventsParams<'a> {
    /// Scope results to a specific workspace.
    pub workspace_id: Option<&'a str>,
    /// Scope results to a specific share.
    pub share_id: Option<&'a str>,
    /// Narrow by user profile. **Not the actor** (that is `calling_user_id`)
    /// and not a reliable identity: the column is derived rather than emitted,
    /// so treat it as an opaque narrowing filter only.
    pub user_id: Option<&'a str>,
    /// Filter events by organization.
    pub org_id: Option<&'a str>,
    /// Exact event type to match (e.g. `file.upload`).
    pub event: Option<&'a str>,
    /// Top-level event category filter.
    pub category: Option<&'a str>,
    /// Second-level event subcategory filter.
    pub subcategory: Option<&'a str>,
    /// Drill into a serial/batch parent event's children.
    pub parent_event_id: Option<&'a str>,
    /// Filter by the user who triggered the event (distinct from `user_id`).
    pub calling_user_id: Option<&'a str>,
    /// Filter by related object (file/folder) ID.
    pub object_id: Option<&'a str>,
    /// Audit-log read filter: `external_audit_log` or `external`.
    pub visibility: Option<&'a str>,
    /// Filter by acknowledgment status (forwarded as `true`/`false`).
    pub acknowledged: Option<bool>,
    /// Lower bound for event creation time (`created-min`).
    pub created_min: Option<&'a str>,
    /// Upper bound for event creation time (`created-max`).
    pub created_max: Option<&'a str>,
    /// Free-text context passed to the AI summarizer.
    pub user_context: Option<&'a str>,
    /// Maximum number of events to include in the summary.
    pub limit: Option<u32>,
    /// Number of events to skip before summarizing.
    pub offset: Option<u32>,
}

/// Build the query map for [`summarize_events`].
///
/// Reuses [`build_search_query`] for the shared search filters (so the
/// hyphenated `created-min` / `created-max` keys and the `acknowledged`
/// boolean→string mapping stay in one place) and then layers the
/// summarize-only `user_context` on top. Extracted so the parameter wiring is
/// testable without a network round-trip.
fn build_summarize_query(params: &SummarizeEventsParams<'_>) -> HashMap<String, String> {
    let search = SearchEventsParams {
        workspace_id: params.workspace_id,
        share_id: params.share_id,
        user_id: params.user_id,
        org_id: params.org_id,
        event: params.event,
        category: params.category,
        subcategory: params.subcategory,
        parent_event_id: params.parent_event_id,
        calling_user_id: params.calling_user_id,
        object_id: params.object_id,
        visibility: params.visibility,
        acknowledged: params.acknowledged,
        created_min: params.created_min,
        created_max: params.created_max,
        limit: params.limit,
        offset: params.offset,
    };
    let mut query = build_search_query(&search);
    if let Some(v) = params.user_context {
        query.insert("user_context".to_owned(), v.to_owned());
    }
    query
}

/// Get an AI-powered summary of events.
///
/// `GET /events/search/summarize/`
pub async fn summarize_events(
    client: &ApiClient,
    params: &SummarizeEventsParams<'_>,
) -> Result<Value, CliError> {
    let query = build_summarize_query(params);
    // A GET that ACTS: the summarizer runs an AI pass and SPENDS credits.
    // Both branches take the non-replaying path so a lost response body is
    // never recovered by re-sending — that would spend the credits twice.
    if query.is_empty() {
        client.get_side_effecting("/events/search/summarize/").await
    } else {
        client
            .get_with_params_side_effecting("/events/search/summarize/", &query)
            .await
    }
}

/// Which storage change feed to read.
///
/// The org feed covers every workspace and share in the org that the caller
/// can read; the workspace and share feeds cover one profile and additionally
/// accept `wait` (long-poll) and `folder_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeScope<'a> {
    /// `GET /org/{org_id}/events/changes/`.
    Org(&'a str),
    /// `GET /workspace/{workspace_id}/events/changes/`.
    Workspace(&'a str),
    /// `GET /share/{share_id}/events/changes/`.
    Share(&'a str),
}

impl ChangeScope<'_> {
    /// The scope's profile id.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Org(id) | Self::Workspace(id) | Self::Share(id) => id,
        }
    }

    /// `org`, `workspace` or `share`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Org(_) => "org",
            Self::Workspace(_) => "workspace",
            Self::Share(_) => "share",
        }
    }

    /// The feed route for this scope, with the id percent-encoded.
    #[must_use]
    pub fn path(&self) -> String {
        format!(
            "/{}/{}/events/changes/",
            self.kind(),
            urlencoding::encode(self.id())
        )
    }

    /// Whether this is the org-wide feed.
    fn is_org(&self) -> bool {
        matches!(self, Self::Org(_))
    }
}

/// Largest `wait` (seconds) the workspace and share feeds accept.
pub const CHANGES_MAX_WAIT_SECS: u32 = 25;

/// Largest `limit` the change feeds accept.
pub const CHANGES_MAX_LIMIT: u32 = 1000;

/// Query parameters for [`changes`]. Every field is optional; all unset is a
/// bootstrap with no query string.
#[derive(Debug, Default, Clone, Copy)]
pub struct ChangesParams<'a> {
    /// Cursor from the previous page, sent back unchanged. `None` bootstraps.
    pub cursor: Option<&'a str>,
    /// Maximum rows to return (1-1000; server default 250).
    pub limit: Option<u32>,
    /// Long-poll seconds (0-25). Workspace and share feeds only.
    pub wait: Option<u32>,
    /// Restrict to one folder subtree. Workspace and share feeds only.
    pub folder_id: Option<&'a str>,
}

/// Build the query map for [`changes`].
///
/// The cursor is inserted RAW: the transport encodes query values, so
/// pre-encoding here would double-encode the `+`, `/` and `=` an opaque cursor
/// routinely carries and the server would refuse it as invalid.
fn build_changes_query(params: &ChangesParams<'_>) -> HashMap<String, String> {
    let mut query = HashMap::new();
    if let Some(c) = params.cursor {
        query.insert("cursor".to_owned(), c.to_owned());
    }
    if let Some(l) = params.limit {
        query.insert("limit".to_owned(), l.to_string());
    }
    if let Some(w) = params.wait {
        query.insert("wait".to_owned(), w.to_string());
    }
    if let Some(f) = params.folder_id {
        query.insert("folder_id".to_owned(), f.to_owned());
    }
    query
}

/// Read one page of a storage change feed.
///
/// Omit `cursor` to bootstrap (no changes plus a head cursor); pass the
/// returned `cursor` back unchanged to follow. A transient 503 is retried by
/// the client with the same cursor — nothing is consumed. Map failures with
/// [`map_changes_error`] for scope-specific recovery hints.
pub async fn changes(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    params: &ChangesParams<'_>,
) -> Result<Value, CliError> {
    // The scope id goes into the path: refuse anything but 19 digits before a
    // request exists.
    crate::api::watch::require_profile_id(scope.id(), &format!("{} ID", scope.kind()))?;
    let path = scope.path();
    let query = build_changes_query(params);
    if query.is_empty() {
        client.get(&path).await
    } else {
        client.get_with_params(&path, &query).await
    }
}

/// Read the org-wide storage change feed.
///
/// `GET /org/{org_id}/events/changes/`
///
/// One call and one forward-only cursor cover every storage change across the
/// org's workspaces and shares the caller can read. Omit `cursor` to bootstrap
/// (an empty `changes` page plus a head cursor); pass the returned `cursor` back
/// unchanged to follow. `limit` is 1-1000 (server default 250). A transient
/// 503 is retried by the client with the same cursor — nothing is consumed.
pub async fn org_changes(
    client: &ApiClient,
    org_id: &str,
    cursor: Option<&str>,
    limit: Option<u32>,
) -> Result<Value, CliError> {
    changes(
        client,
        &ChangeScope::Org(org_id),
        &ChangesParams {
            cursor,
            limit,
            ..ChangesParams::default()
        },
    )
    .await
}

/// Per-call-site code the org change feed answers (HTTP 406) for a cursor that
/// is malformed, altered, or minted for a different caller / org / credential
/// scope. Observed on the live route, which sends no `params.reason` for it.
///
/// A code-keyed mapping is a fuse: numeric codes are unique per call site and
/// may be reassigned if the site is removed. Delete this arm if the route stops
/// emitting it. Org feed only.
const CHANGES_CURSOR_INVALID_CODE: u32 = 158_008;

/// Per-call-site code the org change feed answers (HTTP 403) when the caller
/// can read no workspace or share in the org at all.
const CHANGES_NOTHING_READABLE_CODE: u32 = 135_626;

/// Per-call-site code the workspace / share change feeds answer (HTTP 403, no
/// `params`) when the caller cannot read the scope. A fuse like the org
/// codes above; scoped feeds only.
const SCOPED_NOTHING_READABLE_CODE: u32 = 198_608;

/// Stable `params.reason` for a `folder_id` that is not a visible folder in
/// the scope (HTTP 406). Scoped feeds only.
const CHANGES_FOLDER_INVALID_REASON: &str = "folder_invalid";

/// Stable `params.reason` for an expired cursor (HTTP 406). The reason, not
/// the numeric code, is the documented discriminator.
const CHANGES_CURSOR_EXPIRED_REASON: &str = "cursor_expired";

/// Stable `params.reason` for a cursor that is not valid for this caller or
/// scope (HTTP 406).
const CHANGES_CURSOR_INVALID_REASON: &str = "cursor_invalid";

/// Recovery hint for an expired org change-feed cursor.
pub const HINT_CHANGES_CURSOR_EXPIRED: &str = "The change-feed cursor has expired — the gap since it was issued is longer \
     than this org's retention allows, so changes may have been missed. Resynchronize: call again \
     WITHOUT a cursor to take a fresh head cursor, then re-list every workspace and share in \
     `profiles.items` in full before following again.";

/// Recovery hint for an invalid change-feed cursor.
pub const HINT_CHANGES_CURSOR_INVALID: &str = "This cursor is not valid for this caller, org, or credential scope — it is \
     malformed, was altered, or was issued to a different login or token (or before the token's \
     scopes changed). Re-bootstrap: call again WITHOUT a cursor, then re-list every workspace and \
     share in `profiles.items`. Always send the returned cursor back unchanged, with the same \
     credential.";

/// Recovery hint for a caller that can read nothing in the org.
pub const HINT_CHANGES_NOTHING_READABLE: &str = "This credential can read no workspace or share in this organization, so it has \
     no change feed here. Retrying will not help; access to a workspace or share in the org (or a \
     credential scoped to one) is what changes this.";

/// Recovery hint for an expired workspace or share change-feed cursor.
pub const HINT_SCOPED_CURSOR_EXPIRED: &str = "The change-feed cursor has expired — more time passed since it was issued \
     than the feed retains, so changes may have been missed. Resynchronize: call again WITHOUT a \
     cursor to take a fresh head cursor, then re-list this workspace or share (or folder) in full \
     before following again.";

/// Recovery hint for an invalid workspace or share change-feed cursor.
pub const HINT_SCOPED_CURSOR_INVALID: &str = "This cursor is not valid here — it is malformed, was altered, or was issued \
     for a different workspace, share, folder, login or token. Re-bootstrap: call again WITHOUT a \
     cursor, then re-list this workspace or share in full. Always send the returned cursor back \
     unchanged, with the same credential and the same scope.";

/// Recovery hint for a `folder_id` the workspace or share feed refused.
pub const HINT_SCOPED_FOLDER_INVALID: &str = "The folder (`--folder` / `folder_id`) must be a folder you can see inside \
     this workspace or share — not a file, link, deleted folder, or a folder from somewhere else. \
     Check the folder ID, or omit it to follow the whole workspace or share.";

/// Recovery hint for a caller that cannot read a workspace or share feed.
pub const HINT_SCOPED_NOTHING_READABLE: &str = "This credential cannot read changes in this workspace or share — it is not a \
     member, has lost access, or its token scope does not cover it. Retrying will not help; use a \
     credential that can read this workspace or share.";

/// A change-feed refusal that needs its own handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangesRefusal {
    /// The cursor is past the feed's retention: changes may have been missed.
    CursorExpired,
    /// The cursor is malformed, altered, or bound to another caller or scope.
    CursorInvalid,
    /// The caller can read nothing in the org, or cannot read the workspace
    /// or share.
    NothingReadable,
    /// The `folder_id` is not a visible folder in the scope (scoped feeds).
    FolderInvalid,
}

/// Classify a change-feed failure. `None` for every error that is not one of
/// the feed's own refusals.
///
/// Cursor refusals are keyed on `params.reason`; the org feed additionally
/// keeps its measured per-site codes, since it sends no reason for an invalid
/// cursor.
#[must_use]
pub fn changes_refusal(scope: &ChangeScope<'_>, err: &CliError) -> Option<ChangesRefusal> {
    match err {
        CliError::Api(api) | CliError::MappedApi { api, .. } => refusal_for(scope.is_org(), api),
        _ => None,
    }
}

/// [`changes_refusal`] on a bare [`crate::error::ApiError`].
fn refusal_for(org: bool, api: &crate::error::ApiError) -> Option<ChangesRefusal> {
    match api.http_status {
        406 if api.field_reason() == Some(CHANGES_CURSOR_EXPIRED_REASON) => {
            Some(ChangesRefusal::CursorExpired)
        }
        406 if api.field_reason() == Some(CHANGES_CURSOR_INVALID_REASON) => {
            Some(ChangesRefusal::CursorInvalid)
        }
        406 if org && api.code == CHANGES_CURSOR_INVALID_CODE => {
            Some(ChangesRefusal::CursorInvalid)
        }
        406 if !org && api.field_reason() == Some(CHANGES_FOLDER_INVALID_REASON) => {
            Some(ChangesRefusal::FolderInvalid)
        }
        403 if org && api.code == CHANGES_NOTHING_READABLE_CODE => {
            Some(ChangesRefusal::NothingReadable)
        }
        403 if !org && api.code == SCOPED_NOTHING_READABLE_CODE => {
            Some(ChangesRefusal::NothingReadable)
        }
        _ => None,
    }
}

/// The recovery hint for `refusal` on the org feed (`org`) or a scoped feed.
fn refusal_hint(org: bool, refusal: ChangesRefusal) -> &'static str {
    match (org, refusal) {
        (true, ChangesRefusal::CursorExpired) => HINT_CHANGES_CURSOR_EXPIRED,
        (true, ChangesRefusal::CursorInvalid) => HINT_CHANGES_CURSOR_INVALID,
        (false, ChangesRefusal::CursorExpired) => HINT_SCOPED_CURSOR_EXPIRED,
        (false, ChangesRefusal::CursorInvalid) => HINT_SCOPED_CURSOR_INVALID,
        (true, ChangesRefusal::NothingReadable) => HINT_CHANGES_NOTHING_READABLE,
        (false, ChangesRefusal::NothingReadable) => HINT_SCOPED_NOTHING_READABLE,
        (_, ChangesRefusal::FolderInvalid) => HINT_SCOPED_FOLDER_INVALID,
    }
}

/// Re-hint a [`changes`] failure.
///
/// The feed's own refusals get a scope-specific recovery hint via
/// [`CliError::MappedApi`]. Anything else — a credential-scope 403, a 2FA
/// refusal, a validation error — passes through untouched so its existing hint
/// still renders. Shared by the CLI and MCP surfaces so both give the same
/// advice.
#[must_use]
pub fn map_changes_error(scope: &ChangeScope<'_>, err: CliError) -> CliError {
    let org = scope.is_org();
    match err {
        CliError::Api(api) => match refusal_for(org, &api) {
            Some(refusal) => CliError::MappedApi {
                api,
                hint: Some(refusal_hint(org, refusal)),
            },
            None => CliError::Api(api),
        },
        other => other,
    }
}

/// Re-hint an [`org_changes`] failure: [`map_changes_error`] on the org feed.
#[must_use]
pub fn map_org_changes_error(err: CliError) -> CliError {
    map_changes_error(&ChangeScope::Org(""), err)
}

#[cfg(test)]
mod tests {
    use super::{
        ChangeScope, ChangesParams, ChangesRefusal, HINT_CHANGES_CURSOR_EXPIRED,
        HINT_CHANGES_CURSOR_INVALID, HINT_CHANGES_NOTHING_READABLE, HINT_SCOPED_CURSOR_EXPIRED,
        HINT_SCOPED_CURSOR_INVALID, HINT_SCOPED_FOLDER_INVALID, HINT_SCOPED_NOTHING_READABLE,
        SearchEventsParams, SummarizeEventsParams, build_changes_query, build_search_query,
        build_summarize_query, changes_refusal, map_changes_error, map_org_changes_error,
    };
    use crate::error::{ApiError, CliError, HINT_ENTITY_SCOPE, HINT_SCOPE_INCORRECT};
    use serde_json::json;

    #[test]
    fn changes_query_empty_on_bootstrap() {
        assert!(build_changes_query(&ChangesParams::default()).is_empty());
    }

    #[test]
    fn changes_query_forwards_cursor_raw_and_limit() {
        let q = build_changes_query(&ChangesParams {
            cursor: Some("ab+c/d=="),
            limit: Some(500),
            ..ChangesParams::default()
        });
        // Raw: the transport encodes query values exactly once.
        assert_eq!(q.get("cursor").map(String::as_str), Some("ab+c/d=="));
        assert_eq!(q.get("limit").map(String::as_str), Some("500"));
        assert_eq!(q.len(), 2);
    }

    #[test]
    fn changes_query_limit_only() {
        let q = build_changes_query(&ChangesParams {
            limit: Some(1),
            ..ChangesParams::default()
        });
        assert_eq!(q.get("limit").map(String::as_str), Some("1"));
        assert!(!q.contains_key("cursor"));
    }

    /// `wait=0` is an explicit "do not hold" and must be sent, not dropped.
    #[test]
    fn changes_query_forwards_wait_and_folder() {
        let q = build_changes_query(&ChangesParams {
            wait: Some(0),
            folder_id: Some("f1"),
            ..ChangesParams::default()
        });
        assert_eq!(q.get("wait").map(String::as_str), Some("0"));
        assert_eq!(q.get("folder_id").map(String::as_str), Some("f1"));
        assert_eq!(q.len(), 2);
    }

    #[test]
    fn scope_paths_follow_the_routes() {
        assert_eq!(
            ChangeScope::Org("1").path(),
            "/org/1/events/changes/".to_owned()
        );
        assert_eq!(
            ChangeScope::Workspace("2").path(),
            "/workspace/2/events/changes/".to_owned()
        );
        assert_eq!(
            ChangeScope::Share("a/b").path(),
            "/share/a%2Fb/events/changes/".to_owned()
        );
    }

    fn reason_406(code: u32, reason: &str) -> CliError {
        CliError::Api(
            ApiError::new(code, None, "refused".to_owned(), 406)
                .with_details(json!({"params": {"reason": reason}})),
        )
    }

    /// Scoped feeds branch on `params.reason`, never on the number.
    #[test]
    fn scoped_refusals_are_keyed_on_reason() {
        let ws = ChangeScope::Workspace("1000000000000000001");
        assert_eq!(
            changes_refusal(&ws, &reason_406(1, "cursor_expired")),
            Some(ChangesRefusal::CursorExpired)
        );
        assert_eq!(
            changes_refusal(&ws, &reason_406(187_907, "cursor_invalid")),
            Some(ChangesRefusal::CursorInvalid)
        );
        // The org feed's invalid-cursor CODE does not classify a scoped feed.
        let bare = CliError::Api(ApiError::new(158_008, None, "x".to_owned(), 406));
        assert_eq!(changes_refusal(&ws, &bare), None);
        // A re-hinted error still classifies.
        let mapped = map_changes_error(&ws, reason_406(1, "cursor_expired"));
        assert_eq!(
            changes_refusal(&ws, &mapped),
            Some(ChangesRefusal::CursorExpired)
        );
    }

    #[test]
    fn scoped_refusals_get_scoped_hints() {
        let share = ChangeScope::Share("1000000000000000002");
        assert_eq!(
            map_changes_error(&share, reason_406(1, "cursor_expired")).suggestion(),
            Some(HINT_SCOPED_CURSOR_EXPIRED)
        );
        assert_eq!(
            map_changes_error(&share, reason_406(1, "cursor_invalid")).suggestion(),
            Some(HINT_SCOPED_CURSOR_INVALID)
        );
        assert!(!HINT_SCOPED_CURSOR_EXPIRED.contains("profiles."));
        assert!(!HINT_SCOPED_CURSOR_INVALID.contains("profiles."));
    }

    /// `changes` refuses a scope id that is not 19 digits before any request.
    #[tokio::test]
    async fn changes_refuses_a_bad_scope_id_without_a_request() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let client = crate::client::ApiClient::new(&base, Some("tok".to_owned())).expect("client");
        for scope in [
            ChangeScope::Workspace("1%2F..%2Fping"),
            ChangeScope::Share("../1"),
            ChangeScope::Org("123"),
            ChangeScope::Workspace(""),
            ChangeScope::Share("100000000000000000a"),
        ] {
            let err = super::changes(&client, &scope, &ChangesParams::default())
                .await
                .expect_err("refused");
            assert!(matches!(err, CliError::Parse(_)), "{scope:?}: {err:?}");
        }
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "no connection may be made"
        );
    }

    /// The scoped feed's own folder and access refusals, in the route's shapes.
    #[test]
    fn scoped_folder_and_access_refusals_get_scoped_hints() {
        let ws = ChangeScope::Workspace("1000000000000000001");
        let share = ChangeScope::Share("1000000000000000002");
        let folder = || {
            CliError::Api(
                ApiError::new(128_346, None, "Invalid folder_id.".to_owned(), 406)
                    .with_details(json!({"params": {"reason": "folder_invalid"}})),
            )
        };
        let forbidden = || {
            CliError::Api(ApiError::new(
                198_608,
                None,
                "You do not have permission to read changes here.".to_owned(),
                403,
            ))
        };
        for scope in [&ws, &share] {
            assert_eq!(
                changes_refusal(scope, &folder()),
                Some(ChangesRefusal::FolderInvalid)
            );
            assert_eq!(
                map_changes_error(scope, folder()).suggestion(),
                Some(HINT_SCOPED_FOLDER_INVALID)
            );
            assert_eq!(
                changes_refusal(scope, &forbidden()),
                Some(ChangesRefusal::NothingReadable)
            );
            assert_eq!(
                map_changes_error(scope, forbidden()).suggestion(),
                Some(HINT_SCOPED_NOTHING_READABLE)
            );
        }
        // The org feed is unchanged: neither shape is re-hinted there, and the
        // org nothing-readable code does not classify a scoped feed.
        let org = ChangeScope::Org("1000000000000000003");
        assert_eq!(changes_refusal(&org, &folder()), None);
        assert_eq!(changes_refusal(&org, &forbidden()), None);
        assert!(matches!(
            map_org_changes_error(forbidden()),
            CliError::Api(_)
        ));
        let org_code = CliError::Api(ApiError::new(135_626, None, "x".to_owned(), 403));
        assert_eq!(changes_refusal(&ws, &org_code), None);
        // Another 403 on a scoped feed keeps its existing hint.
        let scope_403 = CliError::Api(ApiError::new(10545, None, "scope".to_owned(), 403));
        assert_eq!(
            map_changes_error(&ws, scope_403).suggestion(),
            Some(HINT_ENTITY_SCOPE)
        );
    }

    /// The org path also honours the documented `cursor_invalid` reason, and
    /// keeps its `profiles.*` hint text.
    #[test]
    fn org_invalid_reason_keeps_the_org_hint() {
        assert_eq!(
            map_org_changes_error(reason_406(1, "cursor_invalid")).suggestion(),
            Some(HINT_CHANGES_CURSOR_INVALID)
        );
        assert!(HINT_CHANGES_CURSOR_INVALID.contains("profiles.items"));
    }

    /// The body the route sends for an expired cursor: `params` is an OBJECT.
    #[test]
    fn expired_cursor_gets_the_resync_hint() {
        let err = CliError::Api(
            ApiError::new(
                187_907,
                None,
                "The cursor has expired. Resynchronize, then continue from a new cursor."
                    .to_owned(),
                406,
            )
            .with_details(json!({"params": {"reason": "cursor_expired"}})),
        );
        assert_eq!(
            map_org_changes_error(err).suggestion(),
            Some(HINT_CHANGES_CURSOR_EXPIRED)
        );
    }

    /// Keyed on the documented reason, not the per-site code: a renumbered
    /// expiry still resolves.
    #[test]
    fn expired_cursor_is_keyed_on_reason_not_code() {
        let err = CliError::Api(
            ApiError::new(999_999, None, "expired".to_owned(), 406)
                .with_details(json!({"params": {"reason": "cursor_expired"}})),
        );
        assert_eq!(
            map_org_changes_error(err).suggestion(),
            Some(HINT_CHANGES_CURSOR_EXPIRED)
        );
    }

    /// Measured body for a tampered, malformed, or other-credential cursor.
    #[test]
    fn invalid_cursor_gets_the_rebootstrap_hint() {
        let err = CliError::Api(
            ApiError::new(158_008, None, "Invalid cursor.".to_owned(), 406)
                .with_details(json!({"resource": "GET Org [param] Events Changes"})),
        );
        assert_eq!(
            map_org_changes_error(err).suggestion(),
            Some(HINT_CHANGES_CURSOR_INVALID)
        );
    }

    #[test]
    fn nothing_readable_403_gets_its_own_hint() {
        let err = CliError::Api(ApiError::new(
            135_626,
            None,
            "You have no workspace or share in this organization.".to_owned(),
            403,
        ));
        assert_eq!(
            map_org_changes_error(err).suggestion(),
            Some(HINT_CHANGES_NOTHING_READABLE)
        );
    }

    /// NEGATIVE: a credential-scope 403 (measured on this route for a token not
    /// scoped to the org) must keep its existing scope hint, not be re-hinted
    /// as "nothing readable".
    #[test]
    fn credential_scope_403_keeps_its_existing_hint() {
        let err = CliError::Api(ApiError::new(
            10545,
            None,
            "Your token does not have sufficient scope for this Org.".to_owned(),
            403,
        ));
        let mapped = map_org_changes_error(err);
        assert!(matches!(mapped, CliError::Api(_)), "must pass through");
        assert_eq!(mapped.suggestion(), Some(HINT_ENTITY_SCOPE));
    }

    /// NEGATIVE: the unfinished-2FA scope refusal keeps its own recovery hint.
    #[test]
    fn two_factor_scope_403_keeps_its_existing_hint() {
        let err = CliError::Api(ApiError::new(
            10175,
            None,
            "scope incorrect".to_owned(),
            403,
        ));
        let mapped = map_org_changes_error(err);
        assert!(matches!(mapped, CliError::Api(_)), "must pass through");
        assert_eq!(mapped.suggestion(), Some(HINT_SCOPE_INCORRECT));
    }

    /// NEGATIVE: a limit-validation 406 and a wrong-status code pass through.
    #[test]
    fn unrelated_errors_pass_through_unchanged() {
        let limit_406 = CliError::Api(
            ApiError::new(
                207_321,
                None,
                "limit: This value should be between 1 and 1000.".to_owned(),
                406,
            )
            .with_details(json!({"params": [{"name": "limit", "kind": "invalid"}]})),
        );
        assert!(matches!(
            map_org_changes_error(limit_406),
            CliError::Api(api) if api.code == 207_321
        ));
        // The invalid-cursor code on a different status is not this refusal.
        let wrong_status = CliError::Api(ApiError::new(158_008, None, "x".to_owned(), 400));
        assert!(matches!(
            map_org_changes_error(wrong_status),
            CliError::Api(_)
        ));
    }

    #[test]
    fn search_query_empty_when_no_filters() {
        let q = build_search_query(&SearchEventsParams::default());
        assert!(q.is_empty());
    }

    #[test]
    fn search_query_forwards_audit_filters() {
        let q = build_search_query(&SearchEventsParams {
            workspace_id: Some("1234567890123456789"),
            parent_event_id: Some("evt-parent"),
            calling_user_id: Some("9876543210987654321"),
            object_id: Some("node-abc"),
            visibility: Some("external_audit_log"),
            subcategory: Some("storage"),
            ..Default::default()
        });
        assert_eq!(
            q.get("workspace_id").map(String::as_str),
            Some("1234567890123456789")
        );
        assert_eq!(
            q.get("parent_event_id").map(String::as_str),
            Some("evt-parent")
        );
        assert_eq!(
            q.get("calling_user_id").map(String::as_str),
            Some("9876543210987654321")
        );
        assert_eq!(q.get("object_id").map(String::as_str), Some("node-abc"));
        assert_eq!(
            q.get("visibility").map(String::as_str),
            Some("external_audit_log")
        );
        assert_eq!(q.get("subcategory").map(String::as_str), Some("storage"));
        // user_id is distinct from calling_user_id and must not be set here.
        assert!(!q.contains_key("user_id"));
    }

    #[test]
    fn search_query_uses_hyphenated_time_bound_keys() {
        let q = build_search_query(&SearchEventsParams {
            workspace_id: Some("1"),
            created_min: Some("2025-12-01T06:00:00Z"),
            created_max: Some("2025-12-31 23:59:59"),
            ..Default::default()
        });
        assert_eq!(
            q.get("created-min").map(String::as_str),
            Some("2025-12-01T06:00:00Z")
        );
        assert_eq!(
            q.get("created-max").map(String::as_str),
            Some("2025-12-31 23:59:59")
        );
        // The non-hyphenated forms must NOT be present.
        assert!(!q.contains_key("created_min"));
        assert!(!q.contains_key("created_max"));
    }

    #[test]
    fn search_query_acknowledged_maps_bool_to_string() {
        let q_true = build_search_query(&SearchEventsParams {
            workspace_id: Some("1"),
            acknowledged: Some(true),
            ..Default::default()
        });
        assert_eq!(q_true.get("acknowledged").map(String::as_str), Some("true"));

        let q_false = build_search_query(&SearchEventsParams {
            workspace_id: Some("1"),
            acknowledged: Some(false),
            ..Default::default()
        });
        assert_eq!(
            q_false.get("acknowledged").map(String::as_str),
            Some("false")
        );

        let q_unset = build_search_query(&SearchEventsParams {
            workspace_id: Some("1"),
            ..Default::default()
        });
        assert!(!q_unset.contains_key("acknowledged"));
    }

    #[test]
    fn summarize_query_empty_when_no_filters() {
        let q = build_summarize_query(&SummarizeEventsParams::default());
        assert!(q.is_empty());
    }

    #[test]
    fn summarize_query_forwards_audit_filters_and_user_context() {
        let q = build_summarize_query(&SummarizeEventsParams {
            workspace_id: Some("1234567890123456789"),
            parent_event_id: Some("evt-parent"),
            calling_user_id: Some("9876543210987654321"),
            object_id: Some("node-abc"),
            visibility: Some("external_audit_log"),
            subcategory: Some("storage"),
            acknowledged: Some(true),
            created_min: Some("2025-12-01T06:00:00Z"),
            created_max: Some("2025-12-31 23:59:59"),
            user_context: Some("Focus on uploads"),
            ..Default::default()
        });
        // Audit filters forwarded identically to search.
        assert_eq!(
            q.get("workspace_id").map(String::as_str),
            Some("1234567890123456789")
        );
        assert_eq!(
            q.get("parent_event_id").map(String::as_str),
            Some("evt-parent")
        );
        assert_eq!(
            q.get("calling_user_id").map(String::as_str),
            Some("9876543210987654321")
        );
        assert_eq!(q.get("object_id").map(String::as_str), Some("node-abc"));
        assert_eq!(
            q.get("visibility").map(String::as_str),
            Some("external_audit_log")
        );
        assert_eq!(q.get("subcategory").map(String::as_str), Some("storage"));
        assert_eq!(q.get("acknowledged").map(String::as_str), Some("true"));
        // Hyphenated time-bound keys must be reused from build_search_query.
        assert_eq!(
            q.get("created-min").map(String::as_str),
            Some("2025-12-01T06:00:00Z")
        );
        assert_eq!(
            q.get("created-max").map(String::as_str),
            Some("2025-12-31 23:59:59")
        );
        assert!(!q.contains_key("created_min"));
        assert!(!q.contains_key("created_max"));
        // Summarize-only param layered on top.
        assert_eq!(
            q.get("user_context").map(String::as_str),
            Some("Focus on uploads")
        );
        // user_id is distinct from calling_user_id and must not be set here.
        assert!(!q.contains_key("user_id"));
    }
}
