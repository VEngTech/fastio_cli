#![allow(clippy::missing_errors_doc)]

//! Workspace Knowledge Map endpoints: the map, one shelf, and the files on
//! one shelf.
//!
//! The map is a stored snapshot built in the background, so every route is a
//! plain read. Section states (`building`, `index_pending`, `blocked`,
//! `stale`, `knowledge_off`, …) arrive inside a `200` response and are not
//! errors; only access refusals, a shelf missing from the current map and the
//! cursor and limit checks are. The on/off switch is the workspace setting
//! `knowledge`, changed through the ordinary workspace update
//! ([`set_knowledge`]).
//!
//! Responses are passed through as [`serde_json::Value`]: large integers can
//! arrive as strings, and the shapes carry many optional parts.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::client::ApiClient;
use crate::error::{ApiError, CliError};

/// Form-field key for the workspace Knowledge switch on
/// `POST /workspace/{id}/update/`. Not accepted on workspace create.
pub const KNOWLEDGE_FORM_KEY: &str = "knowledge";

/// The map's section names, in the order a report shows them.
pub const MAP_SECTIONS: &[&str] = &["overview", "census", "vocabulary", "shelves"];

/// Smallest page size the nodes route accepts.
pub const NODES_LIMIT_MIN: u32 = 1;

/// Largest page size the nodes route accepts.
pub const NODES_LIMIT_MAX: u32 = 100;

/// Upper bound on the pages [`all_shelf_nodes`] reads in one walk. At the
/// largest page size this is a million files; a walk that reaches it stops
/// and reports the cursor it would have followed next.
pub const MAX_ALL_PAGES: usize = 10_000;

/// Nodes route: the cursor was issued for an older map generation.
pub const ERR_CURSOR_OLDER_MAP: u32 = 103_927;

/// Nodes route: the cursor is not valid for this shelf.
pub const ERR_CURSOR_INVALID: u32 = 103_382;

/// Nodes route: the cursor parameter failed validation (not a single string,
/// or too long).
pub const ERR_CURSOR_MALFORMED: u32 = 125_003;

/// The shelf is not in the current map (one-shelf route, nodes route).
pub const ERR_SHELF_NOT_IN_MAP: &[u32] = &[187_374, 152_670];

/// The workspace is archived or disabled (map, one-shelf and nodes routes).
pub const ERR_WORKSPACE_INACTIVE: &[u32] = &[110_519, 155_271, 123_897];

/// Hint: the org is not on a paid plan, or the workspace is not org-owned.
pub const HINT_KNOWLEDGE_PLAN_REQUIRED: &str = "The Knowledge Map needs a paid plan on an organization-owned workspace. \
     See `fastio org billing plans` for the options.";

/// Hint: the caller is not a workspace member at Member level or above.
pub const HINT_KNOWLEDGE_NOT_A_MEMBER: &str = "Reading the Knowledge Map needs workspace membership at Member level or above; \
     view-level members and share guests cannot read it. Ask a workspace admin for access. Signing in again does not change this.";

/// Hint: service accounts are refused on the Knowledge routes by design.
pub const HINT_KNOWLEDGE_SERVICE_ACCOUNT: &str = "Service accounts cannot read the Knowledge Map. \
     Use a workspace member's own credential instead (`fastio auth login`, or a personal API key).";

/// Hint: the shelf is not in the current map (regenerated, or a bad id).
pub const HINT_KNOWLEDGE_SHELF_NOT_FOUND: &str = "Shelf ids change when the map is regenerated. \
     Read the shelves again with `fastio knowledge shelves --workspace <id>` and pick the shelf from that list.";

/// Hint: the cursor expired or does not belong to this shelf.
pub const HINT_KNOWLEDGE_CURSOR: &str = "That cursor can no longer be used (the map was regenerated, or it belongs to another shelf). \
     Start again from the first page without `--cursor`, or use `--all`.";

/// Hint: the cursor parameter failed validation (malformed, or longer than
/// 2048 characters).
pub const HINT_KNOWLEDGE_CURSOR_MALFORMED: &str = "That cursor is malformed. Pass the cursor exactly as the previous page returned it, \
     or drop `--cursor` to start over from the first page.";

/// Hint: the workspace is archived or disabled.
pub const HINT_KNOWLEDGE_WORKSPACE_INACTIVE: &str =
    "The workspace is archived or disabled, so it has no Knowledge Map to read.";

// ─── Paths ───────────────────────────────────────────────────────────────────

/// `/workspace/{ws}/knowledge/`.
#[must_use]
pub fn map_path(workspace_id: &str) -> String {
    format!(
        "/workspace/{}/knowledge/",
        urlencoding::encode(workspace_id.trim())
    )
}

/// `/workspace/{ws}/knowledge/shelves/{shelf}/`.
#[must_use]
pub fn shelf_path(workspace_id: &str, shelf_id: &str) -> String {
    format!(
        "{}shelves/{}/",
        map_path(workspace_id),
        urlencoding::encode(shelf_id.trim())
    )
}

/// `/workspace/{ws}/knowledge/shelves/{shelf}/nodes/`.
#[must_use]
pub fn shelf_nodes_path(workspace_id: &str, shelf_id: &str) -> String {
    format!("{}nodes/", shelf_path(workspace_id, shelf_id))
}

// ─── Validation ──────────────────────────────────────────────────────────────

/// Check a nodes page size: 1 to 100.
pub fn validate_limit(limit: u32) -> Result<(), CliError> {
    if (NODES_LIMIT_MIN..=NODES_LIMIT_MAX).contains(&limit) {
        Ok(())
    } else {
        Err(CliError::Parse(format!(
            "invalid limit {limit}: must be between {NODES_LIMIT_MIN} and {NODES_LIMIT_MAX}"
        )))
    }
}

/// Refuse a blank id before any request is made.
fn require_id(name: &str, value: &str) -> Result<(), CliError> {
    if value.trim().is_empty() {
        Err(CliError::Parse(format!("{name} must not be empty")))
    } else {
        Ok(())
    }
}

// ─── Errors ──────────────────────────────────────────────────────────────────

/// The [`ApiError`] inside an `Api` or `MappedApi` error.
fn api_error(err: &CliError) -> Option<&ApiError> {
    match err {
        CliError::Api(api) | CliError::MappedApi { api, .. } => Some(api),
        _ => None,
    }
}

/// Whether `err` is a nodes-route cursor refusal (older map, wrong shelf, or a
/// malformed cursor): the remedy is to restart from the first page.
#[must_use]
pub fn is_cursor_refusal(err: &CliError) -> bool {
    api_error(err).is_some_and(|api| {
        api.http_status == 406
            && matches!(
                api.code,
                ERR_CURSOR_OLDER_MAP | ERR_CURSOR_INVALID | ERR_CURSOR_MALFORMED
            )
    })
}

/// Attach Knowledge-specific recovery hints to the refusals whose generic hint
/// would mislead. Everything else passes through unchanged.
///
/// Keyed on the HTTP status and `params.reason` (the documented stable
/// discriminators) where the server sends a reason. The refusals without one
/// are matched on the per-route codes the Knowledge routes document, so an
/// unrelated `403` or `404` (a scope refusal, an unknown route) keeps its own
/// hint.
#[must_use]
pub fn map_knowledge_error(err: CliError) -> CliError {
    let CliError::Api(api) = err else {
        return err;
    };
    let hint = match (api.http_status, api.field_reason()) {
        (402, Some("plan_required")) => Some(HINT_KNOWLEDGE_PLAN_REQUIRED),
        (403, Some("service_account_not_permitted")) => Some(HINT_KNOWLEDGE_SERVICE_ACCOUNT),
        (401, _) if api.code == 10_545 => Some(HINT_KNOWLEDGE_NOT_A_MEMBER),
        (403, _) if ERR_WORKSPACE_INACTIVE.contains(&api.code) => {
            Some(HINT_KNOWLEDGE_WORKSPACE_INACTIVE)
        }
        (404, _) if ERR_SHELF_NOT_IN_MAP.contains(&api.code) => {
            Some(HINT_KNOWLEDGE_SHELF_NOT_FOUND)
        }
        (406, _) if matches!(api.code, ERR_CURSOR_OLDER_MAP | ERR_CURSOR_INVALID) => {
            Some(HINT_KNOWLEDGE_CURSOR)
        }
        (406, _) if api.code == ERR_CURSOR_MALFORMED => Some(HINT_KNOWLEDGE_CURSOR_MALFORMED),
        _ => None,
    };
    match hint {
        Some(hint) => CliError::MappedApi {
            api,
            hint: Some(hint),
        },
        None => CliError::Api(api),
    }
}

// ─── Reads ───────────────────────────────────────────────────────────────────

/// Read the Knowledge Map. `GET /workspace/{ws}/knowledge/` (no parameters).
///
/// Check the top-level `enabled` first ([`is_knowledge_off`]): `false` means
/// every section is `unavailable` / `knowledge_off`.
pub async fn get_map(client: &ApiClient, workspace_id: &str) -> Result<Value, CliError> {
    require_id("workspace id", workspace_id)?;
    client
        .get(&map_path(workspace_id))
        .await
        .map_err(map_knowledge_error)
}

/// Read one shelf with its `profile`.
/// `GET /workspace/{ws}/knowledge/shelves/{shelf}/` (no parameters).
///
/// When the map's Shelves section has no data the answer is still `200`,
/// carrying that state and `shelf: null`.
pub async fn get_shelf(
    client: &ApiClient,
    workspace_id: &str,
    shelf_id: &str,
) -> Result<Value, CliError> {
    require_id("workspace id", workspace_id)?;
    require_id("shelf id", shelf_id)?;
    client
        .get(&shelf_path(workspace_id, shelf_id))
        .await
        .map_err(map_knowledge_error)
}

/// The query parameters of one nodes page.
#[must_use]
pub fn shelf_nodes_params(limit: Option<u32>, cursor: Option<&str>) -> HashMap<String, String> {
    let mut params = HashMap::new();
    if let Some(limit) = limit {
        params.insert("limit".to_owned(), limit.to_string());
    }
    if let Some(cursor) = cursor {
        params.insert("cursor".to_owned(), cursor.to_owned());
    }
    params
}

/// Read one keyset page of the files on a shelf.
/// `GET /workspace/{ws}/knowledge/shelves/{shelf}/nodes/?limit=&cursor=`.
///
/// `limit` is 1 to 100 (server default 50); `cursor` is the previous page's
/// `next_cursor`, which is `null` on the last page.
pub async fn get_shelf_nodes(
    client: &ApiClient,
    workspace_id: &str,
    shelf_id: &str,
    limit: Option<u32>,
    cursor: Option<&str>,
) -> Result<Value, CliError> {
    require_id("workspace id", workspace_id)?;
    require_id("shelf id", shelf_id)?;
    if let Some(limit) = limit {
        validate_limit(limit)?;
    }
    let path = shelf_nodes_path(workspace_id, shelf_id);
    let params = shelf_nodes_params(limit, cursor);
    let result = if params.is_empty() {
        client.get(&path).await
    } else {
        client.get_with_params(&path, &params).await
    };
    result.map_err(map_knowledge_error)
}

/// The `next_cursor` of a nodes page, when there is a further page.
#[must_use]
pub fn next_cursor(page: &Value) -> Option<&str> {
    page.get("next_cursor")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
}

/// Every file on a shelf, read page by page.
#[derive(Debug, Clone, PartialEq)]
pub struct AllShelfNodes {
    /// The last page read, with `nodes` replaced by every node read,
    /// `changed_since_map` set when any page was flagged, and `next_cursor`
    /// left as the cursor that was not followed (only when `truncated`).
    pub merged: Value,
    /// Pages read in the final walk.
    pub pages: usize,
    /// The walk was restarted from the first page after a cursor refusal.
    pub restarted: bool,
    /// The walk stopped at the page bound with pages left.
    pub truncated: bool,
    /// A page after the first answered with a state that is neither
    /// `available` nor `empty` (for example `blocked`), so the walk ended
    /// before the last page. Holds that state and, when sent, its reason as
    /// `state (reason)`. The listing is incomplete.
    pub incomplete: Option<String>,
}

/// Read every page of a shelf, following `next_cursor` until it is `null`.
///
/// A cursor refusal part-way through (the map was regenerated) restarts the
/// walk once from the first page; a second refusal is returned as the error.
/// A page whose `state` is neither `available` nor `empty` ends the walk with
/// that page; when it is not the first page, the listing is incomplete and
/// [`AllShelfNodes::incomplete`] says why. At most `max_pages` pages are read (see [`MAX_ALL_PAGES`]); a
/// cursor the server repeats is an error rather than an endless loop.
pub async fn all_shelf_nodes(
    client: &ApiClient,
    workspace_id: &str,
    shelf_id: &str,
    limit: Option<u32>,
    max_pages: usize,
) -> Result<AllShelfNodes, CliError> {
    let max_pages = max_pages.max(1);
    let mut restarted = false;
    'walk: loop {
        let mut nodes: Vec<Value> = Vec::new();
        let mut changed = false;
        let mut cursor: Option<String> = None;
        let mut followed: HashSet<String> = HashSet::new();
        let mut pages = 0usize;
        loop {
            let page =
                match get_shelf_nodes(client, workspace_id, shelf_id, limit, cursor.as_deref())
                    .await
                {
                    Ok(page) => page,
                    Err(err) if cursor.is_some() && !restarted && is_cursor_refusal(&err) => {
                        restarted = true;
                        continue 'walk;
                    }
                    Err(err) => return Err(err),
                };
            pages += 1;
            changed |= page.get("changed_since_map") == Some(&Value::Bool(true));
            if let Some(Value::Array(items)) = page.get("nodes") {
                nodes.extend(items.iter().cloned());
            }
            let state = page.get("state").and_then(Value::as_str);
            let listing = matches!(state, Some("available" | "empty"));
            let incomplete = (!listing && pages > 1).then(|| {
                let state = state.unwrap_or("unknown");
                match str_field(&page, "reason") {
                    Some(reason) => format!("{state} ({reason})"),
                    None => state.to_owned(),
                }
            });
            let next = next_cursor(&page).map(str::to_owned);
            let (next, truncated) = match next {
                Some(next) if listing && pages < max_pages => {
                    if !followed.insert(next.clone()) {
                        return Err(CliError::Parse(
                            "the server returned the same cursor twice; stopping the walk"
                                .to_owned(),
                        ));
                    }
                    cursor = Some(next);
                    continue;
                }
                Some(next) if listing => (Some(next), true),
                _ => (None, false),
            };
            let mut merged = page;
            if let Value::Object(map) = &mut merged {
                map.insert("nodes".to_owned(), Value::Array(nodes));
                map.insert(
                    "next_cursor".to_owned(),
                    next.map_or(Value::Null, Value::String),
                );
                if map.get("changed_since_map").is_some_and(|v| !v.is_null()) || changed {
                    map.insert("changed_since_map".to_owned(), Value::Bool(changed));
                }
            }
            return Ok(AllShelfNodes {
                merged,
                pages,
                restarted,
                truncated,
                incomplete,
            });
        }
    }
}

// ─── The switch ──────────────────────────────────────────────────────────────

/// The update form that sets the Knowledge switch.
#[must_use]
pub fn knowledge_update_fields(enabled: bool) -> HashMap<String, String> {
    HashMap::from([(KNOWLEDGE_FORM_KEY.to_owned(), enabled.to_string())])
}

/// Turn the workspace's Knowledge Map on or off through the ordinary
/// workspace update (`POST /workspace/{ws}/update/`, `knowledge=true|false`).
/// Needs a workspace admin credential.
pub async fn set_knowledge(
    client: &ApiClient,
    workspace_id: &str,
    enabled: bool,
) -> Result<Value, CliError> {
    require_id("workspace id", workspace_id)?;
    super::workspace::update_workspace(client, workspace_id, &knowledge_update_fields(enabled))
        .await
}

// ─── Reading responses ───────────────────────────────────────────────────────

/// A string field, or `None` when absent, `null` or not a string.
#[must_use]
pub fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

/// A boolean that may arrive as a JSON bool or as `"true"` / `"false"`.
#[must_use]
pub fn loose_bool(value: Option<&Value>) -> Option<bool> {
    match value? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        Value::Number(n) => n.as_u64().map(|n| n != 0),
        _ => None,
    }
}

/// Whether the workspace's Knowledge setting is on. An absent setting means
/// on: the switch is an opt-out and reads `true` when never set.
#[must_use]
pub fn workspace_knowledge_on(workspace: &Value) -> bool {
    loose_bool(workspace.get(KNOWLEDGE_FORM_KEY)).unwrap_or(true)
}

/// Whether a Knowledge response reports the switch off: top-level
/// `enabled: false`, or a `knowledge_off` reason (the shelf and nodes routes).
#[must_use]
pub fn is_knowledge_off(response: &Value) -> bool {
    response.get("enabled") == Some(&Value::Bool(false))
        || str_field(response, "reason") == Some("knowledge_off")
}

/// One section of a map response, when present.
#[must_use]
pub fn section<'a>(map: &'a Value, name: &str) -> Option<&'a Value> {
    map.get("sections")
        .and_then(|s| s.get(name))
        .filter(|s| s.is_object())
}

/// Whether an envelope (a map section, the one-shelf response, or a nodes
/// page's `map`) serves stale data: `state: "stale"` or
/// `freshness: "stale"`.
#[must_use]
pub fn is_stale(envelope: &Value) -> bool {
    str_field(envelope, "state") == Some("stale")
        || str_field(envelope, "freshness") == Some("stale")
}

/// Whether an envelope's stored snapshot could not be read
/// (`state: "unreadable"`).
#[must_use]
pub fn is_unreadable(envelope: &Value) -> bool {
    str_field(envelope, "state") == Some("unreadable")
}

/// The note shown for a state that is not plain `available`, or `None` when
/// there is nothing to say. `subject` names what the state belongs to (a
/// section name, "shelf"). `knowledge_off` is not described here: the caller
/// prints the single off line instead.
#[must_use]
pub fn describe_state(
    subject: &str,
    state: Option<&str>,
    reason: Option<&str>,
    as_of: Option<&str>,
) -> Option<String> {
    let as_of = as_of.unwrap_or("an unknown time");
    let text = match (state?, reason) {
        ("available", _) | ("unavailable", Some("knowledge_off")) => return None,
        ("empty", _) => format!("{subject}: empty (nothing to describe)."),
        ("unavailable", Some("building")) => {
            format!(
                "{subject}: building. The first map appears within minutes; a large workspace takes longer."
            )
        }
        ("unavailable", Some("index_pending")) => format!(
            "{subject}: waiting for the metadata index to finish; it completes with no action needed."
        ),
        ("unavailable", Some("not_built")) => format!("{subject}: not built yet."),
        ("blocked", Some("policy")) => {
            format!("{subject}: not available to you under the organization's AI policy.")
        }
        ("blocked", Some("credits")) => format!(
            "{subject}: paused, the organization's AI credits are exhausted; the last text stays until it is withdrawn."
        ),
        ("blocked", Some("deep_indexing_off")) => {
            format!("{subject}: AI summaries need Deep Indexing (uses AI credits).")
        }
        ("stale", reason) => format!(
            "{subject}: stale ({}); showing the last good data, as of {as_of}.",
            reason.unwrap_or("unknown reason")
        ),
        ("unreadable", _) => {
            format!("{subject}: the stored snapshot could not be read; try again later.")
        }
        (state, Some(reason)) => format!("{subject}: {state} ({reason})."),
        (state, None) => format!("{subject}: {state}."),
    };
    Some(text)
}

/// [`describe_state`] for an envelope object carrying `state`, `reason` and
/// `as_of`.
#[must_use]
pub fn describe_envelope(subject: &str, envelope: &Value) -> Option<String> {
    describe_state(
        subject,
        str_field(envelope, "state"),
        str_field(envelope, "reason"),
        str_field(envelope, "as_of"),
    )
}

/// The card column of a shelf row: `ai`, `deterministic`, `pending`,
/// `blocked (<reason>)`, `withheld`, or `-` when the shelf has no card.
#[must_use]
pub fn card_state(card: Option<&Value>) -> String {
    let Some(card) = card.filter(|c| c.is_object()) else {
        return "-".to_owned();
    };
    if card.get("withheld") == Some(&Value::Bool(true)) {
        return "withheld".to_owned();
    }
    match str_field(card, "state") {
        Some("pending") => "pending".to_owned(),
        Some("blocked") => match str_field(card, "reason") {
            Some(reason) => format!("blocked ({reason})"),
            None => "blocked".to_owned(),
        },
        Some("available") => {
            if str_field(card, "label_source") == Some("ai")
                || card.get("ai_written") == Some(&Value::Bool(true))
            {
                "ai".to_owned()
            } else {
                "deterministic".to_owned()
            }
        }
        Some(other) => other.to_owned(),
        None => "-".to_owned(),
    }
}

/// A display name for a shelf's `folder` (a string, or an object carrying a
/// name or id), or an empty string.
#[must_use]
pub fn folder_name(folder: Option<&Value>) -> String {
    match folder {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Object(map)) => ["name", "folder_name", "folder_id", "id"]
            .iter()
            .find_map(|k| map.get(*k).and_then(scalar_text))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// A scalar rendered as text (a number id stays exact); `None` for `null`,
/// arrays and objects.
#[must_use]
pub fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn paths_encode_every_segment() {
        assert_eq!(
            map_path(" 1234567890123456789 "),
            "/workspace/1234567890123456789/knowledge/"
        );
        assert_eq!(
            shelf_path("my ws", "ks/1?x"),
            "/workspace/my%20ws/knowledge/shelves/ks%2F1%3Fx/"
        );
        assert_eq!(
            shelf_nodes_path("w", "ks1"),
            "/workspace/w/knowledge/shelves/ks1/nodes/"
        );
    }

    #[test]
    fn limit_bounds() {
        assert!(validate_limit(0).is_err());
        assert!(validate_limit(1).is_ok());
        assert!(validate_limit(100).is_ok());
        assert!(validate_limit(101).is_err());
    }

    #[test]
    fn absent_knowledge_setting_means_on() {
        assert!(workspace_knowledge_on(&json!({})));
        assert!(workspace_knowledge_on(&json!({"knowledge": true})));
        assert!(!workspace_knowledge_on(&json!({"knowledge": false})));
        assert!(!workspace_knowledge_on(&json!({"knowledge": "false"})));
    }

    #[test]
    fn off_is_read_from_enabled_or_reason() {
        assert!(is_knowledge_off(&json!({"enabled": false})));
        assert!(is_knowledge_off(
            &json!({"state": "unavailable", "reason": "knowledge_off"})
        ));
        assert!(!is_knowledge_off(&json!({"enabled": true})));
        assert!(!is_knowledge_off(&json!({})));
    }

    #[test]
    fn card_states() {
        assert_eq!(card_state(None), "-");
        assert_eq!(card_state(Some(&Value::Null)), "-");
        assert_eq!(
            card_state(Some(&json!({"state": "available", "label_source": "ai"}))),
            "ai"
        );
        assert_eq!(
            card_state(Some(
                &json!({"state": "available", "label_source": "deterministic"})
            )),
            "deterministic"
        );
        assert_eq!(
            card_state(Some(&json!({"state": "blocked", "reason": "credits"}))),
            "blocked (credits)"
        );
        assert_eq!(
            card_state(Some(&json!({"state": "available", "withheld": true}))),
            "withheld"
        );
        assert_eq!(card_state(Some(&json!({"state": "pending"}))), "pending");
    }

    #[test]
    fn state_descriptions() {
        assert_eq!(
            describe_state("census", Some("available"), None, None),
            None
        );
        assert_eq!(
            describe_state("census", Some("unavailable"), Some("knowledge_off"), None),
            None
        );
        let stale = describe_state(
            "shelves",
            Some("stale"),
            Some("read_failed"),
            Some("2026-12-01 14:02:11 UTC"),
        )
        .unwrap_or_default();
        assert!(stale.contains("read_failed"), "{stale}");
        assert!(stale.contains("2026-12-01 14:02:11 UTC"), "{stale}");
        assert_eq!(
            describe_state("overview", Some("blocked"), Some("deep_indexing_off"), None).as_deref(),
            Some("overview: AI summaries need Deep Indexing (uses AI credits).")
        );
    }

    #[test]
    fn mapped_hints() {
        let api = |status: u16, code: u32, reason: Option<&str>| {
            let e = ApiError::new(code, None, "x".to_owned(), status);
            CliError::Api(match reason {
                Some(r) => e.with_details(json!({"params": {"reason": r}})),
                None => e,
            })
        };
        let hint = |e: CliError| e.suggestion();
        assert_eq!(
            hint(map_knowledge_error(api(
                402,
                113_677,
                Some("plan_required")
            ))),
            Some(HINT_KNOWLEDGE_PLAN_REQUIRED)
        );
        assert_eq!(
            hint(map_knowledge_error(api(401, 10_545, None))),
            Some(HINT_KNOWLEDGE_NOT_A_MEMBER)
        );
        assert_eq!(
            hint(map_knowledge_error(api(
                403,
                294_343,
                Some("service_account_not_permitted")
            ))),
            Some(HINT_KNOWLEDGE_SERVICE_ACCOUNT)
        );
        assert_eq!(
            hint(map_knowledge_error(api(404, 187_374, None))),
            Some(HINT_KNOWLEDGE_SHELF_NOT_FOUND)
        );
        assert_eq!(
            hint(map_knowledge_error(api(406, ERR_CURSOR_OLDER_MAP, None))),
            Some(HINT_KNOWLEDGE_CURSOR)
        );
        // A malformed cursor is not a regenerated map: it gets its own hint.
        let malformed = hint(map_knowledge_error(api(406, ERR_CURSOR_MALFORMED, None)));
        assert_eq!(malformed, Some(HINT_KNOWLEDGE_CURSOR_MALFORMED));
        assert!(
            malformed.is_some_and(|h| !h.contains("regenerated") && h.contains("--cursor")),
            "{malformed:?}"
        );
        // The scope refusal keeps the shared hint.
        let scope = map_knowledge_error(api(403, 10_560, None));
        assert!(matches!(scope, CliError::Api(_)));
        // Subscription refusal keeps the shared billing hint.
        let sub = map_knowledge_error(api(402, 10_639, Some("subscription_required")));
        assert!(matches!(sub, CliError::Api(_)));
        assert!(sub.suggestion().is_some());
        // None of the Knowledge hints sends a user to sign in again.
        for h in [
            HINT_KNOWLEDGE_PLAN_REQUIRED,
            HINT_KNOWLEDGE_NOT_A_MEMBER,
            HINT_KNOWLEDGE_SHELF_NOT_FOUND,
            HINT_KNOWLEDGE_CURSOR,
            HINT_KNOWLEDGE_CURSOR_MALFORMED,
        ] {
            assert!(!h.contains("auth login"), "{h}");
        }
    }

    #[test]
    fn cursor_refusals() {
        let e =
            |status: u16, code: u32| CliError::Api(ApiError::new(code, None, "x".into(), status));
        assert!(is_cursor_refusal(&e(406, ERR_CURSOR_OLDER_MAP)));
        assert!(is_cursor_refusal(&e(406, ERR_CURSOR_INVALID)));
        assert!(is_cursor_refusal(&map_knowledge_error(e(
            406,
            ERR_CURSOR_INVALID
        ))));
        assert!(!is_cursor_refusal(&e(406, 111_576)));
        assert!(!is_cursor_refusal(&e(404, ERR_CURSOR_OLDER_MAP)));
    }

    #[test]
    fn update_fields_are_the_string_switch() {
        assert_eq!(
            knowledge_update_fields(false)
                .get("knowledge")
                .map(String::as_str),
            Some("false")
        );
        assert_eq!(knowledge_update_fields(true).len(), 1);
    }
}
