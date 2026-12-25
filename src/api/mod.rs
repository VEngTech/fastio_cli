//! API endpoint builders for the Fast.io REST API.
//!
//! Each sub-module provides functions that call the HTTP client
//! and return typed responses for a specific API domain.

/// AI chat and prompt endpoints.
pub mod ai;
/// Connected-app management endpoints.
pub mod apps;
/// Asset metadata and transformation endpoints.
pub mod asset;
/// Authentication and token endpoints.
pub mod auth;
/// File and folder comment endpoints.
pub mod comment;
/// File conversion jobs: submit, status, and download.
pub mod convert;
/// Per-workspace Dashboard (actionable card feed) endpoints.
pub mod dashboard;
/// Download session endpoints.
pub mod download;
/// Audit and activity event endpoints.
pub mod event;
/// Note export jobs: start, status, and download.
pub mod export;
/// File Share (durable single-file link) management + consumption endpoints.
pub mod fileshare;
/// How-To (grounded product-guidance) endpoint.
pub mod howto;
/// External storage import endpoints.
pub mod import;
/// Agent Intents endpoints — short-lived workspace-scoped "what I am doing" slots.
pub mod intents;
/// Workspace invitation endpoints.
pub mod invitation;
/// Workspace Knowledge Map endpoints (map, shelves, shelf files).
pub mod knowledge;
/// File locking endpoints.
pub mod locking;
/// Organization and workspace member endpoints.
pub mod member;
/// Metadata extraction, details, and search endpoints.
pub mod metadata;
/// Organization management endpoints.
pub mod org;
/// File preview endpoints.
pub mod preview;
/// Organization role endpoints: roles, their people and groups, and where
/// they are assigned.
pub mod role;
/// Unified (grouped-bucket) search endpoints across a workspace or share.
pub mod search;
/// Workspace service account (non-human member + API keys) endpoints.
pub mod service_account;
/// Share link management endpoints.
pub mod share;
/// E-signature (SignEnvelope) endpoints (workspace-parented).
pub mod signing;
/// Low-level storage node endpoints.
pub mod storage;
/// System health and status endpoints.
pub mod system;
/// Shared API response and request types.
pub mod types;
/// Upload session endpoints.
pub mod upload;
/// Upload integrity checksums (CRC-32C) attached to every upload path.
pub mod upload_integrity;
/// User profile endpoints.
pub mod user;
/// Workspace Watch endpoints: change-notification watches and their
/// delivery destinations.
pub mod watch;
/// Customer webhook endpoints at org, workspace or share scope, and their
/// delivery logs.
pub mod webhook;
/// Workspace management endpoints.
pub mod workspace;

/// What to check when the outcome of creating a workspace is unknown.
const CHECK_WORKSPACES_BEFORE_RETRY: &str = "List the organization's workspaces before you retry.";

/// Form-field key for the workspace/share Deep Indexing setting.
///
/// The API field keeps its original name, `intelligence`; only the
/// user-facing name is Deep Indexing.
pub const DEEP_INDEXING_FORM_KEY: &str = "intelligence";

/// Apply `limit` and `offset` to the array `key` of a complete list response.
///
/// For the list endpoints that take neither and always answer in full. A
/// `pagination` object says which part this is and whether more follow. Without
/// `limit` and `offset` the response is returned as it came.
pub(crate) fn slice_list(
    mut body: serde_json::Value,
    key: &str,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<serde_json::Value, crate::error::CliError> {
    if limit == Some(0) {
        return Err(crate::error::CliError::Parse(
            "the limit must be at least 1".to_owned(),
        ));
    }
    if limit.is_none() && offset.is_none() {
        return Ok(body);
    }
    let Some(items) = body.get_mut(key).and_then(serde_json::Value::as_array_mut) else {
        return Ok(body);
    };
    let total = items.len();
    let start = usize::try_from(offset.unwrap_or(0)).unwrap_or(usize::MAX);
    let count = limit.map_or(total, |l| usize::try_from(l).unwrap_or(usize::MAX));
    let end = start.saturating_add(count);
    *items = std::mem::take(items)
        .into_iter()
        .skip(start)
        .take(count)
        .collect();
    if let Some(map) = body.as_object_mut() {
        map.insert(
            "pagination".to_owned(),
            serde_json::json!({
                "total": total,
                "limit": count,
                "offset": start,
                "has_more": end < total,
            }),
        );
    }
    Ok(body)
}
