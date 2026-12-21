#![allow(clippy::missing_errors_doc)]

//! Workspace Watch endpoints: change-notification watches on a workspace or
//! share, and the org's delivery destinations.
//!
//! Every route and response-key string for this family lives in this module,
//! so a server-side rename is a one-place fix.
//!
//! The disciplines it enforces:
//!
//! - **Ids are validated before any request.** Ids are checked against a
//!   strict character set before they are placed in a path; percent-encoding
//!   alone is not relied on. Every id interpolated into a path must first pass
//!   [`require_opaque_id`] (watch / destination ids: ASCII letters, digits and
//!   `-` only) or [`require_profile_id`] (org / workspace / share ids: 19
//!   digits). Both refuse `/`, `\`, `%`, `.`, whitespace and the empty string.
//! - **Destination bodies are never traced.** A destination carries a webhook
//!   receiver URL (which can embed a capability token), a one-time signing
//!   secret, or an Anthropic API key, so every destination call uses the
//!   client's `*_body_untraced` methods: only the method and path reach the
//!   log, even at `-vvv`.
//! - **Calls that mint a secret or must not repeat go out once.** Destination
//!   create, update, rotate, replace-key and test, and watch create, are sent
//!   exactly once and never follow a redirect. A lost response must be investigated,
//!   never blindly replayed.
//! - **Secrets live in [`SecretString`] wrappers** ([`WebhookSecret`],
//!   [`AnthropicKey`]) whose `Debug` redacts them.

use std::collections::HashMap;
use std::fmt;

use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Map, Value};

use crate::client::{ApiClient, Attempts};
use crate::error::{ApiError, CliError};

// ─── Limits and vocabularies ─────────────────────────────────────────────────

/// Largest page any watch / destination `…/list/` route returns.
pub const LIST_MAX_LIMIT: u32 = 200;

/// Change kinds a watch can subscribe to.
pub const WATCH_EVENTS: &[&str] = &["added", "updated", "deleted", "moved", "restored"];

/// Watch states (the org list's `state` filter).
pub const WATCH_STATES: &[&str] = &["active", "paused", "disabled"];

/// Smallest accepted `debounce_seconds`.
pub const DEBOUNCE_MIN_SECS: u32 = 10;
/// Largest accepted `debounce_seconds`.
pub const DEBOUNCE_MAX_SECS: u32 = 300;
/// Largest accepted `max_wait_seconds`.
pub const MAX_WAIT_MAX_SECS: u32 = 600;

/// Longest opaque id accepted by [`require_opaque_id`]: a 30-character id in
/// its hyphenated display form is 35 characters; this leaves room without
/// accepting arbitrary input.
const OPAQUE_ID_MAX_LEN: usize = 64;

// ─── Response keys ───────────────────────────────────────────────────────────

/// Keys a watch list may carry its rows under, most specific first.
pub const WATCH_LIST_KEYS: &[&str] = &["watches", "items", "results"];
/// Keys a destination list may carry its rows under, most specific first.
pub const DESTINATION_LIST_KEYS: &[&str] = &["destinations", "items", "results"];
/// Key a single watch is wrapped in.
pub const WATCH_KEY: &str = "watch";
/// Key a single destination is wrapped in.
pub const DESTINATION_KEY: &str = "destination";
/// The top-level key of the one-time webhook signing secret (create, rotate).
const SECRET_KEY: &str = "secret";

/// Array-valued fields of ONE watch or destination. A generic flattener that
/// takes "the first array" as the rows would pick one of these from a single
/// object, so they are never candidates for a list's rows.
const ROW_ARRAY_FIELDS: &[&str] = &["events", "allowed_agent_ids", "node_ids"];

/// The documented destination fields — the only ones the CLI renders. A field
/// the server adds later is dropped rather than shown unvetted (the key is
/// write-only and the secret is shown once, so nothing secret is listed here).
pub const DESTINATION_FIELDS: &[&str] = &[
    "id",
    "org_id",
    "type",
    "name",
    "origin",
    "created_by",
    "created_at",
    "expires_at",
    "url",
    "allowed_agent_ids",
    "secret_masked",
    "key_set",
    "key_last4",
    "state",
    "state_reason",
    "last_attempt_at",
    "last_success_at",
    "last_status_code",
    "last_error_class",
    "consecutive_failures",
    "watch_count",
    "can_manage",
];

// ─── Refusal reasons ─────────────────────────────────────────────────────────

/// A plan cap on watches was reached (HTTP 403, `params.limit`).
pub const REASON_WATCH_LIMIT: &str = "watch_limit_reached";
/// A plan cap on destinations was reached (HTTP 403, `params.limit`).
pub const REASON_DESTINATION_LIMIT: &str = "destination_limit_reached";
/// A webhook URL was refused; `params.detail` says why.
pub const REASON_URL_REJECTED: &str = "url_rejected";
/// Reasons relayed with the server's own message and no CLI hint.
const RELAYED_REASONS: &[&str] = &[
    REASON_WATCH_LIMIT,
    REASON_DESTINATION_LIMIT,
    "verification_failed",
    "destination_not_usable",
    "scope_not_readable",
];

// ─── Ids (pure; unit-tested) ─────────────────────────────────────────────────

/// Require a 19-digit numeric profile id (org, workspace, share).
pub fn require_profile_id(value: &str, what: &str) -> Result<(), CliError> {
    if value.len() == 19 && value.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(CliError::Parse(format!(
            "invalid {what} {}: expected a 19-digit numeric ID",
            shown(value)
        )))
    }
}

/// Require an opaque id (watch `ww…`, destination `wx…`): ASCII letters,
/// digits and `-` (the display hyphens) only, 1 to 64 characters.
///
/// This is stricter than percent-encoding by design (see the module docs):
/// anything that could form a path segment is refused before a request
/// exists.
pub fn require_opaque_id(value: &str, what: &str) -> Result<(), CliError> {
    if value.is_empty() {
        return Err(CliError::Parse(format!("{what} must not be empty")));
    }
    if value.len() > OPAQUE_ID_MAX_LEN {
        return Err(CliError::Parse(format!(
            "{what} is too long ({} characters; at most {OPAQUE_ID_MAX_LEN})",
            value.chars().count()
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(CliError::Parse(format!(
            "invalid {what} {}: it may contain only ASCII letters, digits and '-'",
            shown(value)
        )));
    }
    Ok(())
}

/// A user-supplied id quoted in an error: Debug-escaped (so control
/// characters cannot reach the terminal) and bounded.
fn shown(value: &str) -> String {
    let bounded: String = value.chars().take(OPAQUE_ID_MAX_LEN).collect();
    format!("{bounded:?}")
}

// ─── Paths (pure; unit-tested) ───────────────────────────────────────────────

/// `/org/{org}/watch-destinations/` — create (POST).
fn destinations_path(org_id: &str) -> String {
    format!("/org/{}/watch-destinations/", urlencoding::encode(org_id))
}

/// `/org/{org}/watch-destinations/list/`.
fn destinations_list_path(org_id: &str) -> String {
    format!("{}list/", destinations_path(org_id))
}

/// `/org/{org}/watch-destinations/{id}/` — details / update / delete.
fn destination_path(org_id: &str, destination_id: &str) -> String {
    format!(
        "{}{}/",
        destinations_path(org_id),
        urlencoding::encode(destination_id)
    )
}

/// `/org/{org}/watch-destinations/{id}/{action}/`.
fn destination_action_path(org_id: &str, destination_id: &str, action: &str) -> String {
    format!("{}{action}/", destination_path(org_id, destination_id))
}

/// The profile a watch is created on, or listed under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchScope<'a> {
    /// A workspace (19-digit id).
    Workspace(&'a str),
    /// A share (19-digit id).
    Share(&'a str),
}

impl WatchScope<'_> {
    /// The scope's profile id.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Workspace(id) | Self::Share(id) => id,
        }
    }

    /// `workspace` or `share`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Workspace(_) => "workspace",
            Self::Share(_) => "share",
        }
    }

    /// `/{workspace|share}/{id}/watches/` — create (POST).
    fn path(&self) -> String {
        format!(
            "/{}/{}/watches/",
            self.kind(),
            urlencoding::encode(self.id())
        )
    }

    /// Validate the scope id (19 digits).
    fn require_valid(&self) -> Result<(), CliError> {
        require_profile_id(self.id(), &format!("{} ID", self.kind()))
    }
}

/// Which watches a list covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchListScope<'a> {
    /// One workspace's or share's watches.
    Profile(WatchScope<'a>),
    /// Every watch in an org (accepts [`WatchListFilters`]).
    Org(&'a str),
}

impl WatchListScope<'_> {
    /// `…/watches/list/` for the scope.
    fn path(&self) -> String {
        match self {
            Self::Profile(scope) => format!("{}list/", scope.path()),
            Self::Org(org_id) => format!("/org/{}/watches/list/", urlencoding::encode(org_id)),
        }
    }

    fn require_valid(&self) -> Result<(), CliError> {
        match self {
            Self::Profile(scope) => scope.require_valid(),
            Self::Org(org_id) => require_profile_id(org_id, "org ID"),
        }
    }
}

/// `/watch/{id}/` — details / update / delete.
fn watch_path(watch_id: &str) -> String {
    format!("/watch/{}/", urlencoding::encode(watch_id))
}

/// `/watch/{id}/{action}/` — `pause`, `resume`.
fn watch_action_path(watch_id: &str, action: &str) -> String {
    format!("{}{action}/", watch_path(watch_id))
}

// ─── Request bodies (pure; unit-tested) ──────────────────────────────────────

/// `limit` / `offset` for a `…/list/` call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Page {
    /// Rows per page, 1 to [`LIST_MAX_LIMIT`]; the server default when `None`.
    pub limit: Option<u32>,
    /// Rows to skip.
    pub offset: Option<u32>,
}

impl Page {
    /// Validate and turn into query pairs.
    pub fn query(self) -> Result<Vec<(&'static str, String)>, CliError> {
        let mut query = Vec::new();
        if let Some(limit) = self.limit {
            if !(1..=LIST_MAX_LIMIT).contains(&limit) {
                return Err(CliError::Parse(format!(
                    "limit must be between 1 and {LIST_MAX_LIMIT}"
                )));
            }
            query.push(("limit", limit.to_string()));
        }
        if let Some(offset) = self.offset {
            query.push(("offset", offset.to_string()));
        }
        Ok(query)
    }
}

/// Parse a comma-separated `--events` list into validated event names.
pub fn parse_events(list: &str) -> Result<Vec<String>, CliError> {
    let events: Vec<String> = list.split(',').map(|e| e.trim().to_owned()).collect();
    validate_events(&events)?;
    Ok(events)
}

/// Every name must be one of [`WATCH_EVENTS`], listed once, and the list must
/// not be empty.
pub fn validate_events(events: &[String]) -> Result<(), CliError> {
    if events.is_empty() {
        return Err(CliError::Parse("events must not be empty".to_owned()));
    }
    for (i, event) in events.iter().enumerate() {
        if !WATCH_EVENTS.contains(&event.as_str()) {
            return Err(CliError::Parse(format!(
                "unknown event {}: expected one of {}",
                shown(event),
                WATCH_EVENTS.join(", ")
            )));
        }
        if events[..i].contains(event) {
            return Err(CliError::Parse(format!("event '{event}' is listed twice")));
        }
    }
    Ok(())
}

/// Parameters of [`watch_create`]. Every unset field is omitted, so the
/// server default applies.
#[derive(Debug, Clone, Copy, Default)]
pub struct WatchCreate<'a> {
    /// Change kinds; the server default is `added`, `updated`.
    pub events: Option<&'a [String]>,
    /// Only changes under this folder (and its subfolders).
    pub folder_id: Option<&'a str>,
    /// Deliver to this destination (`wx…`).
    pub destination_id: Option<&'a str>,
    /// The agent session to deliver into.
    pub session_id: Option<&'a str>,
    /// Quiet period before a delivery, [`DEBOUNCE_MIN_SECS`] to
    /// [`DEBOUNCE_MAX_SECS`].
    pub debounce_seconds: Option<u32>,
    /// Longest a delivery is held back, up to [`MAX_WAIT_MAX_SECS`] and at
    /// least the debounce.
    pub max_wait_seconds: Option<u32>,
    /// Whether the watch owner's own changes are ignored (server default
    /// true).
    pub exclude_self: Option<bool>,
}

impl WatchCreate<'_> {
    /// Check every field the CLI and MCP server can check offline.
    pub fn validate(&self) -> Result<(), CliError> {
        if let Some(events) = self.events {
            validate_events(events)?;
        }
        for (value, what) in [
            (self.folder_id, "folder ID"),
            (self.session_id, "session ID"),
        ] {
            if value.is_some_and(|v| v.trim().is_empty()) {
                return Err(CliError::Parse(format!("{what} must not be empty")));
            }
        }
        if let Some(id) = self.destination_id {
            require_opaque_id(id, "destination ID")?;
        }
        if let Some(d) = self.debounce_seconds
            && !(DEBOUNCE_MIN_SECS..=DEBOUNCE_MAX_SECS).contains(&d)
        {
            return Err(CliError::Parse(format!(
                "debounce must be between {DEBOUNCE_MIN_SECS} and {DEBOUNCE_MAX_SECS} seconds"
            )));
        }
        if let Some(w) = self.max_wait_seconds
            && !(DEBOUNCE_MIN_SECS..=MAX_WAIT_MAX_SECS).contains(&w)
        {
            return Err(CliError::Parse(format!(
                "max wait must be between {DEBOUNCE_MIN_SECS} and {MAX_WAIT_MAX_SECS} seconds"
            )));
        }
        if let (Some(d), Some(w)) = (self.debounce_seconds, self.max_wait_seconds)
            && w < d
        {
            return Err(CliError::Parse(format!(
                "max wait ({w} s) must not be shorter than the debounce ({d} s)"
            )));
        }
        Ok(())
    }

    /// The form body. `events` is a JSON-array string.
    fn form(&self) -> Result<HashMap<String, String>, CliError> {
        let mut form = HashMap::new();
        if let Some(events) = self.events {
            form.insert("events".to_owned(), json_array_string(events)?);
        }
        let strings = [
            ("folder_id", self.folder_id.map(str::trim)),
            ("destination_id", self.destination_id),
            ("session_id", self.session_id.map(str::trim)),
        ];
        for (key, value) in strings {
            if let Some(v) = value {
                form.insert(key.to_owned(), v.to_owned());
            }
        }
        if let Some(d) = self.debounce_seconds {
            form.insert("debounce_seconds".to_owned(), d.to_string());
        }
        if let Some(w) = self.max_wait_seconds {
            form.insert("max_wait_seconds".to_owned(), w.to_string());
        }
        if let Some(e) = self.exclude_self {
            form.insert("exclude_self".to_owned(), e.to_string());
        }
        Ok(form)
    }
}

/// Filters only the org-wide watch list accepts.
#[derive(Debug, Clone, Copy, Default)]
pub struct WatchListFilters<'a> {
    /// Only watches delivering to this destination.
    pub destination_id: Option<&'a str>,
    /// Only watches in this state ([`WATCH_STATES`]).
    pub state: Option<&'a str>,
}

impl WatchListFilters<'_> {
    fn is_empty(&self) -> bool {
        self.destination_id.is_none() && self.state.is_none()
    }

    fn query(&self) -> Result<Vec<(&'static str, String)>, CliError> {
        let mut query = Vec::new();
        if let Some(id) = self.destination_id {
            require_opaque_id(id, "destination ID")?;
            query.push(("destination_id", id.to_owned()));
        }
        if let Some(state) = self.state {
            if !WATCH_STATES.contains(&state) {
                return Err(CliError::Parse(format!(
                    "unknown state {}: expected one of {}",
                    shown(state),
                    WATCH_STATES.join(", ")
                )));
            }
            query.push(("state", state.to_owned()));
        }
        Ok(query)
    }
}

/// A JSON-array string (`["a","b"]`), the encoding this API uses for list
/// values in a form body.
fn json_array_string(items: &[String]) -> Result<String, CliError> {
    serde_json::to_string(items)
        .map_err(|e| CliError::Parse(format!("failed to encode a list value: {e}")))
}

/// Destination kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DestinationType {
    /// A signed HTTPS webhook (Standard Webhooks).
    Webhook,
    /// An Anthropic managed-agent session, woken with the org's Anthropic key.
    AnthropicSession,
}

impl DestinationType {
    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::AnthropicSession => "anthropic_session",
        }
    }
}

/// An Anthropic API key for an `anthropic_session` destination.
///
/// Write-only: sent once in a form body and never returned. `Debug` redacts
/// it; the only reader is the request builder in this module.
pub struct AnthropicKey(SecretString);

impl AnthropicKey {
    /// Wrap a key read from a file or piped stdin.
    #[must_use]
    pub fn new(key: SecretString) -> Self {
        Self(key)
    }
}

impl fmt::Debug for AnthropicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AnthropicKey([REDACTED])")
    }
}

/// A webhook destination's one-time signing secret (`whsec_…`).
pub struct WebhookSecret(SecretString);

impl WebhookSecret {
    /// The secret. Returned only by create and rotate, and never again.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebhookSecret([REDACTED])")
    }
}

/// Parameters of [`destination_create`].
#[derive(Debug, Clone, Copy)]
pub struct DestinationCreate<'a> {
    /// The destination kind.
    pub kind: DestinationType,
    /// Display name.
    pub name: &'a str,
    /// Receiver URL (webhook only).
    pub url: Option<&'a str>,
    /// Anthropic API key (`anthropic_session` only).
    pub anthropic_key: Option<&'a AnthropicKey>,
    /// Agent ids allowed to use the destination; omitted when empty.
    pub allowed_agent_ids: &'a [String],
}

impl DestinationCreate<'_> {
    /// Check everything checkable offline: a non-blank name, no blank allowed
    /// agent id, and a URL / key that fits the kind. Run it before anything
    /// is reserved or sent, so a local refusal is never mistaken for a lost
    /// response.
    pub fn validate(&self) -> Result<(), CliError> {
        if self.name.trim().is_empty() {
            return Err(CliError::Parse("name must not be empty".to_owned()));
        }
        if self.url.is_some_and(|url| url.trim().is_empty()) {
            return Err(CliError::Parse("URL must not be empty".to_owned()));
        }
        let refusal = match (self.kind, self.url.is_some(), self.anthropic_key.is_some()) {
            (DestinationType::Webhook, true, false)
            | (DestinationType::AnthropicSession, false, true) => None,
            (DestinationType::Webhook, false, _) => Some("a webhook destination needs a URL"),
            (DestinationType::Webhook, true, true) => {
                Some("a webhook destination takes no Anthropic key")
            }
            (DestinationType::AnthropicSession, _, false) => {
                Some("an anthropic_session destination needs an Anthropic key")
            }
            (DestinationType::AnthropicSession, true, true) => {
                Some("an anthropic_session destination takes no URL")
            }
        };
        if let Some(message) = refusal {
            return Err(CliError::Parse(message.to_owned()));
        }
        check_agent_ids(self.allowed_agent_ids)
    }

    /// The form body; refuses a URL / key that does not fit the kind.
    fn form(&self) -> Result<HashMap<String, String>, CliError> {
        self.validate()?;
        let mut form = HashMap::new();
        form.insert("type".to_owned(), self.kind.as_str().to_owned());
        form.insert("name".to_owned(), self.name.to_owned());
        match (self.kind, self.url, self.anthropic_key) {
            (DestinationType::Webhook, Some(url), None) => {
                form.insert("url".to_owned(), url.to_owned());
            }
            (DestinationType::Webhook, None, _) => {
                return Err(CliError::Parse(
                    "a webhook destination needs a URL".to_owned(),
                ));
            }
            (DestinationType::Webhook, Some(_), Some(_)) => {
                return Err(CliError::Parse(
                    "a webhook destination takes no Anthropic key".to_owned(),
                ));
            }
            (DestinationType::AnthropicSession, None, Some(key)) => {
                form.insert(
                    "anthropic_api_key".to_owned(),
                    key.0.expose_secret().to_owned(),
                );
            }
            (DestinationType::AnthropicSession, _, None) => {
                return Err(CliError::Parse(
                    "an anthropic_session destination needs an Anthropic key".to_owned(),
                ));
            }
            (DestinationType::AnthropicSession, Some(_), Some(_)) => {
                return Err(CliError::Parse(
                    "an anthropic_session destination takes no URL".to_owned(),
                ));
            }
        }
        if !self.allowed_agent_ids.is_empty() {
            form.insert(
                "allowed_agent_ids".to_owned(),
                agent_ids_string(self.allowed_agent_ids)?,
            );
        }
        Ok(form)
    }
}

/// Parameters of [`destination_update`]: only the fields being changed.
#[derive(Debug, Clone, Copy, Default)]
pub struct DestinationUpdate<'a> {
    /// New display name.
    pub name: Option<&'a str>,
    /// New receiver URL (webhook).
    pub url: Option<&'a str>,
    /// New allowed agent ids (replaces the list).
    pub allowed_agent_ids: Option<&'a [String]>,
}

impl DestinationUpdate<'_> {
    /// Check everything checkable offline (a non-blank name, no blank agent
    /// id, at least one change) before anything is sent.
    pub fn validate(&self) -> Result<(), CliError> {
        self.form().map(drop)
    }

    fn form(&self) -> Result<HashMap<String, String>, CliError> {
        let mut form = HashMap::new();
        if let Some(name) = self.name {
            if name.trim().is_empty() {
                return Err(CliError::Parse("name must not be empty".to_owned()));
            }
            form.insert("name".to_owned(), name.to_owned());
        }
        if let Some(url) = self.url {
            if url.trim().is_empty() {
                return Err(CliError::Parse("URL must not be empty".to_owned()));
            }
            form.insert("url".to_owned(), url.to_owned());
        }
        if let Some(ids) = self.allowed_agent_ids {
            form.insert("allowed_agent_ids".to_owned(), agent_ids_string(ids)?);
        }
        if form.is_empty() {
            return Err(CliError::Parse("nothing to update".to_owned()));
        }
        Ok(form)
    }
}

/// Refuse a blank allowed agent id.
fn check_agent_ids(ids: &[String]) -> Result<(), CliError> {
    if ids.iter().any(|id| id.trim().is_empty()) {
        return Err(CliError::Parse(
            "an allowed agent ID must not be empty".to_owned(),
        ));
    }
    Ok(())
}

/// `allowed_agent_ids` as a JSON-array string; blank entries are refused.
fn agent_ids_string(ids: &[String]) -> Result<String, CliError> {
    check_agent_ids(ids)?;
    let trimmed: Vec<String> = ids.iter().map(|id| id.trim().to_owned()).collect();
    json_array_string(&trimmed)
}

// ─── Responses (pure; unit-tested) ───────────────────────────────────────────

/// A destination response that may carry the one-time signing secret
/// (create, rotate). The secret is moved out of the payload into a
/// [`WebhookSecret`]; `Debug` redacts it.
pub struct DestinationWithSecret {
    /// The destination object, when the response carried one. Never contains
    /// a `secret` field.
    pub destination: Option<Map<String, Value>>,
    secret: Option<WebhookSecret>,
}

impl DestinationWithSecret {
    /// The one-time signing secret, when the response carried one.
    #[must_use]
    pub fn secret(&self) -> Option<&WebhookSecret> {
        self.secret.as_ref()
    }
}

impl fmt::Debug for DestinationWithSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DestinationWithSecret")
            .field("destination", &self.destination)
            .field("secret", &self.secret)
            .finish()
    }
}

/// Split a create / rotate response into the destination and the secret.
///
/// The secret is top-level beside `destination`; a stray copy inside the
/// destination object is removed too, so the destination can be rendered
/// freely. Error messages are static: they never embed the body.
fn parse_secret_bearing(body: Value) -> Result<DestinationWithSecret, CliError> {
    parse_secret_bearing_under(body, DESTINATION_KEY)
}

/// [`parse_secret_bearing`] for a response whose object is wrapped under
/// `key` (`destination`, or `webhook` for the customer webhook endpoints).
/// The object lands in [`DestinationWithSecret::destination`] whatever the
/// key.
pub(crate) fn parse_secret_bearing_under(
    body: Value,
    key: &str,
) -> Result<DestinationWithSecret, CliError> {
    let Value::Object(mut body) = body else {
        return Err(CliError::Parse(format!("unexpected {key} response")));
    };
    let mut secret = take_secret(&mut body);
    let destination = match body.shift_remove(key) {
        Some(Value::Object(mut destination)) => {
            let nested = take_secret(&mut destination);
            secret = secret.or(nested);
            Some(destination)
        }
        _ if body.contains_key("id") => {
            body.shift_remove("result");
            body.shift_remove("current_api_version");
            Some(body)
        }
        _ => None,
    };
    Ok(DestinationWithSecret {
        destination,
        secret,
    })
}

/// Remove `secret` from `map`; a non-empty string becomes a [`WebhookSecret`].
fn take_secret(map: &mut Map<String, Value>) -> Option<WebhookSecret> {
    match map.shift_remove(SECRET_KEY) {
        Some(Value::String(s)) if !s.is_empty() => Some(WebhookSecret(SecretString::from(s))),
        _ => None,
    }
}

/// The rows of a list response.
///
/// Tries `keys` in order, then falls back to the ONE top-level array of
/// objects whose name is not a per-row array field ([`ROW_ARRAY_FIELDS`]).
/// `None` when the rows cannot be identified unambiguously — the caller then
/// renders the response as received rather than guessing.
#[must_use]
pub fn list_rows<'a>(response: &'a Value, keys: &[&str]) -> Option<&'a [Value]> {
    if let Value::Array(rows) = response {
        return Some(rows);
    }
    let obj = response.as_object()?;
    for key in keys {
        if let Some(Value::Array(rows)) = obj.get(*key) {
            return Some(rows);
        }
    }
    let mut candidates = obj.iter().filter_map(|(name, value)| match value {
        Value::Array(rows)
            if !ROW_ARRAY_FIELDS.contains(&name.as_str()) && rows.iter().all(Value::is_object) =>
        {
            Some(rows.as_slice())
        }
        _ => None,
    });
    let rows = candidates.next()?;
    candidates.next().is_none().then_some(rows)
}

/// `total` and `has_more` of a list response (top level, or under
/// `pagination`).
#[must_use]
pub fn page_info(response: &Value) -> (Option<Value>, Option<Value>) {
    let read = |key: &str| {
        response
            .get(key)
            .or_else(|| response.get("pagination").and_then(|p| p.get(key)))
            .filter(|v| !v.is_null())
            .cloned()
    };
    (read("total"), read("has_more"))
}

/// The single object of a details / create / update response: under `key`,
/// or the response itself when it carries an `id`.
#[must_use]
pub fn single_object<'a>(response: &'a Value, key: &str) -> Option<&'a Map<String, Value>> {
    if let Some(Value::Object(inner)) = response.get(key) {
        return Some(inner);
    }
    response.as_object().filter(|obj| obj.contains_key("id"))
}

/// `src` reduced to the `fields` it names, in `fields` order.
#[must_use]
pub fn project(src: &Map<String, Value>, fields: &[&str]) -> Map<String, Value> {
    fields
        .iter()
        .filter_map(|field| {
            src.get(*field)
                .map(|value| ((*field).to_owned(), value.clone()))
        })
        .collect()
}

/// The one wrapper key a `test` result may arrive under (besides the top
/// level).
const TEST_OUTCOME_KEY: &str = "test";

/// The `{delivered, status_code, latency_ms, error?}` object of a `test`
/// response: the response itself when it carries `delivered`, else the
/// object under `test`. A `delivered` anywhere else (for example inside a
/// debug object) is NOT the result — the outcome is then unknown.
#[must_use]
pub fn test_outcome(response: &Value) -> Option<&Map<String, Value>> {
    let obj = response.as_object()?;
    if obj.contains_key("delivered") {
        return Some(obj);
    }
    obj.get(TEST_OUTCOME_KEY)
        .and_then(Value::as_object)
        .filter(|inner| inner.contains_key("delivered"))
}

/// A [`test_outcome`] reduced to what the CLI shows, each value in its
/// documented shape: `delivered` as a boolean (see [`delivered_flag`]),
/// `status_code` / `latency_ms` only when numbers, `error` only when a
/// string. A malformed value is dropped, never shown or quoted.
#[must_use]
pub fn test_outcome_record(outcome: &Map<String, Value>) -> Map<String, Value> {
    let mut record = Map::new();
    if let Some(delivered) = delivered_flag(outcome) {
        record.insert("delivered".to_owned(), Value::Bool(delivered));
    }
    for key in ["status_code", "latency_ms"] {
        if let Some(n) = outcome.get(key).filter(|v| v.is_number()) {
            record.insert(key.to_owned(), n.clone());
        }
    }
    if let Some(error) = outcome.get("error").filter(|v| v.is_string()) {
        record.insert("error".to_owned(), error.clone());
    }
    record
}

/// What a [`test_outcome`] says about delivery: `Some(true)` / `Some(false)`
/// for a boolean (or the string `"true"` / `"false"`), `None` when the field is
/// missing or anything else — an outcome the caller must treat as unknown.
#[must_use]
pub fn delivered_flag(outcome: &Map<String, Value>) -> Option<bool> {
    match outcome.get("delivered")? {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s == "true" => Some(true),
        Value::String(s) if s == "false" => Some(false),
        _ => None,
    }
}

// ─── Refusals (pure; unit-tested) ────────────────────────────────────────────

/// Hint for a `url_rejected` refusal, per `params.detail`.
#[must_use]
pub fn url_rejected_hint(detail: Option<&str>) -> &'static str {
    match detail {
        Some("private_address") => {
            "The URL must be publicly reachable: private, loopback and link-local addresses are \
             refused. Put a public HTTPS tunnel or reverse proxy in front of a local receiver."
        }
        Some("not_https") => "The URL must use https://.",
        Some("has_credentials") => {
            "Remove the user name and password from the URL (user:password@host is refused)."
        }
        Some("has_fragment") => "Remove the #fragment from the URL.",
        Some("bad_port") => "That port is not accepted; use the standard HTTPS port (443).",
        Some("unresolvable") => {
            "The URL's host name does not resolve in public DNS; check the spelling, and that \
             the DNS record is published."
        }
        _ => "The URL was refused; see the reason above.",
    }
}

/// A string-valued entry of the refusal's `params`: the object form, or the
/// first array entry that carries `key`.
fn refusal_param<'a>(api: &'a ApiError, key: &str) -> Option<&'a Value> {
    let params = api.details.as_deref()?.get("params")?;
    match params {
        Value::Object(map) => map.get(key),
        Value::Array(entries) => entries.iter().find_map(|entry| entry.get(key)),
        _ => None,
    }
}

/// Re-hint a watch / destination failure.
///
/// - `url_rejected` gets a hint per `params.detail`;
/// - plan caps (`watch_limit_reached` / `destination_limit_reached`, HTTP
///   403 with `params.limit`) and `verification_failed`,
///   `destination_not_usable`, `scope_not_readable` are relayed with the
///   server's own message, reason and limit only — the generic status hint is
///   suppressed, so no CLI-authored plan or billing wording is added;
/// - anything else passes through unchanged.
#[must_use]
pub fn map_watch_error(err: CliError) -> CliError {
    match err {
        CliError::Api(api) => match api.field_reason() {
            Some(REASON_URL_REJECTED) => {
                let detail = refusal_param(&api, "detail").and_then(Value::as_str);
                let hint = url_rejected_hint(detail);
                CliError::MappedApi {
                    api,
                    hint: Some(hint),
                }
            }
            Some(reason) if RELAYED_REASONS.contains(&reason) => {
                CliError::MappedApi { api, hint: None }
            }
            _ => CliError::Api(api),
        },
        other => other,
    }
}

/// A watch / destination error as text that never echoes a URL: the server
/// message (URL-like tokens replaced) plus `reason`, `limit` and `detail` when
/// present. For the MCP server, whose results are relayed onward.
#[must_use]
pub fn sanitized_error_text(err: &CliError) -> String {
    let api = match err {
        CliError::Api(api) | CliError::MappedApi { api, .. } => api,
        other => return scrub_urls(&other.to_string()),
    };
    let mut text = format!("[HTTP {}] {}", api.http_status, scrub_urls(&api.message));
    let mut extras = Vec::new();
    if let Some(reason) = api.field_reason() {
        extras.push(format!("reason: {}", scrub_urls(reason)));
    }
    for key in ["limit", "detail"] {
        match refusal_param(api, key) {
            Some(Value::String(s)) => extras.push(format!("{key}: {}", scrub_urls(s))),
            Some(Value::Number(n)) => extras.push(format!("{key}: {n}")),
            _ => {}
        }
    }
    if !extras.is_empty() {
        text.push_str(" (");
        text.push_str(&extras.join(", "));
        text.push(')');
    }
    text
}

/// `text` with every whitespace-separated token that looks like a URL
/// (`scheme://…`) replaced by `<url>`.
#[must_use]
pub fn scrub_urls(text: &str) -> String {
    text.split_whitespace()
        .map(|token| {
            if token.contains("://") {
                "<url>"
            } else {
                token
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

// ─── Destination calls ───────────────────────────────────────────────────────

/// Create a destination. Sent once, never redirected, body never traced. A
/// webhook destination's response carries the one-time signing secret.
pub async fn destination_create(
    client: &ApiClient,
    org_id: &str,
    params: &DestinationCreate<'_>,
) -> Result<DestinationWithSecret, CliError> {
    require_profile_id(org_id, "org ID")?;
    let form = params.form()?;
    let body: Value = client
        .post_body_untraced(&destinations_path(org_id), &form, Attempts::Once)
        .await?;
    parse_secret_bearing(body)
}

/// List the org's destinations. `all` asks for every member's destinations
/// (org admins only).
pub async fn destination_list(
    client: &ApiClient,
    org_id: &str,
    page: Page,
    all: bool,
) -> Result<Value, CliError> {
    require_profile_id(org_id, "org ID")?;
    let mut query = page.query()?;
    if all {
        query.push(("all", "true".to_owned()));
    }
    client
        .get_body_untraced(&destinations_list_path(org_id), &query)
        .await
}

/// One destination.
pub async fn destination_details(
    client: &ApiClient,
    org_id: &str,
    destination_id: &str,
) -> Result<Value, CliError> {
    require_profile_id(org_id, "org ID")?;
    require_opaque_id(destination_id, "destination ID")?;
    client
        .get_body_untraced(&destination_path(org_id, destination_id), &[])
        .await
}

/// Change a destination's name, URL or allowed agents.
///
/// Sent once on the no-redirect client: the form can carry the receiver URL,
/// which must never be re-sent to wherever a redirect points.
pub async fn destination_update(
    client: &ApiClient,
    org_id: &str,
    destination_id: &str,
    params: &DestinationUpdate<'_>,
) -> Result<Value, CliError> {
    require_profile_id(org_id, "org ID")?;
    require_opaque_id(destination_id, "destination ID")?;
    let form = params.form()?;
    client
        .post_body_untraced(
            &destination_path(org_id, destination_id),
            &form,
            Attempts::Once,
        )
        .await
}

/// Delete a destination.
pub async fn destination_delete(
    client: &ApiClient,
    org_id: &str,
    destination_id: &str,
) -> Result<Value, CliError> {
    require_profile_id(org_id, "org ID")?;
    require_opaque_id(destination_id, "destination ID")?;
    client
        .delete_body_untraced(&destination_path(org_id, destination_id))
        .await
}

/// Issue a new signing secret (the previous one keeps verifying for 24
/// hours). Sent once; the response must carry the new secret.
pub async fn destination_rotate(
    client: &ApiClient,
    org_id: &str,
    destination_id: &str,
) -> Result<DestinationWithSecret, CliError> {
    require_profile_id(org_id, "org ID")?;
    require_opaque_id(destination_id, "destination ID")?;
    let body: Value = client
        .post_body_untraced(
            &destination_action_path(org_id, destination_id, "rotate-secret"),
            &HashMap::new(),
            Attempts::Once,
        )
        .await?;
    let parsed = parse_secret_bearing(body)?;
    if parsed.secret.is_none() {
        return Err(CliError::Parse(
            "the response did not include the new signing secret".to_owned(),
        ));
    }
    Ok(parsed)
}

/// Replace an `anthropic_session` destination's key. Sent once.
pub async fn destination_replace_key(
    client: &ApiClient,
    org_id: &str,
    destination_id: &str,
    key: &AnthropicKey,
) -> Result<Value, CliError> {
    require_profile_id(org_id, "org ID")?;
    require_opaque_id(destination_id, "destination ID")?;
    let mut form = HashMap::new();
    form.insert(
        "anthropic_api_key".to_owned(),
        key.0.expose_secret().to_owned(),
    );
    client
        .post_body_untraced(
            &destination_action_path(org_id, destination_id, "replace-key"),
            &form,
            Attempts::Once,
        )
        .await
}

/// Send a test delivery. Sent once (a replay would deliver twice).
pub async fn destination_test(
    client: &ApiClient,
    org_id: &str,
    destination_id: &str,
) -> Result<Value, CliError> {
    require_profile_id(org_id, "org ID")?;
    require_opaque_id(destination_id, "destination ID")?;
    client
        .post_body_untraced(
            &destination_action_path(org_id, destination_id, "test"),
            &HashMap::new(),
            Attempts::Once,
        )
        .await
}

/// Pause (`pause = true`) or resume a destination.
pub async fn destination_set_paused(
    client: &ApiClient,
    org_id: &str,
    destination_id: &str,
    pause: bool,
) -> Result<Value, CliError> {
    require_profile_id(org_id, "org ID")?;
    require_opaque_id(destination_id, "destination ID")?;
    let action = if pause { "pause" } else { "resume" };
    client
        .post_body_untraced(
            &destination_action_path(org_id, destination_id, action),
            &HashMap::new(),
            Attempts::Retry,
        )
        .await
}

// ─── Watch calls ─────────────────────────────────────────────────────────────

/// Create a watch on a workspace or share. Sent once, never redirected.
pub async fn watch_create(
    client: &ApiClient,
    scope: &WatchScope<'_>,
    params: &WatchCreate<'_>,
) -> Result<Value, CliError> {
    scope.require_valid()?;
    params.validate()?;
    let form = params.form()?;
    client.post_once_no_redirect(&scope.path(), &form).await
}

/// List watches. `filters` apply to the org-wide list only.
pub async fn watch_list(
    client: &ApiClient,
    scope: &WatchListScope<'_>,
    page: Page,
    filters: &WatchListFilters<'_>,
) -> Result<Value, CliError> {
    scope.require_valid()?;
    let mut query = page.query()?;
    if !filters.is_empty() {
        if !matches!(scope, WatchListScope::Org(_)) {
            return Err(CliError::Parse(
                "the destination and state filters apply to the org-wide list only".to_owned(),
            ));
        }
        query.extend(filters.query()?);
    }
    let params: HashMap<String, String> =
        query.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    client.get_with_params(&scope.path(), &params).await
}

/// One watch.
pub async fn watch_details(client: &ApiClient, watch_id: &str) -> Result<Value, CliError> {
    require_opaque_id(watch_id, "watch ID")?;
    client.get(&watch_path(watch_id)).await
}

/// Pause (`pause = true`) or resume a watch.
pub async fn watch_set_paused(
    client: &ApiClient,
    watch_id: &str,
    pause: bool,
) -> Result<Value, CliError> {
    require_opaque_id(watch_id, "watch ID")?;
    let action = if pause { "pause" } else { "resume" };
    client
        .post(&watch_action_path(watch_id, action), &HashMap::new())
        .await
}

/// Delete a watch.
pub async fn watch_delete(client: &ApiClient, watch_id: &str) -> Result<Value, CliError> {
    require_opaque_id(watch_id, "watch ID")?;
    client.delete(&watch_path(watch_id)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ORG: &str = "1000000000000000001";
    const WATCH: &str = "wwabcdefghijklmnopqrstuvwxyz12";
    const DEST: &str = "wxabcdefghijklmnopqrstuvwxyz12";

    #[test]
    fn paths_follow_the_routes() {
        assert_eq!(
            destinations_path(ORG),
            format!("/org/{ORG}/watch-destinations/")
        );
        assert_eq!(
            destinations_list_path(ORG),
            format!("/org/{ORG}/watch-destinations/list/")
        );
        assert_eq!(
            destination_path(ORG, DEST),
            format!("/org/{ORG}/watch-destinations/{DEST}/")
        );
        for action in ["rotate-secret", "replace-key", "test", "pause", "resume"] {
            assert_eq!(
                destination_action_path(ORG, DEST, action),
                format!("/org/{ORG}/watch-destinations/{DEST}/{action}/")
            );
        }
        assert_eq!(
            WatchScope::Workspace(ORG).path(),
            format!("/workspace/{ORG}/watches/")
        );
        assert_eq!(
            WatchScope::Share(ORG).path(),
            format!("/share/{ORG}/watches/")
        );
        assert_eq!(
            WatchListScope::Profile(WatchScope::Share(ORG)).path(),
            format!("/share/{ORG}/watches/list/")
        );
        assert_eq!(
            WatchListScope::Org(ORG).path(),
            format!("/org/{ORG}/watches/list/")
        );
        assert_eq!(watch_path(WATCH), format!("/watch/{WATCH}/"));
        assert_eq!(
            watch_action_path(WATCH, "pause"),
            format!("/watch/{WATCH}/pause/")
        );
    }

    /// Ids outside the strict character set never reach a path.
    #[test]
    fn traversal_shaped_ids_are_refused() {
        for bad in [
            "",
            ".",
            "..",
            "x/../ping",
            "x%2F..%2F..%2Fping",
            "x%2f..",
            "..%2F",
            "a\\b",
            "a b",
            " ww1",
            "ww1\n",
            "ww.1",
            "ww?x=1",
            "ww#x",
            "wwé",
            &"w".repeat(65),
        ] {
            assert!(require_opaque_id(bad, "watch ID").is_err(), "{bad:?}");
            assert!(require_profile_id(bad, "org ID").is_err(), "{bad:?}");
        }
        for good in [WATCH, DEST, "wwabc-defgh-ijklm-nopqr-stuvw-xyz12"] {
            require_opaque_id(good, "watch ID").expect(good);
        }
        require_profile_id(ORG, "org ID").expect("19 digits");
        for bad in [
            "100000000000000000",
            "10000000000000000011",
            "1000000000000000a01",
        ] {
            assert!(require_profile_id(bad, "org ID").is_err(), "{bad}");
        }
    }

    #[test]
    fn refusal_quotes_the_id_escaped() {
        let err = require_opaque_id("a\u{1b}[31m", "watch ID").unwrap_err();
        assert!(!err.to_string().contains('\u{1b}'), "{err}");
    }

    #[test]
    fn page_query_bounds_the_limit() {
        assert!(Page::default().query().unwrap().is_empty());
        assert_eq!(
            Page {
                limit: Some(200),
                offset: Some(400)
            }
            .query()
            .unwrap(),
            vec![("limit", "200".to_owned()), ("offset", "400".to_owned())]
        );
        for bad in [0, 201] {
            assert!(
                Page {
                    limit: Some(bad),
                    offset: None
                }
                .query()
                .is_err()
            );
        }
    }

    #[test]
    fn events_are_validated() {
        assert_eq!(
            parse_events("added, deleted").unwrap(),
            vec!["added".to_owned(), "deleted".to_owned()]
        );
        for bad in ["", "added,", "added,added", "renamed", "ADDED"] {
            assert!(parse_events(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn watch_create_form_encodes_every_field() {
        let events = vec!["added".to_owned(), "moved".to_owned()];
        let params = WatchCreate {
            events: Some(&events),
            folder_id: Some(" fold1 "),
            destination_id: Some(DEST),
            session_id: Some("sesn_1"),
            debounce_seconds: Some(15),
            max_wait_seconds: Some(60),
            exclude_self: Some(false),
        };
        params.validate().unwrap();
        let form = params.form().unwrap();
        assert_eq!(form["events"], r#"["added","moved"]"#);
        assert_eq!(form["folder_id"], "fold1");
        assert_eq!(form["destination_id"], DEST);
        assert_eq!(form["session_id"], "sesn_1");
        assert_eq!(form["debounce_seconds"], "15");
        assert_eq!(form["max_wait_seconds"], "60");
        assert_eq!(form["exclude_self"], "false");
        assert_eq!(form.len(), 7);
        assert!(WatchCreate::default().form().unwrap().is_empty());
    }

    #[test]
    fn watch_create_bounds_are_checked() {
        let cases = [
            WatchCreate {
                debounce_seconds: Some(9),
                ..WatchCreate::default()
            },
            WatchCreate {
                debounce_seconds: Some(301),
                ..WatchCreate::default()
            },
            WatchCreate {
                max_wait_seconds: Some(601),
                ..WatchCreate::default()
            },
            WatchCreate {
                debounce_seconds: Some(60),
                max_wait_seconds: Some(30),
                ..WatchCreate::default()
            },
            WatchCreate {
                folder_id: Some("  "),
                ..WatchCreate::default()
            },
            WatchCreate {
                destination_id: Some("wx/../x"),
                ..WatchCreate::default()
            },
        ];
        for case in cases {
            assert!(case.validate().is_err(), "{case:?}");
        }
        WatchCreate {
            debounce_seconds: Some(300),
            max_wait_seconds: Some(300),
            ..WatchCreate::default()
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn org_filters_encode_and_validate() {
        let q = WatchListFilters {
            destination_id: Some(DEST),
            state: Some("paused"),
        }
        .query()
        .unwrap();
        assert_eq!(
            q,
            vec![
                ("destination_id", DEST.to_owned()),
                ("state", "paused".to_owned())
            ]
        );
        assert!(
            WatchListFilters {
                state: Some("sleeping"),
                ..WatchListFilters::default()
            }
            .query()
            .is_err()
        );
    }

    #[test]
    fn destination_create_forms_fit_the_kind() {
        let key = AnthropicKey::new(SecretString::from("sk-ant-test".to_owned()));
        let agents = vec!["agent_1".to_owned(), " agent_2 ".to_owned()];
        let webhook = DestinationCreate {
            kind: DestinationType::Webhook,
            name: "hook",
            url: Some("https://example.com/hook"),
            anthropic_key: None,
            allowed_agent_ids: &agents,
        }
        .form()
        .unwrap();
        assert_eq!(webhook["type"], "webhook");
        assert_eq!(webhook["url"], "https://example.com/hook");
        assert_eq!(webhook["allowed_agent_ids"], r#"["agent_1","agent_2"]"#);
        assert!(!webhook.contains_key("anthropic_api_key"));

        let session = DestinationCreate {
            kind: DestinationType::AnthropicSession,
            name: "agent",
            url: None,
            anthropic_key: Some(&key),
            allowed_agent_ids: &[],
        }
        .form()
        .unwrap();
        assert_eq!(session["type"], "anthropic_session");
        assert_eq!(session["anthropic_api_key"], "sk-ant-test");
        assert!(!session.contains_key("url"));
        assert!(!session.contains_key("allowed_agent_ids"));

        let mismatches = [
            (DestinationType::Webhook, None, None),
            (DestinationType::Webhook, Some("https://x"), Some(&key)),
            (DestinationType::AnthropicSession, None, None),
            (
                DestinationType::AnthropicSession,
                Some("https://x"),
                Some(&key),
            ),
        ];
        for (kind, url, anthropic_key) in mismatches {
            let p = DestinationCreate {
                kind,
                name: "n",
                url,
                anthropic_key,
                allowed_agent_ids: &[],
            };
            assert!(p.form().is_err(), "{p:?}");
        }
    }

    #[test]
    fn destination_update_sends_only_changes() {
        let agents = vec!["a1".to_owned()];
        let form = DestinationUpdate {
            name: None,
            url: Some("https://example.com/new"),
            allowed_agent_ids: Some(&agents),
        }
        .form()
        .unwrap();
        assert_eq!(form.len(), 2);
        assert_eq!(form["allowed_agent_ids"], r#"["a1"]"#);
        assert!(DestinationUpdate::default().form().is_err());
    }

    #[test]
    fn secrets_are_redacted_in_debug() {
        let key = AnthropicKey::new(SecretString::from("sk-ant-MARKER".to_owned()));
        let params = DestinationCreate {
            kind: DestinationType::AnthropicSession,
            name: "n",
            url: None,
            anthropic_key: Some(&key),
            allowed_agent_ids: &[],
        };
        assert!(!format!("{params:?}").contains("MARKER"));
        let parsed = parse_secret_bearing(json!({
            "destination": {"id": DEST, "secret": "whsec_NESTED"},
            "secret": "whsec_MARKER"
        }))
        .unwrap();
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("MARKER") && !dbg.contains("NESTED"), "{dbg}");
        assert_eq!(
            parsed.secret().map(WebhookSecret::expose_secret),
            Some("whsec_MARKER")
        );
        assert!(
            !parsed
                .destination
                .as_ref()
                .is_some_and(|d| d.contains_key("secret"))
        );
    }

    #[test]
    fn secret_bearing_responses_tolerate_shapes() {
        // Bare destination object at the top level.
        let parsed = parse_secret_bearing(json!({"id": DEST, "secret": "whsec_x"})).unwrap();
        assert_eq!(parsed.destination.unwrap()["id"], DEST);
        // Secret only (rotate).
        let parsed = parse_secret_bearing(json!({"secret": "whsec_y"})).unwrap();
        assert!(parsed.destination.is_none());
        assert!(parsed.secret().is_some());
        // No secret (anthropic_session create).
        let parsed = parse_secret_bearing(json!({"destination": {"id": DEST}})).unwrap();
        assert!(parsed.secret().is_none());
        assert!(parse_secret_bearing(json!("x")).is_err());
    }

    /// A single object's nested arrays are never read as the list's rows.
    #[test]
    fn list_rows_never_picks_a_nested_row_array() {
        let w = json!({"id": WATCH, "events": ["added"]});
        assert_eq!(
            list_rows(
                &json!({"watches": [w.clone()], "total": 1}),
                WATCH_LIST_KEYS
            )
            .unwrap(),
            std::slice::from_ref(&w)
        );
        // Unknown wrapper: the one array of objects wins.
        let unknown = json!({"data": [w.clone()], "total": 1});
        assert_eq!(list_rows(&unknown, WATCH_LIST_KEYS).unwrap().len(), 1);
        // A single watch: `events` is not a row list.
        assert!(list_rows(&w, WATCH_LIST_KEYS).is_none());
        assert!(
            list_rows(
                &json!({"id": DEST, "allowed_agent_ids": [{"x": 1}]}),
                DESTINATION_LIST_KEYS
            )
            .is_none()
        );
        // Ambiguous: two arrays of objects.
        assert!(list_rows(&json!({"a": [{}], "b": [{}]}), WATCH_LIST_KEYS).is_none());
        assert!(list_rows(&json!([w]), WATCH_LIST_KEYS).is_some());
    }

    #[test]
    fn page_info_reads_top_level_or_pagination() {
        assert_eq!(
            page_info(&json!({"total": 3, "has_more": false})),
            (Some(json!(3)), Some(json!(false)))
        );
        assert_eq!(
            page_info(&json!({"pagination": {"total": 9, "has_more": true}})),
            (Some(json!(9)), Some(json!(true)))
        );
        assert_eq!(page_info(&json!({})), (None, None));
    }

    #[test]
    fn single_object_prefers_the_wrapper() {
        let v = json!({"watch": {"id": WATCH}});
        assert_eq!(single_object(&v, WATCH_KEY).unwrap()["id"], WATCH);
        let bare = json!({"id": WATCH});
        assert_eq!(single_object(&bare, WATCH_KEY).unwrap()["id"], WATCH);
        assert!(single_object(&json!({"ok": true}), WATCH_KEY).is_none());
    }

    #[test]
    fn test_outcome_is_found_and_fails_closed() {
        let top = json!({"delivered": true, "status_code": 200, "latency_ms": 41});
        assert_eq!(delivered_flag(test_outcome(&top).unwrap()), Some(true));
        let nested = json!({"test": {"delivered": false, "error": "timeout"}});
        assert_eq!(delivered_flag(test_outcome(&nested).unwrap()), Some(false));
        for unusable in [json!("yes"), json!(1), json!(null), json!({"x": true})] {
            let v = json!({"delivered": unusable});
            assert_eq!(delivered_flag(test_outcome(&v).unwrap()), None, "{v}");
        }
        assert!(test_outcome(&json!({"status_code": 200})).is_none());
        // `delivered` inside some other object is not the result.
        assert!(test_outcome(&json!({"debug": {"delivered": true}})).is_none());
    }

    #[test]
    fn test_outcome_record_keeps_only_documented_shapes() {
        let Value::Object(outcome) = json!({
            "delivered": "false",
            "status_code": {"secret": "M"},
            "latency_ms": "12",
            "error": ["M2"],
            "url": "https://example.com/M3"
        }) else {
            unreachable!()
        };
        assert_eq!(
            Value::Object(test_outcome_record(&outcome)),
            json!({"delivered": false})
        );
        let Value::Object(good) =
            json!({"delivered": true, "status_code": 200, "latency_ms": 12, "error": "x"})
        else {
            unreachable!()
        };
        assert_eq!(
            Value::Object(test_outcome_record(&good)),
            Value::Object(good)
        );
    }

    fn refusal(status: u16, params: &Value, message: &str) -> CliError {
        CliError::Api(
            ApiError::new(1, None, message.to_owned(), status)
                .with_details(json!({"params": params})),
        )
    }

    #[test]
    fn url_rejected_gets_a_hint_per_detail() {
        for (detail, needle) in [
            ("private_address", "publicly reachable"),
            ("not_https", "https://"),
            ("has_credentials", "user name and password"),
            ("has_fragment", "#fragment"),
            ("bad_port", "port"),
            ("unresolvable", "DNS"),
        ] {
            let mapped = map_watch_error(refusal(
                400,
                &json!({"reason": "url_rejected", "detail": detail}),
                "URL refused",
            ));
            let hint = mapped.suggestion().unwrap_or_default();
            assert!(hint.contains(needle), "{detail}: {hint}");
        }
    }

    /// A cap refusal relays reason + limit + the server's message, with NO
    /// CLI-authored hint, and is never a rate limit.
    #[test]
    fn cap_refusals_relay_the_server_only() {
        for reason in [REASON_WATCH_LIMIT, REASON_DESTINATION_LIMIT] {
            let mapped = map_watch_error(refusal(
                403,
                &json!({"reason": reason, "limit": 5}),
                "You have reached the limit.",
            ));
            assert!(matches!(mapped, CliError::MappedApi { hint: None, .. }));
            assert_eq!(mapped.suggestion(), None);
            let text = mapped.to_string();
            assert!(text.contains("[HTTP 403]"), "{text}");
            assert!(text.contains("You have reached the limit."), "{text}");
            assert!(text.contains(reason), "{text}");
            assert!(text.contains("limit: 5"), "{text}");
        }
        for reason in [
            "verification_failed",
            "destination_not_usable",
            "scope_not_readable",
        ] {
            let mapped = map_watch_error(refusal(400, &json!({"reason": reason}), "no"));
            assert_eq!(mapped.suggestion(), None, "{reason}");
            assert!(mapped.to_string().contains(reason));
        }
        let other = map_watch_error(refusal(404, &json!({"reason": "x"}), "gone"));
        assert!(matches!(other, CliError::Api(_)));
    }

    #[test]
    fn sanitized_error_text_never_echoes_a_url() {
        let err = refusal(
            400,
            &json!({"reason": "url_rejected", "detail": "private_address"}),
            "URL https://192.0.2.10/hook?token=abc is private",
        );
        let text = sanitized_error_text(&err);
        assert!(
            !text.contains("192.0.2.10") && !text.contains("token=abc"),
            "{text}"
        );
        assert!(text.contains("reason: url_rejected"), "{text}");
        assert!(text.contains("detail: private_address"), "{text}");

        let cap = refusal(
            403,
            &json!({"reason": REASON_WATCH_LIMIT, "limit": 10}),
            "cap",
        );
        assert_eq!(
            sanitized_error_text(&cap),
            "[HTTP 403] cap (reason: watch_limit_reached, limit: 10)"
        );
        let parse = CliError::Parse("failed for http://127.0.0.1:9/watch/x/".to_owned());
        assert!(!sanitized_error_text(&parse).contains("127.0.0.1"));
    }

    #[test]
    fn projection_keeps_only_named_fields_in_order() {
        let Value::Object(src) = json!({"url": "https://x", "id": DEST, "name": "n", "zz": 1})
        else {
            unreachable!()
        };
        let projected = project(&src, &["id", "name", "missing"]);
        assert_eq!(Value::Object(projected), json!({"id": DEST, "name": "n"}));
    }
}
