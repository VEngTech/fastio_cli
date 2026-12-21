#![allow(clippy::missing_errors_doc)]

//! Customer webhook endpoints: signed event deliveries to a URL, set up at
//! org, workspace or share scope, plus each endpoint's delivery log.
//!
//! Every route lives under a scope: `/{org|workspace|share}/{id}/webhooks/…`.
//! The scope is a [`ChangeScope`]. Item routes accept the endpoint's own scope
//! or any scope above it; the server decides access, never the path.
//!
//! The disciplines, shared with [`crate::api::watch`]:
//!
//! - **Ids are validated before any request.** Scope ids must be 19 digits
//!   ([`require_profile_id`]); webhook and delivery ids must pass
//!   [`require_opaque_id`] and must not be spelled like a route word
//!   (`list`, `stats`, …). Nothing that could form a path segment reaches a
//!   path.
//! - **Bodies are never traced.** An endpoint carries its receiver URL (which
//!   can embed a capability token), create and rotate return the one-time
//!   signing secret, and verify can carry the paste-back code. Every call uses
//!   the client's `*_body_untraced` methods: only the method and path reach
//!   the log, even at `-vvv`.
//! - **Calls that mint a secret or must not repeat go out once.** Create,
//!   update, rotate-secret, verify, test and resend are sent exactly once and
//!   never follow a redirect.
//! - **Refusals relay an allowlist.** [`map_webhook_error`] keeps only the
//!   documented refusal parameters (`reason`, `detail`, `limit`,
//!   `limit_scope`, `events`), never a URL, secret or code, and adds a
//!   one-line hint per `reason` (or only the generic hint for the status).

use std::collections::HashMap;
use std::fmt;

use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Map, Value};

use crate::api::event::ChangeScope;
use crate::api::watch::{
    DestinationWithSecret, Page, parse_secret_bearing_under, require_opaque_id, require_profile_id,
    scrub_urls, url_rejected_hint,
};
use crate::client::{ApiClient, Attempts};
use crate::error::{ApiError, CliError};

// ─── Response keys and fields ────────────────────────────────────────────────

/// Key a single endpoint is wrapped in (details, update, verify, pause, …).
pub const WEBHOOK_KEY: &str = "webhook";
/// Keys an endpoint list carries its rows under.
pub const WEBHOOK_LIST_KEYS: &[&str] = &["webhooks"];
/// Key a single delivery is wrapped in (delivery details, resend).
pub const DELIVERY_KEY: &str = "delivery";
/// Keys a delivery list carries its rows under.
pub const DELIVERY_LIST_KEYS: &[&str] = &["deliveries"];
/// Key the 24-hour delivery statistics are wrapped in.
pub const STATS_KEY: &str = "stats";
/// Key the limits and usage are wrapped in.
pub const LIMITS_KEY: &str = "limits";
/// Key of the caller's permissions beside [`LIMITS_KEY`].
pub const PERMISSIONS_KEY: &str = "permissions";
/// The top-level key of the one-time signing secret (create, rotate-secret).
const SECRET_KEY: &str = "secret";

/// Top-level keys of an endpoint list kept beside the rows, `total` and
/// `has_more`.
pub const WEBHOOK_LIST_EXTRAS: &[&str] = &["counts", "hidden_above", "limit", "offset"];
/// Top-level keys of a delivery list kept beside the rows, `total` and
/// `has_more`.
pub const DELIVERY_LIST_EXTRAS: &[&str] = &["limit", "offset"];

/// The documented endpoint fields — the only ones the CLI renders. A field
/// the server adds later is dropped rather than shown unvetted. The secret is
/// never one of them: it is shown once, by create and rotate-secret only.
pub const WEBHOOK_FIELDS: &[&str] = &[
    "id",
    "org_id",
    "scope",
    "relation",
    "url",
    "description",
    "events",
    "state",
    "state_reason",
    "state_changed_at",
    "state_changed_by",
    "verification",
    "secret_masked",
    "secret_rotating_until",
    "secret_issued_to",
    "created_by",
    "origin",
    "created_at",
    "updated_at",
    "health",
    "last_24h",
    "can_manage",
    "can_resume",
];

/// The documented delivery-row fields.
pub const DELIVERY_FIELDS: &[&str] = &[
    "id",
    "event_id",
    "event_type",
    "kind",
    "status",
    "status_reason",
    "attempt",
    "max_attempts",
    "created_at",
    "last_attempt_at",
    "next_attempt_at",
    "response_status_code",
    "latency_ms",
    "outcome",
];

/// The documented fields of one delivery's details: the row, its attempts,
/// the request as sent (signature masked) and an excerpt of the receiver's
/// latest answer. The excerpt is third-party text; every output format
/// renders it through the shared sanitizers.
pub const DELIVERY_DETAIL_FIELDS: &[&str] = &[
    "id",
    "event_id",
    "event_type",
    "kind",
    "status",
    "status_reason",
    "attempt",
    "max_attempts",
    "created_at",
    "last_attempt_at",
    "next_attempt_at",
    "response_status_code",
    "latency_ms",
    "outcome",
    "attempts",
    "request",
    "response_body_excerpt",
];

// ─── Vocabularies (list filters) ─────────────────────────────────────────────

/// Endpoint states (the list's `state` filter).
pub const WEBHOOK_STATES: &[&str] = &[
    "pending_verification",
    "active",
    "paused_failing",
    "paused_plan",
    "disabled",
];
/// How a listed endpoint relates to the route's scope (the `relation`
/// filter).
pub const RELATIONS: &[&str] = &["own", "inside", "above"];
/// Endpoint scope kinds (the org list's `scope_type` filter).
pub const SCOPE_TYPES: &[&str] = &["org", "workspace", "share"];
/// Share kinds (the `share_kind` filter).
pub const SHARE_KINDS: &[&str] = &["folder", "portal"];
/// Delivery statuses (the delivery list's `status` filter).
pub const DELIVERY_STATUSES: &[&str] = &[
    "pending",
    "delivered",
    "failed",
    "skipped",
    "dropped",
    "expired",
];
/// Delivery kinds (the delivery list's `kind` filter).
pub const DELIVERY_KINDS: &[&str] = &["event", "test", "resend", "verification"];

/// Longest receiver URL the platform accepts, in characters.
pub const URL_MAX_LEN: usize = 2048;
/// Longest description the platform accepts, in characters.
pub const DESCRIPTION_MAX_CHARS: usize = 255;
/// Longest paste-back code accepted locally, in characters (the challenge is
/// far shorter; this only bounds input).
const CODE_MAX_CHARS: usize = 256;
/// Longest search text accepted locally.
const QUERY_MAX_CHARS: usize = 255;

// ─── Paths (pure; unit-tested) ───────────────────────────────────────────────

/// Validate the scope id (19 digits) before it reaches a path.
pub fn require_scope(scope: &ChangeScope<'_>) -> Result<(), CliError> {
    require_profile_id(scope.id(), &format!("{} ID", scope.kind()))
}

/// `/{org|workspace|share}/{id}/webhooks/` — create (POST).
fn webhooks_path(scope: &ChangeScope<'_>) -> String {
    format!(
        "/{}/{}/webhooks/",
        scope.kind(),
        urlencoding::encode(scope.id())
    )
}

/// `…/webhooks/{segment}/` — `list`, `events`, `limits`.
fn webhooks_sub_path(scope: &ChangeScope<'_>, segment: &str) -> String {
    format!("{}{segment}/", webhooks_path(scope))
}

/// `…/webhooks/{webhook_id}/` — details / update / delete.
fn webhook_path(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    format!(
        "{}{}/",
        webhooks_path(scope),
        urlencoding::encode(webhook_id)
    )
}

/// `…/webhooks/{webhook_id}/{action}/` — `verify`, `rotate-secret`, `test`,
/// `pause`, `resume`.
fn webhook_action_path(scope: &ChangeScope<'_>, webhook_id: &str, action: &str) -> String {
    format!("{}{action}/", webhook_path(scope, webhook_id))
}

/// `…/webhooks/{webhook_id}/deliveries/{segment}/` — `list`, `stats`, or a
/// delivery id.
fn deliveries_path(scope: &ChangeScope<'_>, webhook_id: &str, segment: &str) -> String {
    format!(
        "{}deliveries/{}/",
        webhook_path(scope, webhook_id),
        urlencoding::encode(segment)
    )
}

/// `…/deliveries/{delivery_id}/resend/`.
fn delivery_resend_path(scope: &ChangeScope<'_>, webhook_id: &str, delivery_id: &str) -> String {
    format!("{}resend/", deliveries_path(scope, webhook_id, delivery_id))
}

/// Route words that sit where an id would: an id spelled like one of them
/// would reach a different route (`…/webhooks/list/`, `…/deliveries/stats/`).
const RESERVED_SEGMENTS: &[&str] = &["list", "events", "limits", "stats", "deliveries"];

/// Refuse an id that is not a plain opaque id, or that is spelled like a
/// route word ([`RESERVED_SEGMENTS`]).
fn require_segment_id(id: &str, what: &str) -> Result<(), CliError> {
    require_opaque_id(id, what)?;
    if RESERVED_SEGMENTS
        .iter()
        .any(|word| id.eq_ignore_ascii_case(word))
    {
        return Err(CliError::Parse(format!(
            "{what} must be an ID, not the route word {id:?}"
        )));
    }
    Ok(())
}

/// Validate a webhook id before it reaches a path.
pub fn require_webhook_id(webhook_id: &str) -> Result<(), CliError> {
    require_segment_id(webhook_id, "webhook ID")
}

/// Validate a delivery id before it reaches a path.
pub fn require_delivery_id(delivery_id: &str) -> Result<(), CliError> {
    require_segment_id(delivery_id, "delivery ID")
}

/// Validate the scope and the webhook id.
fn require_item(scope: &ChangeScope<'_>, webhook_id: &str) -> Result<(), CliError> {
    require_scope(scope)?;
    require_webhook_id(webhook_id)
}

// ─── Request bodies (pure; unit-tested) ──────────────────────────────────────

/// Parse a comma-separated `--events` list: exact event types and/or prefix
/// wildcards (`file.*`). Only the list itself is checked (no empty entry);
/// the names are not — the server's catalogue (`webhook events`) decides
/// which exist at a scope — and a repeated entry is passed through, since the
/// server removes duplicates. Errors never quote an entry.
pub fn parse_events(list: &str) -> Result<Vec<String>, CliError> {
    let events: Vec<String> = list.split(',').map(|e| e.trim().to_owned()).collect();
    if events.iter().all(String::is_empty) {
        return Err(CliError::Parse("events must not be empty".to_owned()));
    }
    if events.iter().any(String::is_empty) {
        return Err(CliError::Parse(
            "an event name must not be empty (check for a stray comma)".to_owned(),
        ));
    }
    Ok(events)
}

/// A JSON-array string (`["a","b"]`), the encoding this API uses for list
/// values in a form body or query.
fn json_array_string(items: &[String]) -> Result<String, CliError> {
    serde_json::to_string(items)
        .map_err(|e| CliError::Parse(format!("failed to encode a list value: {e}")))
}

/// Refuse a blank or over-long receiver URL. The message never quotes it
/// (a URL can embed a capability token); the server checks the rest.
fn check_url(url: &str) -> Result<(), CliError> {
    if url.trim().is_empty() {
        return Err(CliError::Parse("URL must not be empty".to_owned()));
    }
    let chars = url.chars().count();
    if chars > URL_MAX_LEN {
        return Err(CliError::Parse(format!(
            "URL is too long ({chars} characters; at most {URL_MAX_LEN})"
        )));
    }
    Ok(())
}

/// Refuse an over-long description or one carrying control characters.
fn check_description(description: &str) -> Result<(), CliError> {
    let chars = description.chars().count();
    if chars > DESCRIPTION_MAX_CHARS {
        return Err(CliError::Parse(format!(
            "description is too long ({chars} characters; at most {DESCRIPTION_MAX_CHARS})"
        )));
    }
    if description.chars().any(char::is_control) {
        return Err(CliError::Parse(
            "description must not contain control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Parameters of [`webhook_create`].
#[derive(Clone, Copy)]
pub struct WebhookCreate<'a> {
    /// Receiver URL: public HTTPS on port 443.
    pub url: &'a str,
    /// Event types and/or prefix wildcards (at least one).
    pub events: &'a [String],
    /// Optional description ("only your team sees this").
    pub description: Option<&'a str>,
}

impl fmt::Debug for WebhookCreate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookCreate")
            .field("url", &"[REDACTED]")
            .field("events", &self.events)
            .field("description", &self.description)
            .finish()
    }
}

impl WebhookCreate<'_> {
    /// Check everything checkable offline, before anything is reserved or
    /// sent, so a local refusal is never mistaken for a lost response.
    pub fn validate(&self) -> Result<(), CliError> {
        check_url(self.url)?;
        if self.events.is_empty() {
            return Err(CliError::Parse("events must not be empty".to_owned()));
        }
        if let Some(description) = self.description {
            check_description(description)?;
        }
        Ok(())
    }

    /// The form body; `events` is a JSON-array string.
    fn form(&self) -> Result<HashMap<String, String>, CliError> {
        self.validate()?;
        let mut form = HashMap::new();
        form.insert("url".to_owned(), self.url.to_owned());
        form.insert("events".to_owned(), json_array_string(self.events)?);
        if let Some(description) = self.description {
            form.insert("description".to_owned(), description.to_owned());
        }
        Ok(form)
    }
}

/// Parameters of [`webhook_update`]: only the fields being changed. A new
/// URL puts the endpoint back into `pending_verification`.
#[derive(Clone, Copy, Default)]
pub struct WebhookUpdate<'a> {
    /// New receiver URL.
    pub url: Option<&'a str>,
    /// New description (an empty string clears it).
    pub description: Option<&'a str>,
    /// New event list (replaces the list).
    pub events: Option<&'a [String]>,
}

impl fmt::Debug for WebhookUpdate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookUpdate")
            .field("url", &self.url.map(|_| "[REDACTED]"))
            .field("description", &self.description)
            .field("events", &self.events)
            .finish()
    }
}

impl WebhookUpdate<'_> {
    /// Check everything checkable offline (at least one change) before
    /// anything is sent.
    pub fn validate(&self) -> Result<(), CliError> {
        self.form().map(drop)
    }

    fn form(&self) -> Result<HashMap<String, String>, CliError> {
        let mut form = HashMap::new();
        if let Some(url) = self.url {
            check_url(url)?;
            form.insert("url".to_owned(), url.to_owned());
        }
        if let Some(description) = self.description {
            check_description(description)?;
            form.insert("description".to_owned(), description.to_owned());
        }
        if let Some(events) = self.events {
            if events.is_empty() {
                return Err(CliError::Parse("events must not be empty".to_owned()));
            }
            form.insert("events".to_owned(), json_array_string(events)?);
        }
        if form.is_empty() {
            return Err(CliError::Parse("nothing to update".to_owned()));
        }
        Ok(form)
    }
}

/// The paste-back verification code: the challenge value the receiver
/// captured. Sent once in a form body and never traced or echoed; `Debug`
/// redacts it.
pub struct VerificationCode(SecretString);

impl VerificationCode {
    /// Check and wrap a code. Error messages never quote it.
    pub fn new(code: &str) -> Result<Self, CliError> {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return Err(CliError::Parse("the code must not be empty".to_owned()));
        }
        if trimmed.chars().count() > CODE_MAX_CHARS {
            return Err(CliError::Parse(format!(
                "the code is too long (at most {CODE_MAX_CHARS} characters); paste only the \
                 challenge value"
            )));
        }
        if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(CliError::Parse(
                "the code must be a single token with no spaces; paste only the challenge value"
                    .to_owned(),
            ));
        }
        Ok(Self(SecretString::from(trimmed.to_owned())))
    }
}

impl fmt::Debug for VerificationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerificationCode([REDACTED])")
    }
}

/// Filters of [`webhook_list`]. Every unset filter is omitted.
#[derive(Debug, Clone, Copy, Default)]
pub struct WebhookListFilters<'a> {
    /// Only rows with these relations to the route's scope ([`RELATIONS`]).
    pub relation: &'a [String],
    /// Only endpoints at this scope kind ([`SCOPE_TYPES`]); org route only.
    pub scope_type: Option<&'a str>,
    /// Only share endpoints of this kind ([`SHARE_KINDS`]).
    pub share_kind: Option<&'a str>,
    /// Only endpoints in this state ([`WEBHOOK_STATES`]).
    pub state: Option<&'a str>,
    /// Only active endpoints that are currently failing.
    pub failing: bool,
    /// Case-insensitive search over the description, URL host and event
    /// types.
    pub query: Option<&'a str>,
}

impl WebhookListFilters<'_> {
    /// Check every filter offline (vocabularies; `scope_type` on the org
    /// list only) before anything is sent.
    pub fn validate(&self, scope: &ChangeScope<'_>) -> Result<(), CliError> {
        self.query(scope).map(drop)
    }

    fn query(&self, scope: &ChangeScope<'_>) -> Result<Vec<(&'static str, String)>, CliError> {
        let mut query = Vec::new();
        if !self.relation.is_empty() {
            for relation in self.relation {
                one_of(relation, RELATIONS, "relation")?;
            }
            query.push(("relation", json_array_string(self.relation)?));
        }
        if let Some(scope_type) = self.scope_type {
            if !matches!(scope, ChangeScope::Org(_)) {
                return Err(CliError::Parse(
                    "the scope-type filter applies to the org list only".to_owned(),
                ));
            }
            one_of(scope_type, SCOPE_TYPES, "scope type")?;
            query.push(("scope_type", scope_type.to_owned()));
        }
        if let Some(share_kind) = self.share_kind {
            one_of(share_kind, SHARE_KINDS, "share kind")?;
            query.push(("share_kind", share_kind.to_owned()));
        }
        if let Some(state) = self.state {
            one_of(state, WEBHOOK_STATES, "state")?;
            query.push(("state", state.to_owned()));
        }
        if self.failing {
            query.push(("failing", "true".to_owned()));
        }
        if let Some(q) = self.query {
            if q.trim().is_empty() {
                return Err(CliError::Parse(
                    "the search text must not be empty".to_owned(),
                ));
            }
            if q.chars().count() > QUERY_MAX_CHARS {
                return Err(CliError::Parse(format!(
                    "the search text is too long (at most {QUERY_MAX_CHARS} characters)"
                )));
            }
            query.push(("q", q.to_owned()));
        }
        Ok(query)
    }
}

/// Filters of [`delivery_list`]. Every unset filter is omitted.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeliveryListFilters<'a> {
    /// Only deliveries in this status ([`DELIVERY_STATUSES`]).
    pub status: Option<&'a str>,
    /// Only deliveries of this event type.
    pub event: Option<&'a str>,
    /// Only deliveries of this kind ([`DELIVERY_KINDS`]).
    pub kind: Option<&'a str>,
}

impl DeliveryListFilters<'_> {
    /// Check every filter offline before anything is sent.
    pub fn validate(&self) -> Result<(), CliError> {
        self.query().map(drop)
    }

    fn query(&self) -> Result<Vec<(&'static str, String)>, CliError> {
        let mut query = Vec::new();
        if let Some(status) = self.status {
            one_of(status, DELIVERY_STATUSES, "status")?;
            query.push(("status", status.to_owned()));
        }
        if let Some(event) = self.event {
            let events = parse_events(event)?;
            if events.len() != 1 || event.contains('*') {
                return Err(CliError::Parse(
                    "the event filter takes one event type (no list, no wildcard)".to_owned(),
                ));
            }
            query.push(("event", event.trim().to_owned()));
        }
        if let Some(kind) = self.kind {
            one_of(kind, DELIVERY_KINDS, "kind")?;
            query.push(("kind", kind.to_owned()));
        }
        Ok(query)
    }
}

/// Refuse a value outside a closed vocabulary.
fn one_of(value: &str, allowed: &[&str], what: &str) -> Result<(), CliError> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(CliError::Parse(format!(
            "unknown {what} {:?}: expected one of {}",
            value.chars().take(64).collect::<String>(),
            allowed.join(", ")
        )))
    }
}

// ─── Responses (pure; unit-tested) ───────────────────────────────────────────

/// A create / rotate-secret response split into the endpoint (in
/// [`DestinationWithSecret::destination`]) and the one-time secret. `Debug`
/// redacts the secret.
pub type WebhookWithSecret = DestinationWithSecret;

/// Split a create / rotate-secret response. The contract puts the secret at
/// the top level only; a copy nested inside the endpoint object is stripped
/// and NOT accepted as the secret, so the caller reports it missing.
fn parse_webhook_with_secret(mut body: Value) -> Result<WebhookWithSecret, CliError> {
    let top_level = body
        .get(SECRET_KEY)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    if !top_level && let Some(obj) = body.as_object_mut() {
        obj.shift_remove(SECRET_KEY);
        if let Some(Value::Object(inner)) = obj.get_mut(WEBHOOK_KEY) {
            inner.shift_remove(SECRET_KEY);
        }
    }
    parse_secret_bearing_under(body, WEBHOOK_KEY)
}

// ─── Refusals (pure; unit-tested) ────────────────────────────────────────────

/// Refusal parameters relayed to the user. Anything else the server sends in
/// `params` is dropped, so a URL, secret or code can never be echoed.
const RELAYED_PARAMS: &[&str] = &["reason", "detail", "limit", "limit_scope", "events"];
/// Keys kept from an entry of an array-shaped `params` (validation errors).
/// Never `code`: an entry's code may echo the paste-back verification code.
const RELAYED_ENTRY_KEYS: &[&str] = &["name", "kind", "reason"];
/// The request field names an `invalid_input` refusal may name in
/// `params.field`; any other value (a code, a URL) is never relayed.
const INVALID_INPUT_FIELDS: &[&str] = &[
    "url",
    "events",
    "description",
    "code",
    "state",
    "relation",
    "scope_type",
    "share_kind",
    "q",
    "failing",
    "limit",
    "offset",
    "status",
    "event",
    "kind",
];
/// Longest relayed parameter token.
const PARAM_TOKEN_MAX: usize = 128;
/// Most `params.events` entries relayed.
const PARAM_EVENTS_MAX: usize = 32;

/// The webhook refusals that get a CLI hint.
const HINTED_REASONS: &[&str] = &[
    "plan_required",
    "webhook_limit_reached",
    "url_rejected",
    "event_not_available",
    "unverified",
    "paused",
    "paused_by_ancestor",
    "rate_limited",
    "test_throttled",
    "verification_failed",
    "not_resendable",
    "in_progress",
    "webhook_not_found",
    "delivery_not_found",
    "admin_required",
    "service_account_not_permitted",
    "tool_disabled",
    "scope_not_supported",
    "scope_not_available",
    "temporarily_unavailable",
    "limits_unavailable",
    "secret_unavailable",
];

/// The 503 reasons refused before any effect (§10): nothing was created,
/// changed or sent, so the call may simply be tried again later.
const REFUSED_BEFORE_EFFECT: &[&str] = &[
    "temporarily_unavailable",
    "limits_unavailable",
    "secret_unavailable",
];

/// Whether `err` is a 503 refusal whose endpoint-level `params.reason` (the
/// object shape, never a per-field validation entry) says nothing took effect
/// ([`REFUSED_BEFORE_EFFECT`]). A bare 5xx, another status, or any other
/// `params` shape is NOT: its outcome stays unknown.
#[must_use]
pub fn refused_before_effect(err: &CliError) -> bool {
    match err {
        CliError::Api(api) | CliError::MappedApi { api, .. } => api_refused_before_effect(api),
        _ => false,
    }
}

/// [`refused_before_effect`] on the API error itself.
fn api_refused_before_effect(api: &ApiError) -> bool {
    api.http_status == 503
        && api
            .details
            .as_deref()
            .and_then(|d| d.get("params"))
            .and_then(Value::as_object)
            .and_then(|params| params.get("reason"))
            .and_then(Value::as_str)
            .is_some_and(|reason| REFUSED_BEFORE_EFFECT.contains(&reason))
}

/// Hint for `plan_required`.
pub const HINT_PLAN_REQUIRED: &str = "Webhooks are not available for this organization. See what \
     this scope allows with `fastio webhook limits --org <id>|--workspace <id>|--share <id>`; \
     existing endpoints can still be listed, paused or deleted.";
/// Hint for `webhook_limit_reached`.
pub const HINT_LIMIT_REACHED: &str = "An endpoint limit was reached (the limit, and whether it \
     counts the whole org or this scope, are shown above). Delete an endpoint you no longer \
     need, or check usage with `fastio webhook limits --org <id>|--workspace <id>|--share <id>`.";
/// Hint for `event_not_available` when the offending entries are relayed.
pub const HINT_EVENT_NOT_AVAILABLE: &str = "The events listed above cannot be subscribed at the \
     endpoint's scope. See which can with `fastio webhook events --org <id>|--workspace \
     <id>|--share <id>`, passing the endpoint's own scope (not necessarily the one used here).";
/// Hint for `event_not_available` when no offending entry survived the
/// relay allowlist.
pub const HINT_EVENT_NOT_AVAILABLE_UNLISTED: &str = "The server named events that cannot be \
     subscribed at the endpoint's scope. See which can with `fastio webhook events --org \
     <id>|--workspace <id>|--share <id>`, passing the endpoint's own scope (not necessarily the \
     one used here).";
/// Hint for `unverified`.
pub const HINT_UNVERIFIED: &str = "The endpoint cannot take this yet. For `test` that means it is \
     pending verification, or verified but `disabled` or `paused_plan`: `test` needs an `active` \
     or `paused_failing` endpoint. For `resend` it means the endpoint was never verified (a \
     verified endpoint that is not `active` is refused as `paused` instead): `resend` needs an \
     `active` one. Check its `state` with `fastio webhook details <webhook-id> --org \
     <id>|--workspace <id>|--share <id>`. If it is pending verification, answer the \
     verification request from your receiver, or paste the challenge it received with `fastio \
     webhook verify <endpoint-id> --org <id>|--workspace <id>|--share <id> --code=<challenge>` \
     (the endpoint's ID from `webhook list`, not the delivery's `webhook-id` header); without \
     --code, `verify` sends a new request.";
/// Hint for `paused`.
pub const HINT_PAUSED: &str = "The endpoint is not active. See why with `fastio webhook details \
     <webhook-id> --org <id>|--workspace <id>|--share <id>` (its `state` and `state_reason`). An \
     endpoint paused for plan reasons cannot be resumed by hand: it resumes on its own once the \
     organization is entitled again and within its limits (see `fastio webhook limits --org \
     <id>|--workspace <id>|--share <id>`). A delivery can be resent only while the endpoint is \
     active.";
/// Hint for `paused_by_ancestor`.
pub const HINT_PAUSED_BY_ANCESTOR: &str = "A manager of a higher scope (the org or workspace \
     above this endpoint) paused it; only a manager at that level or above can resume it \
     (`can_resume` in `details` says whether you can).";
/// Hint for `rate_limited`.
pub const HINT_RATE_LIMITED: &str = "Too many requests for this endpoint; wait the time shown \
     above and try again.";
/// Hint for `test_throttled`.
pub const HINT_TEST_THROTTLED: &str = "Test deliveries to one endpoint are throttled; wait the \
     time shown above before testing it again.";
/// Hint for `verification_failed` / `code_mismatch`.
pub const HINT_CODE_MISMATCH: &str = "That code does not match the endpoint's current \
     challenge. Paste the exact `data.challenge` value from the latest verification request \
     your receiver got.";
/// Hint for `verification_failed` / `code_expired`.
pub const HINT_CODE_EXPIRED: &str = "The challenge has expired. Run `fastio webhook verify \
     <webhook-id> --org <id>|--workspace <id>|--share <id>` without --code to issue a new one, \
     then paste the new value.";
/// Hint for `verification_failed` without a known detail.
pub const HINT_VERIFICATION_FAILED: &str = "Verification failed. Paste the exact \
     `data.challenge` value from the latest verification request, or run `fastio webhook \
     verify <webhook-id> --org <id>|--workspace <id>|--share <id>` without --code to send a new \
     one.";
/// Hint for `not_resendable`.
pub const HINT_NOT_RESENDABLE: &str = "Test and verification deliveries cannot be resent; only \
     event deliveries (and earlier resends) can.";
/// Hint for `in_progress`.
pub const HINT_IN_PROGRESS: &str = "That delivery is still being retried; resend it once it has \
     finished (see `fastio webhook deliveries details <webhook-id> <delivery-id> --org \
     <id>|--workspace <id>|--share <id>`).";
/// Hint for `webhook_not_found`.
pub const HINT_WEBHOOK_NOT_FOUND: &str = "No such endpoint at this scope. Check the ID with \
     `fastio webhook list --org <id>|--workspace <id>|--share <id>`; an endpoint is reachable \
     from its own scope or any scope above it, never from below.";
/// Hint for `delivery_not_found`.
pub const HINT_DELIVERY_NOT_FOUND: &str = "No such delivery. Delivery records are kept for 30 \
     days; list recent ones with `fastio webhook deliveries list <webhook-id> --org \
     <id>|--workspace <id>|--share <id>`.";

/// Hint for `admin_required`.
pub const HINT_ADMIN_REQUIRED: &str = "Managing webhooks needs an admin of this scope (or of a \
     scope above it). Service accounts, read-only tokens and third-party app tokens cannot \
     manage webhooks; a service account may only read `fastio webhook limits --workspace <id>` \
     for its own workspace.";
/// Hint for `service_account_not_permitted`.
pub const HINT_SERVICE_ACCOUNT_NOT_PERMITTED: &str = "Service accounts cannot view or manage \
     webhook endpoints; use an admin of this scope (or of a scope above it). A service account \
     may only read `fastio webhook limits --workspace <id>` for its own workspace.";
/// Hint for `tool_disabled`.
pub const HINT_TOOL_DISABLED: &str = "This connection's admin tools are turned off by an \
     administrator, so it cannot manage webhooks. Use a credential of an admin of this scope (or \
     of a scope above it), or ask an administrator to turn the admin tools back on. The credential itself must also be \
     admin-capable: third-party app tokens never are, even with the admin tools on.";
/// Hint for `scope_not_supported`.
pub const HINT_SCOPE_NOT_SUPPORTED: &str = "Webhooks need an org-owned workspace or share; \
     personal shares and user-owned workspaces are not supported.";
/// Hint for `scope_not_available`.
pub const HINT_SCOPE_NOT_AVAILABLE: &str = "This organization, workspace or share is closed or \
     disabled, so its webhooks cannot be viewed or managed. Pick an active scope.";
/// Hint for the refused-before-effect 503s ([`REFUSED_BEFORE_EFFECT`]).
pub const HINT_TEMPORARILY_UNAVAILABLE: &str =
    "Webhooks are temporarily unavailable. Try again later.";

/// The CLI hint for a webhook refusal `reason` (and its `params.detail`).
#[must_use]
pub fn webhook_hint(reason: &str, detail: Option<&str>) -> Option<&'static str> {
    Some(match reason {
        "plan_required" => HINT_PLAN_REQUIRED,
        "webhook_limit_reached" => HINT_LIMIT_REACHED,
        "url_rejected" => url_rejected_hint(detail),
        "event_not_available" => HINT_EVENT_NOT_AVAILABLE,
        "unverified" => HINT_UNVERIFIED,
        "paused" => HINT_PAUSED,
        "paused_by_ancestor" => HINT_PAUSED_BY_ANCESTOR,
        "rate_limited" => HINT_RATE_LIMITED,
        "test_throttled" => HINT_TEST_THROTTLED,
        "verification_failed" => match detail {
            Some("code_mismatch") => HINT_CODE_MISMATCH,
            Some("code_expired") => HINT_CODE_EXPIRED,
            _ => HINT_VERIFICATION_FAILED,
        },
        "not_resendable" => HINT_NOT_RESENDABLE,
        "in_progress" => HINT_IN_PROGRESS,
        "webhook_not_found" => HINT_WEBHOOK_NOT_FOUND,
        "delivery_not_found" => HINT_DELIVERY_NOT_FOUND,
        "admin_required" => HINT_ADMIN_REQUIRED,
        "service_account_not_permitted" => HINT_SERVICE_ACCOUNT_NOT_PERMITTED,
        "tool_disabled" => HINT_TOOL_DISABLED,
        "scope_not_supported" => HINT_SCOPE_NOT_SUPPORTED,
        "scope_not_available" => HINT_SCOPE_NOT_AVAILABLE,
        "temporarily_unavailable" | "limits_unavailable" | "secret_unavailable" => {
            HINT_TEMPORARILY_UNAVAILABLE
        }
        _ => return None,
    })
}

/// A short identifier-like token (`a-z`, digits, `.`, `_`, `*`, `-`), the
/// only string shape a relayed parameter may have. A token carrying a signing
/// secret (`whsec_…`) never is one.
fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= PARAM_TOKEN_MAX
        && !s.contains(SECRET_PREFIX)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'*' | b'-'))
}

/// A relayed parameter value, or `None` when its shape is not one the
/// contract documents (a token, a number, or a list of tokens).
fn relayed_value(value: &Value) -> Option<Value> {
    match value {
        Value::String(s) if is_token(s) => Some(value.clone()),
        Value::Number(_) | Value::Bool(_) => Some(value.clone()),
        Value::Array(items) => {
            let tokens: Vec<Value> = items
                .iter()
                .filter(|v| v.as_str().is_some_and(is_token))
                .take(PARAM_EVENTS_MAX)
                .cloned()
                .collect();
            (!tokens.is_empty()).then_some(Value::Array(tokens))
        }
        _ => None,
    }
}

/// The server `details` reduced to the allowlist.
fn relayed_details(details: &Value) -> Option<Value> {
    let mut out = Map::new();
    match details.get("params") {
        Some(Value::Object(params)) => {
            let mut kept: Map<String, Value> = RELAYED_PARAMS
                .iter()
                .filter_map(|key| {
                    params
                        .get(*key)
                        .and_then(relayed_value)
                        .map(|v| ((*key).to_owned(), v))
                })
                .collect();
            // `invalid_input` names the offending field: a known request
            // field NAME, never its value.
            if params.get("reason").and_then(Value::as_str) == Some("invalid_input")
                && let Some(field) = params.get("field").filter(|v| {
                    v.as_str()
                        .is_some_and(|f| INVALID_INPUT_FIELDS.contains(&f))
                })
            {
                kept.insert("field".to_owned(), field.clone());
            }
            if !kept.is_empty() {
                out.insert("params".to_owned(), Value::Object(kept));
            }
        }
        Some(Value::Array(entries)) => {
            let kept: Vec<Value> = entries
                .iter()
                .filter_map(Value::as_object)
                .map(|entry| {
                    RELAYED_ENTRY_KEYS
                        .iter()
                        .filter_map(|key| {
                            entry
                                .get(*key)
                                .and_then(relayed_value)
                                .map(|v| ((*key).to_owned(), v))
                        })
                        .collect::<Map<String, Value>>()
                })
                .filter(|entry| !entry.is_empty())
                .map(Value::Object)
                .collect();
            if !kept.is_empty() {
                out.insert("params".to_owned(), Value::Array(kept));
            }
        }
        _ => {}
    }
    if let Some(reason) = details
        .get("reason")
        .filter(|v| v.as_str().is_some_and(is_token))
    {
        out.insert("reason".to_owned(), reason.clone());
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

/// `text` with every token that carries a signing secret (`whsec_…`)
/// replaced.
fn scrub_secrets(text: &str) -> String {
    text.split_whitespace()
        .map(|token| {
            if token.contains(SECRET_PREFIX) {
                "<secret>"
            } else {
                token
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The prefix every signing secret carries.
const SECRET_PREFIX: &str = "whsec_";
/// What a full signing secret in a result is replaced with.
const REDACTED_SECRET: &str = "whsec_[redacted]";
/// Longest tail a masked secret (`whsec_****a1b2`) shows after its stars.
const MASKED_TAIL_MAX: usize = 8;

/// Whether `c` can be part of a signing secret's key material.
fn is_secret_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-' | '*')
}

/// Whether `material` (what follows `whsec_`) is a masked form: one or more
/// `*`, then a short tail without stars.
fn is_masked(material: &str) -> bool {
    let tail = material.trim_start_matches('*');
    tail.len() < material.len() && tail.len() <= MASKED_TAIL_MAX && !tail.contains('*')
}

/// Whether `c` is removed by the display sanitizers (C0/C1 controls, bidi /
/// zero-width / BOM code points, and CR), so a secret split by one would be
/// rejoined on screen.
fn is_display_stripped(c: char) -> bool {
    c == '\r' || crate::output::markdown::is_stripped_char(c)
}

/// `text` with every full signing secret (`whsec_` plus key material,
/// matched case-insensitively) replaced by [`REDACTED_SECRET`], or `None`
/// when there is none. A masked form (`whsec_****a1b2`) and a bare prefix are
/// kept. Matching runs on the text as it will be displayed: characters the
/// display sanitizers strip are removed first, so they cannot split a secret
/// past the match.
fn redact_secret_text(text: &str) -> Option<String> {
    if text.contains(is_display_stripped) {
        let visible: String = text.chars().filter(|&c| !is_display_stripped(c)).collect();
        return redact_visible_secret_text(&visible);
    }
    redact_visible_secret_text(text)
}

/// [`redact_secret_text`] on text without display-stripped characters.
fn redact_visible_secret_text(text: &str) -> Option<String> {
    // ASCII lowercasing keeps every byte offset.
    let lower = text.to_ascii_lowercase();
    if !lower.contains(SECRET_PREFIX) {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut pos = 0;
    while let Some(found) = lower[pos..].find(SECRET_PREFIX) {
        let start = pos + found;
        let material_start = start + SECRET_PREFIX.len();
        let material_len = text[material_start..]
            .find(|c: char| !is_secret_char(c))
            .unwrap_or(text.len() - material_start);
        let end = material_start + material_len;
        let material = &text[material_start..end];
        out.push_str(&text[pos..start]);
        if material.is_empty() || is_masked(material) {
            out.push_str(&text[start..end]);
        } else {
            out.push_str(REDACTED_SECRET);
            changed = true;
        }
        pos = end;
    }
    out.push_str(&text[pos..]);
    changed.then_some(out)
}

/// Replace every full signing secret in every string of `value` (object
/// keys included, at any depth) with [`REDACTED_SECRET`]; masked forms
/// (`whsec_****a1b2`) are kept. Every webhook result passes through this
/// before it is rendered; the one-time secret of create / rotate-secret is
/// added afterwards, separately.
pub fn redact_secrets(value: &mut Value) {
    match value {
        Value::String(text) => redact_secrets_in_text(text),
        Value::Array(items) => items.iter_mut().for_each(redact_secrets),
        Value::Object(map) => redact_secrets_in_map(map),
        _ => {}
    }
}

/// [`redact_secrets`] on one string.
pub fn redact_secrets_in_text(text: &mut String) {
    if let Some(clean) = redact_secret_text(text) {
        *text = clean;
    }
}

/// [`redact_secrets`] on an object.
pub fn redact_secrets_in_map(map: &mut Map<String, Value>) {
    if map.keys().any(|key| redact_secret_text(key).is_some()) {
        *map = std::mem::take(map)
            .into_iter()
            .map(|(key, value)| (redact_secret_text(&key).unwrap_or(key), value))
            .collect();
    }
    map.values_mut().for_each(redact_secrets);
}

/// `api` with its message scrubbed of URL-like and secret-like tokens, an
/// `error_code` carrying a secret dropped, and its details reduced to the
/// allowlist (no relayed value may carry a secret either).
fn sanitized_api(api: &ApiError) -> ApiError {
    let mut message = if api.message.contains("://") {
        scrub_urls(&api.message)
    } else {
        api.message.clone()
    };
    if message.contains(SECRET_PREFIX) {
        message = scrub_secrets(&message);
    }
    let error_code = api
        .error_code
        .clone()
        .filter(|code| !code.contains(SECRET_PREFIX));
    let sanitized = ApiError::new(api.code, error_code, message, api.http_status);
    match api.details.as_deref().and_then(relayed_details) {
        Some(details) => sanitized.with_details(details),
        None => sanitized,
    }
}

/// Re-frame a webhook API failure for the CLI.
///
/// Every server error is first reduced to what may be shown: the message
/// (URL-like and `whsec_` tokens replaced) plus only the allowlisted refusal
/// parameters — never `url`, `secret`, `code` or anything else in `params`.
/// Then:
///
/// - a documented webhook `reason` ([`webhook_hint`]) gets its one-line hint,
///   replacing the generic status hint;
/// - any other refusal gets only the generic hint for its HTTP status — never
///   a hint keyed on its numeric code, which belongs to other features;
/// - a throttle (the client reports every 429 as a rate limit, keeping the
///   `Retry-After` wait) gets the `rate_limited` hint, with the wait kept in
///   the message;
/// - any other non-API error (transport, parse) passes through unchanged.
///
/// `webhook test` uses [`map_webhook_test_error`] instead.
#[must_use]
pub fn map_webhook_error(err: CliError) -> CliError {
    map_with_throttle_hint(err, HINT_RATE_LIMITED)
}

/// [`map_webhook_error`] for `webhook test`, whose throttle is
/// `test_throttled`.
#[must_use]
pub fn map_webhook_test_error(err: CliError) -> CliError {
    map_with_throttle_hint(err, HINT_TEST_THROTTLED)
}

/// [`map_webhook_error`], with `throttle_hint` for a rate limit.
fn map_with_throttle_hint(err: CliError, throttle_hint: &'static str) -> CliError {
    let api = match err {
        CliError::Api(api) | CliError::MappedApi { api, .. } => api,
        CliError::RateLimit { .. } => {
            let api = ApiError::new(0, None, err.to_string(), 429);
            return CliError::MappedApi {
                api,
                hint: Some(throttle_hint),
            };
        }
        other => return other,
    };
    let api = sanitized_api(&api);
    let reason = api.field_reason().map(str::to_owned);
    let hint = match reason.as_deref() {
        Some("event_not_available") if !relays_events(&api) => {
            Some(HINT_EVENT_NOT_AVAILABLE_UNLISTED)
        }
        // The availability hint only where the call was refused before any
        // effect (the same test the commands use); otherwise the status hint.
        Some(reason)
            if REFUSED_BEFORE_EFFECT.contains(&reason) && !api_refused_before_effect(&api) =>
        {
            status_hint(api.http_status)
        }
        Some(reason) if HINTED_REASONS.contains(&reason) => {
            let detail = refusal_detail(&api);
            webhook_hint(reason, detail.as_deref())
        }
        _ => status_hint(api.http_status),
    };
    CliError::MappedApi { api, hint }
}

/// The generic hint for an HTTP status alone: no code, reason or details.
fn status_hint(http_status: u16) -> Option<&'static str> {
    ApiError::new(0, None, String::new(), http_status).suggestion()
}

/// The `error` classes a test result may carry (`null` aside).
const TEST_ERROR_CLASSES: &[&str] = &["http_status", "unreachable", "url_rejected"];
/// Shown in place of a test `error` outside [`TEST_ERROR_CLASSES`].
pub const TEST_ERROR_UNRECOGNISED: &str = "unrecognised_error";

/// A test result's `error`, reduced to a documented class: control
/// characters are stripped, and anything that is then not one of
/// [`TEST_ERROR_CLASSES`] becomes [`TEST_ERROR_UNRECOGNISED`]. The server's
/// own text is never relayed.
#[must_use]
pub fn test_error_class(error: &str) -> &'static str {
    let clean: String = error.chars().filter(|c| !c.is_control()).collect();
    TEST_ERROR_CLASSES
        .iter()
        .find(|class| **class == clean)
        .copied()
        .unwrap_or(TEST_ERROR_UNRECOGNISED)
}

/// Whether a (sanitized) refusal still carries at least one `params.events`
/// entry, i.e. whether "the events listed above" has anything to point at.
fn relays_events(api: &ApiError) -> bool {
    api.details
        .as_deref()
        .and_then(|d| d.get("params"))
        .and_then(|p| p.get("events"))
        .and_then(Value::as_array)
        .is_some_and(|events| !events.is_empty())
}

/// `params.detail` of a (sanitized) refusal.
fn refusal_detail(api: &ApiError) -> Option<String> {
    let params = api.details.as_deref()?.get("params")?;
    let detail = match params {
        Value::Object(map) => map.get("detail"),
        Value::Array(entries) => entries.iter().find_map(|e| e.get("detail")),
        _ => None,
    };
    detail.and_then(Value::as_str).map(str::to_owned)
}

// ─── Endpoint calls ──────────────────────────────────────────────────────────

/// Create an endpoint at `scope`. Sent once, never redirected, body never
/// traced. The response carries the one-time signing secret; it is `None`
/// in the result when the response lacked a top-level `secret`.
pub async fn webhook_create(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    params: &WebhookCreate<'_>,
) -> Result<WebhookWithSecret, CliError> {
    require_scope(scope)?;
    let form = params.form()?;
    let body: Value = client
        .post_body_untraced(&webhooks_path(scope), &form, Attempts::Once)
        .await?;
    parse_webhook_with_secret(body)
}

/// List the endpoints visible from `scope` (own, inside and, for managers of
/// the scopes above, above).
pub async fn webhook_list(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    page: Page,
    filters: &WebhookListFilters<'_>,
) -> Result<Value, CliError> {
    require_scope(scope)?;
    let mut query = page.query()?;
    query.extend(filters.query(scope)?);
    client
        .get_body_untraced(&webhooks_sub_path(scope, "list"), &query)
        .await
}

/// The event catalogue for `scope`: subscribable types, wildcards and the
/// types hidden at this scope (with why).
pub async fn webhook_events(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
) -> Result<Value, CliError> {
    require_scope(scope)?;
    client
        .get_body_untraced(&webhooks_sub_path(scope, "events"), &[])
        .await
}

/// Limits and usage at `scope`, and what the caller may do there.
pub async fn webhook_limits(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
) -> Result<Value, CliError> {
    require_scope(scope)?;
    client
        .get_body_untraced(&webhooks_sub_path(scope, "limits"), &[])
        .await
}

/// One endpoint.
pub async fn webhook_details(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
) -> Result<Value, CliError> {
    require_item(scope, webhook_id)?;
    client
        .get_body_untraced(&webhook_path(scope, webhook_id), &[])
        .await
}

/// Change an endpoint's URL, description or events. Sent once on the
/// no-redirect client: the form can carry the receiver URL.
pub async fn webhook_update(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    params: &WebhookUpdate<'_>,
) -> Result<Value, CliError> {
    require_item(scope, webhook_id)?;
    let form = params.form()?;
    client
        .post_body_untraced(&webhook_path(scope, webhook_id), &form, Attempts::Once)
        .await
}

/// Delete an endpoint (its delivery log is purged too).
pub async fn webhook_delete(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
) -> Result<Value, CliError> {
    require_item(scope, webhook_id)?;
    client
        .delete_body_untraced(&webhook_path(scope, webhook_id))
        .await
}

/// Verify an endpoint. Without `code`: send a new verification request now
/// (asynchronous — the endpoint may still be pending afterwards). With
/// `code`: paste back the challenge the receiver captured. Sent once.
pub async fn webhook_verify(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    code: Option<&VerificationCode>,
) -> Result<Value, CliError> {
    require_item(scope, webhook_id)?;
    let mut form = HashMap::new();
    if let Some(code) = code {
        form.insert("code".to_owned(), code.0.expose_secret().to_owned());
    }
    client
        .post_body_untraced(
            &webhook_action_path(scope, webhook_id, "verify"),
            &form,
            Attempts::Once,
        )
        .await
}

/// Issue a new signing secret (the previous one keeps signing for 24 hours).
/// Sent once. The new secret is `None` in the result when the (successful)
/// response lacked a top-level `secret`: the rotation happened, but the
/// secret was not delivered.
pub async fn webhook_rotate_secret(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
) -> Result<WebhookWithSecret, CliError> {
    require_item(scope, webhook_id)?;
    let body: Value = client
        .post_body_untraced(
            &webhook_action_path(scope, webhook_id, "rotate-secret"),
            &HashMap::new(),
            Attempts::Once,
        )
        .await?;
    parse_webhook_with_secret(body)
}

/// Send an `endpoint.test` delivery and wait for the receiver's answer. Sent
/// once (a replay would deliver twice).
pub async fn webhook_test(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
) -> Result<Value, CliError> {
    require_item(scope, webhook_id)?;
    client
        .post_body_untraced(
            &webhook_action_path(scope, webhook_id, "test"),
            &HashMap::new(),
            Attempts::Once,
        )
        .await
}

/// Pause (`pause = true`) or resume an endpoint.
pub async fn webhook_set_paused(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    pause: bool,
) -> Result<Value, CliError> {
    require_item(scope, webhook_id)?;
    let action = if pause { "pause" } else { "resume" };
    client
        .post_body_untraced(
            &webhook_action_path(scope, webhook_id, action),
            &HashMap::new(),
            Attempts::Retry,
        )
        .await
}

// ─── Delivery calls ──────────────────────────────────────────────────────────

/// An endpoint's delivery log, newest first.
pub async fn delivery_list(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    page: Page,
    filters: &DeliveryListFilters<'_>,
) -> Result<Value, CliError> {
    require_item(scope, webhook_id)?;
    let mut query = page.query()?;
    query.extend(filters.query()?);
    client
        .get_body_untraced(&deliveries_path(scope, webhook_id, "list"), &query)
        .await
}

/// An endpoint's delivery statistics for the last 24 hours.
pub async fn delivery_stats(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
) -> Result<Value, CliError> {
    require_item(scope, webhook_id)?;
    client
        .get_body_untraced(&deliveries_path(scope, webhook_id, "stats"), &[])
        .await
}

/// One delivery, with its attempts, the request as sent and an excerpt of
/// the receiver's latest answer.
pub async fn delivery_details(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    delivery_id: &str,
) -> Result<Value, CliError> {
    require_item(scope, webhook_id)?;
    require_delivery_id(delivery_id)?;
    client
        .get_body_untraced(&deliveries_path(scope, webhook_id, delivery_id), &[])
        .await
}

/// Queue one manual re-delivery of an event delivery. It reuses the
/// original `webhook-id`, so a receiver that already stored the event drops
/// it as a duplicate. Sent once (a replay would deliver twice).
pub async fn delivery_resend(
    client: &ApiClient,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    delivery_id: &str,
) -> Result<Value, CliError> {
    require_item(scope, webhook_id)?;
    require_delivery_id(delivery_id)?;
    client
        .post_body_untraced(
            &delivery_resend_path(scope, webhook_id, delivery_id),
            &HashMap::new(),
            Attempts::Once,
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::watch::WebhookSecret;
    use serde_json::json;

    const ORG: &str = "1000000000000000001";
    const WS: &str = "1000000000000000002";
    const SHARE: &str = "1000000000000000003";
    const HOOK: &str = "whabcdefghijklmnopqrstuvwxyz12";
    const DELIVERY: &str = "wdabcdefghijklmnopqrstuvwxyz12";

    #[test]
    fn paths_follow_the_routes_at_every_scope() {
        for (scope, prefix) in [
            (ChangeScope::Org(ORG), format!("/org/{ORG}/webhooks/")),
            (
                ChangeScope::Workspace(WS),
                format!("/workspace/{WS}/webhooks/"),
            ),
            (
                ChangeScope::Share(SHARE),
                format!("/share/{SHARE}/webhooks/"),
            ),
        ] {
            assert_eq!(webhooks_path(&scope), prefix);
            for segment in ["list", "events", "limits"] {
                assert_eq!(
                    webhooks_sub_path(&scope, segment),
                    format!("{prefix}{segment}/")
                );
            }
            assert_eq!(webhook_path(&scope, HOOK), format!("{prefix}{HOOK}/"));
            for action in ["verify", "rotate-secret", "test", "pause", "resume"] {
                assert_eq!(
                    webhook_action_path(&scope, HOOK, action),
                    format!("{prefix}{HOOK}/{action}/")
                );
            }
            for segment in ["list", "stats", DELIVERY] {
                assert_eq!(
                    deliveries_path(&scope, HOOK, segment),
                    format!("{prefix}{HOOK}/deliveries/{segment}/")
                );
            }
            assert_eq!(
                delivery_resend_path(&scope, HOOK, DELIVERY),
                format!("{prefix}{HOOK}/deliveries/{DELIVERY}/resend/")
            );
        }
    }

    /// An item route may name a scope above the endpoint (an org path for a
    /// share endpoint): the path is built from the CALLER's scope as given.
    #[test]
    fn item_paths_use_the_callers_scope_even_above_the_endpoint() {
        assert_eq!(
            webhook_action_path(&ChangeScope::Org(ORG), HOOK, "pause"),
            format!("/org/{ORG}/webhooks/{HOOK}/pause/")
        );
    }

    #[test]
    fn bad_ids_are_refused() {
        assert!(require_scope(&ChangeScope::Org("1/../2")).is_err());
        assert!(require_scope(&ChangeScope::Share("123")).is_err());
        for bad in ["", "..", "a/b", "a%2Fb", "a b", "x?y"] {
            assert!(
                require_item(&ChangeScope::Org(ORG), bad).is_err(),
                "{bad:?}"
            );
        }
        require_item(&ChangeScope::Workspace(WS), HOOK).unwrap();
        require_delivery_id(DELIVERY).unwrap();
    }

    /// An id spelled like a route word would reach a different route.
    #[test]
    fn route_words_are_refused_as_ids() {
        for word in ["list", "events", "limits", "stats", "deliveries", "LIST"] {
            let err = require_item(&ChangeScope::Org(ORG), word).unwrap_err();
            assert!(err.to_string().contains("route word"), "{err}");
            assert!(require_delivery_id(word).is_err(), "{word}");
        }
        require_webhook_id("listing").unwrap();
    }

    /// Only the list is checked; the names are the server's to judge.
    #[test]
    fn events_are_list_checked_only() {
        assert_eq!(
            parse_events("file.uploaded, comment.*").unwrap(),
            vec!["file.uploaded".to_owned(), "comment.*".to_owned()]
        );
        assert_eq!(parse_events("a b,x/y").unwrap(), vec!["a b", "x/y"]);
        // The server removes duplicates; the list is passed through as given.
        assert_eq!(
            parse_events("file.*, file.*").unwrap(),
            vec!["file.*", "file.*"]
        );
        for bad in ["", " , ", "file.uploaded,", "MARKER.a,,MARKER.b"] {
            let err = parse_events(bad).unwrap_err();
            assert!(!err.to_string().contains("MARKER"), "{err}");
        }
    }

    #[test]
    fn create_form_encodes_events_as_a_json_array() {
        let events = vec!["file.uploaded".to_owned(), "comment.*".to_owned()];
        let form = WebhookCreate {
            url: "https://hooks.example.com/in",
            events: &events,
            description: Some("CRM sync"),
        }
        .form()
        .unwrap();
        assert_eq!(form["url"], "https://hooks.example.com/in");
        assert_eq!(form["events"], r#"["file.uploaded","comment.*"]"#);
        assert_eq!(form["description"], "CRM sync");
        assert_eq!(form.len(), 3);
        let bad = [
            WebhookCreate {
                url: " ",
                events: &events,
                description: None,
            },
            WebhookCreate {
                url: "https://x",
                events: &[],
                description: None,
            },
            WebhookCreate {
                url: "https://x",
                events: &events,
                description: Some("a\nb"),
            },
        ];
        for params in bad {
            assert!(params.validate().is_err(), "{params:?}");
        }
    }

    #[test]
    fn update_sends_only_changes_and_needs_one() {
        let events = vec!["file.*".to_owned()];
        let form = WebhookUpdate {
            events: Some(&events),
            description: Some(""),
            ..WebhookUpdate::default()
        }
        .form()
        .unwrap();
        assert_eq!(form.len(), 2);
        assert_eq!(form["events"], r#"["file.*"]"#);
        assert_eq!(form["description"], "");
        assert!(WebhookUpdate::default().form().is_err());
    }

    #[test]
    fn debug_never_shows_the_url_or_code() {
        let events = vec!["file.uploaded".to_owned()];
        let create = WebhookCreate {
            url: "https://hooks.example.com/MARKER",
            events: &events,
            description: None,
        };
        assert!(!format!("{create:?}").contains("MARKER"));
        let update = WebhookUpdate {
            url: Some("https://hooks.example.com/MARKER"),
            ..WebhookUpdate::default()
        };
        assert!(!format!("{update:?}").contains("MARKER"));
        let code = VerificationCode::new("MARKERcode").unwrap();
        assert!(!format!("{code:?}").contains("MARKER"));
    }

    /// Lengths are counted in characters, not bytes.
    #[test]
    fn lengths_count_characters_at_the_boundary() {
        let events = vec!["file.uploaded".to_owned()];
        let prefix = "https://h.example/";
        let at_limit = format!(
            "{prefix}{}",
            "\u{e9}".repeat(URL_MAX_LEN - prefix.chars().count())
        );
        assert!(at_limit.len() > URL_MAX_LEN);
        let ok = WebhookCreate {
            url: &at_limit,
            events: &events,
            description: None,
        };
        ok.validate().unwrap();
        let over = format!("{at_limit}\u{e9}");
        let too_long = WebhookCreate {
            url: &over,
            events: &events,
            description: None,
        };
        let err = too_long.validate().unwrap_err().to_string();
        assert!(
            err.contains(&format!("{} characters", URL_MAX_LEN + 1)),
            "{err}"
        );
        VerificationCode::new(&"\u{e9}".repeat(CODE_MAX_CHARS)).unwrap();
        assert!(VerificationCode::new(&"\u{e9}".repeat(CODE_MAX_CHARS + 1)).is_err());
    }

    #[test]
    fn codes_are_checked_without_echoing_them() {
        for bad in ["", "  ", "MARK ER", "MARKER\u{7}", &"M".repeat(300)] {
            let err = VerificationCode::new(bad).unwrap_err();
            assert!(!err.to_string().contains("MARK"), "{err}");
        }
        let code = VerificationCode::new(" abc_DEF-123 \n").unwrap();
        assert_eq!(code.0.expose_secret(), "abc_DEF-123");
    }

    #[test]
    fn list_filters_encode_and_validate() {
        let relation = vec!["own".to_owned(), "above".to_owned()];
        let q = WebhookListFilters {
            relation: &relation,
            scope_type: Some("share"),
            share_kind: Some("portal"),
            state: Some("active"),
            failing: true,
            query: Some("crm"),
        }
        .query(&ChangeScope::Org(ORG))
        .unwrap();
        assert_eq!(
            q,
            vec![
                ("relation", r#"["own","above"]"#.to_owned()),
                ("scope_type", "share".to_owned()),
                ("share_kind", "portal".to_owned()),
                ("state", "active".to_owned()),
                ("failing", "true".to_owned()),
                ("q", "crm".to_owned()),
            ]
        );
        let on_ws = WebhookListFilters {
            scope_type: Some("share"),
            ..WebhookListFilters::default()
        };
        assert!(on_ws.query(&ChangeScope::Workspace(WS)).is_err());
        let bad_state = WebhookListFilters {
            state: Some("paused"),
            ..WebhookListFilters::default()
        };
        assert!(bad_state.query(&ChangeScope::Org(ORG)).is_err());
        let bad_relation = vec!["sideways".to_owned()];
        let bad = WebhookListFilters {
            relation: &bad_relation,
            ..WebhookListFilters::default()
        };
        assert!(bad.query(&ChangeScope::Org(ORG)).is_err());
        assert!(
            WebhookListFilters::default()
                .query(&ChangeScope::Share(SHARE))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn delivery_filters_encode_and_validate() {
        let q = DeliveryListFilters {
            status: Some("failed"),
            event: Some("file.uploaded"),
            kind: Some("resend"),
        }
        .query()
        .unwrap();
        assert_eq!(
            q,
            vec![
                ("status", "failed".to_owned()),
                ("event", "file.uploaded".to_owned()),
                ("kind", "resend".to_owned()),
            ]
        );
        for bad in [
            DeliveryListFilters {
                status: Some("lost"),
                ..DeliveryListFilters::default()
            },
            DeliveryListFilters {
                kind: Some("retry"),
                ..DeliveryListFilters::default()
            },
            DeliveryListFilters {
                event: Some("a,b"),
                ..DeliveryListFilters::default()
            },
            DeliveryListFilters {
                event: Some("file.*"),
                ..DeliveryListFilters::default()
            },
        ] {
            assert!(bad.query().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn secret_must_be_top_level() {
        let parsed = parse_webhook_with_secret(json!({
            "result": true,
            "webhook": {"id": HOOK, "secret": "whsec_NESTED"},
            "secret": "whsec_TOP"
        }))
        .unwrap();
        assert_eq!(
            parsed.secret().map(WebhookSecret::expose_secret),
            Some("whsec_TOP")
        );
        let webhook = parsed.destination.as_ref().unwrap();
        assert_eq!(webhook["id"], HOOK);
        assert!(!webhook.contains_key("secret"));
        assert!(!format!("{parsed:?}").contains("whsec_"));

        // Nested only: stripped, and NOT accepted as the secret.
        let nested = parse_webhook_with_secret(json!({
            "result": true,
            "webhook": {"id": HOOK, "secret": "whsec_NESTED"}
        }))
        .unwrap();
        assert!(nested.secret().is_none());
        assert!(!nested.destination.unwrap().contains_key("secret"));
        assert!(parse_webhook_with_secret(json!("x")).is_err());
    }

    fn refusal(status: u16, params: &Value, message: &str) -> CliError {
        CliError::Api(
            ApiError::new(1, None, message.to_owned(), status)
                .with_details(json!({"params": params})),
        )
    }

    /// Every documented reason gets its hint; the table is the contract's.
    #[test]
    fn every_refusal_reason_maps_to_its_hint() {
        let cases: &[(u16, Value, &str)] = &[
            (
                403,
                json!({"reason": "plan_required"}),
                "fastio webhook limits",
            ),
            (
                403,
                json!({"reason": "webhook_limit_reached", "limit": 5, "limit_scope": "org"}),
                "endpoint limit",
            ),
            (
                406,
                json!({"reason": "url_rejected", "detail": "private_address"}),
                "publicly reachable",
            ),
            (
                406,
                json!({"reason": "event_not_available", "events": ["share.created"]}),
                "fastio webhook events",
            ),
            (
                406,
                json!({"reason": "event_not_available"}),
                "The server named events",
            ),
            (409, json!({"reason": "unverified"}), "paused_plan"),
            (409, json!({"reason": "paused"}), "fastio webhook details"),
            (
                403,
                json!({"reason": "paused_by_ancestor"}),
                "that level or above",
            ),
            (
                403,
                json!({"reason": "service_account_not_permitted"}),
                "Service accounts cannot",
            ),
            (403, json!({"reason": "tool_disabled"}), "admin tools"),
            (
                503,
                json!({"reason": "temporarily_unavailable"}),
                "temporarily unavailable. Try again later",
            ),
            (
                503,
                json!({"reason": "limits_unavailable"}),
                "temporarily unavailable. Try again later",
            ),
            (
                503,
                json!({"reason": "secret_unavailable"}),
                "temporarily unavailable. Try again later",
            ),
            (429, json!({"reason": "rate_limited"}), "wait"),
            (429, json!({"reason": "test_throttled"}), "throttled"),
            (
                406,
                json!({"reason": "verification_failed", "detail": "code_mismatch"}),
                "does not match",
            ),
            (
                406,
                json!({"reason": "verification_failed", "detail": "code_expired"}),
                "expired",
            ),
            (409, json!({"reason": "not_resendable"}), "cannot be resent"),
            (409, json!({"reason": "in_progress"}), "still being retried"),
            (
                404,
                json!({"reason": "webhook_not_found"}),
                "fastio webhook list",
            ),
            (
                404,
                json!({"reason": "delivery_not_found"}),
                "fastio webhook deliveries list",
            ),
            (403, json!({"reason": "admin_required"}), "Service accounts"),
            (406, json!({"reason": "scope_not_supported"}), "org-owned"),
            (403, json!({"reason": "scope_not_available"}), "closed or"),
        ];
        for (status, params, needle) in cases {
            let mapped = map_webhook_error(refusal(*status, params, "refused"));
            assert!(
                matches!(mapped, CliError::MappedApi { .. }),
                "{params}: {mapped:?}"
            );
            let hint = mapped.suggestion().unwrap_or_default();
            assert!(hint.contains(needle), "{params}: {hint}");
            if let CliError::MappedApi { api, .. } = &mapped {
                assert_eq!(api.http_status, *status, "{params}");
            }
        }
    }

    /// `unverified` states both eligibility rules; `tool_disabled` says the
    /// credential itself must be admin-capable.
    #[test]
    fn eligibility_and_credential_hints_are_complete() {
        assert!(HINT_UNVERIFIED.contains("`test` needs an `active` or `paused_failing` endpoint"));
        assert!(HINT_UNVERIFIED.contains("`resend` needs an `active` one"));
        assert!(HINT_TOOL_DISABLED.contains("third-party app tokens never are"));
        // `resend`'s `unverified` means never verified; the disabled /
        // paused_plan reading belongs to `test`.
        assert!(HINT_UNVERIFIED.contains("For `test` that means"));
        assert!(HINT_UNVERIFIED.contains("For `resend` it means the endpoint was never verified"));
    }

    /// Full signing secrets are redacted from every string, keys included and
    /// at any depth; masked forms and a bare prefix are kept.
    #[test]
    fn full_secrets_are_redacted_and_masked_ones_kept() {
        let secret = "whsec_TUFSS0VSLXdlYmhvb2stc2lnbmluZy1zZWNyZXQtMzI=";
        let mut value = json!({
            "description": format!("rotate {secret} soon"),
            "secret_masked": "whsec_****a1b2",
            "verification": {"last_attempt": {"note": [format!("x{secret}")]}},
            "response_body_excerpt": format!("{{\"k\":\"{}\"}}", secret.to_uppercase()),
            format!("k_{secret}"): "v",
            "plain": "whsec_ alone",
            "tail_star": "whsec_REALKEYMATERIAL*",
        });
        redact_secrets(&mut value);
        let text = value.to_string();
        assert!(!text.contains("TUFSS0VS"), "{text}");
        assert!(!text.to_lowercase().contains("tufss0vs"), "{text}");
        assert!(!text.contains("REALKEYMATERIAL"), "{text}");
        assert_eq!(value["secret_masked"], "whsec_****a1b2");
        assert_eq!(value["description"], "rotate whsec_[redacted] soon");
        assert_eq!(value["plain"], "whsec_ alone");
        assert!(value.get("k_whsec_[redacted]").is_some(), "{text}");
        assert_eq!(
            value["verification"]["last_attempt"]["note"][0],
            "xwhsec_[redacted]"
        );
        // Idempotent.
        let before = value.clone();
        redact_secrets(&mut value);
        assert_eq!(value, before);
    }

    /// A character the display sanitizers strip cannot split a secret past
    /// the match: it is removed before matching.
    #[test]
    fn secrets_split_by_display_stripped_chars_are_redacted() {
        let key = "TUFSS0VSLXdlYmhvb2stc2lnbmluZy1zZWNyZXQtMzI=";
        for split in [
            format!("whsec_\u{200B}{key}"),
            format!("whs\u{202E}ec_{key}"),
            format!("whsec_TUFS\u{FEFF}S0VS{}", &key[8..]),
            format!("whsec_\u{1}{key}"),
            format!("whsec_\r{key}"),
        ] {
            let mut value = json!({ "note": format!("a {split} b"), split.clone(): 1 });
            redact_secrets(&mut value);
            let text = value.to_string();
            assert!(!text.contains("TUFS"), "{text}");
            assert_eq!(value["note"], "a whsec_[redacted] b", "{text}");
            assert!(value.get("whsec_[redacted]").is_some(), "{text}");
        }
        // Text without a secret is left as it is.
        let mut value = json!("plain \u{200B} text");
        redact_secrets(&mut value);
        assert_eq!(value, "plain \u{200B} text");
    }

    /// An array-shaped refusal never relays an entry's `code`.
    #[test]
    fn array_refusal_entries_never_relay_a_code() {
        let mapped = map_webhook_error(CliError::Api(
            ApiError::new(1, None, "no".to_owned(), 406).with_details(json!({
                "params": [{"name": "code", "code": "MARKERCODE", "reason": "invalid"}]
            })),
        ));
        let text = format!("{mapped} {mapped:?}");
        assert!(!text.contains("MARKERCODE"), "{text}");
        assert!(text.contains("invalid"), "{text}");
    }

    /// Only a 503 with a documented refused-before-effect reason counts;
    /// a bare 5xx, or one of those reasons on another status, does not.
    #[test]
    fn only_documented_503_reasons_are_refused_before_effect() {
        for reason in REFUSED_BEFORE_EFFECT {
            let err = refusal(503, &json!({"reason": reason}), "x");
            assert!(refused_before_effect(&err), "{reason}");
            assert!(refused_before_effect(&map_webhook_error(err)), "{reason}");
        }
        assert!(!refused_before_effect(&CliError::Api(ApiError::new(
            0,
            None,
            "bad gateway".to_owned(),
            503
        ))));
        for (status, reason) in [
            (502, "temporarily_unavailable"),
            (500, "limits_unavailable"),
            (503, "internal_error"),
            (403, "secret_unavailable"),
        ] {
            let err = refusal(status, &json!({"reason": reason}), "x");
            assert!(!refused_before_effect(&err), "{status} {reason}");
            // The availability hint follows the same test, never the reason
            // alone.
            let mapped = map_webhook_error(err);
            assert_ne!(
                mapped.suggestion(),
                Some(HINT_TEMPORARILY_UNAVAILABLE),
                "{status} {reason}"
            );
        }
        // Only the endpoint-level object shape counts, never a per-field
        // validation entry.
        let entries = refusal(
            503,
            &json!([
                {"name": "url", "reason": "temporarily_unavailable"},
                {"reason": "internal_error"}
            ]),
            "x",
        );
        assert!(!refused_before_effect(&entries));
        let mapped = map_webhook_error(entries);
        assert!(!refused_before_effect(&mapped));
        assert_ne!(mapped.suggestion(), Some(HINT_TEMPORARILY_UNAVAILABLE));
        assert!(!refused_before_effect(&CliError::Parse("x".to_owned())));
    }

    /// `invalid_input` relays the field NAME only, and only as a token.
    #[test]
    fn invalid_input_relays_the_field_name_only() {
        let named = map_webhook_error(refusal(
            406,
            &json!({"reason": "invalid_input", "field": "url"}),
            "no",
        ));
        assert!(named.to_string().contains("param field: url"), "{named}");
        for field in [
            "https://x/MARKERURL",
            "a b MARKER",
            "whsec_MARKERSECRET",
            "MARKERCODE_abcdefghijklmnopqrstuvwxyz012345",
            "MARKER",
        ] {
            let odd = map_webhook_error(refusal(
                406,
                &json!({"reason": "invalid_input", "field": field}),
                "no",
            ));
            assert!(!odd.to_string().contains("MARKER"), "{odd}");
        }
        // Another reason never relays `field` (a code is a plain token too).
        let other = map_webhook_error(refusal(
            406,
            &json!({"reason": "verification_failed", "field": "MARKERCODE"}),
            "no",
        ));
        assert!(!other.to_string().contains("MARKERCODE"), "{other}");
    }

    /// Every quoted `fastio webhook limits` carries its scope flag.
    #[test]
    fn quoted_limits_commands_name_their_scope() {
        for hint in [HINT_PLAN_REQUIRED, HINT_LIMIT_REACHED, HINT_PAUSED] {
            assert!(
                hint.contains("`fastio webhook limits --org <id>|--workspace <id>|--share <id>`"),
                "{hint}"
            );
        }
        assert!(HINT_ADMIN_REQUIRED.contains("`fastio webhook limits --workspace <id>`"));
    }

    /// Hints never name a plan tier or a price.
    #[test]
    fn hints_never_name_plans_or_prices() {
        let reasons = HINTED_REASONS;
        for reason in reasons {
            for detail in [
                None,
                Some("code_mismatch"),
                Some("code_expired"),
                Some("bad_port"),
            ] {
                let hint = webhook_hint(reason, detail).unwrap();
                for word in [
                    "Free",
                    "Pro ",
                    "Business",
                    "Enterprise",
                    "$",
                    "upgrade",
                    "Upgrade",
                ] {
                    assert!(!hint.contains(word), "{reason}: {hint}");
                }
            }
        }
    }

    /// Only the allowlisted params survive; a URL, secret or code never does.
    #[test]
    fn refusals_relay_only_the_allowlist() {
        let err = refusal(
            406,
            &json!({
                "reason": "url_rejected",
                "detail": "private_address",
                "url": "https://192.0.2.1/MARKERURL",
                "secret": "whsec_MARKERSECRET",
                "code": "MARKERCODE",
                "limit": 5,
                "events": ["file.uploaded", "https://x/MARKERURL2"]
            }),
            "URL https://192.0.2.1/MARKERMSG is not public; secret (whsec_MARKERWHSEC) kept",
        );
        let mapped = map_webhook_error(err);
        let text = mapped.to_string();
        for marker in [
            "MARKERURL",
            "MARKERSECRET",
            "MARKERCODE",
            "MARKERMSG",
            "MARKERWHSEC",
            "192.0.2.1",
        ] {
            assert!(!text.contains(marker), "{marker}: {text}");
        }
        assert!(text.contains("url_rejected"), "{text}");
        assert!(text.contains("private_address"), "{text}");
        assert!(text.contains("limit: 5"), "{text}");
        assert!(text.contains("file.uploaded"), "{text}");
        // A detail that is not a plain token is dropped, not relayed.
        // A secret-shaped token is dropped from every relayed field: the
        // reason, detail, limit scope, each events entry and the error code.
        let secret = "whsec_MARKERLEAKTOKEN";
        let leaky = map_webhook_error(CliError::Api(
            ApiError::new(1, Some(secret.to_owned()), "no".to_owned(), 403).with_details(json!({
                "reason": secret,
                "params": {
                    "reason": "event_not_available",
                    "detail": secret,
                    "limit_scope": secret,
                    "events": ["file.uploaded", secret]
                }
            })),
        ));
        let leaky_text = format!("{leaky} {leaky:?}");
        assert!(!leaky_text.contains("MARKERLEAKTOKEN"), "{leaky_text}");
        assert!(leaky_text.contains("file.uploaded"), "{leaky_text}");
        assert_eq!(leaky.suggestion(), Some(HINT_EVENT_NOT_AVAILABLE));
        let odd = map_webhook_error(refusal(
            406,
            &json!({"reason": "verification_failed", "detail": "code was MARKER CODE"}),
            "no",
        ));
        assert!(!odd.to_string().contains("MARKER"), "{odd}");
        assert_eq!(odd.suggestion(), Some(HINT_VERIFICATION_FAILED));
    }

    /// An undocumented reason (or none) gets only the status hint: a numeric
    /// code that another feature's hint is keyed on never selects it.
    #[test]
    fn unknown_reasons_get_only_the_status_hint() {
        // 10587 carries another feature's hint when read as a plain ApiError.
        let colliding = |params: &Value| {
            CliError::Api(
                ApiError::new(10587, None, "no".to_owned(), 403)
                    .with_details(json!({"params": params})),
            )
        };
        // Positive control: unmapped, the colliding code picks that hint.
        let plain = colliding(&json!({"limit": 1}));
        assert!(plain.suggestion().unwrap_or_default().contains("email"));
        for err in [
            colliding(&json!({"reason": "admin_needed"})),
            colliding(&json!({"reason": "something_new"})),
            colliding(&json!({"limit": 1})),
        ] {
            let mapped = map_webhook_error(err);
            assert!(matches!(mapped, CliError::MappedApi { .. }), "{mapped:?}");
            assert_eq!(mapped.suggestion(), status_hint(403), "{mapped}");
            assert!(!mapped.suggestion().unwrap_or_default().contains("email"));
        }
        let parse = map_webhook_error(CliError::Parse("x".to_owned()));
        assert!(matches!(parse, CliError::Parse(_)));
    }

    /// The client reports every 429 as a rate limit: the webhook layer keeps
    /// the wait and adds the throttle's own hint.
    #[test]
    fn throttles_keep_the_wait_and_get_their_hint() {
        let rate = || CliError::RateLimit {
            retry_after_secs: 7,
        };
        for (mapped, hint) in [
            (map_webhook_error(rate()), HINT_RATE_LIMITED),
            (map_webhook_test_error(rate()), HINT_TEST_THROTTLED),
        ] {
            assert!(matches!(mapped, CliError::MappedApi { .. }), "{mapped:?}");
            assert!(
                mapped.to_string().contains("Retry after 7 seconds"),
                "{mapped}"
            );
            assert_eq!(mapped.suggestion(), Some(hint));
        }
        assert_ne!(HINT_RATE_LIMITED, HINT_TEST_THROTTLED);
    }

    #[test]
    fn test_errors_are_reduced_to_their_documented_classes() {
        for class in TEST_ERROR_CLASSES {
            assert_eq!(test_error_class(class), *class);
        }
        assert_eq!(test_error_class("http_\u{1b}status"), "http_status");
        for other in ["", "boom", "see https://x/MARKER", "\u{1b}[31mred"] {
            assert_eq!(
                test_error_class(other),
                TEST_ERROR_UNRECOGNISED,
                "{other:?}"
            );
        }
    }
}
