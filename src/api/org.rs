#![allow(clippy::missing_errors_doc)]

/// Organization API endpoints for the Fast.io REST API.
///
/// Maps to the endpoints documented in `/current/org/`.
use std::collections::HashMap;

use serde_json::Value;

use crate::client::ApiClient;
use crate::error::CliError;

/// List the current user's organizations.
///
/// `GET /orgs/list/`
pub async fn list_orgs(
    client: &ApiClient,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Value, CliError> {
    let mut params = HashMap::new();
    if let Some(l) = limit {
        params.insert("limit".to_owned(), l.to_string());
    }
    if let Some(o) = offset {
        params.insert("offset".to_owned(), o.to_string());
    }
    if params.is_empty() {
        client.get("/orgs/list/").await
    } else {
        client.get_with_params("/orgs/list/", &params).await
    }
}

/// Create an organization.
///
/// `POST /org/create/`
pub async fn create_org(
    client: &ApiClient,
    domain: &str,
    name: &str,
    description: Option<&str>,
    industry: Option<&str>,
    billing_email: Option<&str>,
) -> Result<Value, CliError> {
    let mut form = HashMap::new();
    form.insert("domain".to_owned(), domain.to_owned());
    form.insert("name".to_owned(), name.to_owned());
    if let Some(v) = description {
        form.insert("description".to_owned(), v.to_owned());
    }
    if let Some(v) = industry {
        form.insert("industry".to_owned(), v.to_owned());
    }
    if let Some(v) = billing_email {
        form.insert("billing_email".to_owned(), v.to_owned());
    }
    client
        .post_no_replay(
            "/org/create/",
            &form,
            "List your organizations before you retry.",
        )
        .await
}

/// Get organization details.
///
/// `GET /org/{org_id}/details/`
pub async fn get_org(client: &ApiClient, org_id: &str) -> Result<Value, CliError> {
    let path = format!("/org/{}/details/", urlencoding::encode(org_id));
    client.get(&path).await
}

/// Parameters for [`update_org`].
///
/// Every field is optional; only `Some` values are sent. To clear a clearable
/// field, pass the literal string `"null"` (or `""` where the contract allows),
/// matching the server's clear-to-null convention. The `owner_defined` field
/// is a JSON-encoded string forwarded to the server verbatim.
pub struct UpdateOrgParams<'a> {
    /// Organization to update.
    pub org_id: &'a str,
    /// New display name for the organization.
    pub name: Option<&'a str>,
    /// New org domain slug — the `acme` in `acme.fast.io`. Globally unique,
    /// lowercase alphanumerics and hyphens. NOT a bring-your-own domain (that
    /// feature is retired); this is the org's URL slug.
    ///
    /// Deliberately states no length bound: the CLI does not enforce one, and
    /// two platform-side sources disagree (2-63 vs 2-80). Stating an
    /// unenforceable number the server owns is how the help text goes stale
    /// silently — the server is the authority.
    pub domain: Option<&'a str>,
    /// Short description of the organization.
    pub description: Option<&'a str>,
    /// Industry vertical (e.g. `technology`, `finance`).
    pub industry: Option<&'a str>,
    /// Email address for billing notifications.
    pub billing_email: Option<&'a str>,
    /// Member-management permission level.
    pub perm_member_manage: Option<&'a str>,
    /// Authorized email domain for auto-join.
    pub perm_authorized_domains: Option<&'a str>,
    /// Custom owner-defined properties as a JSON-encoded string.
    pub owner_defined: Option<&'a str>,
}

/// Update organization settings.
///
/// `POST /org/{org_id}/update/`
pub async fn update_org(
    client: &ApiClient,
    params: &UpdateOrgParams<'_>,
) -> Result<Value, CliError> {
    let form = update_org_form(params);
    let path = format!("/org/{}/update/", urlencoding::encode(params.org_id));
    client.post(&path, &form).await
}

/// Build the form body for [`update_org`] from the supplied `Some` fields.
fn update_org_form(params: &UpdateOrgParams<'_>) -> HashMap<String, String> {
    let mut form = HashMap::new();
    if let Some(v) = params.name {
        form.insert("name".to_owned(), v.to_owned());
    }
    if let Some(v) = params.domain {
        form.insert("domain".to_owned(), v.to_owned());
    }
    if let Some(v) = params.description {
        form.insert("description".to_owned(), v.to_owned());
    }
    if let Some(v) = params.industry {
        form.insert("industry".to_owned(), v.to_owned());
    }
    if let Some(v) = params.billing_email {
        form.insert("billing_email".to_owned(), v.to_owned());
    }
    if let Some(v) = params.perm_member_manage {
        form.insert("perm_member_manage".to_owned(), v.to_owned());
    }
    if let Some(v) = params.perm_authorized_domains {
        form.insert("perm_auth_domains".to_owned(), v.to_owned());
    }
    if let Some(v) = params.owner_defined {
        form.insert("owner_defined".to_owned(), v.to_owned());
    }
    form
}

/// Close (delete) an organization.
///
/// `POST /org/{org_id}/close/`
pub async fn close_org(client: &ApiClient, org_id: &str, confirm: &str) -> Result<Value, CliError> {
    let mut form = HashMap::new();
    form.insert("confirm".to_owned(), confirm.to_owned());
    let path = format!("/org/{}/close/", urlencoding::encode(org_id));
    client.post(&path, &form).await
}

/// Build the path for the billing-details endpoint.
fn billing_details_path(org_id: &str) -> String {
    format!("/org/{}/billing/details/", urlencoding::encode(org_id))
}

/// Get billing details, without the payment secrets the response can carry.
///
/// `GET /org/{org_id}/billing/details/`
pub async fn get_billing_details(client: &ApiClient, org_id: &str) -> Result<Value, CliError> {
    let mut value = client.get(&billing_details_path(org_id)).await?;
    remove_payment_secrets(&mut value);
    Ok(value)
}

/// Build the path for the payment-method endpoint.
fn billing_payment_method_path(org_id: &str) -> String {
    format!(
        "/org/{}/billing/payment-method/",
        urlencoding::encode(org_id)
    )
}

/// Get the payment method the next charge uses, and whether it can be
/// replaced now.
///
/// `GET /org/{org_id}/billing/payment-method/`
///
/// Read only. Replacing the card needs a payment form in a browser, so the
/// replacement calls have no function here.
pub async fn get_payment_method(client: &ApiClient, org_id: &str) -> Result<Value, CliError> {
    client.get(&billing_payment_method_path(org_id)).await
}

/// List available billing plans.
///
/// `GET /org/billing/plan/list/`
pub async fn list_billing_plans(client: &ApiClient) -> Result<Value, CliError> {
    client.get("/org/billing/plan/list/").await
}

/// Parameters for [`get_billing_meters`].
pub struct BillingMetersParams<'a> {
    /// Organization to query.
    pub org_id: &'a str,
    /// Meter type (e.g. `storage_bytes`, `bandwidth_bytes`, `ai_tokens`).
    pub meter: &'a str,
    /// Start of the time range (`YYYY-MM-DD HH:MM:SS`). Defaults to 30 days ago.
    pub start_time: Option<&'a str>,
    /// End of the time range (`YYYY-MM-DD HH:MM:SS`). Defaults to now.
    pub end_time: Option<&'a str>,
    /// Filter by workspace (19-digit ID). Mutually exclusive with `share_id`.
    pub workspace_id: Option<&'a str>,
    /// Filter by share (19-digit ID). Mutually exclusive with `workspace_id`.
    pub share_id: Option<&'a str>,
}

/// Build the path for the usage-meters endpoint.
fn billing_meters_path(org_id: &str) -> String {
    format!(
        "/org/{}/billing/usage/meters/list/",
        urlencoding::encode(org_id),
    )
}

/// Build the query map for the usage-meters endpoint, enforcing the
/// `workspace_id` / `share_id` XOR BEFORE any HTTP request is issued.
///
/// Supplying both filters returns a clear [`CliError`] (the server would
/// otherwise reject it with `1605`).
fn billing_meters_query(
    params: &BillingMetersParams<'_>,
) -> Result<HashMap<String, String>, CliError> {
    if params.workspace_id.is_some() && params.share_id.is_some() {
        return Err(CliError::Parse(
            "only one of --workspace-id or --share-id may be specified".to_owned(),
        ));
    }
    let mut query = HashMap::new();
    query.insert("meter".to_owned(), params.meter.to_owned());
    if let Some(v) = params.start_time {
        query.insert("start_time".to_owned(), v.to_owned());
    }
    if let Some(v) = params.end_time {
        query.insert("end_time".to_owned(), v.to_owned());
    }
    if let Some(v) = params.workspace_id {
        query.insert("workspace_id".to_owned(), v.to_owned());
    }
    if let Some(v) = params.share_id {
        query.insert("share_id".to_owned(), v.to_owned());
    }
    Ok(query)
}

/// Get usage meters.
///
/// `GET /org/{org_id}/billing/usage/meters/list/`
///
/// `workspace_id` and `share_id` are mutually exclusive; supplying both is
/// rejected with a clear [`CliError`] BEFORE any HTTP request is issued (the
/// server would otherwise reject it with `1605`).
pub async fn get_billing_meters(
    client: &ApiClient,
    params: &BillingMetersParams<'_>,
) -> Result<Value, CliError> {
    let query = billing_meters_query(params)?;
    let path = billing_meters_path(params.org_id);
    client.get_with_params(&path, &query).await
}

/// List organization members.
///
/// `GET /org/{org_id}/members/list/`
pub async fn list_org_members(
    client: &ApiClient,
    org_id: &str,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Value, CliError> {
    let mut params = HashMap::new();
    if let Some(l) = limit {
        params.insert("limit".to_owned(), l.to_string());
    }
    if let Some(o) = offset {
        params.insert("offset".to_owned(), o.to_string());
    }
    let path = format!("/org/{}/members/list/", urlencoding::encode(org_id));
    if params.is_empty() {
        client.get(&path).await
    } else {
        client.get_with_params(&path, &params).await
    }
}

/// Invite a member to an organization.
///
/// `POST /org/{org_id}/members/{email}/`. The server requires the role.
pub async fn invite_org_member(
    client: &ApiClient,
    org_id: &str,
    email: &str,
    role: &str,
) -> Result<Value, CliError> {
    let mut form = HashMap::new();
    form.insert("permissions".to_owned(), role.to_owned());
    let path = format!(
        "/org/{}/members/{}/",
        urlencoding::encode(org_id),
        urlencoding::encode(email),
    );
    client
        .post_no_replay(&path, &form, "Check the member and invitation lists before you retry: a repeated invitation is emailed again.")
        .await
}

/// Remove a member from an organization.
///
/// `DELETE /org/{org_id}/members/{member_id}/`
pub async fn remove_org_member(
    client: &ApiClient,
    org_id: &str,
    member_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/org/{}/members/{}/",
        urlencoding::encode(org_id),
        urlencoding::encode(member_id),
    );
    client.delete(&path).await
}

/// Update a member's role in an organization.
///
/// `POST /org/{org_id}/member/{member_id}/update/`
pub async fn update_org_member_role(
    client: &ApiClient,
    org_id: &str,
    member_id: &str,
    role: &str,
) -> Result<Value, CliError> {
    let mut form = HashMap::new();
    form.insert("permissions".to_owned(), role.to_owned());
    let path = format!(
        "/org/{}/member/{}/update/",
        urlencoding::encode(org_id),
        urlencoding::encode(member_id),
    );
    client.post(&path, &form).await
}

/// Transfer organization ownership.
///
/// `POST /org/{org_id}/member/{user_id}/transfer_ownership/` — POST is the
/// canonical (mutating) verb; the body is empty and the target user is a URL
/// path part. (The server still accepts GET for backward compatibility, but
/// the CLI uses the canonical POST.)
pub async fn transfer_org_ownership(
    client: &ApiClient,
    org_id: &str,
    user_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/org/{}/member/{}/transfer_ownership/",
        urlencoding::encode(org_id),
        urlencoding::encode(user_id),
    );
    client.post(&path, &HashMap::new()).await
}

/// Discover available organizations (ones the user can join).
///
/// `GET /orgs/available/`
///
/// The endpoint always answers in full; `limit` and `offset` are applied here.
pub async fn discover_orgs(
    client: &ApiClient,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Value, CliError> {
    let body = client.get("/orgs/available/").await?;
    super::slice_list(body, "orgs", limit, offset)
}

/// Get public org details (no membership required).
///
/// `GET /org/{org_id}/public/details/`
pub async fn get_public_details(client: &ApiClient, org_id: &str) -> Result<Value, CliError> {
    let path = format!("/org/{}/public/details/", urlencoding::encode(org_id));
    client.get(&path).await
}

/// Build the path for the credit-usage endpoint.
fn billing_credit_usage_path(org_id: &str) -> String {
    format!(
        "/org/{}/billing/usage/limits/credits/",
        urlencoding::encode(org_id),
    )
}

/// Get credit usage and limits for an org.
///
/// `GET /org/{org_id}/billing/usage/limits/credits/`
///
/// Returns the org's per-period credit consumption, remaining budget, and
/// renewal window. Reached by both `org billing usage` (canonical) and the
/// hidden `org limits` alias via [`get_limits`].
pub async fn get_credit_usage(client: &ApiClient, org_id: &str) -> Result<Value, CliError> {
    client.get(&billing_credit_usage_path(org_id)).await
}

/// Get plan limits for an org (hidden `org limits` alias).
///
/// `GET /org/{org_id}/billing/usage/limits/credits/`
///
/// Thin alias for [`get_credit_usage`], retained so the deprecated
/// `org limits` command keeps reaching the same endpoint for one release.
pub async fn get_limits(client: &ApiClient, org_id: &str) -> Result<Value, CliError> {
    get_credit_usage(client, org_id).await
}

/// Get member details by user ID.
///
/// `GET /org/{org_id}/member/{user_id}/details/`
pub async fn get_member_details(
    client: &ApiClient,
    org_id: &str,
    user_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/org/{}/member/{}/details/",
        urlencoding::encode(org_id),
        urlencoding::encode(user_id),
    );
    client.get(&path).await
}

/// Leave an organization.
///
/// `DELETE /org/{org_id}/member/`
pub async fn leave_org(client: &ApiClient, org_id: &str) -> Result<Value, CliError> {
    let path = format!("/org/{}/member/", urlencoding::encode(org_id));
    client.delete(&path).await
}

/// Join an organization.
///
/// `POST /org/{org_id}/members/join/`
pub async fn join_org(client: &ApiClient, org_id: &str) -> Result<Value, CliError> {
    let form = HashMap::new();
    let path = format!("/org/{}/members/join/", urlencoding::encode(org_id));
    client.post(&path, &form).await
}

/// Build the root billing path (`/org/{org_id}/billing/`).
///
/// Shared by the subscription create (`POST`), cancel (`DELETE`), and
/// reactivate (`PUT`) calls — the three verbs the server multiplexes on this
/// single path.
fn billing_root_path(org_id: &str) -> String {
    format!("/org/{}/billing/", urlencoding::encode(org_id))
}

/// Cancel a billing subscription.
///
/// `DELETE /org/{org_id}/billing/`
///
/// Schedules cancellation at the end of the current billing period — the org
/// keeps full access until `cancel_at`. Use [`billing_reactivate`] to reverse
/// the schedule before it executes.
pub async fn billing_cancel(client: &ApiClient, org_id: &str) -> Result<Value, CliError> {
    client.delete(&billing_root_path(org_id)).await
}

/// Reactivate a subscription scheduled to cancel at period end.
///
/// `PUT /org/{org_id}/billing/`
///
/// Owner-only on the server. Clears `cancel_at_period_end` so the
/// subscription renews normally. Calling this on a subscription that is not
/// scheduled to cancel is a successful no-op; once the subscription has fully
/// terminated the server returns `1683`/404 (use [`billing_create`] to start a
/// new subscription instead). Replaces the removed `activate`/`reset` calls,
/// whose endpoints do not exist.
pub async fn billing_reactivate(client: &ApiClient, org_id: &str) -> Result<Value, CliError> {
    // The reactivate endpoint takes no request body; send an empty JSON object
    // via the shared `put_json` helper.
    client
        .put_json(
            &billing_root_path(org_id),
            &Value::Object(serde_json::Map::new()),
        )
        .await
}

/// Build the path for the billable-members endpoint.
fn billing_members_path(org_id: &str) -> String {
    format!(
        "/org/{}/billing/usage/members/list/",
        urlencoding::encode(org_id),
    )
}

/// List billable members.
///
/// `GET /org/{org_id}/billing/usage/members/list/`
///
/// Offset-paginated (unlike the cursor-paginated invoices endpoint).
pub async fn billing_members(
    client: &ApiClient,
    org_id: &str,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Value, CliError> {
    let mut params = HashMap::new();
    if let Some(l) = limit {
        params.insert("limit".to_owned(), l.to_string());
    }
    if let Some(o) = offset {
        params.insert("offset".to_owned(), o.to_string());
    }
    let path = billing_members_path(org_id);
    if params.is_empty() {
        client.get(&path).await
    } else {
        client.get_with_params(&path, &params).await
    }
}

/// Code of the `406` for a subscription change that could not be completed.
const SUBSCRIPTION_UPDATE_FAILED: u32 = 10183;

/// What to check when a subscription change may have been applied.
const CHECK_BILLING_BEFORE_RETRY: &str = "Check the billing details (`fastio org billing details`) \
     and limits (`fastio org billing usage`) before you retry.";

/// Create a billing subscription, or change the plan of a paying org.
///
/// `POST /org/{org_id}/billing/`. A plan change that settles at once is
/// answered `202` with no body, which is returned as `{"result": true}`; one
/// that waits for a payment is a `202` with a body, returned as it is.
/// The request can start a payment, so it is never sent again once it may have
/// arrived. A `406` with code `10183` can follow a payment confirmation that was
/// already started, so it is an unknown outcome too.
/// Pass the result through [`sanitize_subscribe_response`] before showing it.
pub async fn billing_create(
    client: &ApiClient,
    org_id: &str,
    plan_id: Option<&str>,
) -> Result<Value, CliError> {
    let mut form = HashMap::new();
    if let Some(p) = plan_id {
        form.insert("billing_plan".to_owned(), p.to_owned());
    }
    let settled = client
        .post_no_replay_or_empty(
            &billing_root_path(org_id),
            &form,
            CHECK_BILLING_BEFORE_RETRY,
        )
        .await
        .map_err(|e| match e {
            CliError::Api(api)
                if api.http_status == 406 && api.code == SUBSCRIPTION_UPDATE_FAILED =>
            {
                CliError::OutcomeUnknown {
                    cause: Box::new(CliError::Api(api)),
                    check: CHECK_BILLING_BEFORE_RETRY,
                }
            }
            other => other,
        })?;
    Ok(settled.unwrap_or_else(|| serde_json::json!({"result": true})))
}

/// Where a new subscription's payment is completed.
pub const ONBOARDING_URL: &str = "https://go.fast.io/onboarding";

/// The payment a subscribe response still asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SubscribePaymentDue {
    /// `true` when a plan change waits for the payment, `false` when the
    /// subscription itself is new or unpaid.
    pub change_pending: bool,
    /// Where to pay, when the response names a place or a new subscription
    /// needs its first payment method.
    pub url: Option<String>,
}

impl SubscribePaymentDue {
    /// The state and what to do about it, as one sentence for a person.
    #[must_use]
    pub fn notice(&self) -> String {
        let state = if self.change_pending {
            "The plan change is pending and the plan has not changed yet: complete payment to \
             apply it"
        } else {
            "The subscription is not active yet: complete payment to activate it"
        };
        match &self.url {
            Some(url) => format!("{state}: {}", crate::output::one_line(url)),
            None => format!("{state} in the organization's billing settings in the web app."),
        }
    }
}

/// Remove the payment secrets from a [`billing_create`] response and report
/// the payment it still asks for, if any.
///
/// Every `client_secret` and `public_key` is removed at any depth. The payment
/// state is read from `billing_status`, or from the top level when the
/// response has no such object.
pub fn sanitize_subscribe_response(value: &mut Value) -> Option<SubscribePaymentDue> {
    remove_payment_secrets(value);
    let status = value
        .get("billing_status")
        .filter(|s| s.is_object())
        .unwrap_or(value);
    let filled = |key: &str| {
        status.get(key).filter(|v| match v {
            Value::Object(o) => !o.is_empty(),
            Value::Array(a) => !a.is_empty(),
            _ => false,
        })
    };
    let active = ["active", "is_active"]
        .iter()
        .any(|key| status.get(*key).and_then(Value::as_bool) == Some(true));

    let recovery = filled("payment_recovery");
    if recovery.is_some() || filled("payment_intent").is_some() {
        // The recovery's status is the subscription's own: a running one waits
        // for a plan change, any other for its first or an overdue payment.
        let change_pending = recovery
            .and_then(|r| r.get("status"))
            .and_then(Value::as_str)
            .map_or(active, |status| matches!(status, "active" | "trialing"));
        let invoice_url = recovery
            .and_then(|r| r.pointer("/invoice/hosted_invoice_url"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        return Some(SubscribePaymentDue {
            change_pending,
            url: invoice_url.or_else(|| (!change_pending).then(|| ONBOARDING_URL.to_owned())),
        });
    }
    let setup = filled("setup_intent")?;
    if setup.get("status").and_then(Value::as_str) == Some("succeeded") {
        return None;
    }
    Some(SubscribePaymentDue {
        change_pending: false,
        url: Some(ONBOARDING_URL.to_owned()),
    })
}

/// Remove every `client_secret` and `public_key`, at any depth.
fn remove_payment_secrets(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("client_secret");
            map.remove("public_key");
            map.values_mut().for_each(remove_payment_secrets);
        }
        Value::Array(items) => items.iter_mut().for_each(remove_payment_secrets),
        _ => {}
    }
}

/// List org invitations.
///
/// `GET /org/{org_id}/members/invitations/list/`
///
/// The endpoint always answers in full; `limit` and `offset` are applied here.
pub async fn list_invitations(
    client: &ApiClient,
    org_id: &str,
    state: Option<&str>,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Value, CliError> {
    let path = if let Some(s) = state {
        format!(
            "/org/{}/members/invitations/list/{}/",
            urlencoding::encode(org_id),
            urlencoding::encode(s),
        )
    } else {
        format!(
            "/org/{}/members/invitations/list/",
            urlencoding::encode(org_id),
        )
    };
    let body = client.get(&path).await?;
    super::slice_list(body, "invitations", limit, offset)
}

/// Update an org invitation.
///
/// `POST /org/{org_id}/members/invitation/{invitation_id}/`
pub async fn update_invitation(
    client: &ApiClient,
    org_id: &str,
    invitation_id: &str,
    state: Option<&str>,
    role: Option<&str>,
) -> Result<Value, CliError> {
    super::invitation::check_new_state(state)?;
    let mut form = HashMap::new();
    if let Some(s) = state {
        form.insert("state".to_owned(), s.to_owned());
    }
    if let Some(r) = role {
        form.insert("permissions".to_owned(), r.to_owned());
    }
    let path = format!(
        "/org/{}/members/invitation/{}/",
        urlencoding::encode(org_id),
        urlencoding::encode(invitation_id),
    );
    client.post(&path, &form).await
}

/// Delete an org invitation.
///
/// `DELETE /org/{org_id}/members/invitation/{invitation_id}/`
pub async fn delete_invitation(
    client: &ApiClient,
    org_id: &str,
    invitation_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/org/{}/members/invitation/{}/",
        urlencoding::encode(org_id),
        urlencoding::encode(invitation_id),
    );
    client.delete(&path).await
}

/// Discover all organizations.
///
/// `GET /orgs/all/`
pub async fn discover_all(
    client: &ApiClient,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Value, CliError> {
    let mut params = HashMap::new();
    if let Some(l) = limit {
        params.insert("limit".to_owned(), l.to_string());
    }
    if let Some(o) = offset {
        params.insert("offset".to_owned(), o.to_string());
    }
    if params.is_empty() {
        client.get("/orgs/all/").await
    } else {
        client.get_with_params("/orgs/all/", &params).await
    }
}

/// Check domain availability.
///
/// `GET /orgs/check/domain/{domain}/`
pub async fn discover_check_domain(client: &ApiClient, domain: &str) -> Result<Value, CliError> {
    let path = format!("/orgs/check/domain/{}/", urlencoding::encode(domain),);
    client.get(&path).await
}

/// List external organizations.
///
/// `GET /orgs/list/external/`
pub async fn discover_external(
    client: &ApiClient,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Value, CliError> {
    let mut params = HashMap::new();
    if let Some(l) = limit {
        params.insert("limit".to_owned(), l.to_string());
    }
    if let Some(o) = offset {
        params.insert("offset".to_owned(), o.to_string());
    }
    if params.is_empty() {
        client.get("/orgs/list/external/").await
    } else {
        client
            .get_with_params("/orgs/list/external/", &params)
            .await
    }
}

/// List workspaces in an org.
///
/// `GET /org/{org_id}/list/workspaces/`
///
/// `archived` defaults to `"false"` server-side, so an archived workspace is
/// invisible here unless it is asked for explicitly.
pub async fn list_workspaces(
    client: &ApiClient,
    org_id: &str,
    limit: Option<u32>,
    offset: Option<u32>,
    archived: Option<bool>,
) -> Result<Value, CliError> {
    let mut params = HashMap::new();
    if let Some(l) = limit {
        params.insert("limit".to_owned(), l.to_string());
    }
    if let Some(o) = offset {
        params.insert("offset".to_owned(), o.to_string());
    }
    if let Some(a) = archived {
        params.insert("archived".to_owned(), a.to_string());
    }
    let path = format!("/org/{}/list/workspaces/", urlencoding::encode(org_id));
    if params.is_empty() {
        client.get(&path).await
    } else {
        client.get_with_params(&path, &params).await
    }
}

/// Page size used to read the whole share list, the largest the API accepts.
const SHARE_WALK_PAGE: usize = 500;
/// Most pages [`list_org_shares`] reads before it gives up.
const SHARE_WALK_MAX_PAGES: usize = 200;

/// List the shares of one org that the caller can reach.
///
/// `GET /shares/all/`, which lists the shares of every org. All its pages are
/// read, the rows of `org_id` kept, and `limit` and `offset` applied to those.
/// The API names a share's org only to people who are more than a guest of the
/// share; rows of some org it does not name are left out and counted in
/// `shares_of_unknown_org`.
pub async fn list_org_shares(
    client: &ApiClient,
    org_id: &str,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Value, CliError> {
    let org_id = org_id.trim();
    if org_id.is_empty() || !org_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CliError::Parse(format!(
            "'{org_id}' is not an organization ID: shares are matched by the numeric ID"
        )));
    }
    let mut kept: Vec<Value> = Vec::new();
    let mut unknown = 0_u64;
    let mut seen = 0_usize;
    let mut complete = false;
    for _ in 0..SHARE_WALK_MAX_PAGES {
        let mut params = HashMap::from([
            ("limit".to_owned(), SHARE_WALK_PAGE.to_string()),
            ("offset".to_owned(), seen.to_string()),
        ]);
        // The terse row does not name the org.
        if client.detail() == Some(crate::output::OutputDetail::Terse) {
            params.insert("output".to_owned(), "standard".to_owned());
        }
        let mut body: Value = client.get_with_params("/shares/all/", &params).await?;
        let has_more = body
            .pointer("/pagination/has_more")
            .and_then(Value::as_bool)
            == Some(true);
        let Some(Value::Array(rows)) = body.get_mut("shares").map(Value::take) else {
            return Err(CliError::Parse(
                "the share list could not be read: the response has no `shares` list".to_owned(),
            ));
        };
        let received = rows.len();
        seen = seen.saturating_add(received);
        for row in rows {
            match row.get("parent_org") {
                Some(Value::String(id)) if id == org_id => kept.push(row),
                Some(Value::Number(id)) if id.to_string() == org_id => kept.push(row),
                None | Some(Value::Null) if !is_personal_share(&row) => unknown += 1,
                _ => {}
            }
        }
        if !has_more || received == 0 {
            complete = true;
            break;
        }
    }
    if !complete {
        return Err(CliError::Parse(format!(
            "you can reach more than {seen} shares, too many to search for one organization; list \
             the shares of its workspaces instead"
        )));
    }
    let mut result = super::slice_list(
        serde_json::json!({ "result": true, "shares": kept }),
        "shares",
        limit,
        offset,
    )?;
    if unknown > 0
        && let Some(map) = result.as_object_mut()
    {
        map.insert(UNKNOWN_ORG_KEY.to_owned(), Value::from(unknown));
    }
    Ok(result)
}

/// Where [`list_org_shares`] counts the rows whose org the API does not name.
const UNKNOWN_ORG_KEY: &str = "shares_of_unknown_org";

/// Is this a share owned by a person instead of an org?
fn is_personal_share(row: &Value) -> bool {
    row.get("parent_user").is_some_and(|v| !v.is_null())
        || row.get("source_org").is_some_and(Value::is_null)
}

/// One line about the rows [`list_org_shares`] had to leave out, or `None`.
#[must_use]
pub fn unknown_org_notice(response: &Value) -> Option<String> {
    let count = response.get(UNKNOWN_ORG_KEY).and_then(Value::as_u64)?;
    Some(format!(
        "{count} more share(s) you can reach do not say which organization they belong to, so \
         they are not listed here"
    ))
}

/// Get org asset types.
///
/// `GET /org/assets/`
pub async fn org_asset_types(client: &ApiClient) -> Result<Value, CliError> {
    client.get("/org/assets/").await
}

/// List org assets.
///
/// `GET /org/{org_id}/assets/`
pub async fn list_org_assets(client: &ApiClient, org_id: &str) -> Result<Value, CliError> {
    let path = format!("/org/{}/assets/", urlencoding::encode(org_id));
    client.get(&path).await
}

/// Delete an org asset.
///
/// `DELETE /org/{org_id}/assets/{asset_name}/`
pub async fn delete_org_asset(
    client: &ApiClient,
    org_id: &str,
    asset_name: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/org/{}/assets/{}/",
        urlencoding::encode(org_id),
        urlencoding::encode(asset_name),
    );
    client.delete(&path).await
}

/// Build the path for the invoices endpoint.
fn billing_invoices_path(org_id: &str) -> String {
    format!("/org/{}/billing/invoices/", urlencoding::encode(org_id))
}

/// Build the cursor-pagination query for the invoices endpoint.
///
/// Emits `limit` and/or `starting_after` (the invoice-ID cursor) — never
/// `offset`. Returns an empty map when neither is supplied.
fn billing_invoices_query(
    limit: Option<u32>,
    starting_after: Option<&str>,
) -> HashMap<String, String> {
    let mut params = HashMap::new();
    if let Some(l) = limit {
        params.insert("limit".to_owned(), l.to_string());
    }
    if let Some(cursor) = starting_after {
        params.insert("starting_after".to_owned(), cursor.to_owned());
    }
    params
}

/// List billing invoices.
///
/// `GET /org/{org_id}/billing/invoices/`
///
/// Cursor-paginated: pass the `id` of the last invoice from the previous page
/// as `starting_after` to fetch the next page (NOT offset-based). The response
/// carries `has_more` to indicate whether further pages exist.
pub async fn billing_invoices(
    client: &ApiClient,
    org_id: &str,
    limit: Option<u32>,
    starting_after: Option<&str>,
) -> Result<Value, CliError> {
    let params = billing_invoices_query(limit, starting_after);
    let path = billing_invoices_path(org_id);
    if params.is_empty() {
        client.get(&path).await
    } else {
        client.get_with_params(&path, &params).await
    }
}

/// Parameters for [`create_workspace`].
///
/// `POST /org/{org_id}/create/workspace/` — `org_id` is the URL path part; the
/// rest are form-body fields.
///
/// `perm_join` and `perm_member_manage` ARE hard-required with no server
/// default, so the CLI/MCP layers supply sensible ones.
///
/// Deep Indexing is NOT in that group. It is optional and **defaults to
/// `true`**, so it is `Option<bool>` and is omitted entirely when the caller has
/// no preference — sending `false` by default would silently create every
/// workspace with Deep Indexing off.
#[derive(Debug, Clone)]
pub struct CreateWorkspaceParams<'a> {
    /// Workspace folder name (must pass `Workspace::isValidName`).
    pub folder_name: &'a str,
    /// Workspace display name.
    pub name: &'a str,
    /// Join permission: `Member or above` / `Admin or above` / `Only Org Owners`.
    pub perm_join: &'a str,
    /// Member-management permission: `Member or above` / `Admin or above`.
    pub perm_member_manage: &'a str,
    /// Deep Indexing toggle, sent as the `BooleanString` `"true"`/`"false"`.
    ///
    /// `None` omits the field, which the server reads as `true`.
    pub deep_indexing: Option<bool>,
    /// Automatic metadata extraction for newly uploaded files, sent as the
    /// `BooleanString` `"true"`/`"false"`.
    ///
    /// `None` omits the field, which the server reads as `true` — an opt-OUT
    /// layered under Deep Indexing and the plan, exactly like its twin on
    /// [`crate::api::workspace::CreateWorkspaceParams`].
    pub metadata_extraction: Option<bool>,
    /// Optional workspace description.
    pub description: Option<&'a str>,
    /// Optional background color 1.
    pub background_color1: Option<&'a str>,
    /// Optional background color 2.
    pub background_color2: Option<&'a str>,
}

/// Build the create-workspace form body.
///
/// Extracted so the OMISSION of the Deep Indexing field is testable: an
/// unconditional `false` would invert the platform default, and an assertion
/// that the form merely *builds* would not catch it.
fn build_create_workspace_form(params: &CreateWorkspaceParams<'_>) -> HashMap<String, String> {
    let mut form = HashMap::new();
    form.insert("folder_name".to_owned(), params.folder_name.to_owned());
    form.insert("name".to_owned(), params.name.to_owned());
    form.insert("perm_join".to_owned(), params.perm_join.to_owned());
    form.insert(
        "perm_member_manage".to_owned(),
        params.perm_member_manage.to_owned(),
    );
    if let Some(v) = params.deep_indexing {
        form.insert(super::DEEP_INDEXING_FORM_KEY.to_owned(), v.to_string());
    }
    if let Some(v) = params.metadata_extraction {
        form.insert("metadata_extraction".to_owned(), v.to_string());
    }
    if let Some(d) = params.description {
        form.insert("description".to_owned(), d.to_owned());
    }
    if let Some(c) = params.background_color1 {
        form.insert("background_color1".to_owned(), c.to_owned());
    }
    if let Some(c) = params.background_color2 {
        form.insert("background_color2".to_owned(), c.to_owned());
    }
    form
}

/// Create a workspace in an org.
///
/// `POST /org/{org_id}/create/workspace/` — `org_id` is a URL **path** segment
/// (not a body field). The required body fields are `folder_name`, `name`,
/// `perm_join` and `perm_member_manage`; Deep Indexing, `description` and the
/// `background_color1` / `background_color2` fields are optional. (The legacy flat `POST /workspace/create/`
/// route is gone.)
pub async fn create_workspace(
    client: &ApiClient,
    org_id: &str,
    params: &CreateWorkspaceParams<'_>,
) -> Result<Value, CliError> {
    let form = build_create_workspace_form(params);
    let path = format!("/org/{}/create/workspace/", urlencoding::encode(org_id));
    client
        .post_no_replay(&path, &form, super::CHECK_WORKSPACES_BEFORE_RETRY)
        .await
}

#[cfg(test)]
mod tests {
    use super::CreateWorkspaceParams;
    use super::{
        BillingMetersParams, UpdateOrgParams, billing_credit_usage_path, billing_details_path,
        billing_invoices_path, billing_invoices_query, billing_members_path, billing_meters_path,
        billing_meters_query, billing_payment_method_path, billing_root_path,
        build_create_workspace_form, update_org_form,
    };
    use crate::api::DEEP_INDEXING_FORM_KEY;
    use crate::error::CliError;
    use serde_json::{Value, json};

    // ─── create workspace: the Deep Indexing default ───────────────────────

    fn create_params(deep_indexing: Option<bool>) -> CreateWorkspaceParams<'static> {
        CreateWorkspaceParams {
            folder_name: "eng",
            name: "Engineering",
            perm_join: "Member or above",
            perm_member_manage: "Admin or above",
            deep_indexing,
            metadata_extraction: None,
            description: None,
            background_color1: None,
            background_color2: None,
        }
    }

    fn assert_no_payment_secret(value: &Value) {
        let text = value.to_string();
        for leaked in ["client_secret", "public_key", "SECRET", "PUBKEY"] {
            assert!(!text.contains(leaked), "{leaked} left in {text}");
        }
    }

    #[test]
    fn subscribe_response_for_a_new_subscription_needs_payment() {
        let mut nested = json!({"result": true, "billing_status": {
            "active": false,
            "setup_intent": {"id": "seti_1", "client_secret": "SECRET", "status": "requires_payment_method"},
            "payment_intent": [], "payment_recovery": [], "public_key": "PUBKEY",
        }});
        let due = super::sanitize_subscribe_response(&mut nested).expect("payment is due");
        assert_no_payment_secret(&nested);
        assert_eq!(nested["billing_status"]["setup_intent"]["id"], "seti_1");
        assert!(!due.change_pending);
        assert_eq!(due.url.as_deref(), Some("https://go.fast.io/onboarding"));
        assert!(due.notice().contains("complete payment to activate"));

        // The flat shape reads the same.
        let mut flat = json!({
            "setup_intent": {"id": "seti_1", "client_secret": "SECRET"},
            "is_active": false, "public_key": "PUBKEY",
        });
        assert_eq!(
            super::sanitize_subscribe_response(&mut flat),
            Some(due),
            "flat and nested must agree"
        );
        assert_no_payment_secret(&flat);
    }

    #[test]
    fn subscribe_response_for_a_held_plan_change_says_it_is_pending() {
        let mut value = json!({"billing_status": {
            "active": true, "setup_intent": [],
            "payment_intent": {"id": "pi_1", "client_secret": "SECRET"},
            "payment_recovery": {
                "status": "active", "plan": "growth_monthly",
                "invoice": {"hosted_invoice_url": "https://pay.example/i/1"},
                "payment_intent": {"id": "pi_1", "client_secret": "SECRET"},
            },
            "public_key": "PUBKEY",
        }});
        let due = super::sanitize_subscribe_response(&mut value).expect("payment is due");
        assert_no_payment_secret(&value);
        assert!(due.change_pending);
        let notice = due.notice();
        assert!(notice.contains("has not changed yet"), "{notice}");
        assert!(notice.contains("https://pay.example/i/1"), "{notice}");
    }

    #[test]
    fn subscribe_response_for_an_unpaid_subscription_is_not_a_plan_change() {
        let mut value = json!({"billing_status": {
            "active": true,
            "payment_recovery": {"status": "past_due", "invoice": {"hosted_invoice_url": "https://pay.example/i/2"}},
        }});
        let due = super::sanitize_subscribe_response(&mut value).expect("payment is due");
        assert!(!due.change_pending);
        assert_eq!(due.url.as_deref(), Some("https://pay.example/i/2"));
    }

    #[test]
    fn subscribe_response_that_settled_needs_no_payment() {
        for mut value in [
            json!({"result": true}),
            json!({"billing_status": {"active": true, "setup_intent": [], "payment_recovery": []}}),
            json!({"setup_intent": null, "is_active": true}),
        ] {
            assert_eq!(super::sanitize_subscribe_response(&mut value), None);
        }
    }

    /// Omitting `--deep-indexing` must OMIT the field, not send `false`.
    ///
    /// Per the published API docs, the Deep Indexing field is optional and "Defaults to
    /// `"true"` when omitted", and "omitting the field means on, and is not an
    /// error". Sending `unwrap_or(false)` unconditionally would create every
    /// workspace from the CLI or MCP with Deep Indexing OFF, inverting the
    /// platform default. Re-enabling later re-indexes every file and burns AI
    /// credits, so this is not a cosmetic default.
    #[test]
    fn create_workspace_omits_deep_indexing_when_unset() {
        let form = build_create_workspace_form(&create_params(None));
        assert!(
            !form.contains_key(DEEP_INDEXING_FORM_KEY),
            "unset Deep Indexing must be OMITTED so the server applies its own \
             default of true, got: {form:?}"
        );
        // The required four are still always present.
        for k in ["folder_name", "name", "perm_join", "perm_member_manage"] {
            assert!(form.contains_key(k), "`{k}` is required and must be sent");
        }
    }

    /// The negative control: an EXPLICIT preference must still be transmitted,
    /// in either direction. Omission is the default, not a silent drop.
    #[test]
    fn create_workspace_sends_an_explicit_deep_indexing_choice() {
        let off = build_create_workspace_form(&create_params(Some(false)));
        assert_eq!(
            off.get(DEEP_INDEXING_FORM_KEY).map(String::as_str),
            Some("false")
        );
        let on = build_create_workspace_form(&create_params(Some(true)));
        assert_eq!(
            on.get(DEEP_INDEXING_FORM_KEY).map(String::as_str),
            Some("true")
        );
    }

    /// `metadata_extraction` follows the same opt-OUT contract as
    /// Deep Indexing: unset must be ABSENT (the server default is on), and an
    /// explicit choice must travel in either direction.
    #[test]
    fn create_workspace_omits_metadata_extraction_when_unset() {
        let form = build_create_workspace_form(&create_params(None));
        assert!(
            !form.contains_key("metadata_extraction"),
            "unset `metadata_extraction` must be OMITTED so the server applies \
             its own default of true, got: {form:?}"
        );

        let off = build_create_workspace_form(&CreateWorkspaceParams {
            metadata_extraction: Some(false),
            ..create_params(None)
        });
        assert_eq!(
            off.get("metadata_extraction").map(String::as_str),
            Some("false")
        );
        let on = build_create_workspace_form(&CreateWorkspaceParams {
            metadata_extraction: Some(true),
            ..create_params(None)
        });
        assert_eq!(
            on.get("metadata_extraction").map(String::as_str),
            Some("true")
        );
    }

    // ─── org update form (wire-key coverage) ───────────────────────────────

    /// A params struct with every optional field `None`, for selective tests.
    fn empty_update_params(org_id: &str) -> UpdateOrgParams<'_> {
        UpdateOrgParams {
            org_id,
            name: None,
            domain: None,
            description: None,
            industry: None,
            billing_email: None,
            perm_member_manage: None,
            perm_authorized_domains: None,
            owner_defined: None,
        }
    }

    #[test]
    fn update_org_form_empty_when_no_fields() {
        assert!(update_org_form(&empty_update_params("19")).is_empty());
    }

    #[test]
    fn update_org_form_perm_and_owner_defined_wire_keys() {
        let mut p = empty_update_params("19");
        p.perm_member_manage = Some("Admin or above");
        p.perm_authorized_domains = Some("example.com");
        p.owner_defined = Some(r#"{"k":"v"}"#);
        let f = update_org_form(&p);
        assert_eq!(
            f.get("perm_member_manage").map(String::as_str),
            Some("Admin or above")
        );
        // Authorized-domains wire key is the SHORT backend constant
        // (`Org\KEY_PERM_AUTHORIZED_DOMAINS = 'perm_auth_domains'`).
        assert_eq!(
            f.get("perm_auth_domains").map(String::as_str),
            Some("example.com")
        );
        assert!(!f.contains_key("perm_authorized_domains"));
        assert_eq!(
            f.get("owner_defined").map(String::as_str),
            Some(r#"{"k":"v"}"#)
        );
    }

    // ─── path builders ──────────────────────────────────────────────────────

    #[test]
    fn billing_root_path_is_canonical() {
        // The PUT (reactivate), DELETE (cancel), and POST (subscribe) all hit
        // this exact path. `put_json` then sends it via the PUT verb (covered
        // by client.rs::put_json_uses_put_method_and_url).
        assert_eq!(
            billing_root_path("1234567890123456789"),
            "/org/1234567890123456789/billing/"
        );
    }

    #[test]
    fn billing_root_path_url_encodes_id() {
        assert_eq!(billing_root_path("a/b c"), "/org/a%2Fb%20c/billing/");
    }

    #[test]
    fn billing_details_path_builds() {
        assert_eq!(billing_details_path("19"), "/org/19/billing/details/");
    }

    #[test]
    fn billing_payment_method_path_builds() {
        assert_eq!(
            billing_payment_method_path("1/9"),
            "/org/1%2F9/billing/payment-method/"
        );
    }

    #[test]
    fn billing_credit_usage_path_builds() {
        // Reached by both `org billing usage` and the `org limits` alias.
        assert_eq!(
            billing_credit_usage_path("19"),
            "/org/19/billing/usage/limits/credits/"
        );
    }

    #[test]
    fn billing_meters_path_builds() {
        assert_eq!(
            billing_meters_path("19"),
            "/org/19/billing/usage/meters/list/"
        );
    }

    #[test]
    fn billing_members_path_builds() {
        assert_eq!(
            billing_members_path("19"),
            "/org/19/billing/usage/members/list/"
        );
    }

    #[test]
    fn billing_invoices_path_builds() {
        assert_eq!(billing_invoices_path("19"), "/org/19/billing/invoices/");
    }

    // ─── invoices cursor pagination (NOT offset) ────────────────────────────

    #[test]
    fn invoices_query_uses_limit_and_starting_after_not_offset() {
        let q = billing_invoices_query(Some(25), Some("in_abc"));
        assert_eq!(q.get("limit").map(String::as_str), Some("25"));
        assert_eq!(q.get("starting_after").map(String::as_str), Some("in_abc"));
        assert!(
            !q.contains_key("offset"),
            "invoices must paginate by cursor, never offset"
        );
    }

    #[test]
    fn invoices_query_empty_when_no_args() {
        assert!(billing_invoices_query(None, None).is_empty());
    }

    #[test]
    fn invoices_query_cursor_only() {
        let q = billing_invoices_query(None, Some("in_last"));
        assert_eq!(q.get("starting_after").map(String::as_str), Some("in_last"));
        assert!(!q.contains_key("limit"));
    }

    // ─── meters XOR validation (before any HTTP) ────────────────────────────

    #[test]
    fn meters_query_rejects_both_filters() {
        let params = BillingMetersParams {
            org_id: "19",
            meter: "storage_bytes",
            start_time: None,
            end_time: None,
            workspace_id: Some("ws1"),
            share_id: Some("sh1"),
        };
        let err = billing_meters_query(&params).unwrap_err();
        assert!(
            matches!(err, CliError::Parse(_)),
            "both filters must be rejected before the HTTP call, got {err:?}"
        );
    }

    #[test]
    fn meters_query_accepts_workspace_only() {
        let params = BillingMetersParams {
            org_id: "19",
            meter: "storage_bytes",
            start_time: Some("2024-01-01 00:00:00"),
            end_time: Some("2024-01-31 23:59:59"),
            workspace_id: Some("ws1"),
            share_id: None,
        };
        let q = billing_meters_query(&params).expect("workspace-only is valid");
        assert_eq!(q.get("meter").map(String::as_str), Some("storage_bytes"));
        assert_eq!(q.get("workspace_id").map(String::as_str), Some("ws1"));
        assert_eq!(
            q.get("start_time").map(String::as_str),
            Some("2024-01-01 00:00:00")
        );
        assert!(!q.contains_key("share_id"));
    }

    #[test]
    fn meters_query_accepts_share_only() {
        let params = BillingMetersParams {
            org_id: "19",
            meter: "ai_tokens",
            start_time: None,
            end_time: None,
            workspace_id: None,
            share_id: Some("sh1"),
        };
        let q = billing_meters_query(&params).expect("share-only is valid");
        assert_eq!(q.get("share_id").map(String::as_str), Some("sh1"));
        assert!(!q.contains_key("workspace_id"));
    }

    #[test]
    fn meters_query_accepts_neither_filter() {
        let params = BillingMetersParams {
            org_id: "19",
            meter: "bandwidth_bytes",
            start_time: None,
            end_time: None,
            workspace_id: None,
            share_id: None,
        };
        let q = billing_meters_query(&params).expect("no filter is valid");
        assert_eq!(q.get("meter").map(String::as_str), Some("bandwidth_bytes"));
        assert!(!q.contains_key("workspace_id"));
        assert!(!q.contains_key("share_id"));
    }
}
