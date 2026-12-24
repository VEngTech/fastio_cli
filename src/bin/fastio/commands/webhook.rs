//! `fastio webhook` handlers: customer webhook endpoints at org, workspace or
//! share scope, and their delivery logs. Surface over
//! [`fastio_cli::api::webhook`].
//!
//! The disciplines, shared with `fastio destination` (whose helpers this
//! module reuses):
//!
//! - **The signing secret is shown once.** `create` and `rotate-secret` are
//!   the only calls that return it. It is printed last on stdout (on its own
//!   line for the table), or written to `--secret-file`, a NEW file (0600 on
//!   Unix) reserved BEFORE the request. Without `--secret-file`, `--quiet`
//!   and `--fields` would discard it, so both are refused before any request;
//!   with it, they shape only the stdout record.
//! - **Mints and deliveries are never replayed.** create, update,
//!   rotate-secret, verify, test and resend go out exactly once and never
//!   follow a redirect. When the outcome is unknown, the error says how to
//!   find out what happened — never to simply re-run.
//! - **Only documented fields are shown**, and every refusal is reduced to
//!   its allowlisted parameters by [`webhook_api::map_webhook_error`]: never
//!   a URL, secret or code. A response without its documented wrapper
//!   (`webhook`, `delivery`, `stats`) is an error, never a guessed success.
//! - **Delete confirms first** through the shared [`confirm_destructive`]
//!   prompt.

use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};

use fastio_cli::api::event::ChangeScope;
use fastio_cli::api::watch::{self as watch_api, Page};
use fastio_cli::api::webhook::{
    self as webhook_api, DeliveryListFilters, VerificationCode, WebhookCreate, WebhookListFilters,
    WebhookUpdate,
};
use fastio_cli::error::CliError;
use fastio_cli::output::{OutputConfig, OutputFormat};

use crate::cli::{WebhookCommands, WebhookDeliveryCommands, WebhookScopeArgs};

use super::CommandContext;
use super::confirm::confirm_destructive;
use super::destination::{
    SECRET_CAPTURE, SECRET_WHAT, TEST_OUTCOME_UNKNOWN, emit_secret, not_delivered_message, release,
};
use super::secret_output::{
    ReservedSecretFile, mint_outcome_unknown, refuse_secret_suppressing_output,
};
use super::watch::{ListSpec, display_row, project_row, render_list, render_object, render_single};

/// Endpoint lists: the documented fields, plus counts and paging.
const WEBHOOKS: ListSpec = ListSpec {
    keys: webhook_api::WEBHOOK_LIST_KEYS,
    plural: "webhooks",
    fields: Some(webhook_api::WEBHOOK_FIELDS),
    extras: webhook_api::WEBHOOK_LIST_EXTRAS,
};

/// Delivery lists: the documented row fields, plus paging.
const DELIVERIES: ListSpec = ListSpec {
    keys: webhook_api::DELIVERY_LIST_KEYS,
    plural: "deliveries",
    fields: Some(webhook_api::DELIVERY_FIELDS),
    extras: webhook_api::DELIVERY_LIST_EXTRAS,
};

/// Execute a `webhook` subcommand.
pub async fn execute(command: WebhookCommands, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        WebhookCommands::Create {
            scope,
            url,
            events,
            description,
            secret_file,
        } => {
            create(
                ctx,
                &scope_of(&scope)?,
                &url,
                &events,
                description.as_deref(),
                secret_file.as_deref(),
            )
            .await
        }
        command @ (WebhookCommands::List { .. }
        | WebhookCommands::Events { .. }
        | WebhookCommands::Limits { .. }
        | WebhookCommands::Details { .. }) => read(command, ctx).await,
        WebhookCommands::Update {
            webhook_id,
            scope,
            url,
            description,
            events,
        } => {
            let scope = scope_of(&scope)?;
            let events = events
                .as_deref()
                .map(webhook_api::parse_events)
                .transpose()?;
            let params = WebhookUpdate {
                url: url.as_deref(),
                description: description.as_deref(),
                events: events.as_deref(),
            };
            update(ctx, &scope, &webhook_id, &params).await
        }
        WebhookCommands::Delete {
            webhook_id,
            scope,
            yes,
        } => delete(ctx, &scope_of(&scope)?, &webhook_id, yes).await,
        WebhookCommands::Verify {
            webhook_id,
            scope,
            code,
        } => verify(ctx, &scope_of(&scope)?, &webhook_id, code).await,
        WebhookCommands::RotateSecret {
            webhook_id,
            scope,
            secret_file,
        } => rotate_secret(ctx, &scope_of(&scope)?, &webhook_id, secret_file.as_deref()).await,
        WebhookCommands::Test { webhook_id, scope } => {
            test(ctx, &scope_of(&scope)?, &webhook_id).await
        }
        WebhookCommands::Pause { webhook_id, scope } => {
            set_paused(ctx, &scope_of(&scope)?, &webhook_id, true).await
        }
        WebhookCommands::Resume { webhook_id, scope } => {
            set_paused(ctx, &scope_of(&scope)?, &webhook_id, false).await
        }
        WebhookCommands::Deliveries(command) => deliveries(command, ctx).await,
        // Served before configuration is loaded (see `main`).
        WebhookCommands::Listen { .. } => anyhow::bail!("`webhook listen` is not served here"),
    }
}

/// The read-only endpoint verbs: list, events, limits, details.
async fn read(command: WebhookCommands, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        WebhookCommands::List {
            scope,
            relation,
            scope_type,
            share_kind,
            state,
            failing,
            query,
            limit,
            offset,
        } => {
            let scope = scope_of(&scope)?;
            let filters = WebhookListFilters {
                relation: &relation,
                scope_type: scope_type.as_deref(),
                share_kind: share_kind.as_deref(),
                state: state.as_deref(),
                failing,
                query: query.as_deref(),
            };
            webhook_api::require_scope(&scope)?;
            filters.validate(&scope)?;
            Page { limit, offset }.query()?;
            let client = ctx.build_client()?;
            let value =
                webhook_api::webhook_list(&client, &scope, Page { limit, offset }, &filters)
                    .await
                    .map_err(webhook_api::map_webhook_error)
                    .context("failed to list webhooks")?;
            render_curated_list(ctx.output, &redacted(value), &WEBHOOKS, endpoint_columns)
        }
        WebhookCommands::Events { scope } => {
            let scope = scope_of(&scope)?;
            webhook_api::require_scope(&scope)?;
            let client = ctx.build_client()?;
            let value = webhook_api::webhook_events(&client, &scope)
                .await
                .map_err(webhook_api::map_webhook_error)
                .context("failed to get the webhook event catalogue")?;
            render_events(ctx.output, &redacted(value))
        }
        WebhookCommands::Limits { scope } => {
            let scope = scope_of(&scope)?;
            webhook_api::require_scope(&scope)?;
            let client = ctx.build_client()?;
            let value = webhook_api::webhook_limits(&client, &scope)
                .await
                .map_err(webhook_api::map_webhook_error)
                .context("failed to get webhook limits")?;
            render_limits(ctx.output, &redacted(value))
        }
        WebhookCommands::Details { webhook_id, scope } => {
            let scope = scope_of(&scope)?;
            require_item(&scope, &webhook_id)?;
            let client = ctx.build_client()?;
            let value = redacted(
                webhook_api::webhook_details(&client, &scope, &webhook_id)
                    .await
                    .map_err(webhook_api::map_webhook_error)
                    .context("failed to get webhook")?,
            );
            require_wrapper(
                &value,
                webhook_api::WEBHOOK_KEY,
                "the endpoint",
                &details_command(&scope, &webhook_id),
            )?;
            render_webhook(ctx.output, &value, || json!({"webhook_id": webhook_id}))
        }
        _ => anyhow::bail!("not a read-only webhook command"),
    }
}

/// The scope a command acts on (clap guarantees exactly one flag).
pub(super) fn scope_of(args: &WebhookScopeArgs) -> Result<ChangeScope<'_>> {
    match (
        args.org.as_deref(),
        args.workspace.as_deref(),
        args.share.as_deref(),
    ) {
        (Some(org), None, None) => Ok(ChangeScope::Org(org)),
        (None, Some(ws), None) => Ok(ChangeScope::Workspace(ws)),
        (None, None, Some(sh)) => Ok(ChangeScope::Share(sh)),
        _ => anyhow::bail!("pass exactly one of --org, --workspace or --share"),
    }
}

/// `--org <id>` / `--workspace <id>` / `--share <id>`, for recovery text.
pub(crate) fn scope_flag(scope: &ChangeScope<'_>) -> String {
    format!("--{} {}", scope.kind(), scope.id())
}

/// Validate the scope and webhook ids (before any request).
fn require_item(scope: &ChangeScope<'_>, webhook_id: &str) -> Result<()> {
    webhook_api::require_scope(scope)?;
    webhook_api::require_webhook_id(webhook_id)?;
    Ok(())
}

/// Whether a single-attempt call's outcome is unknown
/// ([`mint_outcome_unknown`]), except for a 503 the server documents as
/// refused before any effect, which is a plain refusal. Shared with the
/// built-in MCP server's webhook tools.
pub(crate) fn outcome_unknown(err: &CliError) -> bool {
    mint_outcome_unknown(err) && !webhook_api::refused_before_effect(err)
}

/// Refuse a response that lacks its documented wrapper object (`key`), or
/// carries it empty: the call's outcome (`what`) cannot be confirmed from it.
/// `check` is the command that shows the current state.
fn require_wrapper(response: &Value, key: &str, what: &str, check: &str) -> Result<()> {
    if has_wrapper(response, key) {
        return Ok(());
    }
    anyhow::bail!(wrapper_missing_message(key, what, check))
}

/// Whether `response` carries its documented wrapper object (`key`), not
/// empty.
pub(crate) fn has_wrapper(response: &Value, key: &str) -> bool {
    response
        .get(key)
        .and_then(Value::as_object)
        .is_some_and(|wrapper| !wrapper.is_empty())
}

/// The error when a response lacks its wrapper ([`has_wrapper`]).
pub(crate) fn wrapper_missing_message(key: &str, what: &str, check: &str) -> String {
    format!(
        "the server answered, but its response did not include the {key}, so {what} could not \
         be confirmed. Check with `{check}`"
    )
}

/// `fastio webhook details <id> --<scope> <id>`, for recovery text.
pub(crate) fn details_command(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    format!("fastio webhook details {webhook_id} {}", scope_flag(scope))
}

/// `webhook_id` when it is a valid id, else the `<webhook-id>` placeholder:
/// a server-supplied value is never interpolated unchecked.
pub(crate) fn checked_id(webhook_id: Option<&str>) -> &str {
    webhook_id
        .filter(|id| webhook_api::require_webhook_id(id).is_ok())
        .unwrap_or("<webhook-id>")
}

/// Render an endpoint response (projected to the documented fields).
fn render_webhook(
    output: &OutputConfig,
    response: &Value,
    fallback: impl FnOnce() -> Value,
) -> Result<()> {
    render_single(
        output,
        response,
        webhook_api::WEBHOOK_KEY,
        Some(webhook_api::WEBHOOK_FIELDS),
        fallback,
    )
}

/// `response` with every full signing secret redacted
/// ([`webhook_api::redact_secrets`]), before anything is rendered.
fn redacted(mut response: Value) -> Value {
    webhook_api::redact_secrets(&mut response);
    response
}

/// Render a list: through [`render_list`], except that table and CSV
/// without `--fields` show only the curated columns of each row
/// (`columns`), and the page counts go to stderr once instead of onto every
/// row. An empty page shows the curated header only. An unidentified list
/// goes through [`render_list`].
pub(super) fn render_curated_list(
    output: &OutputConfig,
    response: &Value,
    spec: &ListSpec,
    columns: fn(&Map<String, Value>) -> Map<String, Value>,
) -> Result<()> {
    let curated = matches!(output.format, OutputFormat::Table | OutputFormat::Csv)
        && output.fields.as_deref().is_none_or(<[String]>::is_empty);
    let rows = curated
        .then(|| watch_api::list_rows(response, spec.keys))
        .flatten();
    let Some(rows) = rows else {
        return render_list(output, response, spec);
    };
    let rows: Vec<Value> = rows
        .iter()
        .filter_map(Value::as_object)
        .map(|row| Value::Object(columns(&project_row(row, spec.fields))))
        .collect();
    if rows.is_empty() {
        render_curated_header(output, &columns(&Map::new()))?;
    } else {
        output.render(&Value::Array(rows))?;
    }
    let (total, has_more) = watch_api::page_info(response);
    if !output.quiet && (total.is_some() || has_more.is_some()) {
        let show = |v: Option<Value>| v.map_or_else(|| "?".to_owned(), |v| v.to_string());
        // Best effort: the rows were already rendered; a closed stderr must
        // not turn that into a failure.
        let _ = writeln!(
            std::io::stderr().lock(),
            "total: {}, has_more: {}",
            show(total),
            show(has_more)
        );
    }
    Ok(())
}

/// The header of the curated `columns` alone (table or CSV), for an empty
/// page: the shared renderers print nothing for zero rows.
fn render_curated_header(output: &OutputConfig, columns: &Map<String, Value>) -> Result<()> {
    if output.quiet {
        return Ok(());
    }
    let headers: Vec<&str> = columns.keys().map(String::as_str).collect();
    let text = if matches!(output.format, OutputFormat::Csv) {
        let mut wtr = csv::Writer::from_writer(vec![]);
        wtr.write_record(&headers).context("CSV header")?;
        String::from_utf8(wtr.into_inner().context("CSV header")?).context("CSV header")?
    } else {
        let mut table = comfy_table::Table::new();
        table.set_content_arrangement(comfy_table::ContentArrangement::Dynamic);
        if output.no_color {
            table.force_no_tty();
        }
        table.set_header(headers);
        format!("{table}\n")
    };
    std::io::stdout().lock().write_all(text.as_bytes())?;
    Ok(())
}

/// The curated table / CSV columns of an endpoint row.
fn endpoint_columns(row: &Map<String, Value>) -> Map<String, Value> {
    let field = |key: &str| row.get(key).cloned().unwrap_or(Value::Null);
    let scope = row
        .get("scope")
        .and_then(Value::as_object)
        .and_then(|scope| {
            let kind = scope.get("type").and_then(Value::as_str)?;
            let name = scope
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| scope.get("id").and_then(Value::as_str));
            Some(name.map_or_else(|| kind.to_owned(), |name| format!("{kind}:{name}")))
        });
    let events = row.get("events").and_then(Value::as_array).map(|events| {
        events
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    });
    let host = row
        .get("url")
        .and_then(Value::as_str)
        .and_then(|url| url::Url::parse(url).ok())
        .and_then(|url| url.host_str().map(str::to_owned));
    let last_outcome = row
        .get("health")
        .and_then(|health| health.get("last_outcome"))
        .cloned()
        .unwrap_or(Value::Null);
    let mut out = Map::new();
    out.insert("id".to_owned(), field("id"));
    out.insert("scope".to_owned(), scope.map_or(Value::Null, Value::String));
    out.insert("relation".to_owned(), field("relation"));
    out.insert("state".to_owned(), field("state"));
    out.insert("state_reason".to_owned(), field("state_reason"));
    out.insert("description".to_owned(), field("description"));
    out.insert(
        "events".to_owned(),
        events.map_or(Value::Null, Value::String),
    );
    out.insert(
        "url_host".to_owned(),
        host.map_or(Value::Null, Value::String),
    );
    out.insert("health_last_outcome".to_owned(), last_outcome);
    out.insert("created_at".to_owned(), field("created_at"));
    out
}

/// The curated table / CSV columns of a delivery row.
fn delivery_columns(row: &Map<String, Value>) -> Map<String, Value> {
    let field = |key: &str| row.get(key).cloned().unwrap_or(Value::Null);
    [
        ("id", "id"),
        ("event_id", "event_id"),
        ("event", "event_type"),
        ("kind", "kind"),
        ("status", "status"),
        ("status_code", "response_status_code"),
        ("attempt", "attempt"),
        ("created_at", "created_at"),
    ]
    .into_iter()
    .map(|(column, key)| (column.to_owned(), field(key)))
    .collect()
}

// ─── create / rotate-secret ──────────────────────────────────────────────────

/// `webhook create`: one request; the secret rendered once.
async fn create(
    ctx: &CommandContext<'_>,
    scope: &ChangeScope<'_>,
    url: &str,
    events: &str,
    description: Option<&str>,
    secret_file: Option<&Path>,
) -> Result<()> {
    webhook_api::require_scope(scope)?;
    if secret_file.is_none() {
        refuse_secret_suppressing_output(
            ctx.output,
            "webhook create",
            SECRET_WHAT,
            SECRET_CAPTURE,
        )?;
    }
    let events = webhook_api::parse_events(events)?;
    let params = WebhookCreate {
        url,
        events: &events,
        description,
    };
    // Refused here, nothing reserved or sent, so a local refusal never reads
    // as a lost response.
    params.validate()?;
    // Created now, before anything is sent; removed again on any failure.
    let reserved = secret_file
        .map(|path| ReservedSecretFile::reserve(path, "--secret-file"))
        .transpose()?;
    let client = ctx.build_client()?;
    let created = match webhook_api::webhook_create(&client, scope, &params).await {
        Ok(created) => created,
        Err(err) if outcome_unknown(&err) => {
            return Err(release(
                reserved,
                anyhow::Error::from(webhook_api::map_webhook_error(err))
                    .context(create_outcome_unknown_message(scope)),
            ));
        }
        Err(err) => {
            return Err(release(
                reserved,
                anyhow::Error::from(webhook_api::map_webhook_error(err))
                    .context("failed to create webhook"),
            ));
        }
    };
    let webhook = created.destination.as_ref().map(|w| {
        let mut row = project_row(w, Some(webhook_api::WEBHOOK_FIELDS));
        webhook_api::redact_secrets_in_map(&mut row);
        row
    });
    let webhook_id = checked_id(
        webhook
            .as_ref()
            .and_then(|w| w.get("id"))
            .and_then(Value::as_str),
    )
    .to_owned();
    let Some(secret) = created.secret() else {
        return Err(release(
            reserved,
            anyhow::anyhow!(create_secret_missing_message(scope, &webhook_id)),
        ));
    };
    emit_secret(
        ctx.output,
        webhook.unwrap_or_default(),
        secret.expose_secret(),
        reserved,
        &lost_secret_message(scope, &webhook_id),
    )
}

/// The error when a `create` succeeded but its answer carried no secret.
pub(crate) fn create_secret_missing_message(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    format!(
        "the webhook was created, but the response did not include its signing secret. Issue \
         one with `fastio webhook rotate-secret {webhook_id} {}`",
        scope_flag(scope)
    )
}

/// Recovery guidance when a `create` may have succeeded but its response was
/// lost.
pub(crate) fn create_outcome_unknown_message(scope: &ChangeScope<'_>) -> String {
    let flag = scope_flag(scope);
    format!(
        "the webhook may have been created even though this command failed: the response was \
         lost, and it carried the signing secret, which cannot be retrieved again. Do not simply \
         re-run this command. Check with `fastio webhook list {flag}`; if the endpoint is listed, \
         issue a secret you hold with `fastio webhook rotate-secret <webhook-id> {flag}`, or \
         delete it"
    )
}

/// Recovery text when a rotated secret could not be printed or saved.
fn rotate_lost_secret_message(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    format!(
        "failed to output the new signing secret, and it cannot be retrieved again. {}",
        rerotate_advice(scope, webhook_id)
    )
}

/// Recovery text when a secret that was minted could not be printed or saved.
fn lost_secret_message(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    format!(
        "failed to output the new signing secret, and it cannot be retrieved again. Issue a new \
         one with `fastio webhook rotate-secret {webhook_id} {}`",
        scope_flag(scope)
    )
}

/// `webhook rotate-secret`: one request; the new secret rendered once.
async fn rotate_secret(
    ctx: &CommandContext<'_>,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    secret_file: Option<&Path>,
) -> Result<()> {
    require_item(scope, webhook_id)?;
    if secret_file.is_none() {
        refuse_secret_suppressing_output(
            ctx.output,
            "webhook rotate-secret",
            SECRET_WHAT,
            SECRET_CAPTURE,
        )?;
    }
    // Created now, before anything is sent; removed again on any failure.
    let reserved = secret_file
        .map(|path| ReservedSecretFile::reserve(path, "--secret-file"))
        .transpose()?;
    let client = ctx.build_client()?;
    let rotated = match webhook_api::webhook_rotate_secret(&client, scope, webhook_id).await {
        Ok(rotated) => rotated,
        Err(err) if outcome_unknown(&err) => {
            return Err(release(
                reserved,
                anyhow::Error::from(webhook_api::map_webhook_error(err))
                    .context(rotate_outcome_unknown_message(scope, webhook_id)),
            ));
        }
        Err(err) => {
            return Err(release(
                reserved,
                anyhow::Error::from(webhook_api::map_webhook_error(err))
                    .context("failed to rotate the signing secret"),
            ));
        }
    };
    let Some(secret) = rotated.secret() else {
        // A successful, readable answer without the secret: the rotation
        // happened, but the secret was never delivered.
        return Err(release(
            reserved,
            anyhow::anyhow!(rotate_secret_missing_message(scope, webhook_id)),
        ));
    };
    let mut value = rotated
        .destination
        .as_ref()
        .map(|w| project_row(w, Some(webhook_api::WEBHOOK_FIELDS)))
        .unwrap_or_default();
    webhook_api::redact_secrets_in_map(&mut value);
    if !value.contains_key("id") {
        value.insert("webhook_id".to_owned(), json!(webhook_id));
    }
    emit_secret(
        ctx.output,
        value,
        secret.expose_secret(),
        reserved,
        &rotate_lost_secret_message(scope, webhook_id),
    )
}

/// What rotating again during an overlap does, for recovery text.
fn rerotate_advice(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    let flag = scope_flag(scope);
    format!(
        "Only the secret from before the FIRST rotation of the current overlap keeps verifying \
         until the endpoint's `secret_rotating_until` (see `fastio webhook details {webhook_id} \
         {flag}`); a secret issued by a rotation inside that overlap was revoked as soon as the \
         next rotation ran. Run `fastio webhook rotate-secret {webhook_id} {flag}` to get a \
         secret you hold: rotating again during that overlap revokes the secret this rotation \
         issued immediately, and the secret from before the first rotation keeps its original \
         expiry (no new 24 hours). Switch your receiver to the new secret straight away"
    )
}

/// Recovery guidance when a `rotate-secret` may have succeeded but its
/// response was lost.
pub(crate) fn rotate_outcome_unknown_message(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    format!(
        "the signing secret may have been rotated even though this command failed: the response \
         was lost, and it carried the new secret, which cannot be retrieved again. {}",
        rerotate_advice(scope, webhook_id)
    )
}

/// The error when a `rotate-secret` succeeded but its answer carried no
/// secret.
pub(crate) fn rotate_secret_missing_message(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    format!(
        "the signing secret was rotated, but the response did not include the new secret, so it \
         cannot be shown or retrieved. {}",
        rerotate_advice(scope, webhook_id)
    )
}

// ─── update / delete / verify / test / pause ─────────────────────────────────

/// Recovery guidance when an `update` may have been applied but its response
/// was lost.
pub(crate) fn update_outcome_unknown_message(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    format!(
        "the update may have been applied even though this command failed: the response was \
         lost. Check with `fastio webhook details {webhook_id} {}` before updating again",
        scope_flag(scope)
    )
}

/// `webhook update`: sent once (the form can carry the receiver URL).
async fn update(
    ctx: &CommandContext<'_>,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    params: &WebhookUpdate<'_>,
) -> Result<()> {
    require_item(scope, webhook_id)?;
    params.validate()?;
    let client = ctx.build_client()?;
    let value = match webhook_api::webhook_update(&client, scope, webhook_id, params).await {
        Ok(value) => redacted(value),
        Err(err) if outcome_unknown(&err) => {
            return Err(anyhow::Error::from(webhook_api::map_webhook_error(err))
                .context(update_outcome_unknown_message(scope, webhook_id)));
        }
        Err(err) => {
            return Err(anyhow::Error::from(webhook_api::map_webhook_error(err))
                .context("failed to update webhook"));
        }
    };
    require_wrapper(
        &value,
        webhook_api::WEBHOOK_KEY,
        "the update",
        &details_command(scope, webhook_id),
    )?;
    render_webhook(
        ctx.output,
        &value,
        || json!({"status": "updated", "webhook_id": webhook_id}),
    )
}

/// `webhook delete`: confirm, then delete.
async fn delete(
    ctx: &CommandContext<'_>,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    yes: bool,
) -> Result<()> {
    require_item(scope, webhook_id)?;
    confirm_destructive(
        "webhook delete",
        &format!(
            "permanently deletes webhook {webhook_id} and purges its delivery log: nothing more \
             is delivered to it"
        ),
        yes,
    )?;
    let client = ctx.build_client()?;
    webhook_api::webhook_delete(&client, scope, webhook_id)
        .await
        .map_err(webhook_api::map_webhook_error)
        .context("failed to delete webhook")?;
    ctx.output.render(&json!({
        "status": "deleted",
        "webhook_id": webhook_id,
    }))?;
    Ok(())
}

/// Printed to stderr after a verify without `--code` that left the endpoint
/// pending (or did not say).
pub(crate) fn verify_pending_notice(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    let flag = scope_flag(scope);
    format!(
        "A new verification request is on its way to the endpoint. Verification is asynchronous: \
         the endpoint stays pending_verification until your receiver answers it. Check with \
         `fastio webhook details {webhook_id} {flag}`, or paste the challenge your receiver got \
         with `fastio webhook verify {webhook_id} {flag} --code=<challenge>`."
    )
}

/// Recovery guidance when a `verify` (with a code when `with_code`) may have
/// taken effect but its response was lost.
pub(crate) fn verify_outcome_unknown_message(
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    with_code: bool,
) -> String {
    let what = if with_code {
        "the code may have been accepted"
    } else {
        "a verification request may have been sent"
    };
    format!(
        "{what} even though this command failed: the response was lost. Check the endpoint's \
         state with `fastio webhook details {webhook_id} {}` before verifying again",
        scope_flag(scope)
    )
}

/// `webhook verify`: re-send the challenge, or paste the code back. Sent
/// once; the code never reaches output, errors or traces.
async fn verify(
    ctx: &CommandContext<'_>,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    code: Option<String>,
) -> Result<()> {
    require_item(scope, webhook_id)?;
    let code = code.as_deref().map(VerificationCode::new).transpose()?;
    let client = ctx.build_client()?;
    let value = match webhook_api::webhook_verify(&client, scope, webhook_id, code.as_ref()).await {
        Ok(value) => redacted(value),
        Err(err) if outcome_unknown(&err) => {
            return Err(
                anyhow::Error::from(webhook_api::map_webhook_error(err)).context(
                    verify_outcome_unknown_message(scope, webhook_id, code.is_some()),
                ),
            );
        }
        Err(err) => {
            return Err(anyhow::Error::from(webhook_api::map_webhook_error(err))
                .context("failed to verify webhook"));
        }
    };
    require_wrapper(
        &value,
        webhook_api::WEBHOOK_KEY,
        "the verification",
        &details_command(scope, webhook_id),
    )?;
    render_webhook(
        ctx.output,
        &value,
        || json!({"status": "verification_requested", "webhook_id": webhook_id}),
    )?;
    let state = value
        .get(webhook_api::WEBHOOK_KEY)
        .and_then(|w| w.get("state"))
        .and_then(Value::as_str);
    if code.is_none() && !ctx.output.quiet && matches!(state, None | Some("pending_verification")) {
        // Best effort: the call already succeeded; a closed stderr must not
        // turn that into a failure (or a panic).
        let _ = writeln!(
            std::io::stderr().lock(),
            "{}",
            verify_pending_notice(scope, webhook_id)
        );
    }
    Ok(())
}

/// Recovery guidance when a `test` may have delivered but its response was
/// lost.
pub(crate) const TEST_SENT_OUTCOME_UNKNOWN: &str = "the test delivery may have been sent even \
     though this command failed: the response was lost. Check your receiver before testing again";

/// A test response as its outcome record and whether it was delivered, or
/// `None` when it does not say. Only a documented error class is kept in the
/// record, never server text.
pub(crate) fn test_result(value: &Value) -> Option<(Map<String, Value>, bool)> {
    let (mut outcome, delivered) = watch_api::test_outcome(value).and_then(|o| {
        let delivered = watch_api::delivered_flag(o)?;
        Some((watch_api::test_outcome_record(o), delivered))
    })?;
    if let Some(Value::String(error)) = outcome.get_mut("error") {
        *error = webhook_api::test_error_class(error).to_owned();
    }
    Some((outcome, delivered))
}

/// `webhook test`: one delivery attempt; exits non-zero unless it was
/// delivered. The verdict is read BEFORE rendering, so `--quiet` /
/// `--fields` cannot change the exit code.
async fn test(ctx: &CommandContext<'_>, scope: &ChangeScope<'_>, webhook_id: &str) -> Result<()> {
    require_item(scope, webhook_id)?;
    let client = ctx.build_client()?;
    let value = match webhook_api::webhook_test(&client, scope, webhook_id).await {
        Ok(value) => redacted(value),
        Err(err) if outcome_unknown(&err) => {
            return Err(
                anyhow::Error::from(webhook_api::map_webhook_test_error(err))
                    .context(TEST_SENT_OUTCOME_UNKNOWN),
            );
        }
        Err(err) => {
            return Err(
                anyhow::Error::from(webhook_api::map_webhook_test_error(err))
                    .context("failed to test the webhook"),
            );
        }
    };
    let Some((outcome, delivered)) = test_result(&value) else {
        anyhow::bail!(TEST_OUTCOME_UNKNOWN);
    };
    render_object(ctx.output, &outcome)?;
    if delivered {
        return Ok(());
    }
    anyhow::bail!(not_delivered_message(&outcome))
}

/// `webhook pause` / `webhook resume`.
async fn set_paused(
    ctx: &CommandContext<'_>,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    pause: bool,
) -> Result<()> {
    require_item(scope, webhook_id)?;
    let client = ctx.build_client()?;
    let verb = if pause { "pause" } else { "resume" };
    let value = redacted(
        webhook_api::webhook_set_paused(&client, scope, webhook_id, pause)
            .await
            .map_err(webhook_api::map_webhook_error)
            .with_context(|| format!("failed to {verb} webhook"))?,
    );
    require_wrapper(
        &value,
        webhook_api::WEBHOOK_KEY,
        &format!("the {verb}"),
        &details_command(scope, webhook_id),
    )?;
    let status = if pause { "paused" } else { "resumed" };
    render_webhook(
        ctx.output,
        &value,
        || json!({"status": status, "webhook_id": webhook_id}),
    )
}

// ─── deliveries ──────────────────────────────────────────────────────────────

/// Execute a `webhook deliveries` subcommand.
async fn deliveries(command: WebhookDeliveryCommands, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        WebhookDeliveryCommands::List {
            webhook_id,
            scope,
            status,
            event,
            kind,
            limit,
            offset,
        } => {
            let scope = scope_of(&scope)?;
            require_item(&scope, &webhook_id)?;
            let filters = DeliveryListFilters {
                status: status.as_deref(),
                event: event.as_deref(),
                kind: kind.as_deref(),
            };
            filters.validate()?;
            let client = ctx.build_client()?;
            let value = webhook_api::delivery_list(
                &client,
                &scope,
                &webhook_id,
                Page { limit, offset },
                &filters,
            )
            .await
            .map_err(webhook_api::map_webhook_error)
            .context("failed to list deliveries")?;
            render_curated_list(ctx.output, &redacted(value), &DELIVERIES, delivery_columns)
        }
        WebhookDeliveryCommands::Stats { webhook_id, scope } => {
            let scope = scope_of(&scope)?;
            require_item(&scope, &webhook_id)?;
            let client = ctx.build_client()?;
            let value = redacted(
                webhook_api::delivery_stats(&client, &scope, &webhook_id)
                    .await
                    .map_err(webhook_api::map_webhook_error)
                    .context("failed to get delivery statistics")?,
            );
            require_wrapper(
                &value,
                webhook_api::STATS_KEY,
                "the statistics",
                &stats_command(&scope, &webhook_id),
            )?;
            render_single(
                ctx.output,
                &value,
                webhook_api::STATS_KEY,
                None,
                || json!({"webhook_id": webhook_id}),
            )
        }
        WebhookDeliveryCommands::Details {
            webhook_id,
            delivery_id,
            scope,
        } => {
            let scope = scope_of(&scope)?;
            require_item(&scope, &webhook_id)?;
            webhook_api::require_delivery_id(&delivery_id)?;
            let client = ctx.build_client()?;
            let value = redacted(
                webhook_api::delivery_details(&client, &scope, &webhook_id, &delivery_id)
                    .await
                    .map_err(webhook_api::map_webhook_error)
                    .context("failed to get delivery")?,
            );
            require_wrapper(
                &value,
                webhook_api::DELIVERY_KEY,
                "the delivery",
                &delivery_details_command(&scope, &webhook_id, &delivery_id),
            )?;
            render_single(
                ctx.output,
                &value,
                webhook_api::DELIVERY_KEY,
                Some(webhook_api::DELIVERY_DETAIL_FIELDS),
                || json!({"delivery_id": delivery_id}),
            )
        }
        WebhookDeliveryCommands::Resend {
            webhook_id,
            delivery_id,
            scope,
        } => resend(ctx, &scope_of(&scope)?, &webhook_id, &delivery_id).await,
    }
}

/// `fastio webhook deliveries stats <id> --<scope> <id>`, for recovery text.
pub(crate) fn stats_command(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    format!(
        "fastio webhook deliveries stats {webhook_id} {}",
        scope_flag(scope)
    )
}

/// `fastio webhook deliveries details <id> <delivery-id> --<scope> <id>`, for
/// recovery text.
pub(crate) fn delivery_details_command(
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    delivery_id: &str,
) -> String {
    format!(
        "fastio webhook deliveries details {webhook_id} {delivery_id} {}",
        scope_flag(scope)
    )
}

/// The command that lists an endpoint's resend rows, for recovery text.
pub(crate) fn resend_check_command(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    format!(
        "fastio webhook deliveries list {webhook_id} {} --kind resend",
        scope_flag(scope)
    )
}

/// Recovery guidance when a `resend` may have been queued but its response
/// was lost.
pub(crate) fn resend_outcome_unknown_message(scope: &ChangeScope<'_>, webhook_id: &str) -> String {
    format!(
        "the resend may have been queued even though this command failed: the response was \
         lost. Check `fastio webhook deliveries list {webhook_id} {}` for a new resend row before \
         resending again",
        scope_flag(scope)
    )
}

/// Whether a resend response names a NEW delivery (non-empty id, not the
/// original's): the resend is confirmed only by a new row with its own id.
pub(crate) fn resend_confirmed(response: &Value, delivery_id: &str) -> bool {
    response
        .get(webhook_api::DELIVERY_KEY)
        .and_then(|d| d.get("id"))
        .and_then(Value::as_str)
        .is_some_and(|id| !id.is_empty() && id != delivery_id)
}

/// The error when a resend response names no new delivery.
pub(crate) fn resend_unconfirmed_message(check: &str) -> String {
    format!(
        "the server answered, but its response did not include a new delivery id, so the resend \
         could not be confirmed. Check with `{check}`"
    )
}

/// `webhook deliveries resend`: one request, never replayed (a replay would
/// deliver twice).
async fn resend(
    ctx: &CommandContext<'_>,
    scope: &ChangeScope<'_>,
    webhook_id: &str,
    delivery_id: &str,
) -> Result<()> {
    require_item(scope, webhook_id)?;
    webhook_api::require_delivery_id(delivery_id)?;
    let client = ctx.build_client()?;
    let value = match webhook_api::delivery_resend(&client, scope, webhook_id, delivery_id).await {
        Ok(value) => redacted(value),
        Err(err) if outcome_unknown(&err) => {
            return Err(anyhow::Error::from(webhook_api::map_webhook_error(err))
                .context(resend_outcome_unknown_message(scope, webhook_id)));
        }
        Err(err) => {
            return Err(anyhow::Error::from(webhook_api::map_webhook_error(err))
                .context("failed to resend the delivery"));
        }
    };
    // Never present the ORIGINAL delivery id as the queued one: the resend
    // is confirmed only by a new delivery row with its own id.
    let check = resend_check_command(scope, webhook_id);
    require_wrapper(&value, webhook_api::DELIVERY_KEY, "the resend", &check)?;
    if !resend_confirmed(&value, delivery_id) {
        anyhow::bail!(resend_unconfirmed_message(&check));
    }
    render_single(
        ctx.output,
        &value,
        webhook_api::DELIVERY_KEY,
        Some(webhook_api::DELIVERY_FIELDS),
        || json!({"status": "queued"}),
    )
}

// ─── events / limits rendering ───────────────────────────────────────────────

/// The error when an event catalogue lacks its `categories`.
pub(crate) const CATALOGUE_UNRECOGNISED: &str =
    "the event catalogue response did not include its categories, so it cannot be shown";

/// Whether an event catalogue carries its `categories` array.
pub(crate) fn catalogue_recognised(catalogue: &Map<String, Value>) -> bool {
    catalogue.get("categories").is_some_and(Value::is_array)
}

/// The response without envelope bookkeeping.
pub(crate) fn payload(response: &Value) -> Result<Map<String, Value>> {
    let Some(obj) = response.as_object() else {
        anyhow::bail!("unexpected response shape (not an object)");
    };
    let mut obj = obj.clone();
    obj.shift_remove("result");
    obj.shift_remove("current_api_version");
    Ok(obj)
}

/// Render the event catalogue.
///
/// JSON and markdown get the catalogue as received. Table and CSV get one
/// row per event type: its category, type and description, `available:
/// true` — then one row per wildcard (category `wildcard`, the pattern, and
/// what it expands to here), then one row per type hidden at this scope,
/// `available: false` with the reason. A catalogue without `categories` is
/// an error, never an empty one.
fn render_events(output: &OutputConfig, response: &Value) -> Result<()> {
    let catalogue = payload(response)?;
    if !catalogue_recognised(&catalogue) {
        anyhow::bail!(CATALOGUE_UNRECOGNISED);
    }
    if !matches!(output.format, OutputFormat::Table | OutputFormat::Csv) {
        return render_object(output, &catalogue);
    }
    let rows = catalogue_rows(&catalogue);
    if rows.is_empty() {
        output.render(&json!({"events": 0}))?;
    } else {
        output.render(&Value::Array(rows))?;
    }
    Ok(())
}

/// The table / CSV rows of an event catalogue.
fn catalogue_rows(catalogue: &Map<String, Value>) -> Vec<Value> {
    let text = |v: Option<&Value>| v.and_then(Value::as_str).map_or(Value::Null, |s| json!(s));
    let mut rows = Vec::new();
    for category in catalogue
        .get("categories")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for event in category
            .get("events")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            rows.push(json!({
                "category": text(category.get("key")),
                "type": text(event.get("type")),
                "description": text(event.get("description")),
                "available": true,
                "reason": Value::Null,
            }));
        }
    }
    for wildcard in catalogue
        .get("wildcards")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let expansion: Vec<&str> = wildcard
            .get("events")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        rows.push(json!({
            "category": "wildcard",
            "type": text(wildcard.get("pattern")),
            "description": expansion.join(", "),
            "available": true,
            "reason": Value::Null,
        }));
    }
    for hidden in catalogue
        .get("hidden")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        rows.push(json!({
            "category": Value::Null,
            "type": text(hidden.get("type")),
            "description": text(hidden.get("message")),
            "available": false,
            "reason": text(hidden.get("reason")),
        }));
    }
    rows
}

/// Render limits and usage: as received for JSON / markdown; one flat row
/// (`endpoints_per_org_max`, …, `can_view`, `can_create`) for table / CSV.
fn render_limits(output: &OutputConfig, response: &Value) -> Result<()> {
    let limits = payload(response)?;
    if !matches!(output.format, OutputFormat::Table | OutputFormat::Csv) {
        return render_object(output, &limits);
    }
    let mut row = Map::new();
    for key in [webhook_api::LIMITS_KEY, webhook_api::PERMISSIONS_KEY] {
        if let Some(Value::Object(inner)) = limits.get(key) {
            row.extend(display_row(inner));
        }
    }
    if row.is_empty() {
        return render_object(output, &limits);
    }
    output.render(&Value::Array(vec![Value::Object(row)]))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const WS: &str = "1000000000000000002";

    #[test]
    fn recovery_texts_name_the_scope_and_never_say_to_rerun_blindly() {
        let scope = ChangeScope::Workspace(WS);
        let create = create_outcome_unknown_message(&scope);
        assert!(create.contains(&format!("fastio webhook list --workspace {WS}")));
        assert!(create.contains("Do not simply re-run"));
        let rotate = rotate_outcome_unknown_message(&scope, "wh1");
        let missing = rotate_secret_missing_message(&scope, "wh1");
        let unsaved = rotate_lost_secret_message(&scope, "wh1");
        for text in [&rotate, &missing, &unsaved] {
            assert!(text.contains("revokes the secret this rotation issued immediately"));
            assert!(text.contains("original expiry") && text.contains("secret_rotating_until"));
            assert!(text.contains("from before the FIRST rotation of the current overlap"));
            assert!(text.contains("a secret issued by a rotation inside that overlap was revoked"));
            assert!(text.contains(&format!("rotate-secret wh1 --workspace {WS}")));
            assert!(text.contains("straight away"));
        }
        assert!(rotate.contains("may have been rotated") && rotate.contains("lost"));
        assert!(missing.contains("was rotated, but the response did not include"));
        assert!(!missing.contains("lost"), "{missing}");
        assert!(unsaved.starts_with("failed to output the new signing secret"));
        let lost = lost_secret_message(&ChangeScope::Org("1"), "wh1");
        assert!(lost.contains("rotate-secret wh1 --org 1"), "{lost}");
        let notice = verify_pending_notice(&scope, "wh1");
        assert!(notice.contains("asynchronous"));
        assert!(notice.contains(&format!("verify wh1 --workspace {WS} --code=<challenge>")));
        assert_eq!(checked_id(Some("wh1")), "wh1");
        for bad in [None, Some("a/b"), Some(""), Some("list"), Some("x\u{1b}")] {
            assert_eq!(checked_id(bad), "<webhook-id>", "{bad:?}");
        }
    }

    /// A missing, non-object or EMPTY wrapper never confirms the call.
    #[test]
    fn an_empty_wrapper_does_not_confirm() {
        assert!(require_wrapper(&json!({"webhook": {"id": "wh1"}}), "webhook", "x", "c").is_ok());
        for response in [
            json!({}),
            json!({"webhook": {}}),
            json!({"webhook": null}),
            json!({"webhook": "wh1"}),
        ] {
            let err = require_wrapper(&response, "webhook", "the update", "check").unwrap_err();
            assert!(
                err.to_string().contains("could not be confirmed"),
                "{response}"
            );
        }
    }

    #[test]
    fn catalogue_rows_list_events_wildcards_then_hidden_types() {
        let Value::Object(catalogue) = json!({
            "catalog_version": "1",
            "categories": [{"key": "files", "label": "Files", "events": [
                {"type": "file.uploaded", "description": "A new file is added", "example": {"id": "x"}}
            ]}],
            "wildcards": [{"pattern": "file.*", "events": ["file.uploaded", "file.version_added"]}],
            "hidden": [{"type": "share.created", "reason": "scope_is_share", "message": "m"}]
        }) else {
            unreachable!()
        };
        let rows = catalogue_rows(&catalogue);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["type"], "file.uploaded");
        assert_eq!(rows[0]["category"], "files");
        assert_eq!(rows[0]["available"], true);
        assert_eq!(rows[1]["category"], "wildcard");
        assert_eq!(rows[1]["type"], "file.*");
        assert_eq!(rows[1]["description"], "file.uploaded, file.version_added");
        assert_eq!(rows[2]["type"], "share.created");
        assert_eq!(rows[2]["reason"], "scope_is_share");
        assert_eq!(rows[2]["available"], false);
    }
}
