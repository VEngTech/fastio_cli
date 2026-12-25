//! `fastio role` handlers: organization roles, their people and groups, and
//! where they are assigned. Surface over [`fastio_cli::api::role`].
//!
//! Every change to who has access goes through [`change`], in one of three
//! ways the caller must choose between:
//!
//! - `--preview` shows the outcome and changes nothing. The outcome, and the
//!   command that applies it, go to stderr; stdout carries the response only.
//! - `--plan-token` applies exactly what was previewed.
//! - `--yes` previews and applies in one go. It stops before the write when
//!   the preview says a member limit would be exceeded, and it never previews
//!   again by itself when the outcome moved in between: the person agreed to
//!   one outcome.
//!
//! Writes are sent once. When the outcome is unknown, the error says so and
//! names the command that shows the current state.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};

use fastio_cli::api::event::ChangeScope;
use fastio_cli::api::role::{self as role_api, RoleAction, RoleChange, RoleList};
use fastio_cli::api::watch::Page;
use fastio_cli::config::{Config, DEFAULT_API_BASE};
use fastio_cli::error::CliError;
use fastio_cli::output::{OutputFormat, is_hidden_char};

use crate::cli::{
    RoleCommands, RoleConfirmArgs, RoleMembersCommands, RolePlaceArgs, RolePreviewPageArgs,
};

use super::secret_output::mint_outcome_unknown;
use super::watch::{ListSpec, render_object, render_single};
use super::webhook::{
    has_wrapper, payload, render_curated_list, scope_flag, scope_of, wrapper_missing_message,
};
use super::{CommandContext, credential_given, note};

/// Curated table / CSV columns of one row.
type Columns = fn(&Map<String, Value>) -> Map<String, Value>;

/// Execute a `role` subcommand.
pub async fn execute(command: RoleCommands, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        command @ (RoleCommands::List { .. }
        | RoleCommands::Available { .. }
        | RoleCommands::Groups { .. }
        | RoleCommands::Assignments { .. }
        | RoleCommands::Locations { .. }) => read(command, ctx).await,
        RoleCommands::Create {
            org,
            name,
            description,
        } => create(ctx, &org, &name, description.as_deref()).await,
        RoleCommands::Details { role_id, org } => details(ctx, &org, &role_id).await,
        RoleCommands::Update {
            role_id,
            org,
            name,
            description,
        } => update(ctx, &org, &role_id, name.as_deref(), description.as_deref()).await,
        RoleCommands::Members(command) => members(command, ctx).await,
        RoleCommands::Delete {
            role_id,
            org,
            confirm,
            page,
        } => {
            let scope = ChangeScope::Org(&org);
            change(ctx, scope, &role_id, RoleAction::Delete, &confirm, &page).await
        }
        RoleCommands::LinkGroup {
            role_id,
            org,
            group_id,
            confirm,
            page,
        } => {
            let (scope, action) = (ChangeScope::Org(&org), RoleAction::LinkGroup(&group_id));
            change(ctx, scope, &role_id, action, &confirm, &page).await
        }
        RoleCommands::UnlinkGroup {
            role_id,
            org,
            group_id,
            confirm,
            page,
        } => {
            let (scope, action) = (ChangeScope::Org(&org), RoleAction::UnlinkGroup(&group_id));
            change(ctx, scope, &role_id, action, &confirm, &page).await
        }
        RoleCommands::Assign {
            role_id,
            level,
            place,
            confirm,
            page,
        } => {
            let action = RoleAction::Assign(&level);
            change(ctx, place_of(&place)?, &role_id, action, &confirm, &page).await
        }
        RoleCommands::Unassign {
            role_id,
            place,
            confirm,
            page,
        } => {
            let action = RoleAction::Unassign;
            change(ctx, place_of(&place)?, &role_id, action, &confirm, &page).await
        }
    }
}

/// The workspace or share a command acts on (clap guarantees exactly one).
fn place_of(args: &RolePlaceArgs) -> Result<ChangeScope<'_>> {
    match (args.workspace.as_deref(), args.share.as_deref()) {
        (Some(ws), None) => Ok(ChangeScope::Workspace(ws)),
        (None, Some(share)) => Ok(ChangeScope::Share(share)),
        _ => anyhow::bail!("pass exactly one of --workspace or --share"),
    }
}

// ─── Reads ───────────────────────────────────────────────────────────────────

/// The list verbs other than `members list`.
async fn read(command: RoleCommands, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        RoleCommands::List {
            scope,
            search,
            user_id,
            limit,
            offset,
        } => {
            let scope = scope_of(&scope)?;
            let columns = if matches!(scope, ChangeScope::Org(_)) {
                role_columns
            } else {
                place_role_columns
            };
            let query = RoleList::Roles {
                scope,
                search: search.as_deref(),
                user_id: user_id.as_deref(),
            };
            let value = list(ctx, &query, Page { limit, offset }, columns).await?;
            if let (Some(count), Some(limit)) = (
                value.get("role_count").and_then(Value::as_u64),
                value.get("role_limit").and_then(Value::as_u64),
            ) {
                note(
                    ctx,
                    &format!("roles in the organization: {count} of {limit}"),
                );
            }
            Ok(())
        }
        RoleCommands::Available {
            place,
            search,
            limit,
            offset,
        } => {
            let query = RoleList::Available {
                scope: place_of(&place)?,
                search: search.as_deref(),
            };
            let page = Page { limit, offset };
            list(ctx, &query, page, available_columns).await.map(drop)
        }
        RoleCommands::Groups {
            org,
            search,
            limit,
            offset,
        } => {
            let query = RoleList::Groups {
                org_id: &org,
                search: search.as_deref(),
            };
            let value = list(ctx, &query, Page { limit, offset }, group_columns).await?;
            if value.get("sync_connected").and_then(Value::as_bool) == Some(false) {
                note(
                    ctx,
                    "no directory is connected, so no group can be linked to a role",
                );
            }
            Ok(())
        }
        RoleCommands::Assignments {
            role_id,
            org,
            limit,
            offset,
        } => {
            let query = RoleList::Assignments {
                org_id: &org,
                role_id: &role_id,
            };
            let page = Page { limit, offset };
            list(ctx, &query, page, assignment_columns).await.map(drop)
        }
        RoleCommands::Locations {
            org,
            in_workspace,
            search,
            limit,
            offset,
        } => {
            let query = RoleList::Locations {
                org_id: &org,
                workspace_id: in_workspace.as_deref(),
                search: search.as_deref(),
            };
            let columns = if in_workspace.is_some() {
                share_location_columns
            } else {
                location_columns
            };
            let page = Page { limit, offset };
            list(ctx, &query, page, columns).await.map(drop)
        }
        _ => anyhow::bail!("not a role list command"),
    }
}

/// `role members …`.
async fn members(command: RoleMembersCommands, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        RoleMembersCommands::List {
            role_id,
            scope,
            limit,
            offset,
        } => {
            let scope = scope_of(&scope)?;
            let columns = if matches!(scope, ChangeScope::Org(_)) {
                org_member_columns
            } else {
                place_member_columns
            };
            let query = RoleList::Members {
                scope,
                role_id: &role_id,
            };
            let page = Page { limit, offset };
            list(ctx, &query, page, columns).await.map(drop)
        }
        RoleMembersCommands::Add {
            role_id,
            org,
            user_ids,
            confirm,
            page,
        } => {
            let ids = role_api::split_user_ids(&user_ids);
            let (scope, action) = (ChangeScope::Org(&org), RoleAction::AddMembers(&ids));
            change(ctx, scope, &role_id, action, &confirm, &page).await
        }
        RoleMembersCommands::Remove {
            role_id,
            user_id,
            org,
            confirm,
            page,
        } => {
            let (scope, action) = (ChangeScope::Org(&org), RoleAction::RemoveMember(&user_id));
            change(ctx, scope, &role_id, action, &confirm, &page).await
        }
    }
}

/// Fetch and render one page of a list; returns the response for the notes a
/// table or CSV has no column for.
async fn list(
    ctx: &CommandContext<'_>,
    query: &RoleList<'_>,
    page: Page,
    columns: Columns,
) -> Result<Value> {
    // Refused here, before credentials are read, when an input is invalid.
    query.request(page)?;
    let client = ctx.build_client()?;
    let keys = query.keys();
    let value = role_api::role_list(&client, query, page)
        .await
        .map_err(role_api::map_role_error)
        .with_context(|| format!("failed to list {}", keys.concat()))?;
    render_rows(ctx, &value, keys, list_extras(query), columns)?;
    Ok(value)
}

/// The fields a list response carries beside its rows, stamped on each row when
/// `--fields` asks a table or CSV for more than the curated columns.
fn list_extras(query: &RoleList<'_>) -> &'static [&'static str] {
    match query {
        RoleList::Roles { .. } => &["role_count", "role_limit"],
        RoleList::Groups { .. } => &["sync_connected", "last_sync"],
        _ => &[],
    }
}

/// Render a response whose rows are under `keys` (one key): as received for JSON and
/// markdown; for table and CSV the curated columns, or with `--fields` every
/// field of each row plus `extras`.
fn render_rows(
    ctx: &CommandContext<'_>,
    response: &Value,
    keys: &'static [&'static str],
    extras: &'static [&'static str],
    columns: Columns,
) -> Result<()> {
    // The shared list reader falls back to any array it finds, which here
    // could show a preview's `limits` as its people.
    let key = keys.first().copied().unwrap_or_default();
    if !response.get(key).is_some_and(Value::is_array) {
        anyhow::bail!("the server answered, but its response did not include the {key}");
    }
    if !is_tabular(ctx) {
        ctx.output.render(&Value::Object(payload(response)?))?;
        return Ok(());
    }
    let spec = ListSpec {
        keys,
        plural: key,
        fields: None,
        extras,
    };
    render_curated_list(ctx.output, response, &spec, columns)
}

fn is_tabular(ctx: &CommandContext<'_>) -> bool {
    matches!(ctx.output.format, OutputFormat::Table | OutputFormat::Csv)
}

// ─── Columns ─────────────────────────────────────────────────────────────────

/// `(column, field)` pairs copied from `row`; a missing field is null.
fn pick(row: &Map<String, Value>, columns: &[(&str, &str)]) -> Map<String, Value> {
    columns
        .iter()
        .map(|(column, field)| {
            let value = row.get(*field).cloned().unwrap_or(Value::Null);
            ((*column).to_owned(), value)
        })
        .collect()
}

/// `row[object][field]`, or null.
fn nested(row: &Map<String, Value>, object: &str, field: &str) -> Value {
    row.get(object)
        .and_then(|o| o.get(field))
        .cloned()
        .unwrap_or(Value::Null)
}

/// The array under `field` joined into one cell with `show`.
fn joined(row: &Map<String, Value>, field: &str, show: fn(&Value) -> Option<String>) -> Value {
    row.get(field)
        .and_then(Value::as_array)
        .map_or(Value::Null, |items| {
            Value::String(items.iter().filter_map(show).collect::<Vec<_>>().join(", "))
        })
}

fn role_columns(row: &Map<String, Value>) -> Map<String, Value> {
    let mut out = pick(
        row,
        &[
            ("id", "id"),
            ("name", "name"),
            ("description", "description"),
            ("people", "people_count"),
            ("workspaces", "workspace_count"),
            ("shares", "share_count"),
        ],
    );
    out.insert("group".to_owned(), nested(row, "group", "name"));
    out.extend(pick(
        row,
        &[("sync_state", "sync_state"), ("waiting", "waiting_count")],
    ));
    out
}

fn place_role_columns(row: &Map<String, Value>) -> Map<String, Value> {
    let mut out = available_columns(row);
    out.extend(pick(row, &[("level", "level")]));
    out
}

fn available_columns(row: &Map<String, Value>) -> Map<String, Value> {
    pick(
        row,
        &[
            ("id", "id"),
            ("name", "name"),
            ("description", "description"),
            ("people", "people_count"),
        ],
    )
}

fn place_member_columns(row: &Map<String, Value>) -> Map<String, Value> {
    pick(
        row,
        &[
            ("id", "id"),
            ("first_name", "first_name"),
            ("last_name", "last_name"),
            ("email_address", "email_address"),
            ("permissions", "permissions"),
        ],
    )
}

fn org_member_columns(row: &Map<String, Value>) -> Map<String, Value> {
    let mut out = place_member_columns(row);
    out.insert(
        "sources".to_owned(),
        joined(row, "sources", |s| s.as_str().map(str::to_owned)),
    );
    out.extend(pick(
        row,
        &[
            ("removable", "removable"),
            ("waiting", "waiting"),
            ("added", "added"),
        ],
    ));
    out
}

fn group_columns(row: &Map<String, Value>) -> Map<String, Value> {
    let mut out = pick(
        row,
        &[("id", "id"), ("name", "name"), ("people", "people_count")],
    );
    out.insert(
        "linked_roles".to_owned(),
        joined(row, "linked_roles", |r| Some(role_api::role_label(r, None))),
    );
    out.extend(pick(row, &[("updated", "updated")]));
    out
}

fn assignment_columns(row: &Map<String, Value>) -> Map<String, Value> {
    let mut out = pick(
        row,
        &[
            ("type", "profile_type"),
            ("id", "profile_id"),
            ("name", "profile_name"),
            ("level", "level"),
        ],
    );
    out.insert(
        "in_workspace".to_owned(),
        nested(row, "parent_workspace", "name"),
    );
    out.extend(pick(
        row,
        &[
            ("assigned_by", "assigned_by"),
            ("assigned_by_name", "assigned_by_name"),
            ("assigned_at", "assigned_at"),
            ("can_open", "can_open"),
        ],
    ));
    out
}

fn share_location_columns(row: &Map<String, Value>) -> Map<String, Value> {
    let mut out = pick(
        row,
        &[
            ("type", "profile_type"),
            ("id", "profile_id"),
            ("name", "profile_name"),
        ],
    );
    out.insert(
        "roles".to_owned(),
        joined(row, "roles", |r| {
            Some(role_api::role_label(r, Some("level")))
        }),
    );
    out.extend(pick(row, &[("can_open", "can_open")]));
    out
}

fn location_columns(row: &Map<String, Value>) -> Map<String, Value> {
    let mut out = share_location_columns(row);
    out.extend(pick(row, &[("shares", "share_count"), ("match", "match")]));
    out
}

fn people_columns(row: &Map<String, Value>) -> Map<String, Value> {
    let mut out = pick(row, &[("outcome", "outcome")]);
    for (column, field) in [
        ("user_id", "id"),
        ("first_name", "first_name"),
        ("last_name", "last_name"),
    ] {
        out.insert(column.to_owned(), nested(row, "user", field));
    }
    out.extend(pick(
        row,
        &[
            ("current_level", "current_level"),
            ("resulting_level", "resulting_level"),
        ],
    ));
    for (column, field) in [
        ("place_type", "profile_type"),
        ("place_id", "profile_id"),
        ("place_name", "profile_name"),
    ] {
        out.insert(column.to_owned(), nested(row, "place", field));
    }
    out
}

/// [`people_columns`] for a preview made in one workspace or share, whose rows
/// carry no place.
fn place_people_columns(row: &Map<String, Value>) -> Map<String, Value> {
    let mut out = people_columns(row);
    out.retain(|column, _| !column.starts_with("place_"));
    out
}

// ─── create / details / update ───────────────────────────────────────────────

/// `role create`: one request.
async fn create(
    ctx: &CommandContext<'_>,
    org: &str,
    name: &str,
    description: Option<&str>,
) -> Result<()> {
    // Refused here, so a local refusal never reads as a lost response.
    role_api::require_scope(&ChangeScope::Org(org))?;
    role_api::role_form(Some(name), description)?;
    let client = ctx.build_client()?;
    let check = list_command(ChangeScope::Org(org));
    let value = role_api::role_create(&client, org, name, description)
        .await
        .map_err(|e| write_error(ctx, e, "failed to create the role", "the role", &check))?;
    render_role(ctx, &value, "the new role", &check)
}

async fn details(ctx: &CommandContext<'_>, org: &str, role_id: &str) -> Result<()> {
    role_api::require_scope(&ChangeScope::Org(org))?;
    role_api::require_role_id(role_id)?;
    let client = ctx.build_client()?;
    let value = role_api::role_details(&client, org, role_id)
        .await
        .map_err(role_api::map_role_error)
        .context("failed to get the role")?;
    let check = list_command(ChangeScope::Org(org));
    render_role(ctx, &value, "the role", &check)
}

async fn update(
    ctx: &CommandContext<'_>,
    org: &str,
    role_id: &str,
    name: Option<&str>,
    description: Option<&str>,
) -> Result<()> {
    role_api::require_scope(&ChangeScope::Org(org))?;
    role_api::require_role_id(role_id)?;
    role_api::role_form(name, description)?;
    let client = ctx.build_client()?;
    let check = details_command(org, role_id);
    let value = role_api::role_update(&client, org, role_id, name, description)
        .await
        .map_err(|e| write_error(ctx, e, "failed to update the role", "the update", &check))?;
    render_role(ctx, &value, "the update", &check)
}

/// Render the one role of a response, or fail when it carries none.
fn render_role(
    ctx: &CommandContext<'_>,
    value: &Value,
    what: &str,
    check: &ShownCommand,
) -> Result<()> {
    if !has_wrapper(value, role_api::ROLE_KEY) {
        anyhow::bail!(unconfirmed_message(what, &command_here(ctx, check)));
    }
    render_single(ctx.output, value, role_api::ROLE_KEY, None, || json!({}))
}

// ─── Previewed changes ───────────────────────────────────────────────────────

/// Carry out one access change the way `confirm` asks for.
async fn change(
    ctx: &CommandContext<'_>,
    scope: ChangeScope<'_>,
    role_id: &str,
    action: RoleAction<'_>,
    confirm: &RoleConfirmArgs,
    page: &RolePreviewPageArgs,
) -> Result<()> {
    let change = RoleChange::new(scope, role_id, action)?;
    if let Some(token) = confirm.plan_token.as_deref() {
        role_api::require_plan_token(token)?;
        let client = ctx.build_client()?;
        apply(ctx, &client, &change, token).await?;
        return render_object(ctx.output, &applied(&change, None));
    }
    let page = Page {
        limit: page.limit,
        offset: page.offset,
    };
    let client = ctx.build_client()?;
    let preview = role_api::role_preview(&client, &change, page)
        .await
        .map_err(role_api::map_role_error)
        .with_context(|| format!("failed to preview {}", action.name()))?;
    let preview = checked_preview(preview)?;
    if confirm.preview {
        let columns = if matches!(scope, ChangeScope::Org(_)) {
            people_columns
        } else {
            place_people_columns
        };
        render_rows(ctx, &preview.response, &["people"], PREVIEW_EXTRAS, columns)?;
        note(ctx, &preview_note(ctx, &change, &preview));
        return Ok(());
    }
    if !confirm.yes {
        anyhow::bail!("pass exactly one of --preview, --plan-token or --yes");
    }
    if preview.exceeds_limit {
        anyhow::bail!(
            "not applied: {} Nothing was changed. See who is affected with --preview",
            exceeds_limit_text(&preview.response)
        );
    }
    apply(ctx, &client, &change, &preview.plan_token).await?;
    render_object(ctx.output, &applied(&change, Some(&preview)))
}

/// Send the write once; its refusals and unknown outcomes as text.
async fn apply(
    ctx: &CommandContext<'_>,
    client: &fastio_cli::client::ApiClient,
    change: &RoleChange<'_>,
    plan_token: &str,
) -> Result<()> {
    role_api::role_apply(client, change, plan_token)
        .await
        .map(drop)
        .map_err(|e| {
            write_error(
                ctx,
                e,
                &format!("failed to apply {}", change.action().name()),
                "the change",
                &check_command(change),
            )
        })
}

/// Whether a failed write may have been saved all the same.
pub(crate) fn outcome_unknown(err: &CliError) -> bool {
    mint_outcome_unknown(err)
}

/// The guidance for a write whose outcome is unknown: `what` may be saved, and
/// `check` shows the current state.
pub(crate) fn outcome_unknown_message(what: &str, check: &Shown) -> String {
    format!(
        "the outcome is unknown: {what} may have been saved. It was sent once and not retried. \
         Check with `{}` before trying again{}",
        check.command,
        check.notes(". ")
    )
}

/// The error when a response lacks its role, so `what` cannot be confirmed.
pub(crate) fn unconfirmed_message(what: &str, check: &Shown) -> String {
    let missing = wrapper_missing_message(role_api::ROLE_KEY, what, &check.command);
    format!("{missing}{}", check.notes(". "))
}

/// A failed write as an error. When the outcome is unknown, no hint is added:
/// a "try again" would contradict the advice to check first.
fn write_error(
    ctx: &CommandContext<'_>,
    err: CliError,
    failed: &str,
    what: &str,
    check: &ShownCommand,
) -> anyhow::Error {
    if outcome_unknown(&err) {
        return anyhow::Error::from(without_hint(err))
            .context(outcome_unknown_message(what, &command_here(ctx, check)));
    }
    anyhow::Error::from(role_api::map_role_error(err)).context(failed.to_owned())
}

/// `err` with its recovery hint suppressed, when it is an API answer.
pub(crate) fn without_hint(err: CliError) -> CliError {
    match err {
        CliError::Api(api) => CliError::MappedApi { api, hint: None },
        other => other,
    }
}

/// The result of an applied change: what was changed and, after `--yes`, the
/// totals of the preview it applied (the write itself reports none).
fn applied(change: &RoleChange<'_>, preview: Option<&Preview>) -> Map<String, Value> {
    let mut out = applied_record(change);
    if let Some(preview) = preview {
        for key in [
            "totals",
            "seat_delta",
            "shares_as_admin",
            "shares_no_longer_admin",
        ] {
            if let Some(value) = preview.response.get(key) {
                out.insert(key.to_owned(), value.clone());
            }
        }
    }
    out
}

/// `{status, action, role_id, …}` of an applied change.
pub(crate) fn applied_record(change: &RoleChange<'_>) -> Map<String, Value> {
    let mut out = Map::new();
    let mut put = |key: &str, value: Value| {
        out.insert(key.to_owned(), value);
    };
    put("status", json!("applied"));
    put("action", json!(change.action().name()));
    put("role_id", json!(change.role_id()));
    let scope = change.scope();
    put(&format!("{}_id", scope.kind()), json!(scope.id()));
    match change.action() {
        RoleAction::AddMembers(ids) => put("user_ids", json!(ids.join(","))),
        RoleAction::RemoveMember(id) => put("user_id", json!(id)),
        RoleAction::LinkGroup(id) | RoleAction::UnlinkGroup(id) => put("group_id", json!(id)),
        RoleAction::Assign(level) => put("level", json!(level)),
        _ => {}
    }
    out
}

/// Preview fields stamped on each row when `--fields` asks a table or CSV for
/// everything.
const PREVIEW_EXTRAS: &[&str] = &[
    "plan_token",
    "expires",
    "totals",
    "seat_delta",
    "exceeds_limit",
    "limits",
    "shares_as_admin",
    "shares_no_longer_admin",
];

/// A preview response with the fields every decision depends on.
pub(crate) struct Preview {
    /// The response as received.
    pub response: Value,
    /// The token that applies exactly this outcome.
    pub plan_token: String,
    /// Whether the write would be refused for a member limit.
    pub exceeds_limit: bool,
}

/// Refuse a preview that lacks its token, totals, people or limit verdict: a
/// decision must not rest on a guess.
pub(crate) fn checked_preview(response: Value) -> Result<Preview> {
    let plan_token = response
        .get("plan_token")
        .and_then(Value::as_str)
        .filter(|token| !token.trim().is_empty())
        .map(str::to_owned);
    let exceeds_limit = response.get("exceeds_limit").and_then(Value::as_bool);
    let complete = response.get("totals").is_some_and(Value::is_object)
        && response.get("people").is_some_and(Value::is_array);
    match (plan_token, exceeds_limit) {
        (Some(plan_token), Some(exceeds_limit)) if complete => Ok(Preview {
            response,
            plan_token,
            exceeds_limit,
        }),
        _ => anyhow::bail!(
            "the server answered, but its preview was incomplete, so nothing was applied. \
             Nothing was changed"
        ),
    }
}

/// An integer of `object`, or `?` when it is missing.
fn number(object: &Value, key: &str) -> String {
    object
        .get(key)
        .and_then(Value::as_i64)
        .map_or_else(|| "?".to_owned(), |n| n.to_string())
}

/// Why a change over a member limit would be refused, with each workspace that
/// goes over.
pub(crate) fn exceeds_limit_text(preview: &Value) -> String {
    let mut text =
        "this change would put a workspace above its member limit, so the server would refuse it."
            .to_owned();
    for entry in limits(preview) {
        let over = match (
            entry.get("after").and_then(Value::as_i64),
            entry.get("limit").and_then(Value::as_i64),
        ) {
            (Some(after), Some(limit)) => after > limit,
            _ => true,
        };
        if over {
            let _ = write!(text, " {}.", limit_text(entry));
        }
    }
    text
}

fn limits(preview: &Value) -> &[Value] {
    preview
        .get("limits")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn limit_text(entry: &Value) -> String {
    let id: String = entry
        .get("workspace_id")
        .and_then(Value::as_str)
        .unwrap_or("?")
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    format!(
        "Workspace {id}: {} members now, {} after, limit {}",
        number(entry, "current"),
        number(entry, "after"),
        number(entry, "limit")
    )
}

/// The outcome in words: the totals (which a table or CSV of people cannot
/// carry), the limits, what the levels of a share mean, and whether the rows
/// shown are all of them.
pub(crate) fn outcome_text(change: &RoleChange<'_>, preview: &Value) -> String {
    let empty = Value::Null;
    let totals = preview.get("totals").unwrap_or(&empty);
    let mut text = format!(
        "Totals: {} people. Access changes, one per person and place: {} new, {} raised, {} \
         lowered, {} lost, {} unchanged.",
        number(totals, "people"),
        number(totals, "new"),
        number(totals, "raised"),
        number(totals, "lowered"),
        number(totals, "lost"),
        number(totals, "unchanged"),
    );
    let _ = write!(
        text,
        "\nWorkspace seats: {}. Shares where someone becomes an Admin: {}; where someone stops \
         being one: {}.",
        preview
            .get("seat_delta")
            .and_then(Value::as_i64)
            .map_or_else(|| "?".to_owned(), |n| format!("{n:+}")),
        number(preview, "shares_as_admin"),
        number(preview, "shares_no_longer_admin"),
    );
    for entry in limits(preview) {
        let _ = write!(text, "\n{}.", limit_text(entry));
    }
    if affects_nobody(totals) {
        // "Yet" only for a change that gives access to someone later.
        text.push_str(match change.action() {
            RoleAction::AddMembers(_) => {
                "\nNobody's access changes yet: the role is not assigned to any workspace or \
                 share. The people added get access when it is."
            }
            RoleAction::LinkGroup(_) => {
                "\nNobody's access changes yet: the role is not assigned to any workspace or \
                 share, or the change affects nobody in it."
            }
            RoleAction::Assign(_) => "\nNobody's access changes yet: nobody is in the role.",
            RoleAction::Unassign => "\nNobody's access changes: nobody is in the role.",
            _ => {
                "\nNobody's access changes: the role is not assigned to any workspace or share, \
                 or the change affects nobody in it."
            }
        });
    }
    if shows_share_levels(change, preview) {
        text.push_str(
            "\nFor a share, the levels shown are the access given on the share itself. Someone who \
             is an Admin of it through its workspace stays an Admin only while they keep that \
             workspace access. The numbers of shares where someone becomes an Admin or stops being \
             one (shares_as_admin, shares_no_longer_admin) count such changes.",
        );
    }
    if let Some(rows) = partial_rows(preview) {
        let _ = write!(
            text,
            "\nThe totals cover everyone, but the people rows shown do not: this page has {rows}. \
             Repeat the preview with limit / offset to see them all. If a page returns a different \
             plan_token, something changed: start again from offset 0.",
        );
    }
    text
}

/// Whether the totals say that no one is affected in any place. Totals that
/// are not all there say nothing.
fn affects_nobody(totals: &Value) -> bool {
    ["people", "new", "raised", "lowered", "lost", "unchanged"]
        .iter()
        .all(|key| totals.get(key).and_then(Value::as_u64) == Some(0))
}

/// Whether the change is made in a share, or a row shown is about one.
fn shows_share_levels(change: &RoleChange<'_>, preview: &Value) -> bool {
    matches!(change.scope(), ChangeScope::Share(_))
        || people(preview).iter().any(|row| {
            row.get("place")
                .and_then(|place| place.get("profile_type"))
                .and_then(Value::as_str)
                == Some("share")
        })
}

fn people(preview: &Value) -> &[Value] {
    preview
        .get("people")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Which rows a preview page holds, when it does not hold all of them: the
/// first, a middle or the last page alike.
fn partial_rows(preview: &Value) -> Option<String> {
    let page = preview.get("pagination")?;
    let shown = people(preview).len() as u64;
    let offset = page.get("offset").and_then(Value::as_u64).unwrap_or(0);
    let total = page.get("total").and_then(Value::as_u64);
    let more = page.get("has_more").and_then(Value::as_bool) == Some(true);
    if offset == 0 && !more && total.is_none_or(|total| shown >= total) {
        return None;
    }
    let of = total.map_or_else(String::new, |total| format!(" of {total}"));
    Some(if shown == 0 {
        format!("none{of}")
    } else {
        format!(
            "{} to {}{of}",
            offset.saturating_add(1),
            offset.saturating_add(shown)
        )
    })
}

/// What a `--preview` says on stderr.
fn preview_note(ctx: &CommandContext<'_>, change: &RoleChange<'_>, preview: &Preview) -> String {
    let mut text = format!(
        "PREVIEW ONLY: nothing has been changed.\n{}",
        outcome_text(change, &preview.response)
    );
    if preview.exceeds_limit {
        let _ = write!(
            text,
            "\nThis cannot be applied: {}",
            exceeds_limit_text(&preview.response)
        );
        return text;
    }
    let expires: String = preview
        .response
        .get("expires")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .collect();
    let until = if expires.is_empty() {
        String::new()
    } else {
        format!(" (valid until {expires})")
    };
    let apply = command_here(ctx, &apply_command(change, &preview.plan_token));
    let _ = write!(
        text,
        "\nTo apply exactly this{until}, run the command below, signed in as the same person, with \
         a credential that can make changes (a read-only one can only preview):\n  {}{}",
        apply.command,
        apply.notes("\n")
    );
    text
}

/// A `fastio` command to be printed, without the leading `fastio`.
///
/// A value that cannot be shown for what it is stays out, and is named in
/// `omitted`: a command must never be printed with a value other than the
/// real one.
pub(crate) struct ShownCommand {
    args: String,
    omitted: Vec<&'static str>,
}

impl ShownCommand {
    /// Start with `args`, which need no quoting.
    fn new(args: impl Into<String>) -> Self {
        Self {
            args: args.into(),
            omitted: Vec::new(),
        }
    }

    /// Add `args`, which need no quoting.
    fn then(mut self, args: &str) -> Self {
        self.args.push(' ');
        self.args.push_str(args);
        self
    }

    /// Add `value`, quoted, after `prefix` (`--flag=`, or nothing). `what` names
    /// it to the person.
    fn value(mut self, prefix: &str, what: &'static str, value: &str) -> Self {
        if let Some(word) = shell_word(value) {
            let _ = write!(self.args, " {prefix}{word}");
        } else {
            self.omitted.push(what);
        }
        self
    }
}

/// Where a printed command has to run: what the running one uses.
pub(crate) struct Origin<'a> {
    pub profile_name: &'a str,
    pub api_base: &'a str,
    pub config_dir: &'a Path,
    /// Whether the credential was given for the process
    /// ([`super::credential_given`]) rather than stored in the profile.
    pub credential_given: bool,
}

/// A command as printed, and what to know when running it.
pub(crate) struct Shown {
    /// The command; without its leading `fastio` when a value is left out.
    pub command: String,
    notes: Vec<String>,
}

impl Shown {
    /// Each note, preceded by `separator`.
    pub(crate) fn notes(&self, separator: &str) -> String {
        self.notes
            .iter()
            .flat_map(|note| [separator, note.as_str()])
            .collect()
    }
}

/// The configuration in `dir`, read only: loading it would write a missing or
/// empty file, and naming a command must not. `None` when it is unreadable.
fn read_config(dir: &Path) -> Option<Config> {
    match std::fs::read_to_string(dir.join("config.json")) {
        Ok(text) if text.trim().is_empty() => Some(Config::default()),
        Ok(text) => serde_json::from_str(&text).ok(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(Config::default()),
        Err(_) => None,
    }
}

/// `api_base` without a user name, password, query or fragment, and whether it
/// had any. `None` when it is not a web address, so what it holds is unknown.
fn public_api_base(api_base: &str) -> Option<(String, bool)> {
    let mut url = url::Url::parse(api_base).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let private = !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some();
    if !private {
        return Some((api_base.to_owned(), false));
    }
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    Some((url.as_str().trim_end_matches('/').to_owned(), true))
}

/// `command` with the profile and API base it needs to reach the same server
/// as the same person: whatever differs from what a plain `fastio` would pick
/// from the configuration.
pub(crate) fn in_context(origin: &Origin<'_>, command: &ShownCommand) -> Shown {
    let config = read_config(origin.config_dir);
    let is_default = config
        .as_ref()
        .is_some_and(|config| config.default_profile == origin.profile_name);
    let own_base = config.as_ref().map(|config| {
        config
            .profiles
            .get(origin.profile_name)
            .map_or(DEFAULT_API_BASE, |profile| profile.api_base.as_str())
    });
    let mut globals = ShownCommand::new("");
    let mut shortened = false;
    if !is_default {
        globals = globals.value("--profile=", "--profile", origin.profile_name);
    }
    if own_base != Some(origin.api_base) {
        if let Some((base, private)) = public_api_base(origin.api_base) {
            globals = globals.value("--api-base=", "--api-base", &base);
            shortened = private;
        } else {
            globals.omitted.push("--api-base");
        }
    }

    let args = format!("{} {}", globals.args, command.args);
    let omitted = [&globals.omitted[..], &command.omitted].concat();
    let mut notes = Vec::new();
    let command = if omitted.is_empty() {
        format!("fastio{args}")
    } else {
        notes.push(format!(
            "This is only part of a `fastio` command: it leaves out {}, which cannot be shown \
             exactly. Add it just as it was given",
            omitted.join(" and ")
        ));
        args.trim_start().to_owned()
    };
    if shortened {
        notes.push(
            "The --api-base shown leaves out its user name, password or query: use the original one"
                .to_owned(),
        );
    }
    if origin.credential_given {
        notes.push(CREDENTIAL_NOTE.to_owned());
    }
    Shown { command, notes }
}

/// For a printed command when the credential did not come from a profile,
/// which the command could not reproduce.
const CREDENTIAL_NOTE: &str = "A credential was given with --token, FASTIO_TOKEN or \
     FASTIO_API_KEY and is not shown: give the command one too, for the person now signed in";

/// [`in_context`] for this invocation.
fn command_here(ctx: &CommandContext<'_>, command: &ShownCommand) -> Shown {
    let origin = Origin {
        profile_name: ctx.profile_name,
        api_base: ctx.api_base,
        config_dir: ctx.config_dir,
        credential_given: credential_given(ctx.flag_token),
    };
    in_context(&origin, command)
}

/// The command that applies a previewed change.
fn apply_command(change: &RoleChange<'_>, plan_token: &str) -> ShownCommand {
    let verb = match change.action() {
        RoleAction::AddMembers(_) => "members add",
        RoleAction::RemoveMember(_) => "members remove",
        other => other.name(),
    };
    let command =
        ShownCommand::new(format!("role {verb}")).value("", "the role ID", change.role_id());
    let command = match change.action() {
        RoleAction::AddMembers(ids) => command.then(&format!("--user-ids {}", ids.join(","))),
        RoleAction::RemoveMember(id) => command.then(id),
        RoleAction::LinkGroup(id) | RoleAction::UnlinkGroup(id) => {
            command.value("--group-id=", "--group-id", id)
        }
        RoleAction::Assign(level) => command.then(&format!("--level {level}")),
        _ => command,
    };
    command
        .then(&scope_flag(&change.scope()))
        .value("--plan-token=", "--plan-token", plan_token)
}

/// `word` as one POSIX shell word, or `None` when it has characters that would
/// not be seen for what they are.
fn shell_word(word: &str) -> Option<String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_.,:/@%+=".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        return Some(word.to_owned());
    }
    if word.chars().any(is_hidden_char) {
        return None;
    }
    Some(format!("'{}'", word.replace('\'', r"'\''")))
}

/// The command that shows whether a change was saved.
pub(crate) fn check_command(change: &RoleChange<'_>) -> ShownCommand {
    let scope = change.scope();
    match change.action() {
        RoleAction::AddMembers(_) | RoleAction::RemoveMember(_) => {
            ShownCommand::new("role members list")
                .value("", "the role ID", change.role_id())
                .then(&scope_flag(&scope))
        }
        RoleAction::LinkGroup(_) | RoleAction::UnlinkGroup(_) => {
            details_command(scope.id(), change.role_id())
        }
        _ => list_command(scope),
    }
}

/// `role list --<scope> <id>`.
pub(crate) fn list_command(scope: ChangeScope<'_>) -> ShownCommand {
    ShownCommand::new("role list").then(&scope_flag(&scope))
}

/// `role details <role> --org <id>`.
pub(crate) fn details_command(org: &str, role_id: &str) -> ShownCommand {
    ShownCommand::new("role details")
        .value("", "the role ID", role_id)
        .then(&format!("--org {org}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_words_are_quoted_when_they_need_it() {
        let word = |text| shell_word(text).expect("can be shown");
        assert_eq!(word("abc-1.2"), "abc-1.2");
        assert_eq!(word("a b"), "'a b'");
        assert_eq!(word("a'; rm x"), r"'a'\''; rm x'");
        assert_eq!(word("work\u{2013}east"), "'work\u{2013}east'");
        assert_eq!(word(""), "''");
        for hidden in ["a\u{1b}[31m", "a\u{202e}", "a\nb", "a\u{2028}", "a\u{7f}"] {
            assert_eq!(shell_word(hidden), None, "{hidden:?}");
        }
    }

    /// `role list` as printed for this origin, with a configuration directory
    /// that does not exist.
    fn shown(profile_name: &str, api_base: &str) -> Shown {
        let origin = Origin {
            profile_name,
            api_base,
            config_dir: Path::new("/nonexistent-config-dir-for-test"),
            credential_given: false,
        };
        in_context(&origin, &ShownCommand::new("role list"))
    }

    #[test]
    fn a_visible_profile_name_is_printed_as_it_is() {
        let shown = shown("work\u{2013}east", DEFAULT_API_BASE);
        assert_eq!(
            shown.command,
            "fastio --profile='work\u{2013}east' role list"
        );
        assert_eq!(shown.notes("|"), "");
    }

    /// A changed value would run as someone else, so there is no command to
    /// run, and the note says what to add.
    #[test]
    fn a_value_that_cannot_be_shown_is_left_out_and_named() {
        for hidden in ['\u{ad}', '\u{2060}', '\u{3164}', '\u{e0041}'] {
            let shown = shown(&format!("work{hidden}east"), DEFAULT_API_BASE);
            assert_eq!(shown.command, "role list", "{hidden:?}");
        }
        let shown = shown("work\u{202e}east", DEFAULT_API_BASE);
        assert_eq!(shown.command, "role list");
        let notes = shown.notes("|");
        assert!(notes.contains("leaves out --profile"), "{notes}");
        assert!(!notes.contains("east"), "{notes}");

        let details = details_command("1000000000000000001", "r\u{1b}1");
        assert_eq!(details.args, "role details --org 1000000000000000001");
        assert_eq!(details.omitted, ["the role ID"]);
    }

    #[test]
    fn the_secret_parts_of_an_api_base_are_never_printed() {
        for (base, command) in [
            (
                "https://user:hunter2@api.example.com/current",
                "fastio --api-base=https://api.example.com/current role list",
            ),
            (
                "https://api.example.com?key=hunter2",
                "fastio --api-base=https://api.example.com role list",
            ),
            // Not a web address: nothing says which part is secret.
            ("user:hunter2@api.example.com", "role list"),
        ] {
            let shown = shown("default", base);
            assert_eq!(shown.command, command);
            let notes = shown.notes("|");
            assert!(notes.contains("--api-base"), "{notes}");
            assert!(!notes.contains("hunter2"), "{notes}");
        }
        let plain = shown("default", "http://127.0.0.1:9/x");
        assert_eq!(
            plain.command,
            "fastio --api-base=http://127.0.0.1:9/x role list"
        );
        assert_eq!(plain.notes("|"), "");
    }

    /// Naming a command only reads the configuration.
    #[test]
    fn naming_a_command_writes_no_configuration() {
        let dir = std::env::temp_dir().join(format!("fastio-role-context-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let file = dir.join("config.json");
        let origin = Origin {
            profile_name: "default",
            api_base: DEFAULT_API_BASE,
            config_dir: &dir,
            credential_given: false,
        };
        let command = || in_context(&origin, &ShownCommand::new("role list")).command;
        assert_eq!(command(), "fastio role list");
        assert!(!file.exists());
        std::fs::write(&file, "").expect("write");
        assert_eq!(command(), "fastio role list");
        assert_eq!(std::fs::read_to_string(&file).expect("read"), "");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    /// A page is partial wherever it sits, not only when more pages follow.
    #[test]
    fn every_partial_page_is_noticed() {
        let page = |rows: usize, offset: u64, total: u64, has_more: bool| {
            partial_rows(&json!({
                "people": vec![json!({}); rows],
                "pagination": {"offset": offset, "total": total, "has_more": has_more}
            }))
        };
        assert_eq!(page(3, 0, 3, false), None);
        assert_eq!(page(0, 0, 0, false), None);
        assert_eq!(page(2, 0, 3, true).as_deref(), Some("1 to 2 of 3"));
        assert_eq!(
            page(1, 100, 101, false).as_deref(),
            Some("101 to 101 of 101")
        );
        assert_eq!(page(2, 0, 3, false).as_deref(), Some("1 to 2 of 3"));
        assert_eq!(page(0, 5, 3, false).as_deref(), Some("none of 3"));
    }

    #[test]
    fn a_change_that_affects_nobody_says_why() {
        let zero = json!({"totals": {
            "people": 0, "new": 0, "raised": 0, "lowered": 0, "lost": 0, "unchanged": 0
        }, "people": []});
        let ids = ["1000000000000000004".to_owned()];
        let org = ChangeScope::Org("1000000000000000001");
        let share = ChangeScope::Share("1000000000000000003");
        let text = |scope, action, preview: &Value| {
            let change = RoleChange::new(scope, "r", action).expect("valid");
            outcome_text(&change, preview)
        };
        let unassigned = "the role is not assigned to any workspace or share";
        let empty = "nobody is in the role";
        for (scope, action, yet, why) in [
            (org, RoleAction::AddMembers(&ids), " yet", unassigned),
            (org, RoleAction::LinkGroup("g1"), " yet", unassigned),
            (share, RoleAction::Assign("view"), " yet", empty),
            (org, RoleAction::RemoveMember(&ids[0]), "", unassigned),
            (org, RoleAction::UnlinkGroup("g1"), "", unassigned),
            (org, RoleAction::Delete, "", unassigned),
            (share, RoleAction::Unassign, "", empty),
        ] {
            let text = text(scope, action, &zero);
            let want = format!("Nobody's access changes{yet}: {why}");
            assert!(text.contains(&want), "{action:?}: {text}");
        }
        let mut some = zero.clone();
        some["totals"]["unchanged"] = json!(1);
        for preview in [some, json!({"totals": {}, "people": []})] {
            let add = text(org, RoleAction::AddMembers(&ids), &preview);
            assert!(!add.contains("Nobody"), "{add}");
        }
    }

    #[test]
    fn an_incomplete_preview_is_refused() {
        let full = json!({
            "plan_token": "t", "exceeds_limit": false, "totals": {}, "people": []
        });
        assert!(checked_preview(full.clone()).is_ok());
        for key in ["plan_token", "exceeds_limit", "totals", "people"] {
            let mut partial = full.clone();
            partial.as_object_mut().expect("object").remove(key);
            assert!(checked_preview(partial).is_err(), "{key}");
        }
    }

    #[test]
    fn only_the_workspaces_over_their_limit_are_blamed() {
        let text = exceeds_limit_text(&json!({"limits": [
            {"workspace_id": "111", "limit": 20, "current": 19, "after": 22},
            {"workspace_id": "222", "limit": 20, "current": 1, "after": 4},
        ]}));
        assert!(
            text.contains("Workspace 111: 19 members now, 22 after, limit 20"),
            "{text}"
        );
        assert!(!text.contains("222"), "{text}");
    }
}
