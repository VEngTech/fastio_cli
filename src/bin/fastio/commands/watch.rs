//! `fastio watch` handlers: create, list, show, pause, resume and delete
//! watches. Surface over [`fastio_cli::api::watch`].
//!
//! - **Create is sent once.** A lost response may still have created the
//!   watch, so the error says to list before creating another.
//! - **Rows are rendered explicitly.** The generic table / CSV flattener takes
//!   the first array it finds as the rows, which for one watch would be its
//!   `events` list; [`render_list`] / [`render_single`] identify the rows
//!   themselves and join per-row arrays into one cell for table / CSV.
//! - **Delete confirms first**, through the shared [`confirm_destructive`]
//!   prompt, before any request.
//!
//! The rendering helpers here are shared with `fastio destination`.

use anyhow::{Context, Result};
use serde_json::{Map, Value, json};

use fastio_cli::api::watch::{
    self as watch_api, Page, WatchCreate, WatchListFilters, WatchListScope, WatchScope,
};
use fastio_cli::output::{OutputConfig, OutputFormat};

use crate::cli::WatchCommands;

use super::CommandContext;
use super::confirm::confirm_destructive;
use super::secret_output::mint_outcome_unknown;

/// Execute a `watch` subcommand.
pub async fn execute(command: WatchCommands, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        WatchCommands::Create {
            workspace,
            share,
            events,
            folder,
            destination,
            debounce,
            max_wait,
            exclude_self,
            session_id,
        } => {
            let scope = profile_scope(workspace.as_deref(), share.as_deref())?;
            let events = events.as_deref().map(watch_api::parse_events).transpose()?;
            let params = WatchCreate {
                events: events.as_deref(),
                folder_id: folder.as_deref(),
                destination_id: destination.as_deref(),
                session_id: session_id.as_deref(),
                debounce_seconds: debounce,
                max_wait_seconds: max_wait,
                exclude_self,
            };
            create(ctx, &scope, &params).await
        }
        WatchCommands::List {
            workspace,
            share,
            org_id,
            destination,
            state,
            limit,
            offset,
        } => {
            let scope = match (workspace.as_deref(), share.as_deref(), org_id.as_deref()) {
                (Some(ws), None, None) => WatchListScope::Profile(WatchScope::Workspace(ws)),
                (None, Some(sh), None) => WatchListScope::Profile(WatchScope::Share(sh)),
                (None, None, Some(org)) => WatchListScope::Org(org),
                _ => anyhow::bail!("pass exactly one of --workspace, --share or --org-id"),
            };
            let filters = WatchListFilters {
                destination_id: destination.as_deref(),
                state: state.as_deref(),
            };
            let client = ctx.build_client()?;
            let value = watch_api::watch_list(&client, &scope, Page { limit, offset }, &filters)
                .await
                .map_err(watch_api::map_watch_error)
                .context("failed to list watches")?;
            render_list(ctx.output, &value, &WATCHES)
        }
        WatchCommands::Info { watch_id } => {
            watch_api::require_opaque_id(&watch_id, "watch ID")?;
            let client = ctx.build_client()?;
            let value = watch_api::watch_details(&client, &watch_id)
                .await
                .map_err(watch_api::map_watch_error)
                .context("failed to get watch")?;
            render_single(
                ctx.output,
                &value,
                watch_api::WATCH_KEY,
                None,
                || json!({"watch_id": watch_id}),
            )
        }
        WatchCommands::Pause { watch_id } => set_paused(ctx, &watch_id, true).await,
        WatchCommands::Resume { watch_id } => set_paused(ctx, &watch_id, false).await,
        WatchCommands::Delete { watch_id, yes } => {
            watch_api::require_opaque_id(&watch_id, "watch ID")?;
            confirm_destructive(
                "watch delete",
                &format!("permanently deletes watch {watch_id}: nothing more is delivered for it"),
                yes,
            )?;
            let client = ctx.build_client()?;
            watch_api::watch_delete(&client, &watch_id)
                .await
                .map_err(watch_api::map_watch_error)
                .context("failed to delete watch")?;
            ctx.output
                .render(&json!({"status": "deleted", "watch_id": watch_id}))?;
            Ok(())
        }
        // Dispatched before configuration is loaded (it needs no login), so
        // it never reaches here; an error rather than a panic if it does.
        WatchCommands::Listen { .. } => {
            anyhow::bail!("watch listen should be handled before this point")
        }
    }
}

/// The workspace or share a watch is created on (clap guarantees one).
fn profile_scope<'a>(workspace: Option<&'a str>, share: Option<&'a str>) -> Result<WatchScope<'a>> {
    match (workspace, share) {
        (Some(ws), None) => Ok(WatchScope::Workspace(ws)),
        (None, Some(sh)) => Ok(WatchScope::Share(sh)),
        _ => anyhow::bail!("pass exactly one of --workspace or --share"),
    }
}

/// `watch create`: one request, never replayed.
async fn create(
    ctx: &CommandContext<'_>,
    scope: &WatchScope<'_>,
    params: &WatchCreate<'_>,
) -> Result<()> {
    // Everything checkable offline is checked before authentication.
    watch_api::require_profile_id(scope.id(), &format!("{} ID", scope.kind()))?;
    params.validate()?;
    let client = ctx.build_client()?;
    let value = match watch_api::watch_create(&client, scope, params).await {
        Ok(value) => value,
        Err(err) if mint_outcome_unknown(&err) => {
            return Err(anyhow::Error::from(err).context(create_outcome_unknown_message(scope)));
        }
        Err(err) => {
            return Err(anyhow::Error::from(watch_api::map_watch_error(err))
                .context("failed to create watch"));
        }
    };
    render_single(
        ctx.output,
        &value,
        watch_api::WATCH_KEY,
        None,
        || json!({"status": "created"}),
    )
}

/// Recovery guidance when a `watch create` may have succeeded but its
/// response was lost.
fn create_outcome_unknown_message(scope: &WatchScope<'_>) -> String {
    format!(
        "the watch may have been created even though this command failed: the response was \
         lost. Do not simply re-run this command. Check with `fastio watch list --{} {}` first, \
         and delete any duplicate with `fastio watch delete <watch-id>`",
        scope.kind(),
        scope.id()
    )
}

/// `watch pause` / `watch resume`.
async fn set_paused(ctx: &CommandContext<'_>, watch_id: &str, pause: bool) -> Result<()> {
    watch_api::require_opaque_id(watch_id, "watch ID")?;
    let client = ctx.build_client()?;
    let verb = if pause { "pause" } else { "resume" };
    let value = watch_api::watch_set_paused(&client, watch_id, pause)
        .await
        .map_err(watch_api::map_watch_error)
        .with_context(|| format!("failed to {verb} watch"))?;
    let status = if pause { "paused" } else { "resumed" };
    render_single(
        ctx.output,
        &value,
        watch_api::WATCH_KEY,
        None,
        || json!({"status": status, "watch_id": watch_id}),
    )
}

// ─── Rendering (shared with `destination`) ───────────────────────────────────

/// How a list response is rendered.
pub(super) struct ListSpec {
    /// Keys the rows may arrive under.
    pub keys: &'static [&'static str],
    /// The plural noun used for the rows in the JSON / markdown output and the
    /// empty-list summary.
    pub plural: &'static str,
    /// When set, only these fields of each row are rendered.
    pub fields: Option<&'static [&'static str]>,
    /// Further top-level keys of the response kept beside `total` /
    /// `has_more` (for example `counts`, `limit`, `offset`).
    pub extras: &'static [&'static str],
}

/// Watch lists.
const WATCHES: ListSpec = ListSpec {
    keys: watch_api::WATCH_LIST_KEYS,
    plural: "watches",
    fields: None,
    extras: &[],
};

/// Field names never rendered from a response the CLI could not identify.
const SECRET_FIELDS: &[&str] = &["secret", "anthropic_api_key"];

/// Render a list response: its rows plus `total` / `has_more` (and the
/// non-null `spec.extras`).
///
/// JSON and markdown get `{<plural>: [rows], total, has_more, …extras}` with
/// each row as received (projected to `spec.fields` when set). Table and CSV
/// get one flat row per item ([`display_row`]) with `total` / `has_more` and
/// the extras (flattened the same way) stamped on each — or, for an empty
/// page, one summary row — because their generic flattener would otherwise
/// pick a nested array (such as `events`) as the rows. A response whose rows
/// cannot be identified goes through [`render_unrecognised`].
pub(super) fn render_list(output: &OutputConfig, response: &Value, spec: &ListSpec) -> Result<()> {
    let Some(rows) = watch_api::list_rows(response, spec.keys) else {
        return render_unrecognised(output, response, spec.fields);
    };
    let (total, has_more) = watch_api::page_info(response);
    let extras: Map<String, Value> = spec
        .extras
        .iter()
        .filter_map(|key| {
            response
                .get(*key)
                .filter(|v| !v.is_null())
                .map(|v| ((*key).to_owned(), v.clone()))
        })
        .collect();
    let extras = match without_secret_fields(&Value::Object(extras)) {
        Value::Object(clean) => clean,
        _ => Map::new(),
    };
    let rows: Vec<Map<String, Value>> = rows
        .iter()
        .filter_map(Value::as_object)
        .map(|row| project_row(row, spec.fields))
        .collect();
    let value = if matches!(output.format, OutputFormat::Table | OutputFormat::Csv) {
        let extra_cells = display_row(&extras);
        let stamp = |row: &mut Map<String, Value>| {
            for (name, value) in [("total", &total), ("has_more", &has_more)] {
                if let Some(v) = value {
                    row.insert(name.to_owned(), v.clone());
                }
            }
            for (name, value) in &extra_cells {
                row.insert(name.clone(), value.clone());
            }
        };
        if rows.is_empty() {
            let mut summary = Map::new();
            summary.insert(spec.plural.to_owned(), json!(0));
            stamp(&mut summary);
            Value::Object(summary)
        } else {
            Value::Array(
                rows.iter()
                    .map(|row| {
                        let mut flat = display_row(row);
                        stamp(&mut flat);
                        Value::Object(flat)
                    })
                    .collect(),
            )
        }
    } else {
        let mut out = Map::new();
        out.insert(
            spec.plural.to_owned(),
            Value::Array(rows.into_iter().map(Value::Object).collect()),
        );
        for (name, value) in [("total", total), ("has_more", has_more)] {
            if let Some(v) = value {
                out.insert(name.to_owned(), v);
            }
        }
        out.extend(extras);
        Value::Object(out)
    };
    output.render(&value)?;
    Ok(())
}

/// Render a single-object response (details, create, update, pause, …): the
/// object under `key` (or the response itself when it carries an `id`),
/// projected to `fields` when set. A response with no data at all renders
/// `fallback()`; any other unidentified shape goes through
/// [`render_unrecognised`].
pub(super) fn render_single(
    output: &OutputConfig,
    response: &Value,
    key: &str,
    fields: Option<&[&str]>,
    fallback: impl FnOnce() -> Value,
) -> Result<()> {
    match watch_api::single_object(response, key) {
        Some(obj) => render_object(output, &project_row(obj, fields)),
        None if carries_no_data(response) => {
            output.render(&fallback())?;
            Ok(())
        }
        None => render_unrecognised(output, response, fields),
    }
}

/// Render a response whose rows / object could not be identified.
///
/// Never through the generic flattener (which can pick a nested array as the
/// rows) and never around a projection: with `fields` (destinations) only
/// those documented fields of the top-level object are shown; without
/// (watches) the object minus secret-named fields. Either way it is ONE
/// record, via [`render_object`]. When nothing is left to show, the error
/// names the response's top-level keys — names only, never values.
fn render_unrecognised(
    output: &OutputConfig,
    response: &Value,
    fields: Option<&[&str]>,
) -> Result<()> {
    let Some(obj) = response.as_object() else {
        anyhow::bail!("unexpected response shape (not an object)");
    };
    let record = match fields {
        Some(fields) => project_row(obj, Some(fields)),
        None => match without_secret_fields(response) {
            Value::Object(clean) => clean,
            _ => Map::new(),
        },
    };
    if record.is_empty() {
        let keys: Vec<String> = obj.keys().map(|k| k.escape_debug().to_string()).collect();
        anyhow::bail!("unexpected response shape (keys: {})", keys.join(", "));
    }
    render_object(output, &record)
}

/// Render one object: as-is for JSON / markdown, as one flat
/// [`display_row`] for table / CSV.
pub(super) fn render_object(output: &OutputConfig, obj: &Map<String, Value>) -> Result<()> {
    let value = if matches!(output.format, OutputFormat::Table | OutputFormat::Csv) {
        Value::Array(vec![Value::Object(display_row(obj))])
    } else {
        Value::Object(obj.clone())
    };
    output.render(&value)?;
    Ok(())
}

/// `row` projected to `fields`, or unchanged when `fields` is `None`.
///
/// Either way, every secret-named field is then stripped at any depth
/// (ASCII-case-insensitive): an allowlisted field such as `created_by` must
/// not carry a nested secret through.
pub(crate) fn project_row(row: &Map<String, Value>, fields: Option<&[&str]>) -> Map<String, Value> {
    let projected = fields.map_or_else(|| row.clone(), |f| watch_api::project(row, f));
    match without_secret_fields(&Value::Object(projected)) {
        Value::Object(clean) => clean,
        _ => Map::new(),
    }
}

/// One flat row for table / CSV: a nested object becomes `<name>_<field>`
/// columns (`scope_type`, `scope_id`, …), and an array becomes one cell
/// (scalars joined with `, `; anything else as compact JSON).
pub(super) fn display_row(obj: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (name, value) in obj {
        match value {
            Value::Object(inner) => {
                for (inner_name, inner_value) in inner {
                    out.insert(format!("{name}_{inner_name}"), cell(inner_value));
                }
            }
            other => {
                out.insert(name.clone(), cell(other));
            }
        }
    }
    out
}

/// A table / CSV cell: arrays and objects collapse to one string.
fn cell(value: &Value) -> Value {
    match value {
        Value::Array(items) if items.iter().all(is_scalar) => Value::String(
            items
                .iter()
                .map(|item| match item {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect::<Vec<_>>()
                .join(", "),
        ),
        Value::Array(_) | Value::Object(_) => Value::String(value.to_string()),
        other => other.clone(),
    }
}

fn is_scalar(value: &Value) -> bool {
    !matches!(value, Value::Array(_) | Value::Object(_))
}

/// Whether a response carries nothing but envelope bookkeeping.
fn carries_no_data(response: &Value) -> bool {
    match response {
        Value::Object(map) => map
            .keys()
            .all(|k| matches!(k.as_str(), "result" | "current_api_version")),
        Value::Null => true,
        _ => false,
    }
}

/// `value` with every secret-named field removed, at any depth.
pub(super) fn without_secret_fields(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(name, _)| {
                    !SECRET_FIELDS
                        .iter()
                        .any(|secret| name.eq_ignore_ascii_case(secret))
                })
                .map(|(name, v)| (name.clone(), without_secret_fields(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(without_secret_fields).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_row_flattens_one_level_and_joins_arrays() {
        let Value::Object(watch) = json!({
            "id": "ww1",
            "scope": {"type": "workspace", "id": "1000000000000000001"},
            "events": ["added", "moved"],
            "target": null,
            "owner": {"user_id": "u1", "tags": ["a"]}
        }) else {
            unreachable!()
        };
        let row = display_row(&watch);
        assert_eq!(row["scope_type"], "workspace");
        assert_eq!(row["scope_id"], "1000000000000000001");
        assert_eq!(row["events"], "added, moved");
        assert_eq!(row["target"], Value::Null);
        assert_eq!(row["owner_tags"], "a");
        assert!(row.values().all(is_scalar), "{row:?}");
    }

    #[test]
    fn secret_fields_are_removed_at_any_depth() {
        let v =
            json!({"secret": "s", "a": [{"anthropic_api_key": "k", "id": 1}], "b": {"secret": 1}});
        assert_eq!(
            without_secret_fields(&v),
            json!({"a": [{"id": 1}], "b": {}})
        );
    }

    /// A projected destination never carries a nested secret, whatever the
    /// key's case.
    #[test]
    fn projected_records_strip_nested_secrets() {
        let Value::Object(destination) = json!({
            "id": "wx1",
            "created_by": {"user_id": "u1", "Secret": "M", "anthropic_api_key": "K"},
            "allowed_agent_ids": [{"SECRET": "M2", "id": "a1"}]
        }) else {
            unreachable!()
        };
        let row = project_row(
            &destination,
            Some(fastio_cli::api::watch::DESTINATION_FIELDS),
        );
        assert_eq!(
            Value::Object(row),
            json!({
                "id": "wx1",
                "created_by": {"user_id": "u1"},
                "allowed_agent_ids": [{"id": "a1"}]
            })
        );
    }

    #[test]
    fn only_bookkeeping_counts_as_no_data() {
        assert!(carries_no_data(&json!({"result": "yes"})));
        assert!(carries_no_data(&json!({})));
        assert!(!carries_no_data(&json!({"state": "paused"})));
    }

    #[test]
    fn create_outcome_unknown_says_to_list_first() {
        let msg = create_outcome_unknown_message(&WatchScope::Share("1000000000000000002"));
        assert!(msg.contains("may have been created"), "{msg}");
        assert!(msg.contains("Do not simply re-run"), "{msg}");
        assert!(
            msg.contains("fastio watch list --share 1000000000000000002"),
            "{msg}"
        );
    }
}
