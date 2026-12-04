//! `fastio metadata filters …` — saved metadata filters and their reports.
//!
//! `list` / `get` / `create` / `update` / `delete` manage the definitions;
//! `run` shows one page of a report (rows, a count, or groups) and `export`
//! writes the whole report to a file after checking it is complete.

use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::super::CommandContext;
use super::super::confirm::confirm_destructive;
use super::{validate_opaque_id, validate_workspace_id};
use crate::cli::MetadataFilterCommands;
use fastio_cli::api::metadata::{
    self as api_md, FilterParams, ReportExportFormat, ReportParams, ReportSort,
};
use fastio_cli::output::OutputFormat;
use fastio_cli::output::table::labelled_line;

/// Execute a `metadata filters` subcommand.
#[allow(clippy::too_many_lines)]
pub async fn execute(cmd: &MetadataFilterCommands, ctx: &CommandContext<'_>) -> Result<()> {
    match cmd {
        MetadataFilterCommands::List {
            workspace,
            page_size,
            cursor,
        } => {
            validate_workspace_id(workspace)?;
            let client = ctx.build_client()?;
            let value = api_md::list_filters(&client, workspace, *page_size, cursor.as_deref())
                .await
                .context("failed to list saved filters")?;
            ctx.output.render(&value)?;
            // JSON and markdown keep `has_more` / `cursor` in the body; the
            // table/CSV renderers drop them, so say where the next page is.
            if matches!(ctx.output.format, OutputFormat::Table | OutputFormat::Csv)
                && let Some(line) = list_paging_footer(&value)
            {
                print_footer(ctx, &[line]);
            }
            Ok(())
        }
        MetadataFilterCommands::Get {
            workspace,
            filter_id,
        } => {
            validate_ids(workspace, filter_id)?;
            let client = ctx.build_client()?;
            let value = api_md::get_filter(&client, workspace, filter_id)
                .await
                .context("failed to read the saved filter")?;
            ctx.output.render(&value)?;
            Ok(())
        }
        MetadataFilterCommands::Create {
            workspace,
            name,
            description,
            predicate,
            predicate_file,
            projection,
            projection_file,
            template_id,
        } => {
            validate_workspace_id(workspace)?;
            let predicate = read_json_arg(
                predicate.as_deref(),
                predicate_file.as_deref(),
                "--predicate",
            )?
            .context("give the predicate with --predicate or --predicate-file")?;
            let projection = read_projection(projection.as_deref(), projection_file.as_deref())?;
            let params = FilterParams::new(name.clone(), predicate)
                .description(description.clone())
                .projection(projection)
                .template_id(template_id.clone());
            let client = ctx.build_client()?;
            let value = api_md::create_filter(&client, workspace, &params)
                .await
                .context("failed to create the saved filter")?;
            ctx.output.render(&value)?;
            Ok(())
        }
        MetadataFilterCommands::Update {
            workspace,
            filter_id,
            name,
            description,
            clear_description,
            predicate,
            predicate_file,
            projection,
            projection_file,
            clear_projection,
        } => {
            validate_ids(workspace, filter_id)?;
            let new_predicate = read_json_arg(
                predicate.as_deref(),
                predicate_file.as_deref(),
                "--predicate",
            )?;
            let new_projection =
                read_projection(projection.as_deref(), projection_file.as_deref())?;
            let edits = FilterEdits {
                name: name.clone(),
                description: description.clone(),
                clear_description: *clear_description,
                predicate: new_predicate,
                projection: new_projection,
                clear_projection: *clear_projection,
            };
            anyhow::ensure!(
                !edits.is_empty(),
                "nothing to update: give at least one of --name, --description, \
                 --clear-description, --predicate(-file), --projection(-file), --clear-projection"
            );
            let client = ctx.build_client()?;
            // PUT replaces the whole filter: read the current definition at the
            // full detail level and send every field back with the edits applied.
            let current = api_md::get_filter_full(&client, workspace, filter_id)
                .await
                .context("failed to read the saved filter before updating it")?;
            let filter =
                filter_object(&current).context("the server's reply carries no filter object")?;
            let params = edits.apply(api_md::filter_params_from_existing(filter)?);
            let value = api_md::update_filter(&client, workspace, filter_id, &params)
                .await
                .context("failed to update the saved filter")?;
            ctx.output.render(&value)?;
            Ok(())
        }
        MetadataFilterCommands::Delete {
            workspace,
            filter_id,
            yes,
        } => {
            validate_ids(workspace, filter_id)?;
            confirm_destructive(
                "metadata filters delete",
                &format!(
                    "deletes saved filter {filter_id} for everyone in the workspace (its name \
                     stays reserved)"
                ),
                *yes,
            )?;
            let client = ctx.build_client()?;
            api_md::delete_filter(&client, workspace, filter_id)
                .await
                .context("failed to delete the saved filter")?;
            // Delete is idempotent: success does not prove the ID existed.
            ctx.output.render(&json!({
                "filter_id": filter_id,
                "status": "deleted or already absent",
            }))?;
            Ok(())
        }
        MetadataFilterCommands::Run {
            workspace,
            filter_id,
            page_size,
            cursor,
            sort_field,
            sort_metadata_field,
            sort_dir,
            group_by,
            metric,
        } => {
            validate_ids(workspace, filter_id)?;
            let params = ReportParams::new()
                .page_size(*page_size)
                .cursor(cursor.clone())
                .sort(report_sort(
                    sort_field.as_deref(),
                    sort_metadata_field.as_deref(),
                    sort_dir.as_deref(),
                ))
                .group_by(group_by.clone())
                .metric(metric.clone());
            // Validate before building a client so a bad combination costs no
            // request.
            api_md::report_query(&params)?;
            let client = ctx.build_client()?;
            let value = api_md::run_filter_report(&client, workspace, filter_id, &params)
                .await
                .context("failed to run the saved filter's report")?;
            render_report(ctx, &value)
        }
        MetadataFilterCommands::Export {
            workspace,
            filter_id,
            to,
            report_format,
            sort_field,
            sort_metadata_field,
            sort_dir,
        } => {
            validate_ids(workspace, filter_id)?;
            let format = ReportExportFormat::parse(report_format)
                .context("--report-format must be csv, tsv or jsonl")?;
            check_output_path(to)?;
            let sort = report_sort(
                sort_field.as_deref(),
                sort_metadata_field.as_deref(),
                sort_dir.as_deref(),
            );
            let client = ctx.build_client()?;
            let quiet = ctx.output.quiet;
            let summary = api_md::export_filter_report(
                &client,
                workspace,
                filter_id,
                format,
                &sort,
                to,
                |retry| {
                    if !quiet {
                        eprintln!(
                            "{}",
                            labelled_line(
                                "export",
                                &format!(
                                    "{}; retrying in {}s (attempt {})",
                                    retry.reason,
                                    retry.wait.as_secs(),
                                    retry.attempt
                                )
                            )
                        );
                    }
                },
            )
            .await
            .context("failed to export the report")?;
            if summary.capped && !quiet {
                eprintln!(
                    "note: the export stopped at the plan's row cap — {} of {} matching rows \
                     were written",
                    summary.rows, summary.total
                );
            }
            ctx.output.render(&json!({
                "path": to.display().to_string(),
                "format": format.as_str(),
                "rows": summary.rows,
                "total": summary.total,
                "capped": summary.capped,
                "bytes": summary.bytes,
            }))?;
            Ok(())
        }
    }
}

/// Validate a workspace ID and a filter ID before they reach a URL path.
fn validate_ids(workspace: &str, filter_id: &str) -> Result<()> {
    validate_workspace_id(workspace)?;
    validate_opaque_id(filter_id, "filter ID")
}

fn report_sort(
    sort_field: Option<&str>,
    sort_metadata_field: Option<&str>,
    sort_dir: Option<&str>,
) -> ReportSort {
    ReportSort::new()
        .sort_field(sort_field.map(ToOwned::to_owned))
        .sort_metadata_field(sort_metadata_field.map(ToOwned::to_owned))
        .sort_dir(sort_dir.map(ToOwned::to_owned))
}

/// The fields an `update` changes; everything else keeps its current value.
struct FilterEdits {
    name: Option<String>,
    description: Option<String>,
    clear_description: bool,
    predicate: Option<Value>,
    projection: Option<Value>,
    clear_projection: bool,
}

impl FilterEdits {
    fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.description.is_none()
            && !self.clear_description
            && self.predicate.is_none()
            && self.projection.is_none()
            && !self.clear_projection
    }

    /// Apply the edits to the definition read back from the server.
    fn apply(self, mut params: FilterParams) -> FilterParams {
        if let Some(name) = self.name {
            params.name = name;
        }
        if self.clear_description {
            params.description = None;
        } else if let Some(d) = self.description {
            params.description = Some(d);
        }
        if let Some(p) = self.predicate {
            params.predicate = p;
        }
        if self.clear_projection {
            params.projection = None;
        } else if let Some(p) = self.projection {
            params.projection = Some(p);
        }
        params
    }
}

/// The `filter` object of a get/create/update reply.
fn filter_object(reply: &Value) -> Option<&Value> {
    reply
        .get("filter")
        .or_else(|| reply.get("response").and_then(|r| r.get("filter")))
        .filter(|v| v.is_object())
}

/// Parse a JSON option given inline or as a file path. `None` when neither
/// was given.
fn read_json_arg(inline: Option<&str>, file: Option<&Path>, label: &str) -> Result<Option<Value>> {
    let text = match (inline, file) {
        (Some(s), _) => s.to_owned(),
        (None, Some(path)) => std::fs::read_to_string(path)
            .with_context(|| format!("failed to read the {label} file {}", path.display()))?,
        (None, None) => return Ok(None),
    };
    let value =
        serde_json::from_str(&text).with_context(|| format!("{label} is not valid JSON"))?;
    Ok(Some(value))
}

/// Parse `--projection` / `--projection-file`: a JSON object, or a JSON array
/// passed through as-is (the server renders an empty projection as `[]`, so a
/// projection read back with `filters get` must round-trip).
fn read_projection(inline: Option<&str>, file: Option<&Path>) -> Result<Option<Value>> {
    let projection = read_json_arg(inline, file, "--projection")?;
    if let Some(p) = &projection {
        anyhow::ensure!(
            p.is_object() || p.is_array(),
            "--projection must be a JSON object (with `columns`, `scope`, `sort`, …) or a \
             JSON array (an empty projection may be given as `[]`)"
        );
    }
    Ok(projection)
}

/// Refuse a `--to` that is a directory or whose directory does not exist,
/// before any request is made.
fn check_output_path(path: &Path) -> Result<()> {
    anyhow::ensure!(
        !path.is_dir(),
        "--to must be a file path, not a directory: {}",
        path.display()
    );
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        anyhow::ensure!(
            parent.is_dir(),
            "--to's directory does not exist: {}",
            parent.display()
        );
    }
    Ok(())
}

/// Render a report response.
///
/// JSON relays the response untouched. Markdown renders the status fields and
/// the flattened rows together. Table and CSV render only the flattened rows
/// (or groups) on stdout, so CSV stays parseable, and put the paging status on
/// stderr.
fn render_report(ctx: &CommandContext<'_>, value: &Value) -> Result<()> {
    let mode = value.get("mode").and_then(Value::as_str).unwrap_or("rows");
    match ctx.output.format {
        OutputFormat::Json => ctx.output.render(value)?,
        OutputFormat::Table | OutputFormat::Csv => match mode {
            "count" => ctx.output.render(&api_md::report_human_view(value))?,
            "groups" => {
                ctx.output.render(&api_md::flatten_report_groups(value))?;
                print_footer(ctx, &groups_footer(value));
            }
            _ => {
                ctx.output.render(&api_md::flatten_report_rows(value))?;
                print_footer(ctx, &rows_footer(value));
            }
        },
        _ => ctx.output.render(&api_md::report_human_view(value))?,
    }
    Ok(())
}

fn print_footer(ctx: &CommandContext<'_>, lines: &[(&str, String)]) {
    if ctx.output.quiet {
        return;
    }
    for (label, text) in lines {
        eprintln!("{}", labelled_line(label, text));
    }
}

/// The stderr paging line for a `filters list` page, only when another page
/// follows. The end of the list is `has_more: false`, never a short page.
fn list_paging_footer(value: &Value) -> Option<(&'static str, String)> {
    if value.get("has_more").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let text = match value.get("cursor").and_then(Value::as_str) {
        Some(cursor) if !cursor.is_empty() => format!("true; next page: --cursor {cursor}"),
        _ => "true (no cursor returned)".to_owned(),
    };
    Some(("has_more", text))
}

/// A response value as plain text: strings unquoted, `null`/absent as `?`.
fn text(value: &Value, key: &str) -> String {
    match value.get(key) {
        None | Some(Value::Null) => "?".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// The stderr status lines for a rows-mode page. The end of a report is
/// `has_more: false`, never a short page.
fn rows_footer(value: &Value) -> Vec<(&'static str, String)> {
    let capped = value.get("capped").and_then(Value::as_bool) == Some(true);
    let mut lines = vec![(
        "report",
        format!(
            "{} rows on this page; {} matching files in total; row cap {}{}; evaluated {}",
            text(value, "count"),
            text(value, "total"),
            text(value, "cap"),
            if capped {
                " (capped: more files match than the cap allows)"
            } else {
                ""
            },
            text(value, "evaluated_at"),
        ),
    )];
    let has_more = value.get("has_more").and_then(Value::as_bool) == Some(true);
    let paging = match value.get("cursor").and_then(Value::as_str) {
        Some(cursor) if has_more => format!("true; next page: --cursor {cursor}"),
        _ if has_more => "true (no cursor returned)".to_owned(),
        _ => "false (end of report)".to_owned(),
    };
    lines.push(("has_more", paging));
    if let Some(skipped) = value
        .get("columns_skipped")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        let names: Vec<String> = skipped
            .iter()
            .map(|v| v.as_str().map_or_else(|| v.to_string(), ToOwned::to_owned))
            .collect();
        lines.push(("columns not shown", names.join(", ")));
    }
    lines
}

/// The stderr status line for a groups-mode response.
fn groups_footer(value: &Value) -> Vec<(&'static str, String)> {
    let field = |key: &str| {
        value
            .get(key)
            .and_then(|g| g.get("field"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    };
    let groups = value
        .get("items")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let metric = field("metric").map_or_else(String::new, |m| format!(", metric {m}"));
    vec![(
        "report",
        format!(
            "{groups} groups by {}{metric}; {} matching files; evaluated {}",
            field("group").unwrap_or_else(|| "?".to_owned()),
            text(value, "total"),
            text(value, "evaluated_at"),
        ),
    )]
}

#[cfg(test)]
mod tests {
    use super::{FilterEdits, list_paging_footer, read_projection, rows_footer};
    use fastio_cli::api::metadata::FilterParams;
    use serde_json::json;

    fn joined(lines: &[(&str, String)]) -> String {
        lines
            .iter()
            .map(|(l, t)| format!("{l}: {t}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn existing() -> FilterParams {
        let filter = json!({
            "name": "Old", "description": "keep me", "predicate": [],
            "projection": {"columns": [{"field": "a"}], "layout": {"w": 1}}
        });
        fastio_cli::api::metadata::filter_params_from_existing(&filter).expect("valid")
    }

    fn no_edits() -> FilterEdits {
        FilterEdits {
            name: None,
            description: None,
            clear_description: false,
            predicate: None,
            projection: None,
            clear_projection: false,
        }
    }

    #[test]
    fn unspecified_fields_keep_their_values() {
        let edits = FilterEdits {
            name: Some("New".to_owned()),
            ..no_edits()
        };
        assert!(!edits.is_empty());
        let p = edits.apply(existing());
        assert_eq!(p.name, "New");
        assert_eq!(p.description.as_deref(), Some("keep me"));
        assert_eq!(p.predicate, json!([]));
        assert_eq!(
            p.projection.as_ref().map(|v| v["layout"]["w"].clone()),
            Some(json!(1))
        );
    }

    #[test]
    fn clear_flags_remove_description_and_projection() {
        let edits = FilterEdits {
            clear_description: true,
            clear_projection: true,
            ..no_edits()
        };
        let p = edits.apply(existing());
        assert!(p.description.is_none());
        assert!(p.projection.is_none());
        assert!(no_edits().is_empty());
    }

    #[test]
    fn footer_shows_paging_status_and_never_infers_the_end_from_count() {
        // A short page (2 rows of 100) that still has more: the footer must
        // say so and give the cursor.
        let page = json!({
            "mode": "rows", "count": 2, "total": 5000, "cap": 25000, "capped": false,
            "has_more": true, "cursor": "abc", "evaluated_at": "2026-12-01 14:02:11 UTC",
            "columns_skipped": ["old_field"]
        });
        let lines = rows_footer(&page);
        let all = joined(&lines);
        assert!(all.contains("5000"), "{all}");
        assert!(all.contains("25000"), "{all}");
        assert!(all.contains("--cursor abc"), "{all}");
        assert!(all.contains("2026-12-01 14:02:11 UTC"), "{all}");
        assert!(all.contains("old_field"), "{all}");

        let last = json!({"mode": "rows", "count": 0, "total": 0, "cap": 25000,
                          "capped": true, "has_more": false, "cursor": null});
        let all = joined(&rows_footer(&last));
        assert!(all.contains("end of report"), "{all}");
        assert!(all.contains("capped"), "{all}");
    }

    #[test]
    fn list_footer_gives_the_next_cursor_only_while_more_pages_follow() {
        let page = json!({"count": 1, "items": [{"id": "f1"}], "cursor": "c2", "has_more": true});
        let (label, text) = list_paging_footer(&page).expect("a footer while has_more");
        assert_eq!(label, "has_more");
        assert_eq!(text, "true; next page: --cursor c2");

        let no_cursor = json!({"items": [], "cursor": null, "has_more": true});
        let (_, text) = list_paging_footer(&no_cursor).expect("a footer while has_more");
        assert!(text.contains("no cursor returned"), "{text}");

        let last = json!({"items": [{"id": "f1"}], "cursor": null, "has_more": false});
        assert!(list_paging_footer(&last).is_none());
        assert!(list_paging_footer(&json!({"items": []})).is_none());
    }

    #[test]
    fn projection_accepts_an_object_or_an_array_and_refuses_scalars() {
        assert_eq!(
            read_projection(Some(r#"{"columns":[]}"#), None).expect("object"),
            Some(json!({"columns": []}))
        );
        // The server renders an empty projection as `[]`; it round-trips as-is.
        assert_eq!(
            read_projection(Some("[]"), None).expect("empty array"),
            Some(json!([]))
        );
        assert!(read_projection(Some("\"scope\""), None).is_err());
        assert!(read_projection(Some("3"), None).is_err());
        assert!(read_projection(None, None).expect("absent").is_none());
    }

    #[test]
    fn projection_file_accepts_an_empty_array() {
        let path = std::env::temp_dir().join(format!(
            "fastio-projection-{}-{}.json",
            std::process::id(),
            line!()
        ));
        std::fs::write(&path, "[]").expect("write");
        let got = read_projection(None, Some(&path));
        let _ = std::fs::remove_file(&path);
        assert_eq!(got.expect("empty array from a file"), Some(json!([])));
    }
}
