//! Knowledge Map command implementations for `fastio knowledge *`.
//!
//! Thin command surface over [`fastio_cli::api::knowledge`]. Every read is a
//! `200` whose sections carry their own state, so the commands turn states
//! into notes rather than errors: a building, blocked or stale section prints
//! a line and the command exits 0 (non-zero only under `--fail-on-stale`, and
//! only for a stale, unreadable or switched-off map, or a `shelf --all`
//! listing that ended early). HTTP refusals stay errors.
//!
//! Output follows the global `--format`: `json` prints the response as
//! received; `table` and `markdown` print a short report; `csv` prints the
//! report's main rows only, with the notes on stderr so stdout stays one CSV
//! document. `--fields` selects the columns of the report's tables.

use std::io::Write as _;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use crate::cli::KnowledgeCommands;
use fastio_cli::api;
use fastio_cli::api::knowledge as kn;
use fastio_cli::output::markdown::sanitize_inline;
use fastio_cli::output::{OutputConfig, OutputDetail, OutputFormat, csv_output, format, table};

use super::CommandContext;

/// Execute a knowledge subcommand.
pub async fn execute(command: KnowledgeCommands, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        KnowledgeCommands::Map {
            workspace,
            section,
            fail_on_stale,
        } => map(ctx, &workspace, section.as_deref(), fail_on_stale).await,
        KnowledgeCommands::Shelves {
            workspace,
            fail_on_stale,
        } => shelves(ctx, &workspace, fail_on_stale).await,
        KnowledgeCommands::ShelfInfo {
            shelf_id,
            workspace,
            fail_on_stale,
        } => shelf_info(ctx, &workspace, &shelf_id, fail_on_stale).await,
        KnowledgeCommands::Shelf {
            shelf_id,
            workspace,
            limit,
            cursor,
            all,
            fail_on_stale,
        } => {
            let page = PageArgs {
                limit,
                cursor: cursor.as_deref(),
                all,
            };
            shelf(ctx, &workspace, &shelf_id, page, fail_on_stale).await
        }
        KnowledgeCommands::Status { workspace } => status(ctx, &workspace).await,
        KnowledgeCommands::Enable { workspace } => enable(ctx, &workspace).await,
        KnowledgeCommands::Disable { workspace, yes } => disable(ctx, &workspace, yes).await,
    }
}

// ─── Report model ────────────────────────────────────────────────────────────

/// One piece of a human report.
#[derive(Debug, Clone, PartialEq)]
enum Block {
    /// A section heading.
    Heading(String),
    /// A line of report text (table and markdown output only).
    Text(String),
    /// A fact chip (a claim), shown as a bullet.
    Bullet(String),
    /// A state note: part of the report in table and markdown output, on
    /// stderr in JSON and CSV output.
    Notice(String),
    /// Paging help: in the report for table and markdown, on stderr for CSV,
    /// and left out of JSON (the response carries `next_cursor` itself).
    Footer(String),
    /// Rows rendered as a table (`--fields` picks the columns).
    Table(Value),
}

/// A rendered command result: the report, the CSV rows, and what decides the
/// exit status.
#[derive(Debug, Clone, PartialEq, Default)]
struct Report {
    /// The report blocks, in order.
    blocks: Vec<Block>,
    /// The rows `--format csv` prints.
    csv_rows: Vec<Value>,
    /// Knowledge is switched off for the workspace.
    off: bool,
    /// Some data in scope is stale.
    stale: bool,
    /// Some stored snapshot in scope could not be read (`unreadable`).
    unreadable: bool,
    /// A `--all` walk ended early on a page in this state (`state (reason)`),
    /// so the listing is incomplete.
    incomplete: Option<String>,
    /// A `--all` walk stopped at the page bound with pages left, so the
    /// listing is incomplete. Holds the cursor to continue from (empty when
    /// the server sent none).
    truncated: Option<String>,
}

impl Report {
    fn push(&mut self, block: Block) {
        self.blocks.push(block);
    }

    /// The report for a switched-off workspace: one line.
    fn knowledge_off(workspace: &str) -> Self {
        Self {
            blocks: vec![Block::Notice(off_line(workspace))],
            off: true,
            ..Self::default()
        }
    }
}

/// The one line printed when Knowledge is switched off.
fn off_line(workspace: &str) -> String {
    format!(
        "Knowledge is off for this workspace. Turn it on with `fastio knowledge enable --workspace {}`.",
        workspace.trim()
    )
}

/// Apply `--fields` to table rows.
fn project(rows: &Value, fields: Option<&[String]>) -> Value {
    match fields {
        Some(f) => format::filter_fields(rows, Some(f)),
        None => rows.clone(),
    }
}

/// The report as plain text for `--format table`.
fn report_table_text(report: &Report, fields: Option<&[String]>, no_color: bool) -> String {
    let mut out = String::new();
    for (i, block) in report.blocks.iter().enumerate() {
        match block {
            Block::Heading(h) => {
                if i > 0 {
                    out.push('\n');
                }
                out.push_str(&sanitize_inline(h));
            }
            Block::Text(t) | Block::Notice(t) | Block::Footer(t) => {
                out.push_str(&sanitize_inline(t));
            }
            Block::Bullet(t) => {
                out.push_str("  - ");
                out.push_str(&sanitize_inline(t));
            }
            Block::Table(rows) => {
                let rows = project(rows, fields);
                if rows.as_array().is_some_and(Vec::is_empty) {
                    out.push_str("(none)");
                } else {
                    out.push_str(&table::to_text(&rows, no_color, None));
                }
            }
        }
        out.push('\n');
    }
    out
}

/// The report as markdown for `--format markdown`.
fn report_markdown_text(report: &Report, fields: Option<&[String]>) -> String {
    let mut out = String::new();
    let mut prev_bullet = false;
    for block in &report.blocks {
        let is_bullet = matches!(block, Block::Bullet(_));
        if !out.is_empty() {
            out.push_str(if is_bullet && prev_bullet {
                "\n"
            } else {
                "\n\n"
            });
        }
        match block {
            Block::Heading(h) => {
                out.push_str("## ");
                out.push_str(&sanitize_inline(h));
            }
            Block::Text(t) | Block::Footer(t) => out.push_str(&sanitize_inline(t)),
            Block::Notice(t) => {
                out.push_str("> ");
                out.push_str(&sanitize_inline(t));
            }
            Block::Bullet(t) => {
                out.push_str("- ");
                out.push_str(&sanitize_inline(t));
            }
            Block::Table(rows) => {
                let md = fastio_cli::output::markdown::to_markdown(&project(rows, fields));
                out.push_str(md.trim_end_matches('\n'));
            }
        }
        prev_bullet = is_bullet;
    }
    out.push('\n');
    out
}

/// The lines that go to stderr for a machine format: notices, plus footers
/// for CSV.
fn stderr_lines(report: &Report, format: OutputFormat) -> Vec<String> {
    report
        .blocks
        .iter()
        .filter_map(|b| match b {
            Block::Notice(t) => Some(sanitize_inline(t)),
            Block::Footer(t) if format == OutputFormat::Csv => Some(sanitize_inline(t)),
            _ => None,
        })
        .collect()
}

/// Print `report` in the configured format. `raw` is what `--format json`
/// prints.
fn emit(output: &OutputConfig, raw: &Value, report: &Report) -> Result<()> {
    if output.quiet {
        return Ok(());
    }
    let fields = output.fields.as_deref().filter(|f| !f.is_empty());
    match output.format {
        OutputFormat::Table => {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(report_table_text(report, fields, output.no_color).as_bytes())?;
        }
        OutputFormat::Markdown => {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(report_markdown_text(report, fields).as_bytes())?;
        }
        OutputFormat::Csv => {
            for line in stderr_lines(report, OutputFormat::Csv) {
                eprintln!("{line}");
            }
            csv_output::render(&project(&Value::Array(report.csv_rows.clone()), fields))?;
        }
        _ => {
            for line in stderr_lines(report, OutputFormat::Json) {
                eprintln!("{line}");
            }
            output.render(raw)?;
        }
    }
    Ok(())
}

/// Under `--fail-on-stale`, turn a switched-off, stale or unreadable result,
/// or an incomplete `--all` listing (a later page in another state, or the
/// page bound reached with pages left), into a non-zero exit (after the
/// output was printed).
fn check_fail_on_stale(report: &Report, fail_on_stale: bool) -> Result<()> {
    if !fail_on_stale {
        return Ok(());
    }
    if report.off {
        anyhow::bail!("Knowledge is off for this workspace (--fail-on-stale)");
    }
    if report.stale {
        anyhow::bail!("the Knowledge Map data is stale (--fail-on-stale)");
    }
    if report.unreadable {
        anyhow::bail!("the stored Knowledge Map snapshot could not be read (--fail-on-stale)");
    }
    if let Some(state) = &report.incomplete {
        anyhow::bail!(
            "the file listing is incomplete: a later page answered `{}` (--fail-on-stale)",
            sanitize_inline(state)
        );
    }
    if let Some(cursor) = &report.truncated {
        anyhow::bail!(
            "the file listing is incomplete: the walk stopped at the page limit with pages left; \
             {} (--fail-on-stale)",
            sanitize_inline(&resume_hint(cursor))
        );
    }
    Ok(())
}

/// How to continue a `--all` walk that stopped at the page bound.
fn resume_hint(cursor: &str) -> String {
    if cursor.is_empty() {
        "the server sent no cursor to continue from".to_owned()
    } else {
        format!("continue page by page with --cursor {cursor}")
    }
}

/// The stderr warning for a `--all` walk that stopped after `pages` pages
/// with more left; `cursor` is where to continue.
fn truncated_listing_warning(pages: usize, cursor: &str) -> String {
    format!(
        "warning: the listing is incomplete: stopped after {pages} pages with more left; \
         only the files read so far are shown; {}.",
        resume_hint(cursor)
    )
}

/// The stderr warning for a `--all` walk that ended early on a page in
/// `state` (`state (reason)`).
fn incomplete_listing_warning(state: &str) -> String {
    format!(
        "warning: the listing is incomplete: a later page answered `{state}`, so the walk \
         stopped there; only the files read so far are shown."
    )
}

// ─── Value helpers ───────────────────────────────────────────────────────────

/// A scalar as display text, or `-`.
fn text(value: Option<&Value>) -> String {
    value
        .and_then(kn::scalar_text)
        .unwrap_or_else(|| "-".to_owned())
}

/// The strings of a JSON string array.
fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// A byte count as human text, when it is a number (or numeric string).
fn bytes_text(value: Option<&Value>) -> Option<String> {
    let v = value?;
    let n = v
        .as_u64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))?;
    Some(super::download::format_bytes(n))
}

/// Push a card's or the overview's text: sentences, claims, sample statement.
fn push_card_text(report: &mut Report, card: &Value) {
    for sentence in strings(card.get("sentences")) {
        report.push(Block::Text(sentence));
    }
    if let Some(claims) = card.get("claims").and_then(Value::as_array) {
        for claim in claims {
            if let Some(t) = kn::str_field(claim, "text").filter(|t| !t.trim().is_empty()) {
                report.push(Block::Bullet(t.to_owned()));
            }
        }
    }
    if let Some(sample) = kn::str_field(card, "sample_text").filter(|t| !t.trim().is_empty()) {
        report.push(Block::Text(sample.to_owned()));
    }
}

/// The "Updated `as_of` · generation N" header line.
fn header_line(value: &Value) -> String {
    match kn::str_field(value, "as_of") {
        Some(as_of) => format!(
            "Updated {as_of} · generation {}",
            text(value.get("generation"))
        ),
        None => "No map has been published yet.".to_owned(),
    }
}

// ─── Map ─────────────────────────────────────────────────────────────────────

/// Shelf rows: `id, label, form, folder, count, card`.
fn shelf_rows(shelves: &Value) -> Vec<Value> {
    shelves
        .pointer("/data/shelves")
        .and_then(Value::as_array)
        .map(|items| items.iter().map(shelf_row).collect())
        .unwrap_or_default()
}

/// One shelf row.
fn shelf_row(shelf: &Value) -> Value {
    json!({
        "id": text(shelf.get("id")),
        "label": text(shelf.get("label")),
        "form": text(shelf.get("form")),
        "folder": kn::folder_name(shelf.get("folder")),
        "count": shelf.get("count").cloned().unwrap_or(Value::Null),
        "card": kn::card_state(shelf.get("card")),
    })
}

/// Whether any shelf card is withheld for lack of Deep Indexing.
fn any_card_deep_indexing_off(shelves: &Value) -> bool {
    shelves
        .pointer("/data/shelves")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|s| {
                s.get("card")
                    .is_some_and(|c| kn::str_field(c, "reason") == Some("deep_indexing_off"))
            })
        })
}

/// Census kind rows: `kind, files, unique_documents, logical_bytes`.
fn kind_rows(census: &Value) -> Vec<Value> {
    census
        .pointer("/data/kinds")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|k| {
                    json!({
                        "kind": text(k.get("kind")),
                        "files": k.get("files").cloned().unwrap_or(Value::Null),
                        "unique_documents": k.get("unique_documents").cloned().unwrap_or(Value::Null),
                        "logical_bytes": k.get("logical_bytes").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Vocabulary field rows: `name, type, filled, fill_rate, cardinality`.
fn field_rows(vocabulary: &Value) -> Vec<Value> {
    vocabulary
        .pointer("/data/fields")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|f| {
                    json!({
                        "name": text(f.get("name")),
                        "type": text(f.get("type")),
                        "filled": f.get("filled").cloned().unwrap_or(Value::Null),
                        "fill_rate": f.get("fill_rate").cloned().unwrap_or(Value::Null),
                        "cardinality": f.get("cardinality").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Claim rows for CSV: `id, type, text`.
fn claim_rows(card: &Value) -> Vec<Value> {
    card.get("claims")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|c| {
                    json!({
                        "id": text(c.get("id")),
                        "type": text(c.get("type")),
                        "text": text(c.get("text")),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Add one map section to the report. `detailed` adds the tables a
/// single-section view shows.
fn push_section(report: &mut Report, name: &str, section: &Value, detailed: bool) {
    if let Some(note) = kn::describe_envelope(name, section) {
        report.push(Block::Notice(note));
    }
    report.stale |= kn::is_stale(section);
    report.unreadable |= kn::is_unreadable(section);
    let Some(data) = section.get("data").filter(|d| d.is_object()) else {
        return;
    };
    match name {
        "overview" => {
            report.push(Block::Heading("Overview".to_owned()));
            push_card_text(report, data);
        }
        "census" => {
            report.push(Block::Heading("Census".to_owned()));
            let files = data.get("files").unwrap_or(&Value::Null);
            let mut line = format!(
                "{} files ({} unique documents)",
                text(files.get("count")),
                text(files.get("unique_documents"))
            );
            if let Some(size) = bytes_text(files.get("logical_bytes")) {
                line.push_str(", ");
                line.push_str(&size);
            }
            report.push(Block::Text(line));
            report.push(Block::Table(Value::Array(kind_rows(section))));
        }
        "vocabulary" => {
            report.push(Block::Heading("Vocabulary".to_owned()));
            let listed = data
                .get("fields")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let coverage = |key: &str| {
                data.pointer(&format!("/coverage/{key}"))
                    .or_else(|| section.pointer(&format!("/coverage/{key}")))
                    .and_then(kn::scalar_text)
            };
            let fields = coverage("fields_detailed").unwrap_or_else(|| listed.to_string());
            let total = coverage("fields_total").unwrap_or_else(|| listed.to_string());
            let filters = text(data.pointer("/filters/total"));
            report.push(Block::Text(format!(
                "{total} fields ({fields} detailed), {filters} saved filters"
            )));
            if detailed {
                report.push(Block::Table(Value::Array(field_rows(section))));
            }
        }
        "shelves" => {
            let rows = shelf_rows(section);
            report.push(Block::Heading("Shelves".to_owned()));
            report.push(Block::Text(format!(
                "{} shelves, {} prepared files",
                rows.len(),
                text(data.get("member_total"))
            )));
            report.push(Block::Table(Value::Array(rows)));
        }
        _ => {}
    }
}

/// Build the map report. `only` limits it to one section.
fn map_report(value: &Value, workspace: &str, only: Option<&str>) -> Report {
    if kn::is_knowledge_off(value) {
        return Report::knowledge_off(workspace);
    }
    let mut report = Report::default();
    report.push(Block::Text(header_line(value)));
    let names: Vec<&str> = match only {
        Some(name) => vec![name],
        None => kn::MAP_SECTIONS.to_vec(),
    };
    for name in &names {
        if let Some(section) = kn::section(value, name) {
            push_section(&mut report, name, section, only.is_some());
        }
    }
    let overview_noted = kn::section(value, "overview")
        .is_some_and(|o| kn::str_field(o, "reason") == Some("deep_indexing_off"))
        && names.contains(&"overview");
    if !overview_noted
        && names.contains(&"shelves")
        && kn::section(value, "shelves").is_some_and(any_card_deep_indexing_off)
    {
        report.push(Block::Notice(
            "AI summaries need Deep Indexing (uses AI credits).".to_owned(),
        ));
    }
    report.csv_rows = match only {
        Some("census") => kn::section(value, "census").map(kind_rows),
        Some("vocabulary") => kn::section(value, "vocabulary").map(field_rows),
        Some("overview") => kn::section(value, "overview")
            .and_then(|o| o.get("data"))
            .map(claim_rows),
        _ => kn::section(value, "shelves").map(shelf_rows),
    }
    .unwrap_or_default();
    report
}

/// The shelves-only report.
fn shelves_report(value: &Value, workspace: &str) -> Report {
    if kn::is_knowledge_off(value) {
        return Report::knowledge_off(workspace);
    }
    let mut report = Report::default();
    report.push(Block::Text(header_line(value)));
    if let Some(section) = kn::section(value, "shelves") {
        if let Some(note) = kn::describe_envelope("shelves", section) {
            report.push(Block::Notice(note));
        }
        report.stale |= kn::is_stale(section);
        report.unreadable |= kn::is_unreadable(section);
        let rows = shelf_rows(section);
        report.push(Block::Table(Value::Array(rows.clone())));
        if any_card_deep_indexing_off(section) {
            report.push(Block::Notice(
                "AI summaries need Deep Indexing (uses AI credits).".to_owned(),
            ));
        }
        report.csv_rows = rows;
    }
    report
}

/// Build a client for the Knowledge reads. No `?output=` is sent: the
/// Knowledge routes take no parameters beyond the nodes paging.
fn read_client(ctx: &CommandContext<'_>) -> Result<fastio_cli::client::ApiClient> {
    super::build_client_with_detail(
        ctx.api_base,
        ctx.profile_name,
        ctx.flag_token,
        ctx.config_dir,
        None,
    )
}

/// `knowledge map`.
async fn map(
    ctx: &CommandContext<'_>,
    workspace: &str,
    section: Option<&str>,
    fail_on_stale: bool,
) -> Result<()> {
    let client = read_client(ctx)?;
    let value = kn::get_map(&client, workspace)
        .await
        .context("failed to read the Knowledge Map")?;
    let report = map_report(&value, workspace, section);
    let raw = match section {
        Some(name) => kn::section(&value, name).cloned().unwrap_or(Value::Null),
        None => value.clone(),
    };
    emit(ctx.output, &raw, &report)?;
    check_fail_on_stale(&report, fail_on_stale)
}

/// `knowledge shelves`.
async fn shelves(ctx: &CommandContext<'_>, workspace: &str, fail_on_stale: bool) -> Result<()> {
    let client = read_client(ctx)?;
    let value = kn::get_map(&client, workspace)
        .await
        .context("failed to read the Knowledge Map")?;
    let report = shelves_report(&value, workspace);
    let raw = kn::section(&value, "shelves")
        .cloned()
        .unwrap_or_else(|| value.clone());
    emit(ctx.output, &raw, &report)?;
    check_fail_on_stale(&report, fail_on_stale)
}

// ─── One shelf ───────────────────────────────────────────────────────────────

/// Profile field rows: `name, type, filled, values`.
fn profile_field_rows(profile: &Value) -> Vec<Value> {
    profile
        .get("fields")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|f| {
                    json!({
                        "name": text(f.get("name")),
                        "type": text(f.get("type")),
                        "filled": f.get("filled").cloned().unwrap_or(Value::Null),
                        "values": field_values(f),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A field's top values (`value (files), …`) or range (`min to max`).
fn field_values(field: &Value) -> String {
    if let Some(top) = field.get("top_values").and_then(Value::as_array) {
        return top
            .iter()
            .map(|t| format!("{} ({})", text(t.get("value")), text(t.get("files"))))
            .collect::<Vec<_>>()
            .join(", ");
    }
    if let Some(range) = field.get("range").filter(|r| r.is_object()) {
        return format!("{} to {}", text(range.get("min")), text(range.get("max")));
    }
    kn::str_field(field, "values_state")
        .unwrap_or_default()
        .to_owned()
}

/// Add a shelf's profile to the report.
fn push_profile(report: &mut Report, profile: &Value) {
    report.push(Block::Heading("Profile".to_owned()));
    if let Some(folder) = profile
        .get("folder_concentration")
        .filter(|f| f.is_object())
    {
        report.push(Block::Text(format!(
            "main folder: {} ({} files)",
            text(folder.get("folder_name")),
            text(folder.get("files"))
        )));
    }
    if let Some(kinds) = profile.get("kind_mix").and_then(Value::as_array) {
        let mix: Vec<String> = kinds
            .iter()
            .map(|k| format!("{} {}", text(k.get("kind")), text(k.get("files"))))
            .collect();
        if !mix.is_empty() {
            report.push(Block::Text(format!("kinds: {}", mix.join(", "))));
        }
    }
    if let Some(range) = profile.get("modified_range").filter(|r| r.is_object()) {
        report.push(Block::Text(format!(
            "modified: {} to {}",
            text(range.get("min")),
            text(range.get("max"))
        )));
    }
    let fields = profile_field_rows(profile);
    if !fields.is_empty() {
        report.push(Block::Table(Value::Array(fields)));
    }
}

/// Build the one-shelf report.
fn shelf_info_report(value: &Value, workspace: &str) -> Report {
    if kn::is_knowledge_off(value) {
        return Report::knowledge_off(workspace);
    }
    let mut report = Report::default();
    if let Some(note) = kn::describe_envelope("shelf", value) {
        report.push(Block::Notice(note));
    }
    report.stale |= kn::is_stale(value);
    report.unreadable |= kn::is_unreadable(value);
    let Some(shelf) = value.get("shelf").filter(|s| s.is_object()) else {
        if report.blocks.is_empty() {
            report.push(Block::Notice("No shelf data.".to_owned()));
        }
        return report;
    };
    report.push(Block::Heading(text(shelf.get("label"))));
    let mut line = format!(
        "id: {} · form: {} · files: {}",
        text(shelf.get("id")),
        text(shelf.get("form")),
        text(shelf.get("count"))
    );
    let folder = kn::folder_name(shelf.get("folder"));
    if !folder.is_empty() {
        line.push_str(" · folder: ");
        line.push_str(&folder);
    }
    report.push(Block::Text(line));
    let card = shelf.get("card").filter(|c| c.is_object());
    report.push(Block::Text(format!("card: {}", kn::card_state(card))));
    if let Some(card) = card {
        if kn::str_field(card, "reason") == Some("deep_indexing_off") {
            report.push(Block::Notice(
                "AI summaries need Deep Indexing (uses AI credits).".to_owned(),
            ));
        }
        push_card_text(&mut report, card);
    }
    if let Some(profile) = shelf.get("profile").filter(|p| p.is_object()) {
        push_profile(&mut report, profile);
    }
    report.csv_rows = vec![shelf_row(shelf)];
    report
}

/// `knowledge shelf-info`.
async fn shelf_info(
    ctx: &CommandContext<'_>,
    workspace: &str,
    shelf_id: &str,
    fail_on_stale: bool,
) -> Result<()> {
    let client = read_client(ctx)?;
    let value = kn::get_shelf(&client, workspace, shelf_id)
        .await
        .with_context(|| format!("failed to read shelf {}", shelf_id.trim()))?;
    let report = shelf_info_report(&value, workspace);
    emit(ctx.output, &value, &report)?;
    check_fail_on_stale(&report, fail_on_stale)
}

// ─── Shelf files ─────────────────────────────────────────────────────────────

/// Paging flags of `knowledge shelf`.
#[derive(Debug, Clone, Copy)]
struct PageArgs<'a> {
    /// Files per page.
    limit: Option<u32>,
    /// Start from this cursor.
    cursor: Option<&'a str>,
    /// Follow every page.
    all: bool,
}

/// File rows: `id, name, size, modified, mimetype`.
fn node_rows(page: &Value) -> Vec<Value> {
    page.get("nodes")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|n| {
                    json!({
                        "id": text(n.get("id")),
                        "name": text(n.get("name")),
                        "size": n.get("size").cloned().unwrap_or(Value::Null),
                        "modified": text(n.get("updated")),
                        "mimetype": text(n.get("mimetype")),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The stderr warning for a page flagged `changed_since_map`, or `None`.
fn changed_since_map_warning(page: &Value) -> Option<String> {
    if page.get("changed_since_map") != Some(&Value::Bool(true)) {
        return None;
    }
    let as_of = page
        .pointer("/map/as_of")
        .and_then(Value::as_str)
        .unwrap_or("an unknown time");
    Some(format!(
        "warning: the workspace changed since the map at {as_of}; counts may differ."
    ))
}

/// Build the shelf-files report for one page (or a merged `--all` walk).
fn shelf_nodes_report(page: &Value, workspace: &str, all: bool) -> Report {
    if kn::is_knowledge_off(page) {
        return Report::knowledge_off(workspace);
    }
    let mut report = Report::default();
    if let Some(note) = kn::describe_envelope("shelf", page) {
        report.push(Block::Notice(note));
    }
    report.stale |= page.get("map").is_some_and(kn::is_stale);
    report.unreadable |= kn::is_unreadable(page) || page.get("map").is_some_and(kn::is_unreadable);
    let rows = node_rows(page);
    if let Some(shelf) = page.get("shelf").filter(|s| s.is_object()) {
        let scope = if all { "files" } else { "files on this page" };
        report.push(Block::Text(format!(
            "{} · {} {scope} (map count {})",
            text(shelf.get("label")),
            rows.len(),
            text(shelf.get("map_count"))
        )));
    }
    report.push(Block::Table(Value::Array(rows.clone())));
    if let Some(next) = kn::next_cursor(page) {
        report.push(Block::Footer(format!("next page: --cursor {next}")));
    }
    report.csv_rows = rows;
    report
}

/// `knowledge shelf`.
async fn shelf(
    ctx: &CommandContext<'_>,
    workspace: &str,
    shelf_id: &str,
    page_args: PageArgs<'_>,
    fail_on_stale: bool,
) -> Result<()> {
    let client = read_client(ctx)?;
    let mut incomplete = None;
    let mut truncated = None;
    let page = if page_args.all {
        let walk = kn::all_shelf_nodes(
            &client,
            workspace,
            shelf_id,
            Some(page_args.limit.unwrap_or(kn::NODES_LIMIT_MAX)),
            kn::MAX_ALL_PAGES,
        )
        .await
        .with_context(|| format!("failed to list the files on shelf {}", shelf_id.trim()))?;
        if !ctx.output.quiet && walk.restarted {
            eprintln!(
                "note: the map was regenerated during the listing, so it restarted once from the first page."
            );
        }
        if walk.truncated {
            let cursor = kn::next_cursor(&walk.merged).unwrap_or_default().to_owned();
            if !ctx.output.quiet {
                eprintln!(
                    "{}",
                    sanitize_inline(&truncated_listing_warning(walk.pages, &cursor))
                );
            }
            truncated = Some(cursor);
        }
        if !ctx.output.quiet
            && let Some(state) = &walk.incomplete
        {
            eprintln!("{}", sanitize_inline(&incomplete_listing_warning(state)));
        }
        incomplete = walk.incomplete;
        walk.merged
    } else {
        kn::get_shelf_nodes(
            &client,
            workspace,
            shelf_id,
            page_args.limit,
            page_args.cursor,
        )
        .await
        .with_context(|| format!("failed to list the files on shelf {}", shelf_id.trim()))?
    };
    if !ctx.output.quiet
        && let Some(warning) = changed_since_map_warning(&page)
    {
        eprintln!("{}", sanitize_inline(&warning));
    }
    let mut report = shelf_nodes_report(&page, workspace, page_args.all);
    report.incomplete = incomplete;
    report.truncated = truncated;
    emit(ctx.output, &page, &report)?;
    check_fail_on_stale(&report, fail_on_stale)
}

// ─── Status and the switch ───────────────────────────────────────────────────

/// The workspace object inside a details response.
fn workspace_object(details: &Value) -> &Value {
    details
        .get("workspace")
        .filter(|w| w.is_object())
        .unwrap_or(details)
}

/// The status summary built from the workspace object.
fn status_value(workspace: &Value, workspace_ref: &str) -> Value {
    let knowledge = kn::workspace_knowledge_on(workspace);
    let deep_indexing = kn::loose_bool(workspace.get(api::DEEP_INDEXING_FORM_KEY));
    let metadata_extraction = kn::loose_bool(workspace.get("metadata_extraction"));
    let can_use_metadata = kn::loose_bool(workspace.pointer("/capabilities/can_use_metadata"));
    // `allowed`, `paused_by_org` or `workspace_not_allowed`; absent on
    // responses that do not carry it.
    let summaries_policy = workspace
        .pointer("/capabilities/ai_policy_state/summaries")
        .and_then(Value::as_str);
    json!({
        "workspace": workspace
            .get("id")
            .and_then(kn::scalar_text)
            .unwrap_or_else(|| workspace_ref.trim().to_owned()),
        "knowledge": knowledge,
        "deep_indexing": deep_indexing,
        "metadata_extraction": metadata_extraction,
        "can_use_metadata": can_use_metadata,
        "ai_summaries_policy": summaries_policy,
        "summary": status_summary(
            knowledge,
            deep_indexing,
            can_use_metadata,
            summaries_policy,
            workspace_ref,
        ),
    })
}

/// The one-line reading of the switch and its prerequisites.
fn status_summary(
    knowledge: bool,
    deep_indexing: Option<bool>,
    can_use_metadata: Option<bool>,
    summaries_policy: Option<&str>,
    workspace_ref: &str,
) -> String {
    if !knowledge {
        return format!(
            "Knowledge is off: nothing is built or billed. Turn it on with `fastio knowledge enable --workspace {}`.",
            workspace_ref.trim()
        );
    }
    let mut line = match (deep_indexing, summaries_policy) {
        (Some(true), Some("paused_by_org")) => {
            "Map on; Deep Indexing on, but AI summaries are paused by the organization's AI \
             policy."
                .to_owned()
        }
        (Some(true), Some("workspace_not_allowed")) => {
            "Map on; Deep Indexing on, but AI summaries are paused: the organization's AI \
             policy does not allow this workspace."
                .to_owned()
        }
        // Credits are not visible here, so an allowed (or unreported) policy
        // still does not mean summaries are being generated.
        (Some(true), _) => {
            "Map on; Deep Indexing on: AI summaries are generated when the organization's AI \
             policy and credits allow, and are billed to the organization's AI credits."
                .to_owned()
        }
        (Some(false), _) => "Map on; AI summaries off: Deep Indexing is off.".to_owned(),
        (None, _) => "Map on; Deep Indexing state unknown.".to_owned(),
    };
    if can_use_metadata == Some(false) {
        line.push_str(" Vocabulary unavailable: the metadata feature or policy is off.");
    }
    line.push_str(" (Needs a paid plan on an organization-owned workspace.)");
    line
}

/// Build a client that reads workspace details at the `standard` level,
/// where `knowledge`, `intelligence`, `metadata_extraction` and
/// `capabilities` appear.
fn details_client(ctx: &CommandContext<'_>) -> Result<fastio_cli::client::ApiClient> {
    super::build_client_with_detail(
        ctx.api_base,
        ctx.profile_name,
        ctx.flag_token,
        ctx.config_dir,
        Some(OutputDetail::Standard),
    )
}

/// `knowledge status`.
async fn status(ctx: &CommandContext<'_>, workspace: &str) -> Result<()> {
    let client = details_client(ctx)?;
    let details = api::workspace::get_workspace(&client, workspace)
        .await
        .context("failed to get workspace details")?;
    let value = status_value(workspace_object(&details), workspace);
    ctx.output.render(&value)?;
    Ok(())
}

/// The stderr notes printed after `knowledge enable`.
fn enable_notes(deep_indexing: Option<bool>) -> Vec<String> {
    let mut notes = vec![
        "note: if the map was not cleared yet it simply continues; otherwise it is rebuilt from \
         scratch, reading `building` / `index_pending` until then."
            .to_owned(),
    ];
    notes.push(match deep_indexing {
        Some(false) => "note: Deep Indexing is off, so no AI summaries are generated or billed; \
                        the map itself is free."
            .to_owned(),
        _ => "note: with Deep Indexing on, AI summaries (shelf cards and the overview) are \
              generated when the organization's AI policy and credits allow, and are billed \
              to the organization's AI credits (again if the map was already cleared)."
            .to_owned(),
    });
    notes
}

/// The stderr notes printed after `knowledge disable`.
fn disable_notes(workspace: &str) -> Vec<String> {
    vec![format!(
        "note: turn it back on with `fastio knowledge enable --workspace {}`; if the map was \
         already deleted it is rebuilt and its AI summaries are billed again.",
        workspace.trim()
    )]
}

/// `knowledge enable`.
async fn enable(ctx: &CommandContext<'_>, workspace: &str) -> Result<()> {
    let client = details_client(ctx)?;
    // Best effort: only used to word the billing note.
    let deep_indexing = api::workspace::get_workspace(&client, workspace)
        .await
        .ok()
        .and_then(|d| kn::loose_bool(workspace_object(&d).get(api::DEEP_INDEXING_FORM_KEY)));
    kn::set_knowledge(&client, workspace, true)
        .await
        .context("failed to turn Knowledge on")?;
    if !ctx.output.quiet {
        for note in enable_notes(deep_indexing) {
            eprintln!("{note}");
        }
    }
    ctx.output
        .render(&json!({"workspace": workspace.trim(), "knowledge": true}))?;
    Ok(())
}

/// `knowledge disable`.
async fn disable(ctx: &CommandContext<'_>, workspace: &str, yes: bool) -> Result<()> {
    super::confirm::confirm_destructive(
        "knowledge disable",
        &format!(
            "turns the Knowledge Map off for workspace {}: it stops updating, reads report it \
             off, and the stored map and its AI text are deleted on the next background pass",
            workspace.trim()
        ),
        yes,
    )?;
    let client = ctx.build_client()?;
    kn::set_knowledge(&client, workspace, false)
        .await
        .context("failed to turn Knowledge off")?;
    if !ctx.output.quiet {
        for note in disable_notes(workspace) {
            eprintln!("{note}");
        }
    }
    ctx.output
        .render(&json!({"workspace": workspace.trim(), "knowledge": false}))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map_fixture() -> Value {
        json!({
            "result": true, "instance_id": "1234567890123456789", "enabled": true,
            "generation": 7, "source_revision": 1832, "as_of": "2026-12-01 14:02:11 UTC",
            "sections": {
                "census": {"state": "available", "reason": null, "as_of": "2026-12-01 14:02:11 UTC",
                    "freshness": "fresh",
                    "data": {"files": {"count": 5212, "unique_documents": 4980, "logical_bytes": 18_233_412_096_u64},
                             "kinds": [{"kind": "document", "files": 4100, "unique_documents": 3950, "logical_bytes": 9_120_331_776_u64}]}},
                "vocabulary": {"state": "blocked", "reason": "policy", "freshness": "blocked", "data": null},
                "shelves": {"state": "available", "reason": null, "freshness": "fresh",
                    "data": {"member_total": 4100, "shelves": [{
                        "id": "ks3f0c9a1b2d4e5f60718a", "label": "Supplier invoices", "form": "class",
                        "folder": null, "count": 412,
                        "card": {"state": "blocked", "reason": "deep_indexing_off", "label_source": "deterministic",
                                 "claims": [{"id": "kc.1", "type": "count", "text": "412 files"}]}}]}},
                "overview": {"state": "blocked", "reason": "deep_indexing_off", "freshness": "blocked", "data": null}
            }
        })
    }

    fn off_fixture() -> Value {
        let section = json!({"state": "unavailable", "reason": "knowledge_off", "generation": null,
            "source_revision": null, "as_of": null, "freshness": null, "coverage": null, "data": null});
        json!({"result": true, "instance_id": "1", "enabled": false, "generation": null,
            "source_revision": null, "as_of": null,
            "sections": {"census": section, "vocabulary": section, "shelves": section, "overview": section}})
    }

    fn notices(report: &Report) -> Vec<String> {
        report
            .blocks
            .iter()
            .filter_map(|b| match b {
                Block::Notice(t) => Some(t.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn map_report_has_header_census_and_shelf_rows() {
        let report = map_report(&map_fixture(), "ws", None);
        assert!(!report.off && !report.stale);
        assert_eq!(
            report.blocks[0],
            Block::Text("Updated 2026-12-01 14:02:11 UTC · generation 7".to_owned())
        );
        let text = report_table_text(&report, None, true);
        assert!(
            text.contains("5212 files (4980 unique documents), 16.98 GB"),
            "{text}"
        );
        assert!(text.contains("Supplier invoices"), "{text}");
        assert!(text.contains("blocked (deep_indexing_off)"), "{text}");
        assert_eq!(report.csv_rows.len(), 1);
        assert_eq!(report.csv_rows[0]["id"], "ks3f0c9a1b2d4e5f60718a");
        assert_eq!(report.csv_rows[0]["card"], "blocked (deep_indexing_off)");
    }

    #[test]
    fn deep_indexing_off_prints_the_note_once() {
        let report = map_report(&map_fixture(), "ws", None);
        let n = notices(&report);
        let di: Vec<_> = n
            .iter()
            .filter(|t| t.contains("AI summaries need Deep Indexing (uses AI credits)."))
            .collect();
        assert_eq!(di.len(), 1, "{n:?}");
        assert!(n.iter().any(|t| t.starts_with("vocabulary:")), "{n:?}");
        // Shelves alone still carry the note via the cards.
        let shelves = shelves_report(&map_fixture(), "ws");
        assert!(
            notices(&shelves)
                .iter()
                .any(|t| t.contains("need Deep Indexing")),
        );
    }

    #[test]
    fn knowledge_off_is_one_line_and_not_an_error_by_default() {
        let report = map_report(&off_fixture(), "my-ws", None);
        assert!(report.off);
        assert_eq!(
            report.blocks,
            vec![Block::Notice(
                "Knowledge is off for this workspace. Turn it on with `fastio knowledge enable --workspace my-ws`."
                    .to_owned()
            )]
        );
        assert!(check_fail_on_stale(&report, false).is_ok());
        assert!(check_fail_on_stale(&report, true).is_err());
    }

    #[test]
    fn stale_sections_fail_only_under_the_flag() {
        let mut v = map_fixture();
        v["sections"]["shelves"]["state"] = json!("stale");
        v["sections"]["shelves"]["reason"] = json!("read_failed");
        v["sections"]["shelves"]["as_of"] = json!("2026-11-30 01:00:00 UTC");
        let report = map_report(&v, "ws", None);
        assert!(report.stale);
        assert!(
            notices(&report)
                .iter()
                .any(|t| t.contains("read_failed") && t.contains("2026-11-30 01:00:00 UTC"))
        );
        assert!(check_fail_on_stale(&report, false).is_ok());
        assert!(check_fail_on_stale(&report, true).is_err());
        // A stale section outside `--section` does not count.
        let census_only = map_report(&v, "ws", Some("census"));
        assert!(!census_only.stale);
    }

    /// The vocabulary line counts from `coverage` when the server sends it:
    /// `fields` is not the detailed count.
    #[test]
    fn vocabulary_counts_come_from_coverage() {
        let fields: Vec<Value> = (0..138)
            .map(|i| json!({"field": format!("f{i}")}))
            .collect();
        let mut v = map_fixture();
        v["sections"]["vocabulary"] = json!({"state": "available", "reason": null,
            "freshness": "fresh",
            "coverage": {"fields_total": 138, "fields_detailed": 56},
            "data": {"fields": fields, "filters": {"total": 3}}});
        let text = report_table_text(&map_report(&v, "ws", Some("vocabulary")), None, true);
        assert!(
            text.contains("138 fields (56 detailed), 3 saved filters"),
            "{text}"
        );
        // Coverage inside `data` works too; without coverage the listed
        // fields are the fallback for both numbers.
        v["sections"]["vocabulary"]["coverage"] = Value::Null;
        v["sections"]["vocabulary"]["data"]["coverage"] =
            json!({"fields_total": 200, "fields_detailed": 12});
        let text = report_table_text(&map_report(&v, "ws", Some("vocabulary")), None, true);
        assert!(text.contains("200 fields (12 detailed)"), "{text}");
        v["sections"]["vocabulary"]["data"]["coverage"] = Value::Null;
        let text = report_table_text(&map_report(&v, "ws", Some("vocabulary")), None, true);
        assert!(text.contains("138 fields (138 detailed)"), "{text}");
    }

    #[test]
    fn unreadable_fails_only_under_the_flag() {
        let mut v = map_fixture();
        v["sections"]["shelves"]["state"] = json!("unreadable");
        let report = map_report(&v, "ws", None);
        assert!(report.unreadable && !report.stale);
        assert!(check_fail_on_stale(&report, false).is_ok());
        assert!(check_fail_on_stale(&report, true).is_err());
        let page = json!({"state": "unreadable", "reason": null, "shelf": null, "nodes": [],
            "next_cursor": null});
        let report = shelf_nodes_report(&page, "ws", true);
        assert!(report.unreadable);
        assert!(check_fail_on_stale(&report, true).is_err());
    }

    #[test]
    fn incomplete_listing_fails_only_under_the_flag() {
        let report = Report {
            incomplete: Some("blocked (policy)".to_owned()),
            ..Report::default()
        };
        assert!(check_fail_on_stale(&report, false).is_ok());
        let err = check_fail_on_stale(&report, true).expect_err("incomplete");
        assert!(err.to_string().contains("blocked (policy)"), "{err}");
        let warning = incomplete_listing_warning("blocked (policy)");
        assert!(
            warning.contains("incomplete") && warning.contains("blocked (policy)"),
            "{warning}"
        );
    }

    #[test]
    fn listing_cut_at_the_page_bound_fails_under_the_flag_and_names_the_cursor() {
        let report = Report {
            truncated: Some("cur-42".to_owned()),
            ..Report::default()
        };
        assert!(check_fail_on_stale(&report, false).is_ok());
        let err = check_fail_on_stale(&report, true).expect_err("truncated");
        let err = err.to_string();
        assert!(
            err.contains("incomplete") && err.contains("--cursor cur-42"),
            "{err}"
        );
        let warning = truncated_listing_warning(20, "cur-42");
        assert!(
            warning.contains("incomplete")
                && warning.contains("20 pages")
                && warning.contains("--cursor cur-42"),
            "{warning}"
        );
        let no_cursor = Report {
            truncated: Some(String::new()),
            ..Report::default()
        };
        assert!(check_fail_on_stale(&no_cursor, true).is_err());
    }

    #[test]
    fn building_state_is_a_note() {
        let mut v = map_fixture();
        v["sections"]["census"] =
            json!({"state": "unavailable", "reason": "building", "data": null});
        let report = map_report(&v, "ws", Some("census"));
        assert!(notices(&report)[0].starts_with("census: building"));
        assert!(check_fail_on_stale(&report, true).is_ok());
    }

    #[test]
    fn section_csv_rows_follow_the_section() {
        let report = map_report(&map_fixture(), "ws", Some("census"));
        assert_eq!(report.csv_rows[0]["kind"], "document");
    }

    #[test]
    fn markdown_report_renders_table_and_notes() {
        let report = map_report(&map_fixture(), "ws", None);
        let md = report_markdown_text(&report, None);
        assert!(md.contains("## Shelves"), "{md}");
        assert!(
            md.contains("| id |") || md.contains("|id|") || md.contains("| id"),
            "{md}"
        );
        assert!(md.contains("> vocabulary:"), "{md}");
    }

    #[test]
    fn fields_select_table_columns() {
        let report = map_report(&map_fixture(), "ws", Some("shelves"));
        let f = vec!["id".to_owned(), "count".to_owned()];
        let text = report_table_text(&report, Some(&f), true);
        assert!(text.contains("ks3f0c9a1b2d4e5f60718a"));
        assert!(!text.contains("deep_indexing_off)"), "{text}");
    }

    #[test]
    fn shelf_info_report_shows_profile() {
        let v = json!({"result": true, "state": "available", "reason": null, "freshness": "fresh",
            "shelf": {"id": "ks1", "label": "Invoices", "form": "class", "count": 412,
                "card": {"state": "available", "label_source": "ai", "sentences": ["Kept in Finance."],
                         "claims": [{"text": "412 files"}], "sample_text": "Based on a sample of 25 of 412 files"},
                "profile": {"folder_concentration": {"folder_id": "f1", "folder_name": "Finance", "files": 300},
                    "kind_mix": [{"kind": "document", "files": 400}],
                    "modified_range": {"min": "2025-01-02", "max": "2026-11-30"},
                    "fields": [{"name": "category", "type": "string", "filled": 400,
                                "top_values": [{"value": "Legal", "files": 300}]}]}}});
        let report = shelf_info_report(&v, "ws");
        let text = report_table_text(&report, None, true);
        for needle in [
            "Invoices",
            "card: ai",
            "Kept in Finance.",
            "- 412 files",
            "main folder: Finance (300 files)",
            "kinds: document 400",
            "modified: 2025-01-02 to 2026-11-30",
            "Legal (300)",
        ] {
            assert!(text.contains(needle), "missing {needle}: {text}");
        }
    }

    #[test]
    fn shelf_info_off_and_no_data() {
        let off = json!({"result": true, "state": "unavailable", "reason": "knowledge_off", "shelf": null});
        assert!(shelf_info_report(&off, "ws").off);
        let blocked =
            json!({"result": true, "state": "blocked", "reason": "policy", "shelf": null});
        let r = shelf_info_report(&blocked, "ws");
        assert!(!r.off);
        assert!(notices(&r)[0].contains("AI policy"));
    }

    #[test]
    fn node_page_rows_and_warning() {
        let page = json!({"result": true, "state": "available", "reason": null,
            "map": {"generation": 7, "as_of": "2026-12-01 14:02:11 UTC", "freshness": "fresh"},
            "shelf": {"id": "ks1", "label": "Invoice", "map_count": 412},
            "changed_since_map": true,
            "nodes": [{"id": "n1", "name": "a.pdf", "size": 10, "updated": "2026-11-28 09:14:02 UTC",
                       "parent_id": "root", "mimetype": "application/pdf", "changed_since_map": true}],
            "next_cursor": "c2"});
        let report = shelf_nodes_report(&page, "ws", false);
        assert_eq!(
            report.csv_rows,
            vec![json!({"id": "n1", "name": "a.pdf", "size": 10,
                "modified": "2026-11-28 09:14:02 UTC", "mimetype": "application/pdf"})]
        );
        assert!(
            report
                .blocks
                .contains(&Block::Footer("next page: --cursor c2".to_owned()))
        );
        assert_eq!(
            changed_since_map_warning(&page).as_deref(),
            Some(
                "warning: the workspace changed since the map at 2026-12-01 14:02:11 UTC; counts may differ."
            )
        );
        let mut clean = page.clone();
        clean["changed_since_map"] = json!(false);
        assert_eq!(changed_since_map_warning(&clean), None);
        // JSON keeps notices on stderr but never the paging footer.
        assert!(stderr_lines(&report, OutputFormat::Json).is_empty());
        assert_eq!(stderr_lines(&report, OutputFormat::Csv).len(), 1);
    }

    #[test]
    fn stale_node_page_counts_as_stale() {
        let page = json!({"result": true, "state": "available",
            "map": {"as_of": "x", "freshness": "stale"}, "shelf": {"id": "ks1"}, "nodes": [], "next_cursor": null});
        assert!(shelf_nodes_report(&page, "ws", true).stale);
    }

    #[test]
    fn status_reads_absent_knowledge_as_on() {
        let ws = json!({"id": "1234567890123456789", "intelligence": false,
            "metadata_extraction": true, "capabilities": {"can_use_metadata": false}});
        let v = status_value(&ws, "1234567890123456789");
        assert_eq!(v["knowledge"], true);
        assert_eq!(v["deep_indexing"], false);
        let summary = v["summary"].as_str().unwrap_or_default();
        assert!(
            summary.starts_with("Map on; AI summaries off: Deep Indexing is off."),
            "{summary}"
        );
        assert!(summary.contains("Vocabulary unavailable"), "{summary}");

        let off = status_value(&json!({"knowledge": false}), "my-ws");
        assert_eq!(off["knowledge"], false);
        assert!(
            off["summary"]
                .as_str()
                .unwrap_or_default()
                .contains("fastio knowledge enable --workspace my-ws")
        );
        // The details envelope is unwrapped.
        let details = json!({"result": "yes", "workspace": {"knowledge": false}});
        assert_eq!(workspace_object(&details)["knowledge"], false);
    }

    #[test]
    fn status_with_deep_indexing_on_never_claims_summaries_are_running() {
        let on = |policy: Value| {
            let ws = json!({"id": "1234567890123456789", "intelligence": true,
                "capabilities": {"can_use_metadata": true, "ai_policy_state": policy}});
            status_value(&ws, "1234567890123456789")
        };
        let allowed = on(json!({"summaries": "allowed"}));
        let summary = allowed["summary"].as_str().unwrap_or_default();
        assert!(
            summary.contains("generated when the organization's AI policy and credits allow")
                && summary.contains("billed to the organization's AI credits"),
            "{summary}"
        );
        assert_eq!(allowed["ai_summaries_policy"], "allowed");

        let unreported = on(Value::Null);
        let summary = unreported["summary"].as_str().unwrap_or_default();
        assert!(summary.contains("policy and credits allow"), "{summary}");
        assert_eq!(unreported["ai_summaries_policy"], Value::Null);

        let paused = on(json!({"summaries": "paused_by_org"}));
        let summary = paused["summary"].as_str().unwrap_or_default();
        assert!(summary.contains("paused by the organization"), "{summary}");
        assert!(!summary.contains("billed"), "{summary}");

        let not_allowed = on(json!({"summaries": "workspace_not_allowed"}));
        let summary = not_allowed["summary"].as_str().unwrap_or_default();
        assert!(
            summary.contains("does not allow this workspace"),
            "{summary}"
        );
    }

    #[test]
    fn enable_notes_follow_deep_indexing() {
        assert!(enable_notes(Some(true))[1].contains("billed"));
        assert!(enable_notes(None)[1].contains("billed"));
        assert!(enable_notes(Some(false))[1].contains("no AI summaries"));
    }
}
