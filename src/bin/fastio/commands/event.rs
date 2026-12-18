/// Event command implementations for `fastio event *`.
///
/// Handles event listing, details, activity polling, and the storage change
/// feeds (one page, or followed as JSONL by `event watch`).
use std::io::Write as _;
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::{Map, Value};
use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{CommandContext, PollAction, classify_poll_error};
use fastio_cli::api;
use fastio_cli::api::event::{ChangeScope, ChangesParams, ChangesRefusal};
use fastio_cli::error::CliError;
use fastio_cli::output::markdown::sanitize_inline;
use fastio_cli::output::{OutputConfig, OutputFormat, csv_output, format, table};

/// Event subcommand variants.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum EventCommand {
    /// List/search events.
    List {
        /// Filter by workspace ID.
        workspace: Option<String>,
        /// Filter by share ID.
        share: Option<String>,
        /// Narrow by user profile ID. NOT the actor, and not a reliable
        /// identity — see the `--user-id` long help on `event list`.
        user_id: Option<String>,
        /// Filter by organization ID.
        org_id: Option<String>,
        /// Filter by event name.
        event: Option<String>,
        /// Filter by category.
        category: Option<String>,
        /// Filter by subcategory.
        subcategory: Option<String>,
        /// Drill into a serial/batch parent event's children.
        parent_event_id: Option<String>,
        /// Filter by the user who triggered the event.
        calling_user_id: Option<String>,
        /// Filter by related object ID.
        object_id: Option<String>,
        /// Audit-log read filter: `external_audit_log` or `external`.
        visibility: Option<String>,
        /// Filter by acknowledgment status.
        acknowledged: Option<bool>,
        /// Lower bound for event creation time.
        created_min: Option<String>,
        /// Upper bound for event creation time.
        created_max: Option<String>,
        /// Max results.
        limit: Option<u32>,
        /// Offset for pagination.
        offset: Option<u32>,
    },
    /// Get event details.
    Info {
        /// Event ID.
        event_id: String,
    },
    /// Long-poll for activity updates.
    Poll {
        /// Workspace or share ID.
        entity_id: String,
        /// Last activity timestamp.
        lastactivity: Option<String>,
        /// Max wait time in seconds.
        wait: Option<u32>,
    },
    /// Acknowledge an event.
    Ack {
        /// Event ID to acknowledge.
        event_id: String,
    },
    /// AI-powered event summary.
    Summarize {
        /// Filter by workspace ID.
        workspace: Option<String>,
        /// Filter by share ID.
        share: Option<String>,
        /// Narrow by user profile ID. NOT the actor, and not a reliable
        /// identity — see the `--user-id` long help on `event list`.
        user_id: Option<String>,
        /// Filter by organization ID.
        org_id: Option<String>,
        /// Filter by event name.
        event: Option<String>,
        /// Filter by category.
        category: Option<String>,
        /// Filter by subcategory.
        subcategory: Option<String>,
        /// Drill into a serial/batch parent event's children.
        parent_event_id: Option<String>,
        /// Filter by the user who triggered the event.
        calling_user_id: Option<String>,
        /// Filter by related object ID.
        object_id: Option<String>,
        /// Audit-log read filter: `external_audit_log` or `external`.
        visibility: Option<String>,
        /// Filter by acknowledgment status.
        acknowledged: Option<bool>,
        /// Lower bound for event creation time.
        created_min: Option<String>,
        /// Upper bound for event creation time.
        created_max: Option<String>,
        /// Free-text context for the AI summarizer.
        user_context: Option<String>,
        /// Max events to include.
        limit: Option<u32>,
        /// Offset for pagination.
        offset: Option<u32>,
    },
    /// Read one page of a storage change feed (org, workspace or share).
    Changes {
        /// Organization ID (19-digit). Exactly one of `org_id` / `workspace` /
        /// `share`.
        org_id: Option<String>,
        /// Workspace ID (19-digit).
        workspace: Option<String>,
        /// Share ID (19-digit).
        share: Option<String>,
        /// Restrict to one folder subtree (workspace / share feeds only).
        folder: Option<String>,
        /// Cursor from the previous response; `None` bootstraps.
        cursor: Option<String>,
        /// Maximum number of changes to return (1-1000).
        limit: Option<u32>,
        /// Long-poll seconds, 0-25 (workspace / share feeds only).
        wait: Option<u32>,
    },
    /// Follow a workspace or share change feed, writing JSONL to stdout.
    Watch {
        /// Workspace ID (19-digit). Exactly one of `workspace` / `share`.
        workspace: Option<String>,
        /// Share ID (19-digit).
        share: Option<String>,
        /// Restrict to one folder subtree.
        folder: Option<String>,
        /// Resume from this checkpoint cursor; `None` bootstraps.
        cursor: Option<String>,
        /// Stop after this many change records.
        max_events: Option<u64>,
        /// Stop after this many seconds (one deadline for everything).
        timeout: Option<u64>,
    },
}

/// Execute an event subcommand.
#[allow(clippy::too_many_lines)]
pub async fn execute(command: &EventCommand, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        EventCommand::List {
            workspace,
            share,
            user_id,
            org_id,
            event,
            category,
            subcategory,
            parent_event_id,
            calling_user_id,
            object_id,
            visibility,
            acknowledged,
            created_min,
            created_max,
            limit,
            offset,
        } => {
            let params = api::event::SearchEventsParams {
                workspace_id: workspace.as_deref(),
                share_id: share.as_deref(),
                user_id: user_id.as_deref(),
                org_id: org_id.as_deref(),
                event: event.as_deref(),
                category: category.as_deref(),
                subcategory: subcategory.as_deref(),
                parent_event_id: parent_event_id.as_deref(),
                calling_user_id: calling_user_id.as_deref(),
                object_id: object_id.as_deref(),
                visibility: visibility.as_deref(),
                acknowledged: *acknowledged,
                created_min: created_min.as_deref(),
                created_max: created_max.as_deref(),
                limit: *limit,
                offset: *offset,
            };
            list(ctx, &params).await
        }
        EventCommand::Info { event_id } => info(ctx, event_id).await,
        EventCommand::Poll {
            entity_id,
            lastactivity,
            wait,
        } => poll(ctx, entity_id, lastactivity.as_deref(), *wait).await,
        EventCommand::Ack { event_id } => ack(ctx, event_id).await,
        EventCommand::Summarize {
            workspace,
            share,
            user_id,
            org_id,
            event,
            category,
            subcategory,
            parent_event_id,
            calling_user_id,
            object_id,
            visibility,
            acknowledged,
            created_min,
            created_max,
            user_context,
            limit,
            offset,
        } => {
            let params = api::event::SummarizeEventsParams {
                workspace_id: workspace.as_deref(),
                share_id: share.as_deref(),
                user_id: user_id.as_deref(),
                org_id: org_id.as_deref(),
                event: event.as_deref(),
                category: category.as_deref(),
                subcategory: subcategory.as_deref(),
                parent_event_id: parent_event_id.as_deref(),
                calling_user_id: calling_user_id.as_deref(),
                object_id: object_id.as_deref(),
                visibility: visibility.as_deref(),
                acknowledged: *acknowledged,
                created_min: created_min.as_deref(),
                created_max: created_max.as_deref(),
                user_context: user_context.as_deref(),
                limit: *limit,
                offset: *offset,
            };
            summarize(ctx, &params).await
        }
        EventCommand::Changes {
            org_id,
            workspace,
            share,
            folder,
            cursor,
            limit,
            wait,
        } => {
            let scope = change_scope(org_id.as_deref(), workspace.as_deref(), share.as_deref())?;
            anyhow::ensure!(
                matches!(
                    scope,
                    api::event::ChangeScope::Workspace(_) | api::event::ChangeScope::Share(_)
                ) || (folder.is_none() && wait.is_none()),
                "--folder and --wait apply to the workspace and share feeds only"
            );
            let params = api::event::ChangesParams {
                cursor: cursor.as_deref(),
                limit: *limit,
                wait: *wait,
                folder_id: folder_arg(folder.as_deref())?,
            };
            changes(ctx, &scope, &params).await
        }
        EventCommand::Watch {
            workspace,
            share,
            folder,
            cursor,
            max_events,
            timeout,
        } => {
            let scope = change_scope(None, workspace.as_deref(), share.as_deref())?;
            let opts = WatchOptions {
                folder: folder_arg(folder.as_deref())?,
                cursor: cursor.clone(),
                max_events: *max_events,
                timeout: timeout.map(Duration::from_secs),
                settle: FEED_SETTLE,
            };
            watch(ctx, &scope, &opts).await
        }
    }
}

/// `--folder`, trimmed; a blank value is refused rather than sent.
fn folder_arg(folder: Option<&str>) -> Result<Option<&str>> {
    match folder.map(str::trim) {
        Some("") => anyhow::bail!("--folder must not be blank"),
        other => Ok(other),
    }
}

/// Resolve the scope flags into a [`api::event::ChangeScope`]: exactly one,
/// and a 19-digit id.
fn change_scope<'a>(
    org_id: Option<&'a str>,
    workspace: Option<&'a str>,
    share: Option<&'a str>,
) -> Result<api::event::ChangeScope<'a>> {
    let (scope, label) = match (org_id, workspace, share) {
        (Some(id), None, None) => (api::event::ChangeScope::Org(id.trim()), "org"),
        (None, Some(id), None) => (api::event::ChangeScope::Workspace(id.trim()), "workspace"),
        (None, None, Some(id)) => (api::event::ChangeScope::Share(id.trim()), "share"),
        _ => anyhow::bail!("exactly one of --org-id, --workspace or --share is required"),
    };
    let id = scope.id();
    anyhow::ensure!(
        super::is_profile_id(id),
        "invalid {label} ID '{id}': expected a 19-digit numeric ID"
    );
    Ok(scope)
}

/// List/search events.
async fn list(ctx: &CommandContext<'_>, params: &api::event::SearchEventsParams<'_>) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::event::search_events(&client, params)
        .await
        .context("failed to search events")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Get event details.
async fn info(ctx: &CommandContext<'_>, event_id: &str) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::event::get_event_details(&client, event_id)
        .await
        .context("failed to get event details")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Long-poll for activity updates.
async fn poll(
    ctx: &CommandContext<'_>,
    entity_id: &str,
    lastactivity: Option<&str>,
    wait: Option<u32>,
) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::event::poll_activity(&client, entity_id, lastactivity, wait, false)
        .await
        .context("failed to poll activity")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Acknowledge an event.
async fn ack(ctx: &CommandContext<'_>, event_id: &str) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::event::acknowledge_event(&client, event_id)
        .await
        .context("failed to acknowledge event")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Get an AI-powered summary of events.
async fn summarize(
    ctx: &CommandContext<'_>,
    params: &api::event::SummarizeEventsParams<'_>,
) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::event::summarize_events(&client, params)
        .await
        .context("failed to summarize events")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Keys that stay on the response under `--fields`: without them a caller
/// cannot take the next step of the feed.
const CHANGES_KEPT_KEYS: &[&str] = &["cursor", "has_more"];

/// Read one page of a storage change feed.
async fn changes(
    ctx: &CommandContext<'_>,
    scope: &api::event::ChangeScope<'_>,
    params: &api::event::ChangesParams<'_>,
) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::event::changes(&client, scope, params)
        .await
        .map_err(|e| api::event::map_changes_error(scope, e))
        .with_context(|| format!("failed to read the {} change feed", scope.kind()))?;
    render_changes(ctx.output, &value, matches!(scope, ChangeScope::Org(_)))
}

/// Render a change-feed page.
///
/// JSON and markdown render the whole response. Table and CSV render the
/// `changes` rows only — never the generic flatten, which picks
/// `profiles.items` on a bootstrap page because `changes` is empty — and put
/// the cursor state on stderr so stdout stays one clean table/CSV document.
fn render_changes(output: &OutputConfig, value: &Value, org: bool) -> Result<()> {
    if output.quiet {
        return Ok(());
    }
    let fields = output.fields.as_deref().filter(|f| !f.is_empty());
    if matches!(output.format, OutputFormat::Table | OutputFormat::Csv) {
        let rows = changes_rows(value, fields);
        if output.format == OutputFormat::Table {
            table::render(&rows, output.no_color)?;
        } else {
            csv_output::render(&rows)?;
        }
        // Best effort: a closed stderr never fails a page already rendered.
        let mut err = std::io::stderr().lock();
        for line in changes_sidecar_lines(value, org) {
            let _ = writeln!(err, "{line}");
        }
        return Ok(());
    }
    let shaped = changes_with_fields(value, fields);
    let unfiltered = OutputConfig {
        fields: None,
        ..output.clone()
    };
    unfiltered.render(&shaped)?;
    Ok(())
}

/// The table/CSV rows: the `changes` array (projected by `--fields`), or an
/// empty array when the page has none.
fn changes_rows(value: &Value, fields: Option<&[String]>) -> Value {
    let rows = value
        .get("changes")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    match fields {
        Some(f) => format::filter_fields(&rows, Some(f)),
        None => rows,
    }
}

/// Apply `--fields` to the whole response, then restore `cursor` and
/// `has_more` so the next call can still be made.
fn changes_with_fields(value: &Value, fields: Option<&[String]>) -> Value {
    let Some(f) = fields else {
        return value.clone();
    };
    let mut filtered = format::filter_fields(value, Some(f));
    if let (Value::Object(out), Value::Object(orig)) = (&mut filtered, value) {
        for key in CHANGES_KEPT_KEYS {
            if let Some(v) = orig.get(*key) {
                out.insert((*key).to_owned(), v.clone());
            }
        }
    }
    filtered
}

/// The cursor state printed to stderr beside table/CSV output. Only the org
/// feed carries `profiles.version`.
fn changes_sidecar_lines(value: &Value, org: bool) -> Vec<String> {
    let scalar = |v: Option<&Value>| match v {
        Some(Value::String(s)) => sanitize_inline(s),
        Some(Value::Null) | None => "(none)".to_owned(),
        Some(other) => sanitize_inline(&other.to_string()),
    };
    let mut lines = vec![
        format!("cursor: {}", scalar(value.get("cursor"))),
        format!("has_more: {}", scalar(value.get("has_more"))),
    ];
    if org {
        lines.push(format!(
            "profiles.version: {}",
            scalar(value.get("profiles").and_then(|p| p.get("version")))
        ));
    }
    lines
}

// ─── event watch ────────────────────────────────────────────────────────────

/// The feed holds back its newest rows for about this long. An unchanged
/// cursor means: wait at least this long (between request starts) before
/// asking again.
const FEED_SETTLE: Duration = Duration::from_secs(10);

/// First pause after a transient failure; doubles up to [`WATCH_MAX_BACKOFF`].
const WATCH_FIRST_BACKOFF: Duration = Duration::from_secs(1);

/// Longest pause between retries of a transient failure.
const WATCH_MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Marker on the error `event watch` returns after writing a `gap` record. The
/// binary maps it to its own exit status.
#[derive(Debug, Clone, Copy)]
pub struct CursorGap;

impl std::fmt::Display for CursorGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the change-feed cursor has expired; a gap record was written and the watch stopped",
        )
    }
}

/// Options for [`watch`].
struct WatchOptions<'a> {
    /// Restrict to one folder subtree.
    folder: Option<&'a str>,
    /// Checkpoint cursor to resume from; `None` bootstraps.
    cursor: Option<String>,
    /// Stop after this many change records.
    max_events: Option<u64>,
    /// One deadline covering requests, retries and pauses.
    timeout: Option<Duration>,
    /// Pause owed after an unchanged cursor (injectable for tests).
    settle: Duration,
}

/// How the next request reads the feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadMode {
    /// First call without a cursor: no `wait`.
    Bootstrap,
    /// Rows are waiting: `wait=0`.
    Drain,
    /// Hold for up to the remaining budget (at most 25 s).
    LongPoll,
}

/// The pause before the next request, and how that request reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Step {
    pause: Duration,
    mode: ReadMode,
}

/// Pacing after a page, from `has_more` and whether the cursor advanced.
///
/// - more waiting and the cursor moved → drain now with `wait=0`;
/// - caught up → long-poll at once;
/// - cursor unchanged → `settle` between request starts, so a long-poll that
///   already held that long adds no pause, and a quick answer waits out the
///   rest.
fn next_step(has_more: bool, advanced: bool, held: Duration, settle: Duration) -> Step {
    match (has_more, advanced) {
        (true, true) => Step {
            pause: Duration::ZERO,
            mode: ReadMode::Drain,
        },
        (false, true) => Step {
            pause: Duration::ZERO,
            mode: ReadMode::LongPoll,
        },
        (_, false) => Step {
            pause: settle.saturating_sub(held),
            mode: ReadMode::LongPoll,
        },
    }
}

/// The `wait` to send for `mode`, never longer than the remaining budget.
fn wait_param(mode: ReadMode, remaining: Option<Duration>) -> Option<u32> {
    let cap = api::event::CHANGES_MAX_WAIT_SECS;
    match mode {
        ReadMode::Bootstrap => None,
        ReadMode::Drain => Some(0),
        ReadMode::LongPoll => Some(remaining.map_or(cap, |r| {
            u32::try_from(r.as_secs()).map_or(cap, |s| s.min(cap))
        })),
    }
}

/// `limit` for the next page: what is left of `--max-events`, within 1-1000.
fn limit_param(max_events: Option<u64>, emitted: u64) -> Option<u32> {
    let max = api::event::CHANGES_MAX_LIMIT;
    max_events.map(|m| {
        let left = m.saturating_sub(emitted).clamp(1, u64::from(max));
        u32::try_from(left).unwrap_or(max)
    })
}

/// One parsed feed page.
struct Page<'v> {
    rows: Vec<&'v Map<String, Value>>,
    cursor: &'v str,
    has_more: bool,
}

/// Validate a page strictly before any of it is written.
///
/// A checkpoint vouches for every change before it, so a page whose shape is
/// not exactly understood must stop the watch rather than be read as "no
/// changes": `changes` must be an array of objects each with a non-empty
/// string `event_id`, `cursor` a non-empty string, `has_more` a boolean.
fn parse_page(value: &Value) -> Result<Page<'_>> {
    let Some(raw_rows) = value.get("changes").and_then(Value::as_array) else {
        anyhow::bail!("the change feed returned a page without a `changes` array");
    };
    let mut rows = Vec::with_capacity(raw_rows.len());
    for row in raw_rows {
        let fields = row
            .as_object()
            .filter(|f| {
                f.get("event_id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| !id.is_empty())
            })
            .context("the change feed returned a change without an `event_id`")?;
        rows.push(fields);
    }
    let cursor = value
        .get("cursor")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
        .context("the change feed returned no cursor")?;
    let has_more = value
        .get("has_more")
        .and_then(Value::as_bool)
        .context("the change feed returned a page without a boolean `has_more`")?;
    Ok(Page {
        rows,
        cursor,
        has_more,
    })
}

/// `{"type":"change", …row}`. The record type comes first and always wins.
fn change_record(row: &Map<String, Value>) -> Value {
    let mut out = Map::new();
    out.insert("type".to_owned(), Value::from("change"));
    for (k, v) in row {
        if k != "type" {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

/// `{"type":"checkpoint","cursor":…,"has_more":…}`.
fn checkpoint_record(cursor: &str, has_more: bool) -> Value {
    serde_json::json!({"type": "checkpoint", "cursor": cursor, "has_more": has_more})
}

/// `{"type":"gap",…}` for an expired cursor: changes may have been missed.
fn gap_record(cursor: Option<&str>, err: &CliError) -> Value {
    let message = match err {
        CliError::Api(api) | CliError::MappedApi { api, .. } => Some(api.message.as_str()),
        _ => None,
    };
    serde_json::json!({
        "type": "gap",
        "reason": "cursor_expired",
        "cursor": cursor,
        "message": message,
    })
}

/// The JSONL lines for one page, and how many rows they carry.
///
/// `room` is what is left of `--max-events`. When the page holds more rows
/// than that, only `room` rows are written and the checkpoint is WITHHELD:
/// resuming from the previous checkpoint then redelivers the rest rather than
/// skipping it. Otherwise the checkpoint follows the rows — after every page
/// with rows, and after an empty page whose cursor moved.
fn page_lines(
    page: &Page<'_>,
    advanced: bool,
    room: Option<u64>,
) -> Result<(Vec<String>, u64, bool)> {
    let take = room.map_or(page.rows.len(), |r| {
        usize::try_from(r).map_or(page.rows.len(), |r| r.min(page.rows.len()))
    });
    let complete = take == page.rows.len();
    let mut lines = Vec::with_capacity(take + 1);
    for row in &page.rows[..take] {
        lines
            .push(serde_json::to_string(&change_record(row)).context("failed to encode a change")?);
    }
    if complete && (take > 0 || advanced) {
        lines.push(
            serde_json::to_string(&checkpoint_record(page.cursor, page.has_more))
                .context("failed to encode a checkpoint")?,
        );
    }
    Ok((lines, u64::try_from(take).unwrap_or(u64::MAX), complete))
}

/// The single owner of stdout. Each message is one page of lines, written and
/// flushed in order, so no other writer can interleave a partial line.
struct LineWriter {
    tx: Option<mpsc::Sender<Vec<String>>>,
    /// Taken exactly once, by whichever of [`Self::stopped`] / [`Self::finish`]
    /// collects the writer's outcome.
    task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl LineWriter {
    fn spawn<W>(mut out: W) -> Self
    where
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, mut rx) = mpsc::channel::<Vec<String>>(1);
        let task = tokio::spawn(async move {
            while let Some(lines) = rx.recv().await {
                for line in lines {
                    let mut buf = line.into_bytes();
                    buf.push(b'\n');
                    out.write_all(&buf).await?;
                }
                out.flush().await?;
            }
            Ok(())
        });
        Self {
            tx: Some(tx),
            task: Some(task),
        }
    }

    /// Queue one page. Fails once the writer has stopped (stdout closed or
    /// failing) — that is fatal, never retried. If this future is dropped
    /// before it completes, the page was not queued.
    async fn write(&mut self, lines: Vec<String>) -> Result<()> {
        if let Some(tx) = &self.tx
            && tx.send(lines).await.is_ok()
        {
            return Ok(());
        }
        Err(self.stopped().await)
    }

    /// Resolves, with the writer's error, once the writer has stopped on its
    /// own (only an output failure stops it). Never resolves otherwise, so it
    /// can sit in a `select!` beside pauses and requests.
    async fn failed(&mut self) -> anyhow::Error {
        let Some(tx) = &self.tx else {
            return std::future::pending().await;
        };
        tx.closed().await;
        self.stopped().await
    }

    /// Collect the stopped writer's outcome as an error.
    ///
    /// Cancel-safe: the handle is only cleared once the outcome is in hand, so
    /// if this is dropped mid-await (another `select!` branch won), a later
    /// call — or [`Self::finish`] — still collects and reports the error.
    async fn stopped(&mut self) -> anyhow::Error {
        let Some(task) = self.task.as_mut() else {
            return anyhow::anyhow!("the output writer has already stopped");
        };
        let joined = task.await;
        self.task = None;
        self.tx = None;
        match writer_result(joined) {
            Err(e) => e,
            Ok(()) => anyhow::anyhow!("the output writer stopped unexpectedly"),
        }
    }

    /// Write everything queued, then stop. A failure already reported by
    /// [`Self::write`] or [`Self::failed`] is not reported twice.
    async fn finish(mut self) -> Result<()> {
        drop(self.tx.take());
        match self.task.take() {
            Some(task) => writer_result(task.await),
            None => Ok(()),
        }
    }
}

/// Turn the writer task's outcome into the command's error.
fn writer_result(joined: Result<std::io::Result<()>, tokio::task::JoinError>) -> Result<()> {
    match joined {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(anyhow::Error::new(e).context("failed to write to stdout")),
        Err(e) => Err(anyhow::anyhow!("the output writer failed: {e}")),
    }
}

/// Resolves on Ctrl-C. If the handler cannot be installed it never resolves,
/// rather than reading as an interrupt.
async fn interrupted() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Time left before `deadline`, if there is one.
fn remaining(deadline: Option<Instant>) -> Option<Duration> {
    deadline.map(|d| d.saturating_duration_since(Instant::now()))
}

/// The deadline `timeout` from now. A timeout too large to represent is no
/// deadline at all (it could never be reached anyway).
fn deadline_after(timeout: Option<Duration>) -> Option<Instant> {
    timeout.and_then(|t| Instant::now().checked_add(t))
}

/// Run `fut` until `deadline`; `None` if the deadline came first.
async fn within<F: std::future::Future>(deadline: Option<Instant>, fut: F) -> Option<F::Output> {
    match remaining(deadline) {
        Some(left) => tokio::time::timeout(left, fut).await.ok(),
        None => Some(fut.await),
    }
}

/// Why the loop stopped.
enum Stop {
    /// Deadline or `--max-events`: a normal end.
    Done,
    /// Ctrl-C: a normal end, and the first interrupt has been consumed.
    Interrupted,
    /// The cursor expired; the gap record has been queued.
    Gap(CliError),
    /// Anything else.
    Failed(anyhow::Error),
}

/// Let the writer finish what is queued. Ctrl-C does not cut the flush short
/// — the exit status stays the one already decided — except that a SECOND
/// interrupt overall (counting one the loop already consumed) quits at once,
/// so a stuck stdout can still be abandoned.
async fn flush(writer: LineWriter, mut interrupts: u8) -> Result<()> {
    let finish = writer.finish();
    tokio::pin!(finish);
    loop {
        tokio::select! {
            r = &mut finish => return r,
            () = interrupted() => {
                interrupts = interrupts.saturating_add(1);
                if interrupts >= 2 {
                    std::process::exit(130);
                }
            }
        }
    }
}

/// Follow a workspace or share change feed, writing JSONL to stdout.
async fn watch(
    ctx: &CommandContext<'_>,
    scope: &ChangeScope<'_>,
    opts: &WatchOptions<'_>,
) -> Result<()> {
    let client = ctx.build_client()?;
    let mut writer = LineWriter::spawn(tokio::io::stdout());
    let stop = watch_loop(ctx, client, scope, opts, &mut writer).await;
    let flushed = flush(writer, u8::from(matches!(stop, Stop::Interrupted))).await;
    match stop {
        Stop::Done | Stop::Interrupted => flushed,
        Stop::Gap(err) => {
            flushed?;
            Err(anyhow::Error::new(err).context(CursorGap))
        }
        Stop::Failed(err) => Err(err),
    }
}

/// The follow loop. Returns why it stopped; the caller flushes the writer.
#[allow(clippy::too_many_lines)]
async fn watch_loop(
    ctx: &CommandContext<'_>,
    mut client: fastio_cli::client::ApiClient,
    scope: &ChangeScope<'_>,
    opts: &WatchOptions<'_>,
    writer: &mut LineWriter,
) -> Stop {
    let deadline = deadline_after(opts.timeout);
    let interrupt = interrupted();
    tokio::pin!(interrupt);

    let mut cursor = opts.cursor.clone();
    let mut emitted: u64 = 0;
    let mut step = Step {
        pause: Duration::ZERO,
        mode: if cursor.is_some() {
            ReadMode::Drain
        } else {
            ReadMode::Bootstrap
        },
    };
    let mut backoff = WATCH_FIRST_BACKOFF;
    let mut renewed = false;
    let mut read_since_renewal = false;

    loop {
        if !step.pause.is_zero() {
            let pause = remaining(deadline).map_or(step.pause, |r| step.pause.min(r));
            tokio::select! {
                () = &mut interrupt => return Stop::Interrupted,
                e = writer.failed() => return Stop::Failed(e),
                () = tokio::time::sleep(pause) => {}
            }
        }
        let left = remaining(deadline);
        if left.is_some_and(|l| l.is_zero()) {
            return Stop::Done;
        }

        let params = ChangesParams {
            cursor: cursor.as_deref(),
            limit: limit_param(opts.max_events, emitted),
            wait: wait_param(step.mode, left),
            folder_id: opts.folder,
        };
        let started = Instant::now();
        let request = api::event::changes(&client, scope, &params);
        let result = tokio::select! {
            () = &mut interrupt => return Stop::Interrupted,
            e = writer.failed() => return Stop::Failed(e),
            r = within(deadline, request) => r,
        };
        let Some(result) = result else {
            return Stop::Done;
        };

        let value = match result {
            Ok(value) => value,
            Err(err) => {
                match api::event::changes_refusal(scope, &err) {
                    Some(ChangesRefusal::CursorExpired) => {
                        let gap = gap_record(cursor.as_deref(), &err);
                        let line = match serde_json::to_string(&gap) {
                            Ok(line) => line,
                            Err(e) => return Stop::Failed(e.into()),
                        };
                        let queued = tokio::select! {
                            () = &mut interrupt => return Stop::Interrupted,
                            r = writer.write(vec![line]) => r,
                        };
                        if let Err(e) = queued {
                            return Stop::Failed(e);
                        }
                        return Stop::Gap(api::event::map_changes_error(scope, err));
                    }
                    Some(_) => return Stop::Failed(feed_error(scope, err)),
                    None => {}
                }
                // An HTML 401 page is still an expired credential.
                let auth_expired = super::convert::is_auth_expired(&err)
                    || fastio_cli::client::unparseable_response_status(&err) == Some(401);
                if auth_expired && super::convert::may_renew(renewed, read_since_renewal) {
                    // Renewal is bounded by the same deadline and Ctrl-C as a read.
                    let renewal = tokio::select! {
                        () = &mut interrupt => return Stop::Interrupted,
                        e = writer.failed() => return Stop::Failed(e),
                        r = within(deadline, super::convert::renewed_client(ctx)) => r,
                    };
                    match renewal {
                        None => return Stop::Done,
                        Some(Some(fresh)) => {
                            client = fresh;
                            renewed = true;
                            read_since_renewal = false;
                            step.pause = Duration::ZERO;
                            continue;
                        }
                        Some(None) => {}
                    }
                }
                match classify_poll_error(err) {
                    PollAction::RateLimited { retry_after_secs } => {
                        step.pause = Duration::from_secs(retry_after_secs.max(1));
                    }
                    PollAction::RetryTransient => {
                        step.pause = backoff;
                        backoff = (backoff * 2).min(WATCH_MAX_BACKOFF);
                    }
                    PollAction::Fatal(err) => return Stop::Failed(feed_error(scope, err)),
                }
                continue;
            }
        };
        read_since_renewal = true;
        backoff = WATCH_FIRST_BACKOFF;

        let page = match parse_page(&value) {
            Ok(page) => page,
            Err(e) => return Stop::Failed(e),
        };
        let advanced = cursor.as_deref() != Some(page.cursor);
        let room = opts.max_events.map(|m| m.saturating_sub(emitted));
        let (lines, rows, complete) = match page_lines(&page, advanced, room) {
            Ok(out) => out,
            Err(e) => return Stop::Failed(e),
        };
        emitted = emitted.saturating_add(rows);
        if !lines.is_empty() {
            // Interruptible: a page not yet queued is simply not written, and
            // since its checkpoint goes with it, resuming replays it.
            let queued = tokio::select! {
                () = &mut interrupt => return Stop::Interrupted,
                r = writer.write(lines) => r,
            };
            if let Err(e) = queued {
                return Stop::Failed(e);
            }
        }
        if !complete || opts.max_events.is_some_and(|m| emitted >= m) {
            return Stop::Done;
        }
        step = next_step(page.has_more, advanced, started.elapsed(), opts.settle);
        cursor = Some(page.cursor.to_owned());
    }
}

/// A feed failure with its scope-specific hint and the command's context.
fn feed_error(scope: &ChangeScope<'_>, err: CliError) -> anyhow::Error {
    anyhow::Error::new(api::event::map_changes_error(scope, err))
        .context(format!("failed to read the {} change feed", scope.kind()))
}

#[cfg(test)]
mod tests {
    use super::{changes_rows, changes_sidecar_lines, changes_with_fields};
    use serde_json::{Value, json};

    fn fields(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    /// Shape of a real bootstrap page: no changes, a populated readable set.
    fn bootstrap() -> Value {
        json!({
            "result": true,
            "changes": [],
            "cursor": "ab+c/d==",
            "has_more": false,
            "profiles": {
                "version": "9b1f0c",
                "items": [
                    {"id": "4829105738291047362", "type": "workspace"},
                    {"id": "5510392857104938271", "type": "share"}
                ]
            }
        })
    }

    fn page() -> Value {
        json!({
            "result": true,
            "changes": [{
                "event_id": "e1",
                "event": "workspace_storage_file_added",
                "profile_id": "4829105738291047362",
                "profile_type": "workspace",
                "object_id": "n1",
                "created": "2026-09-25 21:40:11 UTC"
            }],
            "cursor": "next",
            "has_more": true,
            "profiles": {"version": "9b1f0c", "items": []}
        })
    }

    /// Table/CSV on bootstrap must render ZERO change rows — not the profiles
    /// list, which is what the generic flatten would pick.
    #[test]
    fn bootstrap_table_rows_are_empty_not_profiles() {
        assert_eq!(changes_rows(&bootstrap(), None), json!([]));
        assert_eq!(
            changes_rows(&bootstrap(), Some(&fields(&["id", "type"]))),
            json!([])
        );
    }

    #[test]
    fn table_rows_are_the_changes_projected_by_fields() {
        let rows = changes_rows(&page(), Some(&fields(&["event_id", "event"])));
        assert_eq!(
            rows,
            json!([{"event_id": "e1", "event": "workspace_storage_file_added"}])
        );
    }

    #[test]
    fn table_rows_default_to_empty_when_changes_missing() {
        assert_eq!(changes_rows(&json!({"result": true}), None), json!([]));
    }

    /// `--fields` must never strip the cursor state, on a bootstrap page (where
    /// nothing matches) or a populated one.
    #[test]
    fn fields_keep_cursor_and_has_more() {
        let out = changes_with_fields(&bootstrap(), Some(&fields(&["event_id"])));
        assert_eq!(out.get("cursor"), Some(&json!("ab+c/d==")));
        assert_eq!(out.get("has_more"), Some(&json!(false)));

        let out = changes_with_fields(&page(), Some(&fields(&["event_id"])));
        assert_eq!(out.get("cursor"), Some(&json!("next")));
        assert_eq!(out.get("has_more"), Some(&json!(true)));
        assert_eq!(out["changes"], json!([{"event_id": "e1"}]));
    }

    #[test]
    fn no_fields_returns_the_response_unchanged() {
        assert_eq!(changes_with_fields(&page(), None), page());
    }

    #[test]
    fn sidecar_lines_carry_cursor_has_more_and_version() {
        assert_eq!(
            changes_sidecar_lines(&bootstrap(), true),
            vec![
                "cursor: ab+c/d==".to_owned(),
                "has_more: false".to_owned(),
                "profiles.version: 9b1f0c".to_owned(),
            ]
        );
    }

    /// Workspace and share feeds have no `profiles`: no version line.
    #[test]
    fn scoped_sidecar_lines_have_no_profiles_version() {
        let v = json!({"changes": [], "cursor": "c1", "has_more": false});
        assert_eq!(
            changes_sidecar_lines(&v, false),
            vec!["cursor: c1".to_owned(), "has_more: false".to_owned()]
        );
    }

    // ─── event watch ────────────────────────────────────────────────────────

    use super::{
        LineWriter, ReadMode, Step, change_record, change_scope, gap_record, limit_param,
        next_step, page_lines, parse_page, wait_param,
    };
    use fastio_cli::api::event::ChangeScope;
    use fastio_cli::error::{ApiError, CliError};
    use std::time::Duration;

    const SETTLE: Duration = Duration::from_millis(50);

    #[test]
    fn more_waiting_and_advanced_drains_at_once() {
        assert_eq!(
            next_step(true, true, Duration::ZERO, SETTLE),
            Step {
                pause: Duration::ZERO,
                mode: ReadMode::Drain
            }
        );
    }

    #[test]
    fn caught_up_long_polls_at_once() {
        assert_eq!(
            next_step(false, true, Duration::ZERO, SETTLE),
            Step {
                pause: Duration::ZERO,
                mode: ReadMode::LongPoll
            }
        );
    }

    /// An unchanged cursor owes the settle interval whatever `has_more` says,
    /// counted from the start of the request that returned it.
    #[test]
    fn unchanged_cursor_waits_out_the_settle_interval() {
        for has_more in [true, false] {
            let step = next_step(has_more, false, Duration::from_millis(10), SETTLE);
            assert_eq!(step.pause, Duration::from_millis(40), "has_more={has_more}");
            assert_eq!(step.mode, ReadMode::LongPoll);
        }
    }

    /// A long-poll that already held longer than the settle interval adds no
    /// pause on top.
    #[test]
    fn settle_is_not_stacked_on_a_long_poll() {
        let step = next_step(
            false,
            false,
            Duration::from_secs(25),
            Duration::from_secs(10),
        );
        assert_eq!(step.pause, Duration::ZERO);
    }

    #[test]
    fn wait_follows_mode_and_never_exceeds_the_budget() {
        assert_eq!(wait_param(ReadMode::Bootstrap, None), None);
        assert_eq!(wait_param(ReadMode::Drain, None), Some(0));
        assert_eq!(wait_param(ReadMode::LongPoll, None), Some(25));
        assert_eq!(
            wait_param(ReadMode::LongPoll, Some(Duration::from_secs(600))),
            Some(25)
        );
        assert_eq!(
            wait_param(ReadMode::LongPoll, Some(Duration::from_millis(7_900))),
            Some(7)
        );
        assert_eq!(
            wait_param(ReadMode::LongPoll, Some(Duration::from_millis(300))),
            Some(0)
        );
    }

    #[test]
    fn limit_is_capped_to_what_remains() {
        assert_eq!(limit_param(None, 0), None);
        assert_eq!(limit_param(Some(5), 0), Some(5));
        assert_eq!(limit_param(Some(5), 3), Some(2));
        assert_eq!(limit_param(Some(5_000), 0), Some(1000));
        assert_eq!(limit_param(Some(5), 5), Some(1));
    }

    fn rows_page(rows: &[&str], cursor: &str, has_more: bool) -> Value {
        let rows: Vec<Value> = rows
            .iter()
            .map(|id| json!({"event_id": id, "event": "workspace_storage_file_added"}))
            .collect();
        json!({"result": true, "changes": rows, "cursor": cursor, "has_more": has_more})
    }

    fn parse_lines(lines: &[String]) -> Vec<Value> {
        lines
            .iter()
            .map(|l| serde_json::from_str(l).expect("each line is one JSON object"))
            .collect()
    }

    /// Rows first, then the checkpoint — so a consumer that stops between them
    /// resumes from the PREVIOUS checkpoint and skips nothing.
    #[test]
    fn checkpoint_follows_the_rows() {
        let value = rows_page(&["e1", "e2"], "c1", true);
        let page = parse_page(&value).expect("page");
        let (lines, rows, complete) = page_lines(&page, true, None).expect("lines");
        assert_eq!((rows, complete), (2, true));
        let records = parse_lines(&lines);
        assert_eq!(records[0]["type"], "change");
        assert_eq!(records[0]["event_id"], "e1");
        assert_eq!(records[1]["event_id"], "e2");
        assert_eq!(
            records[2],
            json!({"type": "checkpoint", "cursor": "c1", "has_more": true})
        );
        assert!(lines.iter().all(|l| !l.contains('\n')));
    }

    /// The bootstrap page (and any empty page whose cursor moved) still gets a
    /// checkpoint; an empty page that did not move gets nothing.
    #[test]
    fn empty_pages_checkpoint_only_when_the_cursor_moved() {
        let value = rows_page(&[], "head", false);
        let page = parse_page(&value).expect("page");
        let (lines, _, _) = page_lines(&page, true, None).expect("lines");
        assert_eq!(
            parse_lines(&lines),
            vec![json!({"type": "checkpoint", "cursor": "head", "has_more": false})]
        );
        let (lines, _, _) = page_lines(&page, false, None).expect("lines");
        assert!(lines.is_empty());
    }

    /// When `--max-events` cuts a page short, the checkpoint is withheld so
    /// the cut rows are redelivered on resume rather than skipped.
    #[test]
    fn max_events_cut_withholds_the_checkpoint() {
        let value = rows_page(&["e1", "e2", "e3"], "c9", false);
        let page = parse_page(&value).expect("page");
        let (lines, rows, complete) = page_lines(&page, true, Some(2)).expect("lines");
        assert_eq!((rows, complete), (2, false));
        let records = parse_lines(&lines);
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|r| r["type"] == "change"));
        // Exactly enough room: the page completes and checkpoints.
        let (lines, rows, complete) = page_lines(&page, true, Some(3)).expect("lines");
        assert_eq!((rows, complete, lines.len()), (3, true, 4));
    }

    #[test]
    fn a_page_without_a_cursor_is_an_error() {
        assert!(parse_page(&json!({"changes": [], "has_more": false})).is_err());
        assert!(parse_page(&json!({"changes": [], "cursor": "", "has_more": false})).is_err());
        assert!(parse_page(&json!({"changes": [], "cursor": 7, "has_more": false})).is_err());
    }

    /// Any shape the loop does not fully understand stops the watch instead
    /// of reading as "no changes" and checkpointing past them.
    #[test]
    fn a_malformed_page_is_an_error_not_an_empty_page() {
        let ok = json!({"changes": [{"event_id": "e1"}], "cursor": "c", "has_more": false});
        assert!(parse_page(&ok).is_ok());
        for bad in [
            json!({"cursor": "c", "has_more": false}),
            json!({"changes": null, "cursor": "c", "has_more": false}),
            json!({"changes": {}, "cursor": "c", "has_more": false}),
            json!({"changes": ["e1"], "cursor": "c", "has_more": false}),
            json!({"changes": [{"event": "x"}], "cursor": "c", "has_more": false}),
            json!({"changes": [{"event_id": ""}], "cursor": "c", "has_more": false}),
            json!({"changes": [{"event_id": 5}], "cursor": "c", "has_more": false}),
            json!({"changes": [], "cursor": "c"}),
            json!({"changes": [], "cursor": "c", "has_more": "true"}),
            json!({"changes": [], "cursor": "c", "has_more": null}),
        ] {
            assert!(parse_page(&bad).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn change_record_type_always_wins() {
        let row = json!({"type": "spoofed", "event_id": "e1"});
        let rec = change_record(row.as_object().expect("object"));
        assert_eq!(rec, json!({"type": "change", "event_id": "e1"}));
    }

    #[test]
    fn gap_record_names_the_expired_cursor() {
        let err = CliError::Api(
            ApiError::new(187_907, None, "The cursor has expired.".to_owned(), 406)
                .with_details(json!({"params": {"reason": "cursor_expired"}})),
        );
        assert_eq!(
            gap_record(Some("c1"), &err),
            json!({
                "type": "gap",
                "reason": "cursor_expired",
                "cursor": "c1",
                "message": "The cursor has expired."
            })
        );
    }

    #[test]
    fn scope_flags_resolve_to_exactly_one_valid_scope() {
        let ws = "1000000000000000001";
        assert_eq!(
            change_scope(None, Some(ws), None).expect("workspace"),
            ChangeScope::Workspace(ws)
        );
        assert_eq!(
            change_scope(None, None, Some(" 1000000000000000002 ")).expect("share"),
            ChangeScope::Share("1000000000000000002")
        );
        assert!(change_scope(None, None, None).is_err());
        assert!(change_scope(Some(ws), Some(ws), None).is_err());
        let err = change_scope(None, Some("my-folder"), None).expect_err("not an id");
        assert!(err.to_string().contains("19-digit"), "{err}");
    }

    /// A writer whose every write fails, like a closed pipe.
    struct BrokenPipe;

    impl tokio::io::AsyncWrite for BrokenPipe {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A failing stdout is fatal: the error surfaces, it is never swallowed.
    #[tokio::test]
    async fn output_failure_is_fatal() {
        let mut writer = LineWriter::spawn(BrokenPipe);
        // The first page is accepted into the queue; the failure surfaces on
        // a later write once the writer has stopped.
        writer
            .write(vec!["{}".to_owned()])
            .await
            .expect("the first page is queued");
        let err = loop {
            if let Err(e) = writer.write(vec!["{}".to_owned()]).await {
                break e;
            }
        };
        assert!(err.to_string().contains("stdout"), "{err:#}");
        // The full shutdown path after a failed write must not touch the
        // finished task a second time (that panics) nor re-report the error.
        writer
            .finish()
            .await
            .expect("finish after a reported failure is clean");
    }

    /// A writer that fails while the loop has nothing to send is still
    /// noticed: `failed()` resolves with the output error.
    #[tokio::test]
    async fn idle_writer_failure_is_observed() {
        let mut writer = LineWriter::spawn(BrokenPipe);
        writer
            .write(vec!["{}".to_owned()])
            .await
            .expect("the page is queued");
        let err = tokio::time::timeout(Duration::from_secs(5), writer.failed())
            .await
            .expect("the failure is observed without another write");
        assert!(err.to_string().contains("stdout"), "{err:#}");
        writer.finish().await.expect("already reported");
    }

    /// Cancelling `failed()` while it waits for the writer task must not lose
    /// the error: `finish()` still reports it (otherwise a watch with a dead
    /// stdout could exit 0).
    #[tokio::test]
    async fn cancelled_failure_collection_keeps_the_error() {
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<String>>(1);
        drop(rx);
        let task = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            Err::<(), _>(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        });
        let mut writer = LineWriter {
            tx: Some(tx),
            task: Some(task),
        };
        // The channel is closed, so `failed()` gets as far as awaiting the
        // still-running task — and is cancelled there.
        assert!(
            tokio::time::timeout(Duration::from_millis(20), writer.failed())
                .await
                .is_err()
        );
        let err = writer
            .finish()
            .await
            .expect_err("the writer's error must survive the cancellation");
        assert!(err.to_string().contains("stdout"), "{err:#}");
    }

    #[test]
    fn folder_is_trimmed_and_blank_refused() {
        assert_eq!(super::folder_arg(Some("  f1 ")).expect("ok"), Some("f1"));
        assert_eq!(super::folder_arg(None).expect("ok"), None);
        assert!(super::folder_arg(Some("   ")).is_err());
    }

    /// A healthy writer never reports a failure.
    #[tokio::test]
    async fn healthy_writer_never_reports_failure() {
        let (client, _server) = tokio::io::duplex(1024);
        let mut writer = LineWriter::spawn(client);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), writer.failed())
                .await
                .is_err()
        );
    }

    /// A `--timeout` too large to represent is no deadline, never a panic.
    #[test]
    fn huge_timeout_means_no_deadline() {
        assert!(super::deadline_after(Some(Duration::from_secs(u64::MAX))).is_none());
        assert!(super::deadline_after(Some(Duration::from_secs(5))).is_some());
        assert!(super::deadline_after(None).is_none());
    }

    /// Pages are written whole and in order through the one writer.
    #[tokio::test]
    async fn writer_keeps_lines_whole_and_ordered() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut writer = LineWriter::spawn(client);
        let reader = tokio::spawn(async move {
            let mut out = String::new();
            tokio::io::AsyncReadExt::read_to_string(&mut server, &mut out)
                .await
                .expect("read");
            out
        });
        writer
            .write(vec!["{\"a\":1}".to_owned(), "{\"b\":2}".to_owned()])
            .await
            .expect("write");
        writer
            .write(vec!["{\"c\":3}".to_owned()])
            .await
            .expect("write");
        writer.finish().await.expect("finish");
        let out = reader.await.expect("join");
        assert_eq!(out, "{\"a\":1}\n{\"b\":2}\n{\"c\":3}\n");
    }

    #[test]
    fn sidecar_lines_strip_terminal_control_characters() {
        let v = json!({"cursor": "a\u{1b}]0;x\u{7}b", "has_more": true});
        let lines = changes_sidecar_lines(&v, true);
        assert!(!lines[0].contains('\u{1b}'), "got: {:?}", lines[0]);
        assert_eq!(lines[2], "profiles.version: (none)");
    }
}
