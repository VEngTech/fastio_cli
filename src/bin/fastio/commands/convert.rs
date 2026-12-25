//! `fastio convert` — server-side file conversion.
//!
//! Submitting a conversion enqueues a job. Without `--wait` the command
//! prints it and returns; with `--wait` it polls with capped backoff until the
//! job finishes or `--timeout` passes, then downloads a `download` result or
//! reports where the result was saved. A failed conversion is reported with
//! its reason and never submitted again.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use colored::Colorize;
use serde_json::Value;

use super::CommandContext;
use super::export::check_output_path;
use crate::cli::{ConvertCommands, ConvertCommon};
use fastio_cli::api::convert::{
    self as api_convert, Conversion, ConversionStatus, Destination, Operation, SubmitParams,
};
use fastio_cli::api::export::{PollOutcome, PollPolicy, poll_job};
use fastio_cli::client::ApiClient;
use fastio_cli::error::CliError;

/// Execute a `fastio convert …` subcommand.
pub async fn execute(cmd: ConvertCommands, ctx: &CommandContext<'_>) -> Result<()> {
    match cmd {
        ConvertCommands::Rotate { common, degrees } => {
            submit(ctx, &common, Operation::ImageRotate { degrees }).await
        }
        ConvertCommands::Flip { common, axis } => {
            submit(ctx, &common, Operation::ImageFlip { axis: &axis }).await
        }
        ConvertCommands::Image { common, to } => {
            submit(ctx, &common, Operation::ImageConvert { format: &to }).await
        }
        ConvertCommands::ToPdf { common } => submit(ctx, &common, Operation::DocToPdf).await,
        ConvertCommands::Pages {
            common,
            action,
            pages,
            degrees,
        } => {
            let op = Operation::PdfPages {
                action: &action,
                pages: pages.trim(),
                degrees,
            };
            submit(ctx, &common, op).await
        }
        ConvertCommands::Clip {
            common,
            start,
            end,
            to,
        } => {
            let op = Operation::MediaClip {
                start,
                end,
                format: to.as_deref(),
            };
            submit(ctx, &common, op).await
        }
        ConvertCommands::Media { common, to } => {
            submit(ctx, &common, Operation::MediaConvert { format: &to }).await
        }
        ConvertCommands::Status { conversion_id } => status(ctx, conversion_id.trim()).await,
        ConvertCommands::Download {
            conversion_id,
            output,
        } => download(ctx, conversion_id.trim(), output.as_deref()).await,
    }
}

/// Submit a conversion, then wait for it when `--wait`.
async fn submit(
    ctx: &CommandContext<'_>,
    common: &ConvertCommon,
    operation: Operation<'_>,
) -> Result<()> {
    let generated;
    let (idempotency_key, key_was_generated) = if let Some(key) = common.idempotency_key.as_deref()
    {
        (key, false)
    } else {
        generated = api_convert::new_idempotency_key()?;
        tracing::info!("conversion idempotency key: {generated}");
        (generated.as_str(), true)
    };
    let destination = common
        .destination
        .as_deref()
        .map(Destination::parse)
        .transpose()?;
    let params = SubmitParams {
        workspace_id: &common.workspace,
        node_id: &common.node_id,
        operation,
        destination,
        parent_id: common.parent.as_deref(),
        name: common.name.as_deref(),
        idempotency_key,
    };
    // Judge everything the client can before any request: a bad option or an
    // unusable --output must not cost a conversion.
    api_convert::validate_submit(&params)?;
    if let Some(path) = common.output.as_deref() {
        let effective = params.effective_destination();
        anyhow::ensure!(
            effective == Destination::Download,
            "--output applies only to a download result; this conversion goes to {}",
            effective.as_str()
        );
        check_new_output(path)?;
    }

    let client = ctx.build_client()?;
    let payload = api_convert::submit(&client, &params)
        .await
        .map_err(|e| submit_error(e, idempotency_key, key_was_generated))?;
    let (record, conversion, id) =
        accepted_conversion(&payload, idempotency_key, key_was_generated)?;

    // A replayed submit can return a conversion that has already failed;
    // that is a failure even without --wait.
    if conversion.state() == ConversionStatus::Failed {
        return fail(&conversion, &id);
    }
    if !common.wait {
        if !ctx.output.quiet {
            eprintln!(
                "conversion {id} is {}; check it with `fastio convert status {id}`",
                strip_control(conversion.status.as_deref().unwrap_or("submitted"))
            );
        }
        return render(ctx, &record);
    }
    if !ctx.output.quiet {
        eprintln!("conversion {id} accepted; waiting for it to finish");
    }
    let policy = if params.operation.is_media() {
        api_convert::MEDIA_POLL_POLICY
    } else {
        api_convert::POLL_POLICY
    };
    wait_and_finish(
        ctx,
        client,
        record,
        &id,
        common.output.as_deref(),
        Duration::from_secs(common.timeout),
        policy,
    )
    .await
}

/// Wrap a submit failure. A server without the convert route leads with
/// "not available"; an outcome the server may have acted on (a transport
/// failure, a 5xx, a rate limit) names a generated idempotency key, so a
/// re-run can reuse it instead of starting a second conversion.
fn submit_error(err: CliError, key: &str, key_was_generated: bool) -> anyhow::Error {
    if api_convert::is_conversion_unavailable(&err) {
        return anyhow::Error::from(err).context(api_convert::CONVERSION_UNAVAILABLE);
    }
    let refused = matches!(
        &err,
        CliError::Api(api) | CliError::MappedApi { api, .. }
            if (400..500).contains(&api.http_status) && api.http_status != 429
    );
    let headline = if key_was_generated && !refused {
        format!(
            "failed to submit the conversion; if it may have reached the server, re-run with \
             `--idempotency-key {key}` to avoid a second conversion"
        )
    } else {
        "failed to submit the conversion".to_owned()
    };
    anyhow::Error::from(err).context(headline)
}

/// Read the conversion out of a successful submit reply: the record, its
/// parsed form, and its id, validated once (`[A-Za-z0-9-]` only) and then
/// used unchanged for every later request. Until a usable id is in hand,
/// every error names a generated idempotency key, so a re-run can get the
/// same conversion back instead of starting another.
fn accepted_conversion(
    payload: &Value,
    key: &str,
    key_was_generated: bool,
) -> Result<(Value, Conversion, String)> {
    let read = || -> Result<(Value, Conversion, String)> {
        let record = api_convert::conversion_record(payload)
            .cloned()
            .context("the server's reply carries no conversion")?;
        let conversion = parse_conversion(&record)?;
        // Validate the id exactly as sent (no trimming), so the id that is
        // polled is the one the server returned.
        let id = conversion
            .id
            .as_deref()
            .filter(|s| !s.is_empty())
            .context("the server's reply carries no conversion ID")?
            .to_owned();
        anyhow::ensure!(
            id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "the server's reply carries an unusable conversion ID: {}",
            strip_control(&id)
        );
        Ok((record, conversion, id))
    };
    read().map_err(|e| {
        if key_was_generated {
            e.context(format!(
                "the conversion was submitted but its reply could not be used; re-run with \
                 `--idempotency-key {key}` to get the same conversion back"
            ))
        } else {
            e
        }
    })
}

/// Deserialize a raw record; on failure the error still names the raw `id`
/// so the conversion can be looked up later.
fn parse_conversion(record: &Value) -> Result<Conversion> {
    Conversion::from_record(record).map_err(|e| {
        let err = anyhow::Error::from(e);
        match Conversion::raw_id(record) {
            Some(id) => {
                let id = strip_control(&id);
                err.context(format!(
                    "could not read conversion {id}; check it with `fastio convert status {id}`"
                ))
            }
            None => err,
        }
    })
}

/// Whether an error is an expired or rejected credential (HTTP 401).
pub(crate) fn is_auth_expired(err: &CliError) -> bool {
    matches!(
        err,
        CliError::Api(api) | CliError::MappedApi { api, .. } if api.http_status == 401
    )
}

/// Whether the credential is explicit (`--token`, `FASTIO_TOKEN`,
/// `FASTIO_API_KEY`) rather than a stored profile session.
fn explicit_credential(ctx: &CommandContext<'_>) -> bool {
    let set = |v: Option<String>| v.is_some_and(|v| !v.is_empty());
    ctx.flag_token.is_some_and(|t| !t.is_empty())
        || set(std::env::var("FASTIO_TOKEN").ok())
        || set(std::env::var("FASTIO_API_KEY").ok())
}

/// Whether to rebuild the client after a 401: when the stored session was
/// just renewed, or when nothing needed renewing but the session is a stored
/// profile (another process may already have renewed the stored token).
/// Never for an explicit credential, and never after a failed renewal.
fn should_rebuild(
    outcome: &Result<fastio_cli::auth::token::RefreshOutcome, CliError>,
    explicit: bool,
) -> bool {
    use fastio_cli::auth::token::RefreshOutcome;
    match outcome {
        Ok(RefreshOutcome::Refreshed) => true,
        Ok(RefreshOutcome::NotNeeded) => !explicit,
        _ => false,
    }
}

/// Whether a 401 during polling may trigger a renewal: always the first
/// time, and again only if a status read succeeded since the last renewal,
/// so two 401s in a row surface instead of looping.
pub(crate) fn may_renew(renewed_before: bool, read_succeeded_since: bool) -> bool {
    !renewed_before || read_succeeded_since
}

/// After a 401, renew a stored session the same way startup does and build a
/// new client. `None` when the client should not be rebuilt (see
/// [`should_rebuild`]), so the caller keeps the original error.
pub(crate) async fn renewed_client(ctx: &CommandContext<'_>) -> Option<ApiClient> {
    let outcome = fastio_cli::auth::token::refresh_if_needed(
        ctx.api_base,
        ctx.profile_name,
        ctx.config_dir,
        ctx.flag_token,
    )
    .await;
    if should_rebuild(&outcome, explicit_credential(ctx)) {
        ctx.build_client().ok()
    } else {
        None
    }
}

/// The record to start polling from. With a deadline too short to sleep
/// before a read, a non-terminal record is dropped so at least one status
/// read still happens; a terminal one (an idempotent replay that already
/// finished) is always kept.
fn initial_seed(initial: Value, deadline: Duration, policy: PollPolicy) -> Option<Value> {
    (deadline > policy.min_read_window || api_convert::record_is_terminal(&initial))
        .then_some(initial)
}

/// Poll until the conversion finishes (or the deadline passes), then finish
/// it: download, report the saved result, or surface the failure.
async fn wait_and_finish(
    ctx: &CommandContext<'_>,
    mut client: ApiClient,
    initial: Value,
    id: &str,
    output: Option<&Path>,
    deadline: Duration,
    policy: PollPolicy,
) -> Result<()> {
    let started = tokio::time::Instant::now();
    let initial_status = initial
        .get("status")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let mut seed = initial_seed(initial, deadline, policy);
    let read_ok = std::cell::Cell::new(false);
    let mut renewed = false;
    let outcome = loop {
        let left = deadline.saturating_sub(started.elapsed());
        read_ok.set(false);
        let polled = poll_job(
            seed.take(),
            || {
                let read = api_convert::status(&client, id);
                let flag = &read_ok;
                async move {
                    let result = read.await;
                    if result.is_ok() {
                        flag.set(true);
                    }
                    result
                }
            },
            left,
            policy,
            api_convert::conversion_record,
            api_convert::record_is_terminal,
        )
        .await;
        match polled {
            Err(e) if is_auth_expired(&e) && may_renew(renewed, read_ok.get()) => {
                renewed = true;
                match renewed_client(ctx).await {
                    Some(fresh) => client = fresh,
                    None => {
                        return Err(anyhow::Error::from(e))
                            .with_context(|| format!("failed to check conversion {id}"));
                    }
                }
            }
            other => {
                break other.with_context(|| format!("failed to check conversion {id}"))?;
            }
        }
    };

    let record = match outcome {
        PollOutcome::Finished(record) => record,
        PollOutcome::DeadlineReached(last) => {
            let state = last
                .as_ref()
                .and_then(|r| r.get("status"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or(initial_status)
                .map_or_else(|| "unknown".to_owned(), |s| strip_control(&s));
            anyhow::bail!(
                "conversion {id} is still {state} after {}s; check it later with \
                 `fastio convert status {id}`",
                deadline.as_secs()
            );
        }
        // `PollOutcome` is non-exhaustive; nothing else is produced today.
        _ => anyhow::bail!("conversion {id} ended in an unknown state"),
    };
    let conversion = parse_conversion(&record)?;
    if conversion.state() == ConversionStatus::Failed {
        return fail(&conversion, id);
    }
    print_billing(ctx, &conversion);
    if conversion.is_download() {
        return save_download(ctx, client, record, &conversion, id, output).await;
    }
    if output.is_some() && !ctx.output.quiet {
        eprintln!(
            "{} this conversion was saved in the workspace, so nothing was downloaded",
            "warning:".yellow().bold()
        );
    }
    print_saved(ctx, &conversion);
    render(ctx, &record)
}

/// `fastio convert status <id>`: render the conversion; a failed one exits
/// non-zero with its reason.
async fn status(ctx: &CommandContext<'_>, id: &str) -> Result<()> {
    anyhow::ensure!(!id.is_empty(), "give a conversion ID");
    let client = ctx.build_client()?;
    let record = read_conversion(&client, id).await?;
    let conversion = parse_conversion(&record)?;
    render(ctx, &record)?;
    if conversion.state() == ConversionStatus::Failed {
        return fail(&conversion, id);
    }
    print_billing(ctx, &conversion);
    Ok(())
}

/// `fastio convert download <id>`: download a succeeded `download` result.
async fn download(ctx: &CommandContext<'_>, id: &str, output: Option<&Path>) -> Result<()> {
    anyhow::ensure!(!id.is_empty(), "give a conversion ID");
    if let Some(path) = output {
        check_new_output(path)?;
    }
    let client = ctx.build_client()?;
    let record = read_conversion(&client, id).await?;
    let conversion = parse_conversion(&record)?;
    match conversion.state() {
        ConversionStatus::Failed => return fail(&conversion, id),
        ConversionStatus::Succeeded => {}
        _ => anyhow::bail!(
            "conversion {id} is {}; there is nothing to download yet",
            strip_control(conversion.status.as_deref().unwrap_or("unknown"))
        ),
    }
    if !conversion.is_download() {
        let node = strip_control(conversion.result_node_id.as_deref().unwrap_or("unknown"));
        anyhow::bail!(
            "conversion {id} was saved in the workspace (node {node}), not kept as a download"
        );
    }
    save_download(ctx, client, record, &conversion, id, output).await
}

/// Read one conversion record.
async fn read_conversion(client: &ApiClient, id: &str) -> Result<Value> {
    let payload = api_convert::status(client, id)
        .await
        .with_context(|| format!("failed to read conversion {id}"))?;
    api_convert::conversion_record(&payload)
        .cloned()
        .context("the server's reply carries no conversion")
}

/// Download a succeeded download result to `output` (or the default name),
/// then render the record with `saved_to` and `bytes`. A 401 renews a stored
/// session once and retries the download once.
async fn save_download(
    ctx: &CommandContext<'_>,
    client: ApiClient,
    mut record: Value,
    conversion: &Conversion,
    id: &str,
    output: Option<&Path>,
) -> Result<()> {
    // The download route is built from the record, so the record must be the
    // conversion that was asked for.
    let compact = |s: &str| s.replace('-', "").to_ascii_lowercase();
    anyhow::ensure!(
        conversion
            .id
            .as_deref()
            .is_some_and(|rid| compact(rid) == compact(id)),
        "the server returned a different conversion than {}; nothing was downloaded",
        strip_control(id)
    );
    let path: PathBuf = match output {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(conversion.default_file_name()),
    };
    if let Err(e) = check_new_output(&path) {
        return Err(e.context(format!(
            "conversion {id} succeeded but was not downloaded; download it with \
             `fastio convert download {id} --output <path>`"
        )));
    }
    let bytes = match api_convert::download(&client, conversion, &path).await {
        Ok(bytes) => Ok(bytes),
        Err(e) if is_auth_expired(&e) => match renewed_client(ctx).await {
            Some(fresh) => api_convert::download(&fresh, conversion, &path).await,
            None => Err(e),
        },
        Err(e) => Err(e),
    }
    .with_context(|| format!("failed to download conversion {id}"))?;
    if let Some(obj) = record.as_object_mut() {
        obj.insert(
            "saved_to".to_owned(),
            Value::from(path.display().to_string()),
        );
        obj.insert("bytes".to_owned(), Value::from(bytes));
    }
    render(ctx, &record)
}

/// Refuse an output path that cannot be written, or that already exists:
/// a conversion (or chat attachment) download never overwrites a file. Only
/// a definite "not found" counts as absent.
pub(super) fn check_new_output(path: &Path) -> Result<()> {
    check_output_path(path)?;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => anyhow::bail!(
            "refusing to overwrite an existing file: {} (pass --output to choose another path)",
            path.display()
        ),
        Err(e) => Err(anyhow::Error::from(e))
            .with_context(|| format!("cannot check --output {}", path.display())),
    }
}

/// A failed conversion: its reason (and whether it is retryable) as the
/// error, so the command exits non-zero.
fn fail(conversion: &Conversion, id: &str) -> Result<()> {
    let err = api_convert::failure_error(conversion)
        .context("the conversion failed without an error record")?;
    Err(anyhow::Error::from(CliError::Api(err))).with_context(|| format!("conversion {id} failed"))
}

/// One stderr line naming what a conversion consumed, when known.
fn print_billing(ctx: &CommandContext<'_>, conversion: &Conversion) {
    if !ctx.output.quiet
        && let Some(billing) = conversion.billing_summary()
    {
        eprintln!("billed {}", strip_control(&billing));
    }
}

/// One stderr line naming where a saved result went.
fn print_saved(ctx: &CommandContext<'_>, conversion: &Conversion) {
    if ctx.output.quiet {
        return;
    }
    let mut parts = Vec::new();
    if let Some(node) = conversion.result_node_id.as_deref() {
        parts.push(format!("node {node}"));
    }
    if let Some(version) = conversion.result_version_id.as_deref() {
        parts.push(format!("version {version}"));
    }
    if let Some(parent) = conversion.parent_id.as_deref() {
        parts.push(format!("in folder {parent}"));
    }
    if !parts.is_empty() {
        eprintln!("saved as {}", strip_control(&parts.join(", ")));
    }
}

/// Server text without control characters, for stderr lines.
fn strip_control(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// Render a conversion record in the selected output format.
fn render(ctx: &CommandContext<'_>, record: &Value) -> Result<()> {
    ctx.output.render(record)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastio_cli::error::ApiError;

    #[test]
    fn new_output_must_not_exist() {
        let dir = std::env::temp_dir().join(format!("fastio-convert-out-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let existing = dir.join("taken.pdf");
        std::fs::write(&existing, b"x").expect("write");
        assert!(check_new_output(&existing).is_err());
        assert!(check_new_output(&dir.join("free.pdf")).is_ok());
        assert!(check_new_output(&dir).is_err(), "a directory is refused");
        assert!(check_new_output(&dir.join("missing").join("x.pdf")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ambiguous_submit_failures_name_a_generated_key() {
        let transport = || CliError::Parse("connection reset".to_owned());
        let msg = format!("{:#}", submit_error(transport(), "k-123", true));
        assert!(msg.contains("--idempotency-key k-123"), "{msg}");
        // A key the user passed is already known to them.
        let msg = format!("{:#}", submit_error(transport(), "k-123", false));
        assert!(!msg.contains("k-123"), "{msg}");
        // 5xx and 429 may have reached the server; other 4xx were refused.
        for (status, named) in [(503, true), (429, true), (400, false), (402, false)] {
            let api = ApiError::new(0, None, "x".to_owned(), status);
            let msg = format!("{:#}", submit_error(CliError::Api(api), "k-9", true));
            assert_eq!(msg.contains("k-9"), named, "{status}: {msg}");
        }
        // An unknown route leads with "not available".
        let api = ApiError::new(9992, None, "Resource not found.".to_owned(), 404);
        let mapped = CliError::MappedApi {
            api,
            hint: Some(api_convert::HINT_CONVERSION_UNAVAILABLE),
        };
        let msg = format!("{:#}", submit_error(mapped, "k-9", true));
        assert!(
            msg.starts_with(api_convert::CONVERSION_UNAVAILABLE),
            "{msg}"
        );
        assert!(!msg.contains("k-9"), "{msg}");
    }

    #[test]
    fn every_unusable_submit_reply_names_a_generated_key() {
        let bad = [
            serde_json::json!({"result": true, "conversion": null}),
            serde_json::json!({"result": true}),
            serde_json::json!({"conversion": {"id": "c-1", "status": 5}}),
            serde_json::json!({"conversion": {"status": "queued"}}),
            serde_json::json!({"conversion": {"id": "c\u{1b}1", "status": "queued"}}),
            serde_json::json!({"conversion": {"id": "a/b", "status": "queued"}}),
        ];
        for payload in &bad {
            let msg = format!(
                "{:#}",
                accepted_conversion(payload, "k-5", true).expect_err("bad")
            );
            assert!(msg.contains("--idempotency-key k-5"), "{payload}: {msg}");
            assert!(!msg.contains('\u{1b}'), "{msg}");
            let msg = format!(
                "{:#}",
                accepted_conversion(payload, "k-5", false).expect_err("bad")
            );
            assert!(!msg.contains("k-5"), "{msg}");
        }
        let ok = serde_json::json!({"conversion": {"id": "a4mcl-XHJYS-1", "status": "queued"}});
        let (_, conversion, id) = accepted_conversion(&ok, "k-5", true).expect("usable");
        assert_eq!(id, "a4mcl-XHJYS-1");
        assert_eq!(conversion.state(), ConversionStatus::Queued);
    }

    #[test]
    fn unparseable_record_still_names_its_id() {
        let record = serde_json::json!({"id": "c-77", "status": 5});
        let msg = format!("{:#}", parse_conversion(&record).expect_err("bad"));
        assert!(msg.contains("conversion c-77"), "{msg}");
    }

    #[test]
    fn short_deadline_keeps_only_a_terminal_submit_record() {
        let policy = api_convert::POLL_POLICY;
        let queued = serde_json::json!({"id": "c1", "status": "queued"});
        let done = serde_json::json!({"id": "c1", "status": "succeeded"});
        let short = Duration::from_secs(2);
        assert!(initial_seed(queued.clone(), short, policy).is_none());
        assert_eq!(
            initial_seed(done.clone(), short, policy),
            Some(done.clone())
        );
        assert_eq!(
            initial_seed(done.clone(), Duration::ZERO, policy),
            Some(done)
        );
        let long = Duration::from_secs(60);
        assert_eq!(initial_seed(queued.clone(), long, policy), Some(queued));
    }

    #[test]
    fn renewal_decisions() {
        use fastio_cli::auth::token::RefreshOutcome;
        assert!(should_rebuild(&Ok(RefreshOutcome::Refreshed), false));
        assert!(should_rebuild(&Ok(RefreshOutcome::NotNeeded), false));
        assert!(!should_rebuild(&Ok(RefreshOutcome::NotNeeded), true));
        assert!(!should_rebuild(&Ok(RefreshOutcome::Failed), false));
        assert!(!should_rebuild(
            &Err(CliError::Auth("expired".to_owned())),
            false
        ));
        // First 401 renews; a later one renews only after a good read.
        assert!(may_renew(false, false));
        assert!(may_renew(true, true));
        assert!(!may_renew(true, false));
    }

    #[test]
    fn only_a_401_counts_as_auth_expired() {
        let api = |status| CliError::Api(ApiError::new(0, None, "x".to_owned(), status));
        assert!(is_auth_expired(&api(401)));
        assert!(!is_auth_expired(&api(403)));
        assert!(!is_auth_expired(&CliError::Parse("x".to_owned())));
    }
}
