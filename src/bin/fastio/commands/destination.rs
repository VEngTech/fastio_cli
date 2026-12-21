//! `fastio destination` handlers: the org's watch delivery destinations.
//! Surface over [`fastio_cli::api::watch`].
//!
//! The disciplines this module enforces:
//!
//! - **The signing secret is shown once.** `create --type webhook` and
//!   `rotate` are the only calls that return a webhook's `whsec_` secret. It
//!   is printed last on stdout (on its own line for the table), or written to
//!   `--secret-file`, a NEW file (0600 on Unix): an existing path is refused BEFORE the
//!   request is sent. `--quiet` and `--fields` would discard it, so both are
//!   refused before any request too.
//! - **The Anthropic key never travels on argv, in the environment, in
//!   output, in `Debug` or in a trace.** It is read only from
//!   `--anthropic-key-file` (a file only the owner can read, or `-` for piped
//!   stdin; an interactive terminal is refused), bounded to 4 KiB, one line,
//!   with one trailing newline removed.
//! - **Mints and deliveries are never replayed.** create, rotate, replace-key
//!   and test go out exactly once and never follow a redirect. When the
//!   outcome is unknown, the error says how to find out what happened —
//!   never to simply re-run.
//! - **Only masked fields are shown** by list / info: the documented
//!   destination fields ([`watch_api::DESTINATION_FIELDS`]), which carry
//!   `secret_masked`, `key_set` and `key_last4`, never the secret or key.
//! - **Delete confirms first** through the shared [`confirm_destructive`] prompt.

use std::fmt::Write as _;
use std::io::{IsTerminal as _, Read};
use std::path::Path;

use anyhow::{Context, Result};
use secrecy::SecretString;
use secrecy::zeroize::Zeroizing;
use serde_json::{Map, Value, json};

use fastio_cli::api::watch::{
    self as watch_api, AnthropicKey, DestinationCreate, DestinationType, DestinationUpdate, Page,
};
use fastio_cli::output::{OutputConfig, OutputFormat};

use crate::cli::DestinationCommands;

use super::CommandContext;
use super::confirm::confirm_destructive;
use super::secret_output::{
    ReservedSecretFile, mint_outcome_unknown, print_secret_once, refuse_secret_suppressing_output,
};
use super::watch::{ListSpec, project_row, render_list, render_object, render_single};

/// How the secret is named in the `--quiet` / `--fields` refusal.
pub(super) const SECRET_WHAT: &str = "the new signing secret";
/// Capture advice appended to the `--quiet` refusal.
#[cfg(unix)]
pub(super) const SECRET_CAPTURE: &str = "to keep stdout clean, pass --secret-file <new-path> (written 0600), or redirect stdout to a \
     file only you can read";
/// Capture advice appended to the `--quiet` refusal.
#[cfg(not(unix))]
pub(super) const SECRET_CAPTURE: &str = "to keep stdout clean, pass --secret-file <new-path> (created as a new file in a directory only \
     you can read), or redirect stdout to such a file";
/// Printed to stderr after the secret has been written to stdout.
const SECRET_NOTICE: &str = "The signing secret was written to stdout. Store it now: it is shown \
     only once and cannot be retrieved again. Your receiver verifies each delivery's \
     webhook-signature header with it.";
/// Upper bound on the Anthropic key input, in bytes.
const MAX_KEY_BYTES: usize = 4096;

/// Destination lists: only the documented (masked) fields.
const DESTINATIONS: ListSpec = ListSpec {
    keys: watch_api::DESTINATION_LIST_KEYS,
    plural: "destinations",
    fields: Some(watch_api::DESTINATION_FIELDS),
    extras: &[],
};

/// Execute a `destination` subcommand.
pub async fn execute(command: DestinationCommands, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        DestinationCommands::Create {
            org_id,
            destination_type,
            name,
            url,
            anthropic_key_file,
            allowed_agent_ids,
            secret_file,
        } => {
            let request = CreateRequest {
                org_id: &org_id,
                kind: destination_kind(&destination_type)?,
                name: &name,
                url: url.as_deref(),
                anthropic_key_file: anthropic_key_file.as_deref(),
                allowed_agent_ids: &allowed_agent_ids,
                secret_file: secret_file.as_deref(),
            };
            create(ctx, &request).await
        }
        DestinationCommands::List {
            org_id,
            all,
            limit,
            offset,
        } => {
            watch_api::require_profile_id(&org_id, "org ID")?;
            let client = ctx.build_client()?;
            let value = watch_api::destination_list(&client, &org_id, Page { limit, offset }, all)
                .await
                .map_err(watch_api::map_watch_error)
                .context("failed to list destinations")?;
            render_list(ctx.output, &value, &DESTINATIONS)
        }
        DestinationCommands::Info {
            destination_id,
            org_id,
        } => {
            require_ids(&org_id, &destination_id)?;
            let client = ctx.build_client()?;
            let value = watch_api::destination_details(&client, &org_id, &destination_id)
                .await
                .map_err(watch_api::map_watch_error)
                .context("failed to get destination")?;
            render_destination(
                ctx.output,
                &value,
                || json!({"destination_id": destination_id}),
            )
        }
        DestinationCommands::Update {
            destination_id,
            org_id,
            name,
            url,
            allowed_agent_ids,
        } => {
            let params = DestinationUpdate {
                name: name.as_deref(),
                url: url.as_deref(),
                allowed_agent_ids: (!allowed_agent_ids.is_empty())
                    .then_some(allowed_agent_ids.as_slice()),
            };
            update(ctx, &org_id, &destination_id, &params).await
        }
        DestinationCommands::Pause {
            destination_id,
            org_id,
        } => set_paused(ctx, &org_id, &destination_id, true).await,
        DestinationCommands::Resume {
            destination_id,
            org_id,
        } => set_paused(ctx, &org_id, &destination_id, false).await,
        DestinationCommands::Rotate {
            destination_id,
            org_id,
            secret_file,
        } => rotate(ctx, &org_id, &destination_id, secret_file.as_deref()).await,
        DestinationCommands::ReplaceKey {
            destination_id,
            org_id,
            anthropic_key_file,
        } => replace_key(ctx, &org_id, &destination_id, &anthropic_key_file).await,
        DestinationCommands::Test {
            destination_id,
            org_id,
        } => test(ctx, &org_id, &destination_id).await,
        DestinationCommands::Delete {
            destination_id,
            org_id,
            yes,
        } => delete(ctx, &org_id, &destination_id, yes).await,
    }
}

/// `destination update`.
async fn update(
    ctx: &CommandContext<'_>,
    org_id: &str,
    destination_id: &str,
    params: &DestinationUpdate<'_>,
) -> Result<()> {
    require_ids(org_id, destination_id)?;
    params.validate()?;
    let client = ctx.build_client()?;
    let value = watch_api::destination_update(&client, org_id, destination_id, params)
        .await
        .map_err(watch_api::map_watch_error)
        .context("failed to update destination")?;
    render_destination(
        ctx.output,
        &value,
        || json!({"status": "updated", "destination_id": destination_id}),
    )
}

/// `destination delete`: confirm, then delete.
async fn delete(
    ctx: &CommandContext<'_>,
    org_id: &str,
    destination_id: &str,
    yes: bool,
) -> Result<()> {
    require_ids(org_id, destination_id)?;
    confirm_destructive(
        "destination delete",
        &format!(
            "permanently deletes destination {destination_id}: watches that deliver to it stop \
             delivering"
        ),
        yes,
    )?;
    let client = ctx.build_client()?;
    watch_api::destination_delete(&client, org_id, destination_id)
        .await
        .map_err(watch_api::map_watch_error)
        .context("failed to delete destination")?;
    ctx.output.render(&json!({
        "status": "deleted",
        "destination_id": destination_id,
    }))?;
    Ok(())
}

/// Validate the org and destination ids (before any request).
fn require_ids(org_id: &str, destination_id: &str) -> Result<()> {
    watch_api::require_profile_id(org_id, "org ID")?;
    watch_api::require_opaque_id(destination_id, "destination ID")?;
    Ok(())
}

/// The `--type` value as a [`DestinationType`].
fn destination_kind(value: &str) -> Result<DestinationType> {
    match value {
        "webhook" => Ok(DestinationType::Webhook),
        "anthropic_session" => Ok(DestinationType::AnthropicSession),
        other => anyhow::bail!("unknown destination type '{other}'"),
    }
}

/// Render a destination response (projected to the documented fields).
fn render_destination(
    output: &OutputConfig,
    response: &Value,
    fallback: impl FnOnce() -> Value,
) -> Result<()> {
    render_single(
        output,
        response,
        watch_api::DESTINATION_KEY,
        Some(watch_api::DESTINATION_FIELDS),
        fallback,
    )
}

// ─── create ──────────────────────────────────────────────────────────────────

/// The flags of `destination create`.
struct CreateRequest<'a> {
    org_id: &'a str,
    kind: DestinationType,
    name: &'a str,
    url: Option<&'a str>,
    anthropic_key_file: Option<&'a str>,
    allowed_agent_ids: &'a [String],
    secret_file: Option<&'a Path>,
}

/// Check the flag combination for the destination kind. Pure; runs before
/// anything is read or sent.
fn check_create_flags(request: &CreateRequest<'_>) -> Result<()> {
    if request.kind == DestinationType::AnthropicSession {
        anyhow::ensure!(
            request.anthropic_key_file.is_some(),
            "--type anthropic_session needs --anthropic-key-file <path|->"
        );
        anyhow::ensure!(
            request.url.is_none(),
            "--url applies to --type webhook only"
        );
        anyhow::ensure!(
            request.secret_file.is_none(),
            "--secret-file applies to --type webhook only (an anthropic_session destination \
             has no signing secret)"
        );
    } else {
        anyhow::ensure!(request.url.is_some(), "--type webhook needs --url");
        anyhow::ensure!(
            request.anthropic_key_file.is_none(),
            "--anthropic-key-file applies to --type anthropic_session only"
        );
    }
    Ok(())
}

/// `destination create`: one request; a webhook's secret rendered once.
async fn create(ctx: &CommandContext<'_>, request: &CreateRequest<'_>) -> Result<()> {
    watch_api::require_profile_id(request.org_id, "org ID")?;
    check_create_flags(request)?;
    let webhook = request.kind == DestinationType::Webhook;
    if webhook {
        refuse_secret_suppressing_output(
            ctx.output,
            "destination create",
            SECRET_WHAT,
            SECRET_CAPTURE,
        )?;
    }
    let key = request
        .anthropic_key_file
        .map(read_anthropic_key)
        .transpose()?;

    let params = DestinationCreate {
        kind: request.kind,
        name: request.name,
        url: request.url,
        anthropic_key: key.as_ref(),
        allowed_agent_ids: request.allowed_agent_ids,
    };
    // Refused here, nothing reserved or sent, so a local refusal never reads
    // as a lost response.
    params.validate()?;
    // Created now, before anything is sent; removed again on any failure.
    let reserved = if webhook {
        request
            .secret_file
            .map(|path| ReservedSecretFile::reserve(path, "--secret-file"))
            .transpose()?
    } else {
        None
    };
    let client = ctx.build_client()?;
    let created = match watch_api::destination_create(&client, request.org_id, &params).await {
        Ok(created) => created,
        Err(err) if mint_outcome_unknown(&err) => {
            return Err(release(
                reserved,
                anyhow::Error::from(err).context(create_outcome_unknown_message(
                    request.org_id,
                    request.name,
                    webhook,
                )),
            ));
        }
        Err(err) => {
            return Err(release(
                reserved,
                anyhow::Error::from(watch_api::map_watch_error(err))
                    .context("failed to create destination"),
            ));
        }
    };

    let destination = created
        .destination
        .as_ref()
        .map(|d| project_row(d, Some(watch_api::DESTINATION_FIELDS)));
    if !webhook {
        if let Some(d) = &destination {
            return render_object(ctx.output, d);
        }
        ctx.output.render(&json!({"status": "created"}))?;
        return Ok(());
    }
    let destination_id = destination
        .as_ref()
        .and_then(|d| d.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("<destination-id>")
        .to_owned();
    let Some(secret) = created.secret() else {
        return Err(release(
            reserved,
            anyhow::anyhow!(
                "the destination was created, but the response did not include its signing \
                 secret. Issue one with `fastio destination rotate {destination_id} --org-id {}`",
                request.org_id
            ),
        ));
    };
    emit_secret(
        ctx.output,
        destination.unwrap_or_default(),
        secret.expose_secret(),
        reserved,
        &lost_secret_message(request.org_id, &destination_id),
    )
}

/// Recovery guidance when a `create` may have succeeded but its response was
/// lost.
fn create_outcome_unknown_message(org_id: &str, name: &str, webhook: bool) -> String {
    let mut msg = String::from(
        "the destination may have been created even though this command failed: the response \
         was lost",
    );
    if webhook {
        msg.push_str(", and it carried the signing secret, which cannot be retrieved again");
    }
    let _ = write!(
        msg,
        ". Do not simply re-run this command. Check with `fastio destination list --org-id \
         {org_id}`; if \"{name}\" is listed, "
    );
    if webhook {
        let _ = write!(
            msg,
            "issue a secret you hold with `fastio destination rotate <destination-id> --org-id \
             {org_id}`, or delete it"
        );
    } else {
        let _ = write!(
            msg,
            "use it, or delete it with `fastio destination delete <destination-id> --org-id \
             {org_id}`"
        );
    }
    msg
}

/// Give up an unused `--secret-file` reservation after `err`; a removal that
/// fails is reported with it rather than swallowed.
pub(super) fn release(reserved: Option<ReservedSecretFile>, err: anyhow::Error) -> anyhow::Error {
    let Some(reserved) = reserved else {
        return err;
    };
    let shown = reserved.path().display().to_string();
    match reserved.discard() {
        Ok(()) => err,
        Err(removal) => err.context(format!(
            "the empty --secret-file '{shown}' could not be removed ({removal}); delete it \
             yourself"
        )),
    }
}

/// Recovery text when a secret that was minted could not be printed or saved.
fn lost_secret_message(org_id: &str, destination_id: &str) -> String {
    format!(
        "failed to output the new signing secret, and it cannot be retrieved again. Issue a new \
         one with `fastio destination rotate {destination_id} --org-id {org_id}`"
    )
}

/// Hand a one-time secret to the user: into `--secret-file` (and the
/// destination to stdout), or onto stdout, last.
pub(super) fn emit_secret(
    output: &OutputConfig,
    mut value: Map<String, Value>,
    secret: &str,
    reserved: Option<ReservedSecretFile>,
    lost: &str,
) -> Result<()> {
    if let Some(reserved) = reserved {
        let shown = reserved.path().display().to_string();
        reserved.write(secret, "Signing secret", || lost.to_owned())?;
        value.insert("secret_file".to_owned(), Value::String(shown));
        return render_object(output, &value);
    }
    // Table / CSV get one flat row; JSON / markdown keep the nesting.
    let value = if matches!(output.format, OutputFormat::Table | OutputFormat::Csv) {
        super::watch::display_row(&value)
    } else {
        value
    };
    print_secret_once(output, value, secret, SECRET_NOTICE, || lost.to_owned())
}

// ─── rotate / replace-key / test / pause ─────────────────────────────────────

/// `destination rotate`: one request; the new secret rendered once.
async fn rotate(
    ctx: &CommandContext<'_>,
    org_id: &str,
    destination_id: &str,
    secret_file: Option<&Path>,
) -> Result<()> {
    require_ids(org_id, destination_id)?;
    refuse_secret_suppressing_output(
        ctx.output,
        "destination rotate",
        SECRET_WHAT,
        SECRET_CAPTURE,
    )?;
    // Created now, before anything is sent; removed again on any failure.
    let reserved = secret_file
        .map(|path| ReservedSecretFile::reserve(path, "--secret-file"))
        .transpose()?;
    let client = ctx.build_client()?;
    let rotated = match watch_api::destination_rotate(&client, org_id, destination_id).await {
        Ok(rotated) => rotated,
        Err(err) if mint_outcome_unknown(&err) => {
            return Err(release(
                reserved,
                anyhow::Error::from(err)
                    .context(rotate_outcome_unknown_message(org_id, destination_id)),
            ));
        }
        Err(err) => {
            return Err(release(
                reserved,
                anyhow::Error::from(watch_api::map_watch_error(err))
                    .context("failed to rotate the signing secret"),
            ));
        }
    };
    let Some(secret) = rotated.secret() else {
        // `destination_rotate` refuses a response without one; kept total.
        return Err(release(
            reserved,
            anyhow::anyhow!(rotate_outcome_unknown_message(org_id, destination_id)),
        ));
    };
    let mut value = rotated
        .destination
        .as_ref()
        .map(|d| project_row(d, Some(watch_api::DESTINATION_FIELDS)))
        .unwrap_or_default();
    if !value.contains_key("id") {
        value.insert("destination_id".to_owned(), json!(destination_id));
    }
    emit_secret(
        ctx.output,
        value,
        secret.expose_secret(),
        reserved,
        &lost_secret_message(org_id, destination_id),
    )
}

/// Recovery guidance when a `rotate` may have succeeded but its response was
/// lost.
fn rotate_outcome_unknown_message(org_id: &str, destination_id: &str) -> String {
    format!(
        "the signing secret may have been rotated even though this command failed: the response \
         was lost, and it carried the new secret, which cannot be retrieved again. Your receiver's \
         current secret keeps verifying for 24 hours after a rotation. Run `fastio destination \
         rotate {destination_id} --org-id {org_id}` again to get a secret you hold, and switch \
         your receiver to it straight away"
    )
}

/// `destination replace-key`: read the key, then one request.
async fn replace_key(
    ctx: &CommandContext<'_>,
    org_id: &str,
    destination_id: &str,
    key_file: &str,
) -> Result<()> {
    require_ids(org_id, destination_id)?;
    let key = read_anthropic_key(key_file)?;
    let client = ctx.build_client()?;
    let value =
        match watch_api::destination_replace_key(&client, org_id, destination_id, &key).await {
            Ok(value) => value,
            Err(err) if mint_outcome_unknown(&err) => {
                return Err(anyhow::Error::from(err).context(format!(
                    "the key may have been replaced even though this command failed: the \
                     response was lost. Check `key_last4` with `fastio destination info \
                     {destination_id} --org-id {org_id}`, and run replace-key again only if it \
                     still shows the old key"
                )));
            }
            Err(err) => {
                return Err(anyhow::Error::from(watch_api::map_watch_error(err))
                    .context("failed to replace the destination's key"));
            }
        };
    render_destination(
        ctx.output,
        &value,
        || json!({"status": "key_replaced", "destination_id": destination_id}),
    )
}

/// `destination test`: one delivery attempt; exits non-zero unless it was
/// delivered. The verdict is taken from the response BEFORE rendering, so
/// `--quiet` / `--fields` cannot change the exit code.
async fn test(ctx: &CommandContext<'_>, org_id: &str, destination_id: &str) -> Result<()> {
    require_ids(org_id, destination_id)?;
    let client = ctx.build_client()?;
    let value = match watch_api::destination_test(&client, org_id, destination_id).await {
        Ok(value) => value,
        Err(err) if mint_outcome_unknown(&err) => {
            return Err(anyhow::Error::from(err).context(
                "the test delivery may have been sent even though this command failed: the \
                 response was lost. Check your receiver before testing again",
            ));
        }
        Err(err) => {
            return Err(anyhow::Error::from(watch_api::map_watch_error(err))
                .context("failed to test the destination"));
        }
    };
    // Only the documented result fields are shown; the verdict is read here,
    // before rendering, so `--quiet` / `--fields` cannot change the exit code.
    let Some((outcome, delivered)) = watch_api::test_outcome(&value).and_then(|o| {
        let delivered = watch_api::delivered_flag(o)?;
        Some((watch_api::test_outcome_record(o), delivered))
    }) else {
        anyhow::bail!(TEST_OUTCOME_UNKNOWN);
    };
    render_object(ctx.output, &outcome)?;
    if delivered {
        return Ok(());
    }
    anyhow::bail!(not_delivered_message(&outcome))
}

/// The error for a `test` response that does not say whether it delivered.
pub(crate) const TEST_OUTCOME_UNKNOWN: &str = "the test result did not say whether the delivery arrived, so \
     its outcome is unknown. Check your receiver before testing again";

/// The error for a test that was not delivered.
pub(crate) fn not_delivered_message(outcome: &Map<String, Value>) -> String {
    let mut msg = String::from("the test delivery failed");
    if let Some(code) = outcome.get("status_code").filter(|v| !v.is_null()) {
        let _ = write!(msg, " (receiver answered HTTP {code})");
    }
    if let Some(error) = outcome.get("error").and_then(Value::as_str) {
        let _ = write!(msg, ": {error}");
    }
    msg
}

/// `destination pause` / `destination resume`.
async fn set_paused(
    ctx: &CommandContext<'_>,
    org_id: &str,
    destination_id: &str,
    pause: bool,
) -> Result<()> {
    require_ids(org_id, destination_id)?;
    let client = ctx.build_client()?;
    let verb = if pause { "pause" } else { "resume" };
    let value = watch_api::destination_set_paused(&client, org_id, destination_id, pause)
        .await
        .map_err(watch_api::map_watch_error)
        .with_context(|| format!("failed to {verb} destination"))?;
    let status = if pause { "paused" } else { "resumed" };
    render_destination(
        ctx.output,
        &value,
        || json!({"status": status, "destination_id": destination_id}),
    )
}

// ─── The Anthropic key ───────────────────────────────────────────────────────

/// Read the Anthropic API key from `source`: a file path, or `-` for piped
/// stdin. Error messages never include any of the input.
fn read_anthropic_key(source: &str) -> Result<AnthropicKey> {
    let raw = if source == "-" {
        anyhow::ensure!(
            !std::io::stdin().is_terminal(),
            "--anthropic-key-file -: stdin is a terminal, and typing the key interactively is \
             refused (it would sit in the terminal's scrollback). Pipe it in \
             (`… --anthropic-key-file - < key.txt`), or pass a file only you can read"
        );
        read_bounded(std::io::stdin().lock()).context("failed to read the key from stdin")?
    } else {
        read_private_file(Path::new(source), "--anthropic-key-file", MAX_KEY_BYTES)?
    };
    Ok(AnthropicKey::new(parse_key(&raw)?))
}

/// Read a small secret-bearing file named by `flag`: it must be a regular file
/// that only its owner can access (on Unix), and at most `max_bytes` long. The
/// checks run on the OPEN handle, so the file read is the file checked. The
/// buffer is wiped when dropped, and errors never include any of the content.
pub(crate) fn read_private_file(
    path: &Path,
    flag: &str,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("failed to open {flag} '{}'", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to inspect '{}'", path.display()))?;
    anyhow::ensure!(
        meta.is_file(),
        "{flag} '{}' is not a regular file",
        path.display()
    );
    check_private_mode(&meta, path, flag)?;
    read_bounded_to(file, max_bytes).with_context(|| format!("failed to read '{}'", path.display()))
}

/// Refuse a file that anyone but its owner can access.
#[cfg(unix)]
fn check_private_mode(meta: &std::fs::Metadata, path: &Path, flag: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = meta.permissions().mode() & 0o777;
    let group_or_other = mode & 0o077;
    anyhow::ensure!(
        group_or_other == 0,
        "{flag} '{}' is accessible to group or others (mode {mode:03o}); restrict \
         it first with `chmod 600 '{}'`",
        path.display(),
        path.display()
    );
    Ok(())
}

/// Permission bits are not checked off Unix.
#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn check_private_mode(_meta: &std::fs::Metadata, _path: &Path, _flag: &str) -> Result<()> {
    Ok(())
}

/// Read at most [`MAX_KEY_BYTES`], refusing anything longer. The buffer is
/// wiped when dropped.
fn read_bounded(reader: impl Read) -> Result<Zeroizing<Vec<u8>>> {
    read_bounded_to(reader, MAX_KEY_BYTES)
}

/// Read at most `max_bytes`, refusing anything longer. The buffer is wiped
/// when dropped.
fn read_bounded_to(reader: impl Read, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    let limit = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    reader.take(limit).read_to_end(&mut buf)?;
    anyhow::ensure!(
        buf.len() <= max_bytes,
        "the input is larger than {max_bytes} bytes; expected a single line"
    );
    Ok(buf)
}

/// The key from raw input: UTF-8, one line, ONE trailing newline (`\n` or
/// `\r\n`) removed, no other whitespace or control characters, not empty.
fn parse_key(raw: &[u8]) -> Result<SecretString> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| anyhow::anyhow!("the key input is not valid UTF-8"))?;
    let text = text
        .strip_suffix('\n')
        .map_or(text, |t| t.strip_suffix('\r').unwrap_or(t));
    anyhow::ensure!(!text.is_empty(), "the key input is empty");
    anyhow::ensure!(
        !text.chars().any(|c| c.is_whitespace() || c.is_control()),
        "the key input must be a single line with no spaces (only one trailing newline is \
         removed)"
    );
    Ok(SecretString::from(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret as _;

    #[test]
    fn key_parsing_trims_exactly_one_newline() {
        for (input, want) in [
            (&b"sk-ant-abc"[..], "sk-ant-abc"),
            (b"sk-ant-abc\n", "sk-ant-abc"),
            (b"sk-ant-abc\r\n", "sk-ant-abc"),
        ] {
            assert_eq!(parse_key(input).unwrap().expose_secret(), want);
        }
        for bad in [
            &b""[..],
            b"\n",
            b"sk-ant-abc\n\n",
            b"sk-ant abc",
            b" sk-ant-abc",
            b"sk-ant-abc\nsecond",
            b"sk-\x1b[0m",
            b"\xff\xfe",
        ] {
            assert!(parse_key(bad).is_err(), "{bad:?}");
        }
    }

    /// Error text never carries any of the input.
    #[test]
    fn key_errors_never_echo_the_input() {
        for bad in [&b"sk-ant MARKER"[..], b"MARKER\nMARKER"] {
            let err = parse_key(bad).unwrap_err();
            assert!(!format!("{err:#}").contains("MARKER"), "{err:#}");
        }
    }

    #[test]
    fn oversized_key_input_is_refused() {
        let big = vec![b'a'; MAX_KEY_BYTES + 1];
        assert!(read_bounded(&big[..]).is_err());
        let exact = vec![b'a'; MAX_KEY_BYTES];
        assert_eq!(read_bounded(&exact[..]).unwrap().len(), MAX_KEY_BYTES);
    }

    #[cfg(unix)]
    #[test]
    fn key_file_must_be_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("fastio-keyfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key.txt");
        std::fs::write(&path, "sk-ant-MARKER\n").unwrap();
        for mode in [0o644, 0o640, 0o604, 0o660] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = read_anthropic_key(path.to_str().unwrap()).unwrap_err();
            assert!(
                format!("{err:#}").contains("chmod 600"),
                "{mode:o}: {err:#}"
            );
            assert!(!format!("{err:#}").contains("MARKER"));
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let key = read_anthropic_key(path.to_str().unwrap()).unwrap();
        assert!(!format!("{key:?}").contains("MARKER"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn request(kind: DestinationType) -> CreateRequest<'static> {
        CreateRequest {
            org_id: "1000000000000000001",
            kind,
            name: "n",
            url: None,
            anthropic_key_file: None,
            allowed_agent_ids: &[],
            secret_file: None,
        }
    }

    #[test]
    fn create_flags_must_fit_the_kind() {
        let mut webhook = request(DestinationType::Webhook);
        assert!(check_create_flags(&webhook).is_err(), "url required");
        webhook.url = Some("https://example.com/h");
        check_create_flags(&webhook).unwrap();
        webhook.anthropic_key_file = Some("-");
        assert!(check_create_flags(&webhook).is_err());

        let mut session = request(DestinationType::AnthropicSession);
        assert!(check_create_flags(&session).is_err(), "key file required");
        session.anthropic_key_file = Some("-");
        check_create_flags(&session).unwrap();
        session.secret_file = Some(Path::new("secret.txt"));
        assert!(check_create_flags(&session).is_err());
        session.secret_file = None;
        session.url = Some("https://example.com");
        assert!(check_create_flags(&session).is_err());
    }

    #[test]
    fn recovery_texts_are_per_operation() {
        let webhook = create_outcome_unknown_message("1", "hook", true);
        assert!(webhook.contains("signing secret") && webhook.contains("rotate"));
        assert!(webhook.contains("Do not simply re-run"));
        let session = create_outcome_unknown_message("1", "agent", false);
        assert!(!session.contains("secret") && session.contains("destination delete"));
        let rotate = rotate_outcome_unknown_message("1", "wx1");
        assert!(rotate.contains("24 hours") && rotate.contains("rotate wx1 --org-id 1"));
        for msg in [webhook, session, rotate, lost_secret_message("1", "wx1")] {
            assert!(!msg.contains("service"), "{msg}");
            assert!(!msg.contains("key revoke"), "{msg}");
        }
    }

    #[test]
    fn not_delivered_message_names_the_status_and_error() {
        let Value::Object(outcome) =
            json!({"delivered": false, "status_code": 503, "error": "upstream down"})
        else {
            unreachable!()
        };
        let msg = not_delivered_message(&outcome);
        assert!(
            msg.contains("HTTP 503") && msg.contains("upstream down"),
            "{msg}"
        );
        assert!(TEST_OUTCOME_UNKNOWN.contains("unknown"));
    }
}
