//! Shared helpers for handling one-time secrets in command output.
//!
//! A few commands mint or return a secret value (an outbound webhook HMAC
//! secret, a File Share WebSocket token). Those
//! secrets must NEVER be echoed to stdout (where they would leak into logs),
//! but the user still needs a way to capture them. The pattern, shared here so
//! it cannot drift between command modules, is:
//!
//! 1. [`extract_secret`] pulls the named secret out of the response envelope
//!    and wraps it in a [`SecretString`].
//! 2. [`write_secret_file`] writes it to a caller-supplied path, created 0600
//!    atomically (no TOCTOU window), with a one-time stderr confirmation.
//! 3. [`redact_secret_field`] replaces the secret in the rendered response with
//!    a placeholder that names the capture flag (`--secret-file` /
//!    `--token-file`), so what reaches stdout never carries the value.
//!
//! These live here as shared helpers so the File Share `ws-token` command
//! (and any future secret-minting command) reuses the exact same tested
//! behavior rather than a weaker hand-rolled copy.
//!
//! A second pattern serves commands whose secret IS the output and is shown
//! exactly once (`service-account create` / `key create`, `destination create`
//! / `rotate`): [`refuse_secret_suppressing_output`] refuses `--quiet` /
//! `--fields` before any request, [`print_secret_once`] renders the payload
//! with the secret last (on its own line for the table), [`mint_outcome_unknown`]
//! classifies a failure that may still have minted, and
//! [`ReservedSecretFile`] captures the secret to a file that must not exist
//! yet, created before the request. Each caller supplies its own wording, so no
//! command's recovery text leaks into another's.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value};

use super::fileshare::password_from;
use fastio_cli::error::CliError;
use fastio_cli::output::{OutputConfig, OutputFormat, csv_output, table};

/// Refuse output flags that would discard a one-time secret.
///
/// Runs before authentication and before any request: once the server has
/// minted the secret it is too late, because it cannot be fetched again.
/// `secret` names it ("the new key's secret"); `capture` is the advice
/// appended to the `--quiet` refusal.
pub(crate) fn refuse_secret_suppressing_output(
    output: &OutputConfig,
    command: &str,
    secret: &str,
    capture: &str,
) -> Result<()> {
    if output.quiet {
        anyhow::bail!(
            "`{command}` prints {secret} once, and it can never be retrieved again, \
             so --quiet is not allowed here (it would discard the secret). Re-run without --quiet; \
             {capture}."
        );
    }
    if output.fields.is_some() {
        anyhow::bail!(
            "`{command}` prints {secret} once, and it can never be retrieved again, \
             so --fields is not allowed here (it could filter the secret out). Re-run without --fields."
        );
    }
    Ok(())
}

/// Whether a failed mint (or other single-attempt, non-idempotent write) may
/// nonetheless have been committed server-side.
///
/// A transport failure, a 5xx (a gateway may answer after the server already
/// acted), an unfollowed redirect, or a success body that could not be read or
/// parsed (the last two surface as [`CliError::Parse`]) all leave the outcome
/// unknown. So does a SUCCESS status (2xx) whose envelope is missing or garbles
/// `result`: the client reads it as a failed envelope, but the server answered
/// success and may well have committed. A 2xx that carries a server error
/// code (`code` / `error_code`, so an explicit error envelope) is a definite
/// refusal, like a 4xx. A request that could not even be built (a bad base
/// URL), or whose connection was never established, was never sent, so that is
/// definite too. The connection case holds only for a call that is sent once
/// and follows no redirect; every caller of this uses one.
pub(crate) fn mint_outcome_unknown(err: &CliError) -> bool {
    match err {
        CliError::Http(e) if e.is_builder() || e.is_connect() => false,
        CliError::Http(_) | CliError::Parse(_) | CliError::OutcomeUnknown { .. } => true,
        CliError::Api(api) => {
            api.http_status >= 500
                || ((200..300).contains(&api.http_status)
                    && api.code == 0
                    && api.error_code.is_none())
        }
        _ => false,
    }
}

/// Render a payload carrying a one-time secret, then print `notice` on
/// stderr.
///
/// JSON / CSV / markdown get the flat object with `secret` as its LAST field
/// (CSV goes straight to the CSV writer, skipping the generic flattening).
/// The table renders the object WITHOUT the secret and then prints the secret
/// on its own `secret: …` line: the table's dynamic layout wraps long cells to
/// the terminal width, which would split the secret mid-token.
///
/// A render failure must not lose the secret silently: the error is
/// `failure()`, the caller's per-operation recovery text. It never embeds the
/// payload.
pub(crate) fn print_secret_once(
    output: &OutputConfig,
    value: Map<String, Value>,
    secret: &str,
    notice: &str,
    failure: impl Fn() -> String,
) -> Result<()> {
    match output.format {
        OutputFormat::Table => {
            let text = table_with_secret_line(&value, secret, output.no_color, None);
            std::io::stdout()
                .lock()
                .write_all(text.as_bytes())
                .with_context(failure)?;
        }
        // Straight to the CSV writer: the generic path flattens first, and a
        // future array field would then win and drop the secret.
        OutputFormat::Csv => {
            csv_output::render(&Value::Object(with_secret_last(value, secret)))
                .with_context(failure)?;
        }
        _ => {
            output
                .render(&Value::Object(with_secret_last(value, secret)))
                .with_context(failure)?;
        }
    }
    // Best effort: the secret is already out; a closed stderr must not turn
    // that success into a failure (or a panic).
    let _ = writeln!(std::io::stderr().lock(), "{notice}");
    Ok(())
}

/// `value` with the secret as its LAST field — after every server field, so a
/// same-named server field can neither replace nor duplicate it.
pub(crate) fn with_secret_last(mut value: Map<String, Value>, secret: &str) -> Map<String, Value> {
    value.shift_remove("secret");
    value.insert("secret".to_owned(), Value::String(secret.to_owned()));
    value
}

/// The table form of a secret-bearing payload: the table without the secret,
/// then the secret on its own unwrapped line. `width` pins the table layout
/// (tests); `None` uses the terminal's.
pub(crate) fn table_with_secret_line(
    value: &Map<String, Value>,
    secret: &str,
    no_color: bool,
    width: Option<u16>,
) -> String {
    let mut rows = value.clone();
    rows.shift_remove("secret");
    format!(
        "{}\n{}\n",
        table::to_text(&Value::Object(rows), no_color, width),
        table::labelled_line("secret", secret)
    )
}

/// A `--secret-file` created (empty, 0600 on Unix) BEFORE the request that mints the
/// secret, so every way the file could fail — it exists, a symlink sits there,
/// the directory is missing or unwritable, the path names a directory — is
/// found while nothing has been minted yet.
///
/// The secret is later written through the held handle ([`Self::write`]).
/// Until that succeeds the reservation is provisional: discarding or dropping
/// it (the request failed, the outcome is unknown, the response lacked the
/// secret, or the write itself failed) removes the empty file again.
///
/// The path is not trusted between reservation and commit: before writing,
/// after writing, and before removing, the directory entry must still name
/// the HELD file (Unix: same device + inode, still linked). If it does not —
/// the file was removed or replaced meanwhile — nothing at the path is
/// written to or removed, and the write reports the secret as lost. Off Unix
/// there is no portable file identity, so the check is best effort: the path
/// must still be a regular file of the length written through the handle.
pub(crate) struct ReservedSecretFile {
    path: PathBuf,
    file: Option<File>,
    /// Bytes written through the handle (the non-Unix identity fallback).
    written: u64,
    /// The reservation's fate is decided (kept, removed, or left alone
    /// because the path no longer names it): `Drop` does nothing more.
    settled: bool,
}

/// Whether `path` still names the file behind `file`.
#[cfg(unix)]
fn path_names_file(path: &Path, file: &File, _written: u64) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let held = file.metadata()?;
    let at_path = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(held.nlink() >= 1
        && at_path.file_type().is_file()
        && at_path.dev() == held.dev()
        && at_path.ino() == held.ino())
}

/// Best-effort stand-in for [`path_names_file`] where no file identity is
/// available: a regular file whose length matches what was written.
#[cfg(not(unix))]
fn path_names_file(path: &Path, _file: &File, written: u64) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.file_type().is_file() && meta.len() == written),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

impl ReservedSecretFile {
    /// Create the file now. Only [`std::io::ErrorKind::NotFound`] counts as
    /// "absent"; anything else the pre-check meets is a refusal, and the
    /// creation itself (`create_new`, 0600 on Unix, never following a symlink) is the
    /// final word.
    pub(crate) fn reserve(path: &Path, flag: &str) -> Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => anyhow::bail!(
                "{flag} '{}' already exists; it is never overwritten (it may hold an earlier \
                 secret). Choose a path that does not exist yet.",
                path.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(anyhow::Error::from(e).context(format!(
                    "{flag} '{}' cannot be checked, so it is refused before anything is sent",
                    path.display()
                )));
            }
        }
        let file = fastio_cli::config::create_secure_file_new(path).with_context(|| {
            format!(
                "cannot create {flag} '{}' (nothing was sent)",
                path.display()
            )
        })?;
        Ok(Self {
            path: path.to_owned(),
            file: Some(file),
            written: 0,
            settled: false,
        })
    }

    /// The reserved path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the path still names the held file (an I/O error counts as
    /// "no": nothing is then written to or removed from the path).
    fn still_ours(&self) -> bool {
        self.file
            .as_ref()
            .is_some_and(|file| path_names_file(&self.path, file, self.written).unwrap_or(false))
    }

    /// Give the reservation up: remove the file, but only while the path
    /// still names the held file (a replacement is never touched). The error
    /// is the failed removal, for the caller to report.
    pub(crate) fn discard(mut self) -> std::io::Result<()> {
        self.discard_in_place()
    }

    fn discard_in_place(&mut self) -> std::io::Result<()> {
        if self.settled {
            return Ok(());
        }
        self.settled = true;
        let Some(file) = self.file.as_ref() else {
            return Ok(());
        };
        let ours = path_names_file(&self.path, file, self.written)?;
        let removed = if ours {
            std::fs::remove_file(&self.path)
        } else {
            Ok(())
        };
        self.file.take();
        removed
    }

    /// Write the secret through the held handle and keep the file, then print
    /// a stderr confirmation. `failure()` is the caller's per-operation
    /// recovery text, used when the secret could not be saved: the write
    /// failed (the partial file is removed), or the path no longer names the
    /// reserved file (nothing at the path is touched).
    pub(crate) fn write(
        mut self,
        secret: &str,
        label: &str,
        failure: impl Fn() -> String,
    ) -> Result<()> {
        let path = self.path.display().to_string();
        let replaced = || {
            format!(
                "{} ('{path}' was removed or replaced after it was reserved; nothing at that \
                 path was changed)",
                failure()
            )
        };
        if !self.still_ours() {
            self.settled = true;
            anyhow::bail!(replaced());
        }
        let Some(file) = self.file.as_mut() else {
            anyhow::bail!(failure());
        };
        let written = file
            .write_all(secret.as_bytes())
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_all());
        if let Err(e) = written {
            let err = anyhow::Error::from(e).context(failure());
            return Err(match self.discard_in_place() {
                Ok(()) => err,
                Err(removal) => err.context(format!(
                    "the partial file '{path}' could not be removed ({removal}); delete it yourself"
                )),
            });
        }
        self.written = u64::try_from(secret.len()).unwrap_or(u64::MAX);
        if !self.still_ours() {
            self.settled = true;
            anyhow::bail!(replaced());
        }
        self.settled = true;
        self.file.take();
        #[cfg(unix)]
        let how = "(0600)";
        #[cfg(not(unix))]
        let how = "as a new file; restrict who can read it";
        // Best effort, as above: the secret is already safely written.
        let _ = writeln!(
            std::io::stderr().lock(),
            "{label} written to '{path}' {how}. Store it now — it is shown ONLY once and is not \
             retrievable later."
        );
        Ok(())
    }
}

impl Drop for ReservedSecretFile {
    fn drop(&mut self) {
        // Best effort: a caller that can report a failed removal uses
        // `discard` instead.
        let _ = self.discard_in_place();
    }
}

/// Write a one-time secret to `path` with 0600 permissions, without ever
/// echoing it to stdout. Emits a stderr confirmation (suppressed under
/// `quiet`). The secret is held in a [`SecretString`] and exposed only for the
/// single write.
///
/// Delegates to [`fastio_cli::config::write_secure_file`], which creates the
/// temp file 0600 at open time (`create_new` + `OpenOptionsExt::mode(0o600)` on
/// Unix), writes the secret, then atomically renames it into place. This closes
/// the TOCTOU window a write-then-chmod-in-place would have: a one-time webhook
/// secret / realtime token / WebSocket token is never observable at default
/// (umask) permissions under its final path.
///
/// # Errors
///
/// Returns an error if the secure write fails (e.g. the target path is not
/// writable or already exists).
pub fn write_secret_file(
    path: &Path,
    secret: &SecretString,
    label: &str,
    quiet: bool,
) -> Result<()> {
    fastio_cli::config::write_secure_file(path, secret.expose_secret())
        .with_context(|| format!("failed to write {label} to '{}'", path.display()))?;
    if !quiet {
        eprintln!(
            "{label} written to '{}' (0600). Store it now — it is shown ONLY once and is not \
             retrievable later.",
            path.display()
        );
    }
    Ok(())
}

/// Extract a named secret string from an API response envelope's `response`
/// object (or the top level), wrapping it in a [`SecretString`].
///
/// Also checks the `outbound_webhook_subscription` nesting used by the webhook
/// subscription create/rotate bodies; for top-level secrets (realtime token,
/// WebSocket token) the first lookup matches.
#[must_use]
pub fn extract_secret(value: &Value, key: &str) -> Option<SecretString> {
    let payload = value.get("response").unwrap_or(value);
    payload
        .get(key)
        .and_then(Value::as_str)
        .or_else(|| {
            payload
                .get("outbound_webhook_subscription")
                .and_then(|o| o.get(key))
                .and_then(Value::as_str)
        })
        .map(|s| SecretString::from(s.to_owned()))
}

/// Build the placeholder substituted for a redacted secret field, naming the
/// flag the caller should pass to capture it (e.g. `--secret-file` for webhook
/// secrets, `--token-file` for realtime / WebSocket tokens).
fn redacted_placeholder(capture_flag: &str) -> String {
    format!("<redacted; see {capture_flag}>")
}

/// Replace `key` with the redaction placeholder in a serde object, if present.
fn redact_in_object(obj: &mut serde_json::Map<String, Value>, key: &str, placeholder: &str) {
    if obj.contains_key(key) {
        obj.insert(key.to_owned(), Value::String(placeholder.to_owned()));
    }
}

/// Redact a named secret field in a response so it is not rendered to stdout.
///
/// Covers every shape the secret can appear in:
/// - top-level `key`;
/// - top-level `outbound_webhook_subscription.key` (the POST-envelope-unwrap
///   shape `{result:true, outbound_webhook_subscription:{secret:...}}` the
///   client's response handler produces — there is no `response` wrapper left
///   by the time the command renders);
/// - under `response.key`;
/// - under `response.outbound_webhook_subscription.key`.
///
/// `capture_flag` names the CLI flag (`--secret-file` / `--token-file`) the user
/// should re-run with to capture the value, so the rendered placeholder points
/// at the right flag.
/// Capture-or-redact a `lock_token` from a lock-acquire response.
///
/// `lock_token` is a bearer capability: whoever holds it can release or override
/// the lock. Rendering it to stdout puts it in shell history, terminal
/// scrollback, and any CI transcript — the same exposure `ws-token` already
/// avoids, which is why this mirrors that shipped behaviour exactly rather than
/// inventing a second convention.
///
/// This lives here, shared, because there are TWO acquire surfaces
/// (`fastio lock acquire` and `fastio files lock acquire`). Fixing one and
/// leaving the other is how a guard becomes invisible: the code looks correct on
/// whichever path a reviewer happens to open.
///
/// Redaction applies to EVERY output format, because the leak is the payload,
/// not the rendering — a `--format json` consumer piping to a log is the case
/// most likely to persist it.
///
/// # Errors
/// Returns an error only if `token_file` was supplied and could not be written.
pub fn capture_or_redact_lock_token(
    value: &mut Value,
    token_file: Option<&Path>,
    quiet: bool,
) -> Result<()> {
    let Some(token) = extract_secret(value, "lock_token") else {
        return Ok(());
    };
    if let Some(path) = token_file {
        write_secret_file(path, &token, "lock token", quiet)?;
    } else if !quiet {
        eprintln!(
            "WARNING: the lock token is REDACTED from stdout to avoid leaking it into logs. \
             Re-run with --lock-token-file <path> to capture it (written 0600); you need it for \
             `lock release --lock-token-file`."
        );
    }
    redact_secret_field(value, "lock_token", "--lock-token-file");
    Ok(())
}

/// Environment variable read for a lock token that is not given on the command
/// line.
const LOCK_TOKEN_ENV: &str = "FASTIO_LOCK_TOKEN";

/// The lock token to send: `flag`, else the content of `file`, else
/// `FASTIO_LOCK_TOKEN`.
///
/// # Errors
/// When there is no token, or the file cannot be read.
pub(crate) fn resolve_lock_token(flag: Option<&str>, file: Option<&Path>) -> Result<SecretString> {
    let token = match (flag, file) {
        (None, Some(path)) => Some(SecretString::from(
            std::fs::read_to_string(path)
                .with_context(|| {
                    format!("failed to read the lock token from '{}'", path.display())
                })?
                .trim(),
        )),
        _ => password_from(flag, LOCK_TOKEN_ENV),
    };
    token
        .filter(|token| !token.expose_secret().is_empty())
        .with_context(|| {
            format!(
                "a lock token is required: pass --lock-token-file <path>, set {LOCK_TOKEN_ENV}, \
                 or pass --lock-token"
            )
        })
}

pub fn redact_secret_field(value: &mut Value, key: &str, capture_flag: &str) {
    let placeholder = redacted_placeholder(capture_flag);
    if let Some(obj) = value.get_mut("response").and_then(Value::as_object_mut) {
        redact_in_object(obj, key, &placeholder);
        if let Some(sub) = obj
            .get_mut("outbound_webhook_subscription")
            .and_then(Value::as_object_mut)
        {
            redact_in_object(sub, key, &placeholder);
        }
    }
    if let Some(obj) = value.as_object_mut() {
        redact_in_object(obj, key, &placeholder);
        if let Some(sub) = obj
            .get_mut("outbound_webhook_subscription")
            .and_then(Value::as_object_mut)
        {
            redact_in_object(sub, key, &placeholder);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extract_secret_finds_nested_and_top_level() {
        let nested = serde_json::json!({
            "response": {"outbound_webhook_subscription": {"secret": "abc123"}}
        });
        assert_eq!(
            extract_secret(&nested, "secret").map(|s| s.expose_secret().to_owned()),
            Some("abc123".to_owned())
        );
        let top = serde_json::json!({"response": {"secret": "xyz"}});
        assert_eq!(
            extract_secret(&top, "secret").map(|s| s.expose_secret().to_owned()),
            Some("xyz".to_owned())
        );
        // A top-level token (realtime / WebSocket mint shape) is found directly.
        let token = serde_json::json!({"result": true, "token": "jwt-here"});
        assert_eq!(
            extract_secret(&token, "token").map(|s| s.expose_secret().to_owned()),
            Some("jwt-here".to_owned())
        );
    }

    #[test]
    fn redact_secret_field_post_unwrap_webhook_shape() {
        let mut v = serde_json::json!({
            "result": true,
            "outbound_webhook_subscription": {"secret": "leak-me", "id": "s1"}
        });
        redact_secret_field(&mut v, "secret", "--secret-file");
        let rendered = serde_json::to_string(&v).unwrap();
        assert!(
            !rendered.contains("leak-me"),
            "secret must be ABSENT from rendered output, got: {rendered}"
        );
        assert_eq!(
            v["outbound_webhook_subscription"]["id"].as_str(),
            Some("s1")
        );
    }

    #[test]
    fn redact_secret_field_post_unwrap_realtime_token_shape() {
        let mut v = serde_json::json!({"result": true, "token": "secret-jwt", "expires": 60});
        redact_secret_field(&mut v, "token", "--token-file");
        redact_secret_field(&mut v, "auth_token", "--token-file");
        let rendered = serde_json::to_string(&v).unwrap();
        assert!(
            !rendered.contains("secret-jwt"),
            "realtime token must be ABSENT from rendered output, got: {rendered}"
        );
        assert_eq!(v["expires"].as_i64(), Some(60));
        assert_eq!(
            v["token"].as_str(),
            Some("<redacted; see --token-file>"),
            "placeholder must cite the token capture flag"
        );
    }

    #[test]
    fn redact_secret_field_wrapped_shapes_still_covered() {
        let mut nested = serde_json::json!({
            "response": {"outbound_webhook_subscription": {"secret": "leak", "id": "s1"}}
        });
        redact_secret_field(&mut nested, "secret", "--secret-file");
        assert!(!serde_json::to_string(&nested).unwrap().contains("leak"));

        let mut top = serde_json::json!({"response": {"secret": "leak", "id": "s2"}});
        redact_secret_field(&mut top, "secret", "--secret-file");
        assert!(!serde_json::to_string(&top).unwrap().contains("leak"));
        assert_eq!(top["response"]["id"].as_str(), Some("s2"));
    }

    #[cfg(unix)]
    #[test]
    fn write_secret_file_sets_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("so-secret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret.txt");
        let secret = SecretString::from("topsecret".to_owned());
        write_secret_file(&path, &secret, "test secret", true).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "topsecret");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A `lock_token` must never survive into rendered output, in ANY format:
    /// the leak is the payload, not the rendering, and `--format json` piped to
    /// a log is the case most likely to persist it.
    #[test]
    fn lock_token_is_redacted_from_the_rendered_value() {
        let mut v = json!({
            "result": true,
            "lock_token": "5e143937c16e1eeed6810c549bf40b4740151daeaf36623a01e41f66084a0d08",
            "expires_at": "2026-08-25 22:25:41 UTC"
        });
        super::capture_or_redact_lock_token(&mut v, None, true).expect("redact");
        let rendered = v.to_string();
        assert!(
            !rendered.contains("5e143937c16e1eeed6810c549bf40b4740151daeaf36623a01e41f66084a0d08"),
            "the raw lock token must not survive into output: {rendered}"
        );
        assert!(
            rendered.contains("expires_at"),
            "non-secret fields must be preserved: {rendered}"
        );
    }

    /// With `--lock-token-file` the token must reach the FILE (0600) and still
    /// leave stdout clean — capture and redaction are not alternatives.
    #[cfg(unix)]
    #[test]
    fn lock_token_file_captures_0600_and_still_redacts_output() {
        use std::os::unix::fs::PermissionsExt;
        let secret = "5e143937c16e1eeed6810c549bf40b4740151daeaf36623a01e41f66084a0d08";
        let dir = std::env::temp_dir().join(format!("fastio-locktok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("tok");
        let mut v = json!({ "result": true, "lock_token": secret });
        super::capture_or_redact_lock_token(&mut v, Some(&path), true).expect("capture");

        let written = std::fs::read_to_string(&path).expect("read token file");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        let rendered = v.to_string();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(written.contains(secret), "the token must reach the file");
        assert_eq!(mode, 0o600, "the token file must be 0600, got {mode:o}");
        assert!(
            !rendered.contains(secret),
            "capturing to a file must ALSO redact stdout: {rendered}"
        );
    }

    /// A 2xx whose envelope did not parse as success may still have minted.
    #[test]
    fn a_request_that_could_not_be_built_is_a_definite_failure() {
        let built = reqwest::Client::new()
            .get("not a url")
            .build()
            .expect_err("an unparseable URL cannot build");
        assert!(built.is_builder());
        assert!(!mint_outcome_unknown(&CliError::Http(built)));
    }

    #[tokio::test]
    async fn only_a_failure_after_connecting_is_an_unknown_outcome() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let url = format!("http://{}/", listener.local_addr().expect("local addr"));
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client builds");

        // Accepted, then closed without an answer: it may have been processed.
        let (sent, ()) = tokio::join!(client.post(&url).send(), async {
            drop(listener.accept().await);
        });
        let sent = sent.expect_err("no response");
        assert!(!sent.is_connect());
        assert!(mint_outcome_unknown(&CliError::Http(sent)));

        drop(listener);
        let unsent = client.post(&url).send().await.expect_err("closed port");
        assert!(unsent.is_connect());
        assert!(!mint_outcome_unknown(&CliError::Http(unsent)));
    }

    #[test]
    fn a_success_status_with_a_broken_envelope_is_an_unknown_outcome() {
        use fastio_cli::error::ApiError;
        for status in [200, 201, 204] {
            assert!(mint_outcome_unknown(&CliError::Api(ApiError::new(
                0,
                None,
                "Unknown API error".to_owned(),
                status
            ))));
        }
        assert!(!mint_outcome_unknown(&CliError::Api(ApiError::new(
            1,
            None,
            "no".to_owned(),
            403
        ))));
        // An explicit error envelope on a 2xx is a definite refusal.
        assert!(!mint_outcome_unknown(&CliError::Api(ApiError::new(
            123_456,
            None,
            "refused".to_owned(),
            200
        ))));
        assert!(!mint_outcome_unknown(&CliError::Api(ApiError::new(
            0,
            Some("APP_REFUSED".to_owned()),
            "refused".to_owned(),
            200
        ))));
    }

    fn reserve_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("so-reserve-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Reserved = an empty file (0600 on Unix) exists before anything is minted; the
    /// write keeps it; dropping an unwritten reservation removes it.
    #[test]
    fn reserved_secret_file_lifecycle() {
        let dir = reserve_dir("life");
        let path = dir.join("s");
        let reserved = ReservedSecretFile::reserve(&path, "--secret-file").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{mode:o}");
        }
        drop(reserved);
        assert!(!path.exists(), "an unwritten reservation is removed");

        let reserved = ReservedSecretFile::reserve(&path, "--secret-file").unwrap();
        reserved
            .write("whsec_x", "Signing secret", || "lost".to_owned())
            .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "whsec_x");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The reserved file removed while the request runs: the write reports
    /// the secret as lost (never success) and creates nothing at the path.
    #[cfg(unix)]
    #[test]
    fn reserved_path_unlinked_meanwhile_is_a_lost_secret() {
        let dir = reserve_dir("unlinked");
        let path = dir.join("s");
        let reserved = ReservedSecretFile::reserve(&path, "--secret-file").unwrap();
        std::fs::remove_file(&path).unwrap();
        let err = reserved
            .write("whsec_x", "Signing secret", || "LOST-SECRET".to_owned())
            .unwrap_err();
        assert!(format!("{err:#}").contains("LOST-SECRET"), "{err:#}");
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The reserved path replaced meanwhile: neither a write nor a discard
    /// (explicit or on drop) touches the replacement.
    #[cfg(unix)]
    #[test]
    fn a_replaced_reservation_is_never_written_or_removed() {
        let dir = reserve_dir("replaced");
        let path = dir.join("s");
        for how in ["write", "discard", "drop"] {
            let reserved = ReservedSecretFile::reserve(&path, "--secret-file").unwrap();
            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, "replacement").unwrap();
            match how {
                "write" => {
                    let err = reserved
                        .write("whsec_x", "Signing secret", || "LOST-SECRET".to_owned())
                        .unwrap_err();
                    assert!(format!("{err:#}").contains("LOST-SECRET"), "{err:#}");
                }
                "discard" => reserved.discard().unwrap(),
                _ => drop(reserved),
            }
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                "replacement",
                "{how}"
            );
            std::fs::remove_file(&path).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A removal that fails is reported by `discard`, not swallowed.
    #[cfg(unix)]
    #[test]
    fn a_failed_removal_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        let dir = reserve_dir("stuck");
        let path = dir.join("s");
        let reserved = ReservedSecretFile::reserve(&path, "--secret-file").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = reserved.discard();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        if path.exists() {
            assert!(result.is_err(), "the failed removal must be reported");
        } else {
            // Privileged runs can unlink in a read-only directory.
            assert!(result.is_ok());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reserving_refuses_existing_missing_and_directory_paths() {
        let dir = reserve_dir("refuse");
        let existing = dir.join("existing");
        std::fs::write(&existing, "earlier").unwrap();
        assert!(ReservedSecretFile::reserve(&existing, "--secret-file").is_err());
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), "earlier");
        assert!(ReservedSecretFile::reserve(&dir.join("no/such"), "--secret-file").is_err());
        assert!(ReservedSecretFile::reserve(&dir, "--secret-file").is_err());
        let slash = PathBuf::from(format!("{}/x/", dir.display()));
        assert!(ReservedSecretFile::reserve(&slash, "--secret-file").is_err());
        assert!(!dir.join("x").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
