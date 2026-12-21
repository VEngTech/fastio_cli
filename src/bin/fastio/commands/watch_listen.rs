//! `fastio watch listen` and `fastio webhook listen`: receive signed webhook
//! deliveries on 127.0.0.1 and print each verified one to stdout as one
//! compact JSON line. One server serves both; [`ListenMode`] selects the few
//! differences.
//!
//! Per request, in this order:
//!
//! 1. only `POST` (405 otherwise); the body is read up to 256 KiB (413 past
//!    that, decided from `Content-Length` before reading when it is sent);
//! 2. the signature is verified over the exact body bytes ([`watch_verify`]):
//!    400 for a missing, repeated or malformed header, 401 for a stale
//!    timestamp or no matching signature — the reason goes to stderr, never
//!    the secret or the body;
//! 3. a `webhook-id` already emitted within the dedupe window is acknowledged
//!    (204) without being emitted again;
//! 4. the body is parsed as JSON (400 if it is not) and re-serialised on one
//!    line;
//! 5. the line is written and flushed by the single stdout writer, and only
//!    once the writer confirms it is the id recorded and 204 returned. If the
//!    write fails the answer is 503, so the sender retries, and the receiver
//!    stops with an error.
//!
//! In [`ListenMode::Webhook`] the body is parsed (step 4) right after step 2.
//! An `endpoint.verification` request whose `data.challenge` is a short
//! printable string is then answered at once with 200 and
//! `{"challenge": "<data.challenge>"}`: before the dedupe check (every
//! verification send carries a fresh `webhook-id`, and none is ever deduped)
//! and without waiting for stdout. Its line is then queued for stdout on a
//! best-effort basis, so the challenge can also be pasted back by hand. Every
//! other event continues at step 3. The webhook dedupe window is longer, to
//! cover the sender's multi-day retry schedule.
//!
//! Limits: one request per connection, a bounded number of connections at
//! once (extra connections are closed), a header-size cap, a header-read
//! timeout, a body-read timeout and a whole-connection deadline. Ctrl-C stops
//! accepting, lets in-flight requests finish, and exits 0; a second Ctrl-C
//! quits at once.
//!
//! [`watch_verify`]: super::watch_verify

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body as _, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, header};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;

use super::destination::read_private_file;
use super::watch_verify::{self, SECRET_PREFIX, SigningKey};

/// At most this many `--secret-file`s: the current secret and, during a
/// rotation, the previous one.
const MAX_SECRETS: usize = 2;

/// Decoded length of a Fastio signing secret.
const SECRET_BYTES: usize = 32;

/// Longest secret file accepted.
const MAX_SECRET_FILE_BYTES: usize = 1024;

/// Receiver limits. [`Limits::DEFAULT`] is what the command uses; tests
/// shorten the clocks.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Largest body accepted, in bytes.
    pub(crate) max_body: usize,
    /// Largest request head (request line + headers), in bytes. At least
    /// 8 KiB (the HTTP/1 minimum).
    pub(crate) max_head: usize,
    /// Connections served at once; more are closed on arrival.
    pub(crate) max_connections: usize,
    /// Time allowed for the request head to arrive.
    pub(crate) header_timeout: Duration,
    /// Time allowed for the body to arrive.
    pub(crate) body_timeout: Duration,
    /// Time allowed for a whole connection, write included.
    pub(crate) connection_deadline: Duration,
    /// How long an emitted `webhook-id` is remembered. Covers the sender's
    /// whole retry schedule.
    pub(crate) dedupe_ttl: Duration,
    /// Most ids remembered at once (oldest dropped first).
    pub(crate) dedupe_capacity: usize,
}

impl Limits {
    /// The command's limits.
    pub(crate) const DEFAULT: Self = Self {
        max_body: 256 * 1024,
        max_head: 16 * 1024,
        max_connections: 32,
        header_timeout: Duration::from_secs(10),
        body_timeout: Duration::from_secs(10),
        connection_deadline: Duration::from_secs(30),
        dedupe_ttl: Duration::from_secs(20 * 60),
        dedupe_capacity: 50_000,
    };

    /// `webhook listen`'s limits: the same, except a dedupe window of 4 days
    /// (the sender retries for about 73 hours, plus jitter) holding more ids.
    pub(crate) const WEBHOOK: Self = Self {
        dedupe_ttl: Duration::from_secs(4 * 24 * 60 * 60),
        dedupe_capacity: 200_000,
        ..Self::DEFAULT
    };
}

/// Which command the server runs as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListenMode {
    /// `fastio watch listen`: Workspace Watch deliveries.
    Watch,
    /// `fastio webhook listen`: webhook endpoint deliveries, including the
    /// `endpoint.verification` handshake.
    Webhook,
}

impl ListenMode {
    /// The command name, used as the stderr prefix.
    fn name(self) -> &'static str {
        match self {
            Self::Watch => "watch listen",
            Self::Webhook => "webhook listen",
        }
    }
}

/// The verification request's event type.
const VERIFICATION_TYPE: &str = "endpoint.verification";

/// Longest `data.challenge` echoed back. Challenges are at most 64
/// characters; this leaves room without echoing arbitrary text.
const MAX_CHALLENGE_LEN: usize = 256;

/// Longest `--dedupe-ttl` accepted.
const MAX_DEDUPE_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Parse `--dedupe-ttl`: a whole number with a unit (`s`, `m`, `h` or `d`;
/// seconds when there is none), more than zero and at most 30 days.
pub(crate) fn parse_dedupe_ttl(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let (digits, unit) = match text.find(|c: char| !c.is_ascii_digit()) {
        Some(at) => text.split_at(at),
        None => (text, "s"),
    };
    let scale: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => return Err("expected a number with a unit: s, m, h or d (for example 4d)".into()),
    };
    let n: u64 = digits
        .parse()
        .map_err(|_| "expected a whole number with a unit: s, m, h or d (for example 4d)")?;
    let ttl = n
        .checked_mul(scale)
        .map(Duration::from_secs)
        .filter(|ttl| *ttl <= MAX_DEDUPE_TTL)
        .ok_or("must be at most 30 days (30d)")?;
    if ttl.is_zero() {
        return Err("must be more than zero".into());
    }
    Ok(ttl)
}

/// Run `fastio watch listen` or `fastio webhook listen`. Needs no login and
/// makes no outbound request. `dedupe_ttl` overrides the mode's window.
pub async fn run(
    mode: ListenMode,
    port: u16,
    secret_files: &[PathBuf],
    dedupe_ttl: Option<Duration>,
) -> Result<()> {
    anyhow::ensure!(
        !secret_files.is_empty() && secret_files.len() <= MAX_SECRETS,
        "pass one --secret-file, or two while a secret is being rotated"
    );
    let mut limits = match mode {
        ListenMode::Watch => Limits::DEFAULT,
        ListenMode::Webhook => Limits::WEBHOOK,
    };
    if let Some(ttl) = dedupe_ttl {
        limits.dedupe_ttl = ttl;
    }
    // Every secret is checked before anything is bound.
    let keys = secret_files
        .iter()
        .map(|path| load_secret_file(path))
        .collect::<Result<Vec<_>>>()?;
    // So is stdout: a receiver that cannot write would acknowledge nothing.
    let out = stdout_writer(mode)?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .with_context(|| format!("failed to listen on 127.0.0.1:{port}"))?;
    let addr = listener
        .local_addr()
        .context("failed to read the listening address")?;

    // First Ctrl-C: stop accepting and drain. Second: quit at once. The
    // handler is installed before readiness is announced. If it cannot be
    // installed (or its stream ends), nothing ever reads as an interrupt.
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let stoppable = match interrupts() {
        Ok(mut signals) => {
            tokio::spawn(async move {
                if signals.recv().await.is_some() {
                    let _ = stop_tx.send(());
                }
                // A second Ctrl-C quits at once, even mid-response.
                if signals.recv().await.is_some() {
                    std::process::exit(130);
                }
            });
            true
        }
        Err(e) => {
            note(mode, format_args!("Ctrl-C handling is unavailable ({e})"));
            false
        }
    };
    let shutdown = async {
        // A dropped sender (no handler) is not a stop.
        if stop_rx.await.is_err() {
            std::future::pending::<()>().await;
        }
    };

    let stop_hint = if stoppable { " Ctrl-C to stop." } else { "" };
    note(
        mode,
        format_args!(
            "receiving on http://{addr} (loopback only; put your own HTTPS tunnel or reverse proxy \
             in front of it).{stop_hint}"
        ),
    );
    serve(listener, mode, keys, limits, unix_now, out, shutdown).await
}

/// One `watch listen:` (or `webhook listen:`) line on stderr. A failing
/// stderr is ignored, never a panic.
fn note(mode: ListenMode, message: std::fmt::Arguments<'_>) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr().lock(), "{}: {message}", mode.name());
}

/// The Ctrl-C signal stream, registered as soon as this returns.
#[cfg(unix)]
fn interrupts() -> std::io::Result<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
}

/// The Ctrl-C signal stream, registered as soon as this returns.
#[cfg(windows)]
fn interrupts() -> std::io::Result<tokio::signal::windows::CtrlC> {
    tokio::signal::windows::ctrl_c()
}

/// Stdout as an owned file descriptor, checked writable before anything is
/// bound. Writing through the standard handle would turn a descriptor that
/// is not open for writing (`EBADF`) into a silent success, so a delivery
/// could be acknowledged without being written.
#[cfg(unix)]
fn stdout_writer(_mode: ListenMode) -> Result<tokio::fs::File> {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;
    let fd = std::io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .context("stdout is not usable")?;
    let mut file = std::fs::File::from(fd);
    // A zero-length write is refused for a descriptor not open for writing.
    file.write(&[])
        .context("stdout is not writable (is it closed or opened read-only?)")?;
    Ok(tokio::fs::File::from_std(file))
}

/// Stdout, checked before anything is bound. A process started without a
/// stdout handle (null or invalid) would have every write silently succeed,
/// so deliveries could be acknowledged without being written: refuse it.
#[cfg(windows)]
fn stdout_writer(mode: ListenMode) -> Result<tokio::io::Stdout> {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
    let no_handle = || {
        format!(
            "stdout has no usable handle; run `{}` with stdout attached to a console, file or \
             pipe",
            mode.name()
        )
    };
    let stdout = std::io::stdout();
    let handle = stdout.as_raw_handle();
    // INVALID_HANDLE_VALUE is -1.
    anyhow::ensure!(
        !handle.is_null() && handle.addr() != usize::MAX,
        no_handle()
    );
    // A stale handle that is neither sentinel fails to duplicate.
    drop(
        stdout
            .as_handle()
            .try_clone_to_owned()
            .with_context(no_handle)?,
    );
    Ok(tokio::io::stdout())
}

/// Seconds since the Unix epoch (0 for a clock set before it).
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Read one `--secret-file`: owner-only, one line (one trailing newline
/// removed), `whsec_` + standard base64 of exactly 32 bytes. Errors never
/// include any of the content.
fn load_secret_file(path: &Path) -> Result<SigningKey> {
    let raw = read_private_file(path, "--secret-file", MAX_SECRET_FILE_BYTES)?;
    parse_secret(&raw).with_context(|| format!("--secret-file '{}'", path.display()))
}

/// The signing key from a secret file's bytes.
fn parse_secret(raw: &[u8]) -> Result<SigningKey> {
    let text = std::str::from_utf8(raw).map_err(|_| anyhow::anyhow!("is not valid UTF-8"))?;
    let text = text
        .strip_suffix('\n')
        .map_or(text, |t| t.strip_suffix('\r').unwrap_or(t));
    anyhow::ensure!(
        text.starts_with(SECRET_PREFIX),
        "does not hold a webhook signing secret (expected one line starting with \
         {SECRET_PREFIX})"
    );
    let key = SigningKey::from_whsec(text)
        .ok_or_else(|| anyhow::anyhow!("the text after {SECRET_PREFIX} is not standard base64"))?;
    anyhow::ensure!(
        key.len() == SECRET_BYTES,
        "the secret decodes to {} bytes; a Fastio signing secret is {SECRET_BYTES}",
        key.len()
    );
    Ok(key)
}

// ─── Server ──────────────────────────────────────────────────────────────────

/// One line for the writer, and where to report whether it was written.
type Job = (String, oneshot::Sender<bool>);

/// State shared by every connection.
struct Shared {
    mode: ListenMode,
    keys: Vec<SigningKey>,
    limits: Limits,
    now: fn() -> i64,
    dedupe: Mutex<Dedupe>,
    writer: mpsc::Sender<Job>,
}

/// Serve on `listener` until `shutdown` resolves or the writer fails.
/// In-flight requests finish before this returns.
pub(crate) async fn serve<W, S>(
    listener: TcpListener,
    mode: ListenMode,
    keys: Vec<SigningKey>,
    limits: Limits,
    now: fn() -> i64,
    out: W,
    shutdown: S,
) -> Result<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
    S: Future<Output = ()>,
{
    let (tx, rx) = mpsc::channel::<Job>(limits.max_connections.max(1));
    let writer = tokio::spawn(write_lines(out, rx));
    let writer_alive = tx.clone();
    let shared = Arc::new(Shared {
        mode,
        keys,
        limits,
        now,
        dedupe: Mutex::new(Dedupe::new(limits.dedupe_ttl, limits.dedupe_capacity)),
        writer: tx,
    });
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            () = &mut shutdown => break,
            // The writer only stops on an output failure.
            () = writer_alive.closed() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    // Over the cap: the connection is closed unanswered.
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let shared = Arc::clone(&shared);
                    connections.spawn(async move {
                        serve_connection(stream, shared).await;
                        drop(permit);
                    });
                }
                // Out of descriptors and the like: pause instead of spinning.
                Err(e) => {
                    note(mode, format_args!("accept failed: {e}"));
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }

    drop(listener);
    while connections.join_next().await.is_some() {}
    drop(shared);
    drop(writer_alive);
    match writer.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(anyhow::Error::new(e).context("failed to write to stdout")),
        Err(e) => Err(anyhow::anyhow!("the output writer failed: {e}")),
    }
}

/// The single owner of stdout: one line per job, written and flushed, then
/// acknowledged. Stops at the first failure.
async fn write_lines<W>(mut out: W, mut rx: mpsc::Receiver<Job>) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    while let Some((line, ack)) = rx.recv().await {
        let mut buf = line.into_bytes();
        buf.push(b'\n');
        let written = async {
            out.write_all(&buf).await?;
            out.flush().await
        }
        .await;
        let ok = written.is_ok();
        let _ = ack.send(ok);
        written?;
    }
    Ok(())
}

/// Serve one connection (one request), within the connection deadline.
async fn serve_connection(stream: TcpStream, shared: Arc<Shared>) {
    let limits = shared.limits;
    let service = service_fn(move |req| {
        let shared = Arc::clone(&shared);
        async move { Ok::<_, Infallible>(respond(&shared, req).await) }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .max_buf_size(limits.max_head.max(8 * 1024))
        .keep_alive(false)
        // A sender that shuts down its write side after the request still
        // gets the answer.
        .half_close(true);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    // Past the deadline the connection is dropped unanswered; the sender
    // retries. A line already queued is still written (delivery is
    // at-least-once; consumers dedupe).
    let _ = tokio::time::timeout(limits.connection_deadline, connection).await;
}

/// A refused request: the status, and the reason for stderr.
struct Refusal {
    status: StatusCode,
    reason: String,
}

impl Refusal {
    fn new(status: StatusCode, reason: impl Into<String>) -> Self {
        Self {
            status,
            reason: reason.into(),
        }
    }
}

/// A 2xx answer.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    /// 204, no body.
    NoContent,
    /// 200 with this JSON body (the verification echo).
    Json(String),
}

/// Answer one request.
async fn respond(shared: &Shared, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let (status, body, allow_post) = match accept(shared, req).await {
        Ok(Answer::NoContent) => (StatusCode::NO_CONTENT, None, false),
        Ok(Answer::Json(body)) => (StatusCode::OK, Some(body), false),
        Err(refusal) => {
            note(
                shared.mode,
                format_args!(
                    "refused a request ({}): {}",
                    refusal.status.as_u16(),
                    refusal.reason
                ),
            );
            (
                refusal.status,
                None,
                refusal.status == StatusCode::METHOD_NOT_ALLOWED,
            )
        }
    };
    let mut response = match body {
        Some(body) => {
            let mut response = Response::new(Full::new(Bytes::from(body)));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/json"),
            );
            response
        }
        None => Response::new(Full::new(Bytes::new())),
    };
    *response.status_mut() = status;
    if allow_post {
        response
            .headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
    }
    response
}

/// Steps 1-5 of the module docs, with the webhook-mode verification echo.
async fn accept(shared: &Shared, req: Request<Incoming>) -> Result<Answer, Refusal> {
    let limits = shared.limits;
    if req.method() != Method::POST {
        return Err(Refusal::new(
            StatusCode::METHOD_NOT_ALLOWED,
            format!(
                "method {} (only POST is accepted)",
                printable_method(req.method())
            ),
        ));
    }
    let too_large = || {
        Refusal::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("the body is larger than {} bytes", limits.max_body),
        )
    };
    // A declared Content-Length over the cap is refused without reading.
    let declared = req.body().size_hint().lower();
    if usize::try_from(declared).map_or(true, |n| n > limits.max_body) {
        return Err(too_large());
    }

    let (parts, body) = req.into_parts();
    let body = tokio::time::timeout(
        limits.body_timeout,
        read_body(body, limits.max_body, declared),
    )
    .await
    .map_err(|_| {
        Refusal::new(
            StatusCode::REQUEST_TIMEOUT,
            "the body did not arrive in time",
        )
    })??;

    let id = watch_verify::verify(&parts.headers, &body, &shared.keys, (shared.now)()).map_err(
        |rejection| {
            let status = if rejection.is_auth_failure() {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::BAD_REQUEST
            };
            Refusal::new(status, rejection.to_string())
        },
    )?;

    // Webhook mode parses first, so the verification handshake is answered
    // before (and never subject to) the dedupe check or the stdout writer.
    let parsed = match shared.mode {
        ListenMode::Watch => None,
        ListenMode::Webhook => {
            let value = parse_json(&body)?;
            if let Some(echo) = verification_echo(shared, &value) {
                return Ok(echo);
            }
            Some(value)
        }
    };

    let pending = match Pending::begin(&shared.dedupe, id) {
        Begin::Fresh(pending) => pending,
        Begin::Seen => return Ok(Answer::NoContent),
        Begin::InFlight => {
            return Err(Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "the same webhook-id is already being written; retry later",
            ));
        }
    };

    let value = match parsed {
        Some(value) => value,
        None => parse_json(&body)?,
    };
    let line = escape_line_separators(&value.to_string());

    let (ack_tx, ack_rx) = oneshot::channel();
    let written = shared.writer.send((line, ack_tx)).await.is_ok() && ack_rx.await == Ok(true);
    if !written {
        return Err(Refusal::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "stdout could not be written; the sender will retry",
        ));
    }
    pending.commit();
    Ok(Answer::NoContent)
}

/// A verified body as JSON (400 if it is not).
fn parse_json(body: &[u8]) -> Result<serde_json::Value, Refusal> {
    serde_json::from_slice(body).map_err(|_| {
        Refusal::new(
            StatusCode::BAD_REQUEST,
            "the body is not JSON (the signature was valid)",
        )
    })
}

/// For a verified `endpoint.verification` request: the 200 echo, with the
/// request's line queued for stdout on a best-effort basis (never waited
/// for). `None` for any other event, and for a verification request whose
/// challenge cannot be echoed (that one follows the ordinary path).
fn verification_echo(shared: &Shared, value: &serde_json::Value) -> Option<Answer> {
    if value.get("type").and_then(serde_json::Value::as_str) != Some(VERIFICATION_TYPE) {
        return None;
    }
    let Some(challenge) = echoable_challenge(value) else {
        note(
            shared.mode,
            format_args!(
                "a verification request carried no usable data.challenge; it was not echoed"
            ),
        );
        return None;
    };
    let body = serde_json::json!({ "challenge": challenge }).to_string();
    // Nothing here may delay the 200: the line is serialised only when the
    // writer has room, and a skipped line's note is written off this task.
    let queued = shared.writer.capacity() > 0 && {
        let (ack, _) = oneshot::channel();
        let line = escape_line_separators(&value.to_string());
        shared.writer.try_send((line, ack)).is_ok()
    };
    if !queued {
        note_detached(
            shared.mode,
            "a verification request was answered but not written to stdout",
        );
    }
    Some(Answer::Json(body))
}

/// Set while a [`note_detached`] thread is writing.
static DETACHED_NOTE_BUSY: AtomicBool = AtomicBool::new(false);

/// [`note`] on a detached thread, so a blocked stderr never holds up the
/// caller (or the process exit). Best-effort: while one such note is still
/// being written, further ones are dropped.
fn note_detached(mode: ListenMode, message: &'static str) {
    if DETACHED_NOTE_BUSY.swap(true, Ordering::AcqRel) {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("listen-note".into())
        .spawn(move || {
            note(mode, format_args!("{message}"));
            DETACHED_NOTE_BUSY.store(false, Ordering::Release);
        });
    if spawned.is_err() {
        DETACHED_NOTE_BUSY.store(false, Ordering::Release);
    }
}

/// `data.challenge`, when it is a non-empty string of at most
/// [`MAX_CHALLENGE_LEN`] printable ASCII characters (no spaces).
fn echoable_challenge(value: &serde_json::Value) -> Option<&str> {
    let challenge = value.get("data")?.get("challenge")?.as_str()?;
    let usable = !challenge.is_empty()
        && challenge.len() <= MAX_CHALLENGE_LEN
        && challenge.bytes().all(|b| b.is_ascii_graphic());
    usable.then_some(challenge)
}

/// Read the body frame by frame into ONE buffer of at most `max` bytes. Each
/// frame is checked against what is left before it is copied, and dropped
/// right after. Trailers are refused: a header arriving after the body could
/// otherwise stand in for one the signature check never saw.
async fn read_body(mut body: Incoming, max: usize, declared: u64) -> Result<Vec<u8>, Refusal> {
    let mut buf = Vec::with_capacity(usize::try_from(declared).map_or(max, |n| n.min(max)));
    while let Some(frame) = body.frame().await {
        let frame = frame
            .map_err(|_| Refusal::new(StatusCode::BAD_REQUEST, "the body could not be read"))?;
        match frame.into_data() {
            Ok(data) => {
                if data.len() > max - buf.len() {
                    return Err(Refusal::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!("the body is larger than {max} bytes"),
                    ));
                }
                buf.extend_from_slice(&data);
            }
            Err(_) => {
                return Err(Refusal::new(
                    StatusCode::BAD_REQUEST,
                    "trailers are not accepted",
                ));
            }
        }
    }
    Ok(buf)
}

/// The method for a log line: at most 16 printable ASCII characters.
fn printable_method(method: &Method) -> String {
    method
        .as_str()
        .chars()
        .filter(char::is_ascii_graphic)
        .take(16)
        .collect()
}

/// Escape U+0085, U+2028 and U+2029, which some line-splitting readers treat
/// as line breaks. In serialised JSON they can only occur inside strings,
/// where the `\uXXXX` form means the same thing, so the line stays valid
/// JSON with the same value.
fn escape_line_separators(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        match c {
            '\u{0085}' => out.push_str("\\u0085"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

// ─── Dedupe ──────────────────────────────────────────────────────────────────

/// `webhook-id`s emitted recently, plus the ones being written right now.
struct Dedupe {
    ttl: Duration,
    capacity: usize,
    /// id → when it is forgotten.
    seen: HashMap<String, Instant>,
    /// The same entries in expiry order (the TTL is fixed, so insertion
    /// order is expiry order).
    order: VecDeque<(Instant, String)>,
    pending: HashSet<String>,
}

impl Dedupe {
    fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            ttl,
            capacity,
            seen: HashMap::new(),
            order: VecDeque::new(),
            pending: HashSet::new(),
        }
    }

    /// Forget expired ids.
    fn prune(&mut self, now: Instant) {
        while let Some((expires, _)) = self.order.front() {
            if *expires > now {
                break;
            }
            self.pop_oldest();
        }
    }

    fn pop_oldest(&mut self) {
        if let Some((expires, id)) = self.order.pop_front()
            && self.seen.get(&id) == Some(&expires)
        {
            self.seen.remove(&id);
        }
    }

    /// Remember `id` for the TTL, dropping the oldest ids past the capacity.
    fn record(&mut self, id: String, now: Instant) {
        self.prune(now);
        let expires = now.checked_add(self.ttl).unwrap_or(now);
        self.seen.insert(id.clone(), expires);
        self.order.push_back((expires, id));
        while self.seen.len() > self.capacity {
            self.pop_oldest();
        }
    }
}

/// What [`Pending::begin`] found.
enum Begin<'a> {
    /// Not seen: go ahead.
    Fresh(Pending<'a>),
    /// Emitted within the TTL.
    Seen,
    /// Being written by another request right now.
    InFlight,
}

/// An id being written. Dropped without [`Pending::commit`] (refused,
/// failed, or cancelled), the id is NOT recorded.
struct Pending<'a> {
    dedupe: &'a Mutex<Dedupe>,
    id: String,
}

impl<'a> Pending<'a> {
    fn begin(dedupe: &'a Mutex<Dedupe>, id: String) -> Begin<'a> {
        let mut d = dedupe.lock().unwrap_or_else(PoisonError::into_inner);
        d.prune(Instant::now());
        if d.seen.contains_key(&id) {
            return Begin::Seen;
        }
        if !d.pending.insert(id.clone()) {
            return Begin::InFlight;
        }
        Begin::Fresh(Pending { dedupe, id })
    }

    /// The line was written: remember the id.
    fn commit(self) {
        let mut d = self.dedupe.lock().unwrap_or_else(PoisonError::into_inner);
        d.record(self.id.clone(), Instant::now());
        // `Drop` clears the pending mark.
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let mut d = self.dedupe.lock().unwrap_or_else(PoisonError::into_inner);
        d.pending.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use hmac::{Hmac, KeyInit as _, Mac as _};
    use secrecy::zeroize::Zeroizing;
    use sha2::Sha256;
    use std::fmt::Write as _;
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll};
    use tokio::io::AsyncReadExt as _;

    /// A synthetic 32-byte secret.
    const SECRET: &str = "whsec_TUFSS0VSLXNpZ25pbmctc2VjcmV0LTMyLWJ5dGVzISE=";
    const SECRET_RAW: &[u8] = b"MARKER-signing-secret-32-bytes!!";
    /// A second synthetic 32-byte secret.
    const OTHER_RAW: &[u8] = b"OTHER--signing-secret-32-bytes!!";
    const NOW: i64 = 1_800_000_000;

    fn fixed_now() -> i64 {
        NOW
    }

    fn sign_with(raw: &[u8], id: &str, ts: i64, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(raw).unwrap();
        mac.update(format!("{id}.{ts}.").as_bytes());
        mac.update(body);
        format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
    }

    fn keys() -> Vec<SigningKey> {
        vec![SigningKey::from_whsec(SECRET).unwrap()]
    }

    /// A raw HTTP/1.1 request.
    fn request(method: &str, headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
        let mut out = format!("{method} /hooks/anything HTTP/1.1\r\nhost: 127.0.0.1\r\n");
        for (name, value) in headers {
            let _ = write!(out, "{name}: {value}\r\n");
        }
        let _ = write!(out, "content-length: {}\r\n\r\n", body.len());
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    /// A signed delivery of `body` with id `id`.
    fn delivery(id: &str, body: &[u8]) -> Vec<u8> {
        request(
            "POST",
            &[
                ("webhook-id", id.to_owned()),
                ("webhook-timestamp", NOW.to_string()),
                ("webhook-signature", sign_with(SECRET_RAW, id, NOW, body)),
                ("content-type", "application/json".to_owned()),
            ],
            body,
        )
    }

    /// A whole answer: its status (0 if the connection closed without one),
    /// its head (lower-cased) and its body. Compares equal to its status.
    #[derive(Debug)]
    struct Reply {
        status: u16,
        head: String,
        body: String,
    }

    impl PartialEq<u16> for Reply {
        fn eq(&self, status: &u16) -> bool {
            self.status == *status
        }
    }

    /// Send raw bytes and read the whole answer.
    async fn send(addr: std::net::SocketAddr, raw: &[u8]) -> Reply {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let _ = stream.write_all(raw).await;
        let mut answer = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer)).await;
        let text = String::from_utf8_lossy(&answer);
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        Reply {
            status: status_of(&answer),
            head: head.to_ascii_lowercase(),
            body: body.to_owned(),
        }
    }

    fn status_of(answer: &[u8]) -> u16 {
        let text = String::from_utf8_lossy(answer);
        text.split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    /// A running receiver writing into an in-memory pipe.
    struct Harness {
        addr: std::net::SocketAddr,
        stop: Option<oneshot::Sender<()>>,
        server: tokio::task::JoinHandle<Result<()>>,
        out: tokio::io::DuplexStream,
    }

    impl Harness {
        async fn start(limits: Limits) -> Self {
            Self::start_as(ListenMode::Watch, limits, keys()).await
        }

        async fn start_as(mode: ListenMode, limits: Limits, keys: Vec<SigningKey>) -> Self {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (writer, out) = tokio::io::duplex(1 << 20);
            let (stop, stopped) = oneshot::channel::<()>();
            let server = tokio::spawn(serve(
                listener,
                mode,
                keys,
                limits,
                fixed_now,
                writer,
                async {
                    let _ = stopped.await;
                },
            ));
            Self {
                addr,
                stop: Some(stop),
                server,
                out,
            }
        }

        /// Stop the server and return everything it wrote.
        async fn finish(mut self) -> (Result<()>, String) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            let result = self.server.await.unwrap();
            let mut text = String::new();
            self.out.read_to_string(&mut text).await.unwrap();
            (result, text)
        }
    }

    const BODY: &[u8] = br#"{ "eventId": "wyabc", "name": "workspace.files.changed", "timestamp": "2027-01-15T10:00:00Z", "data": { "from_cursor": "c1", "counts": {"added": 2} }, "cursor": "c2" }"#;
    const COMPACT: &str = r#"{"eventId":"wyabc","name":"workspace.files.changed","timestamp":"2027-01-15T10:00:00Z","data":{"from_cursor":"c1","counts":{"added":2}},"cursor":"c2"}"#;

    #[tokio::test]
    async fn a_valid_delivery_is_one_compact_line_then_204() {
        let h = Harness::start(Limits::DEFAULT).await;
        assert_eq!(send(h.addr, &delivery("wyabc", BODY)).await, 204);
        // Control envelopes are passed through as received.
        let gap = br#"{"type":"gap","from_cursor":"c9"}"#;
        assert_eq!(send(h.addr, &delivery("msg_gap_1", gap)).await, 204);
        let (result, out) = h.finish().await;
        result.unwrap();
        assert_eq!(
            out,
            format!("{COMPACT}\n{}\n", r#"{"type":"gap","from_cursor":"c9"}"#)
        );
    }

    #[tokio::test]
    async fn a_repeated_id_within_the_ttl_is_acknowledged_not_emitted() {
        let h = Harness::start(Limits::DEFAULT).await;
        assert_eq!(send(h.addr, &delivery("msg_dup", BODY)).await, 204);
        assert_eq!(send(h.addr, &delivery("msg_dup", BODY)).await, 204);
        // The dedupe check comes after verification: a known id with a bad
        // signature is still refused, never acknowledged.
        let forged = request(
            "POST",
            &[
                ("webhook-id", "msg_dup".to_owned()),
                ("webhook-timestamp", NOW.to_string()),
                (
                    "webhook-signature",
                    sign_with(OTHER_RAW, "msg_dup", NOW, BODY),
                ),
            ],
            BODY,
        );
        assert_eq!(send(h.addr, &forged).await, 401);
        let (result, out) = h.finish().await;
        result.unwrap();
        assert_eq!(out.lines().count(), 1, "{out}");
    }

    #[tokio::test]
    async fn a_repeated_id_after_the_ttl_is_emitted_again() {
        let limits = Limits {
            dedupe_ttl: Duration::from_millis(200),
            ..Limits::DEFAULT
        };
        let h = Harness::start(limits).await;
        assert_eq!(send(h.addr, &delivery("msg_ttl", BODY)).await, 204);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(send(h.addr, &delivery("msg_ttl", BODY)).await, 204);
        let (result, out) = h.finish().await;
        result.unwrap();
        assert_eq!(out.lines().count(), 2, "{out}");
    }

    #[tokio::test]
    async fn oversize_bodies_are_413() {
        let limits = Limits {
            max_body: 64,
            ..Limits::DEFAULT
        };
        let h = Harness::start(limits).await;
        // Declared too large: refused from Content-Length.
        let big = vec![b' '; 65];
        assert_eq!(send(h.addr, &delivery("msg_big", &big)).await, 413);
        // Streamed too large (chunked, no Content-Length).
        let mut raw = b"POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..3 {
            raw.extend_from_slice(b"20\r\n");
            raw.extend_from_slice(&[b' '; 32]);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");
        assert_eq!(send(h.addr, &raw).await, 413);
        // Exactly at the cap is read (and then verified).
        let exact = vec![b' '; 64];
        assert_eq!(send(h.addr, &delivery("msg_exact", &exact)).await, 400);
        let (result, out) = h.finish().await;
        result.unwrap();
        assert!(out.is_empty(), "{out}");
    }

    /// A signed delivery of `body` sent chunked, `chunk` bytes per chunk,
    /// with optional trailer lines.
    fn chunked_delivery(id: &str, body: &[u8], chunk: usize, trailers: &[&str]) -> Vec<u8> {
        let mut raw = format!(
            "POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n\
             webhook-id: {id}\r\nwebhook-timestamp: {NOW}\r\nwebhook-signature: {}\r\n\r\n",
            sign_with(SECRET_RAW, id, NOW, body)
        )
        .into_bytes();
        for piece in body.chunks(chunk) {
            raw.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
            raw.extend_from_slice(piece);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n");
        for line in trailers {
            raw.extend_from_slice(line.as_bytes());
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"\r\n");
        raw
    }

    #[tokio::test]
    async fn fragmented_bodies_and_half_closed_senders_are_served() {
        let h = Harness::start(Limits::DEFAULT).await;
        assert_eq!(
            send(h.addr, &chunked_delivery("wyfrag", BODY, 7, &[])).await,
            204
        );
        // The sender shuts down its write side right after the request.
        let mut stream = TcpStream::connect(h.addr).await.unwrap();
        stream
            .write_all(&delivery("wyhalf", br#"{"eventId":"wyhalf"}"#))
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status_of(&answer), 204);
        let (result, out) = h.finish().await;
        result.unwrap();
        assert_eq!(out, format!("{COMPACT}\n{}\n", r#"{"eventId":"wyhalf"}"#));
    }

    #[tokio::test]
    async fn trailers_are_refused_before_anything_is_emitted() {
        let limits = Limits {
            max_body: 64,
            ..Limits::DEFAULT
        };
        let h = Harness::start(limits).await;
        let body = br#"{"eventId":"wytrail"}"#;
        for trailer in [
            "webhook-id: wyother",
            "webhook-signature: v1,AAAA",
            "x-extra: 1",
        ] {
            let raw = chunked_delivery("wytrail", body, 8, &[trailer]);
            assert_eq!(send(h.addr, &raw).await, 400, "{trailer}");
        }
        // Over the cap in small chunks is still 413.
        let big = vec![b' '; 65];
        assert_eq!(
            send(h.addr, &chunked_delivery("wybig", &big, 5, &[])).await,
            413
        );
        // Without a trailer the same delivery lands.
        assert_eq!(
            send(h.addr, &chunked_delivery("wytrail", body, 8, &[])).await,
            204
        );
        let (result, out) = h.finish().await;
        result.unwrap();
        assert_eq!(out, format!("{}\n", r#"{"eventId":"wytrail"}"#));
    }

    #[test]
    fn line_separators_are_escaped_and_the_value_is_unchanged() {
        let value = serde_json::json!({"name": "a\u{2028}b\u{2029}c\u{0085}d", "n": 1});
        let line = escape_line_separators(&value.to_string());
        assert!(
            !line.contains(['\u{2028}', '\u{2029}', '\u{0085}']),
            "{line}"
        );
        assert!(line.contains("\\u2028") && line.contains("\\u2029") && line.contains("\\u0085"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap(),
            value
        );
        assert_eq!(
            escape_line_separators("{\"a\":\"plain\"}"),
            "{\"a\":\"plain\"}"
        );
    }

    #[test]
    fn logged_methods_are_short_and_printable() {
        let method = Method::from_bytes(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ").unwrap();
        assert_eq!(printable_method(&method), "ABCDEFGHIJKLMNOP");
        assert_eq!(printable_method(&Method::GET), "GET");
    }

    #[tokio::test]
    async fn oversize_heads_are_refused() {
        let h = Harness::start(Limits::DEFAULT).await;
        let padding = "a".repeat(40 * 1024);
        let raw = request("POST", &[("x-padding", padding)], b"{}");
        let status = send(h.addr, &raw).await.status;
        // 431, or a reset if the unread remainder of the head races the answer.
        assert!(status == 431 || status == 0, "{status}");
        let (result, out) = h.finish().await;
        result.unwrap();
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn bad_requests_are_refused_and_never_emitted() {
        let h = Harness::start(Limits::DEFAULT).await;
        let id = "msg_bad";
        let good = sign_with(SECRET_RAW, id, NOW, BODY);
        let wrong_key = sign_with(OTHER_RAW, id, NOW, BODY);
        let stale = sign_with(SECRET_RAW, id, NOW - 301, BODY);
        let header = |ts: i64, sig: &str| {
            vec![
                ("webhook-id", id.to_owned()),
                ("webhook-timestamp", ts.to_string()),
                ("webhook-signature", sig.to_owned()),
            ]
        };
        // Wrong secret, tampered body, stale timestamp → 401.
        assert_eq!(
            send(h.addr, &request("POST", &header(NOW, &wrong_key), BODY)).await,
            401
        );
        let mut tampered = BODY.to_vec();
        tampered[3] = b'E';
        assert_eq!(
            send(h.addr, &request("POST", &header(NOW, &good), &tampered)).await,
            401
        );
        assert_eq!(
            send(h.addr, &request("POST", &header(NOW - 301, &stale), BODY)).await,
            401
        );
        // Missing or repeated headers → 400.
        let mut missing = header(NOW, &good);
        missing.remove(0);
        assert_eq!(send(h.addr, &request("POST", &missing, BODY)).await, 400);
        let mut doubled = header(NOW, &good);
        doubled.push(("webhook-signature", good.clone()));
        assert_eq!(send(h.addr, &request("POST", &doubled, BODY)).await, 400);
        // A valid signature over a body that is not JSON → 400.
        let text = b"not json";
        let signed_text = sign_with(SECRET_RAW, id, NOW, text);
        assert_eq!(
            send(h.addr, &request("POST", &header(NOW, &signed_text), text)).await,
            400
        );
        // Only POST.
        assert_eq!(
            send(h.addr, &request("GET", &header(NOW, &good), b"")).await,
            405
        );
        assert_eq!(
            send(h.addr, &request("PUT", &header(NOW, &good), BODY)).await,
            405
        );
        // A refused id was never recorded: the genuine delivery still lands.
        assert_eq!(
            send(h.addr, &request("POST", &header(NOW, &good), BODY)).await,
            204
        );
        let (result, out) = h.finish().await;
        result.unwrap();
        assert_eq!(out, format!("{COMPACT}\n"));
    }

    #[tokio::test]
    async fn the_second_secret_also_verifies() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (writer, mut out) = tokio::io::duplex(1 << 16);
        let keys = vec![
            SigningKey::new(Zeroizing::new(OTHER_RAW.to_vec())),
            SigningKey::new(Zeroizing::new(SECRET_RAW.to_vec())),
        ];
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(serve(
            listener,
            ListenMode::Watch,
            keys,
            Limits::DEFAULT,
            fixed_now,
            writer,
            async {
                let _ = stopped.await;
            },
        ));
        assert_eq!(send(addr, &delivery("msg_rot", BODY)).await, 204);
        let _ = stop.send(());
        server.await.unwrap().unwrap();
        let mut text = String::new();
        out.read_to_string(&mut text).await.unwrap();
        assert_eq!(text, format!("{COMPACT}\n"));
    }

    /// A writer whose every write fails.
    struct BrokenPipe;

    impl AsyncWrite for BrokenPipe {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            _: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_failed_write_is_503_and_stops_the_receiver() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(
            listener,
            ListenMode::Watch,
            keys(),
            Limits::DEFAULT,
            fixed_now,
            BrokenPipe,
            std::future::pending::<()>(),
        ));
        assert_eq!(send(addr, &delivery("msg_fail", BODY)).await, 503);
        // The receiver stops on its own, with the output error.
        let result = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("the receiver stops after an output failure")
            .unwrap();
        let err = result.unwrap_err();
        assert!(
            format!("{err:#}").contains("failed to write to stdout"),
            "{err:#}"
        );
    }

    #[test]
    fn an_unwritten_id_is_never_recorded() {
        let dedupe = Mutex::new(Dedupe::new(Duration::from_secs(60), 10));
        // Dropped without commit (the write failed or was cancelled).
        match Pending::begin(&dedupe, "msg_a".into()) {
            Begin::Fresh(p) => drop(p),
            _ => panic!("fresh"),
        }
        assert!(matches!(
            Pending::begin(&dedupe, "msg_a".into()),
            Begin::Fresh(_)
        ));
        // While one write is in flight, the same id is not started twice.
        let Begin::Fresh(first) = Pending::begin(&dedupe, "msg_b".into()) else {
            panic!("fresh");
        };
        assert!(matches!(
            Pending::begin(&dedupe, "msg_b".into()),
            Begin::InFlight
        ));
        first.commit();
        assert!(matches!(
            Pending::begin(&dedupe, "msg_b".into()),
            Begin::Seen
        ));
    }

    #[test]
    fn the_dedupe_window_is_bounded() {
        let mut d = Dedupe::new(Duration::from_secs(60), 3);
        let t = Instant::now();
        for i in 0..5 {
            d.record(format!("msg_{i}"), t);
        }
        assert_eq!(d.seen.len(), 3);
        assert!(!d.seen.contains_key("msg_0") && !d.seen.contains_key("msg_1"));
        assert!(d.seen.contains_key("msg_4"));
        d.prune(t + Duration::from_secs(61));
        assert!(d.seen.is_empty() && d.order.is_empty());
    }

    #[tokio::test]
    async fn connections_over_the_cap_are_closed() {
        let limits = Limits {
            max_connections: 1,
            ..Limits::DEFAULT
        };
        let h = Harness::start(limits).await;
        // Hold the only slot with a connection that has sent nothing.
        let held = TcpStream::connect(h.addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(send(h.addr, &delivery("msg_cap", BODY)).await, 0);
        drop(held);
        let (result, out) = h.finish().await;
        result.unwrap();
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn a_silent_connection_is_closed_after_the_header_timeout() {
        let limits = Limits {
            header_timeout: Duration::from_millis(200),
            ..Limits::DEFAULT
        };
        let h = Harness::start(limits).await;
        let mut idle = TcpStream::connect(h.addr).await.unwrap();
        let mut buf = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), idle.read_to_end(&mut buf)).await;
        assert!(read.is_ok(), "the idle connection was not closed");
        let (result, _) = h.finish().await;
        result.unwrap();
    }

    #[tokio::test]
    async fn shutdown_stops_accepting() {
        let h = Harness::start(Limits::DEFAULT).await;
        let addr = h.addr;
        let (result, _) = h.finish().await;
        result.unwrap();
        assert!(TcpStream::connect(addr).await.is_err());
    }

    #[test]
    fn secret_files_must_hold_a_32_byte_whsec_secret() {
        assert_eq!(parse_secret(SECRET.as_bytes()).unwrap().len(), 32);
        assert!(parse_secret(format!("{SECRET}\n").as_bytes()).is_ok());
        assert!(parse_secret(format!("{SECRET}\r\n").as_bytes()).is_ok());
        for bad in [
            format!("{SECRET}\n\n"),
            format!(" {SECRET}"),
            SECRET.trim_start_matches("whsec_").to_owned(),
            // The reference-vector key: valid shape, but 24 bytes.
            "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw".to_owned(),
            "whsec_not base64".to_owned(),
            "whsec_".to_owned(),
            String::new(),
        ] {
            let err = parse_secret(bad.as_bytes()).unwrap_err();
            let text = format!("{err:#}");
            assert!(
                !text.contains("TUFSS0VS") && !text.contains("MfKQ9r8"),
                "{text}"
            );
        }
        assert!(parse_secret(b"\xff\xfe").is_err());
    }

    /// A new directory with an unpredictable name, created exclusively.
    #[cfg(unix)]
    fn private_dir(tag: &str) -> PathBuf {
        use std::hash::{BuildHasher as _, Hasher as _};
        for _ in 0..8 {
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            hasher.write_u32(std::process::id());
            let dir =
                std::env::temp_dir().join(format!("fastio-listen-{tag}-{:016x}", hasher.finish()));
            if std::fs::create_dir(&dir).is_ok() {
                return dir;
            }
        }
        panic!("could not create a scratch directory");
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_must_be_owner_only() {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        let dir = private_dir("secret");
        let path = dir.join("secret.txt");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(format!("{SECRET}\n").as_bytes())
            .unwrap();
        for mode in [0o644, 0o640, 0o604] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = load_secret_file(&path).unwrap_err();
            let text = format!("{err:#}");
            assert!(text.contains("chmod 600"), "{mode:o}: {text}");
            assert!(!text.contains("TUFSS0VS"));
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_secret_file(&path).unwrap().len(), 32);
        assert!(
            load_secret_file(&dir).is_err(),
            "a directory is not a secret file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ─── Webhook mode ────────────────────────────────────────────────────────

    const CHALLENGE: &str = "Q2hhbGxlbmdlLXZhbHVlLWZvci10ZXN0cy0zMi1ieXRlcyEh";

    /// A verification request body carrying `challenge`.
    fn verification_body(id: &str, challenge: &serde_json::Value) -> Vec<u8> {
        serde_json::json!({
            "id": id,
            "type": "endpoint.verification",
            "timestamp": "2027-01-15 10:00:00 UTC",
            "data": {"endpoint_id": "wh_1", "challenge": challenge, "instructions": "reply"},
        })
        .to_string()
        .into_bytes()
    }

    /// A signed verification request with id `id`.
    fn verification(id: &str) -> Vec<u8> {
        delivery(id, &verification_body(id, &serde_json::json!(CHALLENGE)))
    }

    async fn webhook_harness() -> Harness {
        Harness::start_as(ListenMode::Webhook, Limits::WEBHOOK, keys()).await
    }

    /// `reply` is the 200 echo of [`CHALLENGE`].
    fn assert_echo(reply: &Reply) {
        assert_eq!(reply.status, 200, "{reply:?}");
        assert!(
            reply.head.contains("content-type: application/json"),
            "{reply:?}"
        );
        let body: serde_json::Value = serde_json::from_str(&reply.body).unwrap();
        assert_eq!(body, serde_json::json!({ "challenge": CHALLENGE }));
    }

    #[test]
    fn the_modes_have_their_own_dedupe_windows() {
        let (watch, webhook) = (Limits::DEFAULT, Limits::WEBHOOK);
        assert_eq!(watch.dedupe_ttl, Duration::from_secs(20 * 60));
        assert_eq!(watch.dedupe_capacity, 50_000);
        // 4 days covers the ~73 h retry schedule plus up to 10% jitter.
        assert_eq!(webhook.dedupe_ttl, Duration::from_secs(4 * 24 * 3600));
        assert!(webhook.dedupe_ttl > Duration::from_secs(73 * 3600 * 11 / 10));
        assert_eq!(webhook.dedupe_capacity, 200_000);
        // Nothing else differs.
        assert_eq!(
            (
                webhook.max_body,
                webhook.max_head,
                webhook.max_connections,
                webhook.header_timeout,
                webhook.body_timeout,
                webhook.connection_deadline
            ),
            (
                watch.max_body,
                watch.max_head,
                watch.max_connections,
                watch.header_timeout,
                watch.body_timeout,
                watch.connection_deadline
            )
        );
        assert_eq!(ListenMode::Watch.name(), "watch listen");
        assert_eq!(ListenMode::Webhook.name(), "webhook listen");
    }

    #[test]
    fn dedupe_ttl_values_are_bounded() {
        for (text, secs) in [
            ("4d", 4 * 86_400),
            ("90", 90),
            ("90s", 90),
            ("15m", 900),
            ("2h", 7200),
            ("30d", 30 * 86_400),
            (" 1d ", 86_400),
        ] {
            assert_eq!(
                parse_dedupe_ttl(text),
                Ok(Duration::from_secs(secs)),
                "{text}"
            );
        }
        for bad in [
            "0",
            "0d",
            "0s",
            "31d",
            "721h",
            "99999999999999999999d",
            "18446744073709551615d",
            "",
            "d",
            "4w",
            "-1",
            "1.5h",
            "4 d",
        ] {
            assert!(parse_dedupe_ttl(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn webhook_ids_expire_after_the_window() {
        let ttl = Limits::WEBHOOK.dedupe_ttl;
        let mut d = Dedupe::new(ttl, Limits::WEBHOOK.dedupe_capacity);
        let t = Instant::now();
        d.record("whe_a".into(), t);
        d.record("whe_b".into(), t + Duration::from_secs(3600));
        d.prune(t + ttl.checked_sub(Duration::from_secs(1)).unwrap());
        assert!(d.seen.contains_key("whe_a") && d.seen.contains_key("whe_b"));
        d.prune(t + ttl);
        assert!(!d.seen.contains_key("whe_a") && d.seen.contains_key("whe_b"));
        d.prune(t + ttl + Duration::from_secs(3600));
        assert!(d.seen.is_empty() && d.order.is_empty());
    }

    #[test]
    fn only_short_printable_challenges_are_echoable() {
        let with = |challenge: serde_json::Value| serde_json::json!({"type": VERIFICATION_TYPE, "data": {"challenge": challenge}});
        let ok = with(serde_json::json!(CHALLENGE));
        assert_eq!(echoable_challenge(&ok), Some(CHALLENGE));
        let longest = "a".repeat(MAX_CHALLENGE_LEN);
        assert!(echoable_challenge(&with(serde_json::json!(longest))).is_some());
        for bad in [
            serde_json::json!("a".repeat(MAX_CHALLENGE_LEN + 1)),
            serde_json::json!(""),
            serde_json::json!("has space"),
            serde_json::json!("line\nbreak"),
            serde_json::json!("é-not-ascii"),
            serde_json::json!(42),
            serde_json::json!(null),
            serde_json::json!({"challenge": CHALLENGE}),
        ] {
            assert_eq!(echoable_challenge(&with(bad.clone())), None, "{bad}");
        }
        // Top-level or missing challenges are not read.
        let top = serde_json::json!({"type": VERIFICATION_TYPE, "challenge": CHALLENGE});
        assert_eq!(echoable_challenge(&top), None);
    }

    #[tokio::test]
    async fn a_signed_verification_is_echoed_every_time() {
        let h = webhook_harness().await;
        let started = Instant::now();
        let first = send(h.addr, &verification("msg_verification_a")).await;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_echo(&first);
        // A later send carries a new id: echoed again.
        assert_echo(&send(h.addr, &verification("msg_verification_b")).await);
        // Even a repeated id is never deduped.
        assert_echo(&send(h.addr, &verification("msg_verification_b")).await);
        let (result, out) = h.finish().await;
        result.unwrap();
        // Each request's line was printed too (best-effort), so the challenge
        // can be pasted back.
        let lines: Vec<serde_json::Value> = out
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3, "{out}");
        for line in &lines {
            assert_eq!(line["data"]["challenge"], CHALLENGE);
        }
        assert_eq!(lines[0]["id"], "msg_verification_a");
    }

    #[test]
    fn the_echo_is_answered_when_the_writer_is_full_or_closed() {
        let value: serde_json::Value = serde_json::from_slice(&verification_body(
            "msg_verification_full",
            &serde_json::json!(CHALLENGE),
        ))
        .unwrap();
        let echo = Answer::Json(serde_json::json!({ "challenge": CHALLENGE }).to_string());
        let shared = |writer| Shared {
            mode: ListenMode::Webhook,
            keys: keys(),
            limits: Limits::WEBHOOK,
            now: fixed_now,
            dedupe: Mutex::new(Dedupe::new(
                Limits::WEBHOOK.dedupe_ttl,
                Limits::WEBHOOK.dedupe_capacity,
            )),
            writer,
        };
        // Full: the one slot is taken and nothing drains it.
        let (tx, rx) = mpsc::channel::<Job>(1);
        let (ack, _) = oneshot::channel();
        tx.try_send((String::new(), ack)).unwrap();
        let full = shared(tx);
        let started = Instant::now();
        assert_eq!(verification_echo(&full, &value), Some(echo));
        assert!(started.elapsed() < Duration::from_secs(1));
        // Closed: still answered.
        drop(rx);
        let echo = Answer::Json(serde_json::json!({ "challenge": CHALLENGE }).to_string());
        assert_eq!(verification_echo(&full, &value), Some(echo));
    }

    #[tokio::test]
    async fn a_verification_reusing_a_printed_id_is_still_echoed() {
        let h = webhook_harness().await;
        let id = "whe_shared_id";
        let event = br#"{"id":"whe_shared_id","type":"file.uploaded","data":{}}"#;
        assert_eq!(send(h.addr, &delivery(id, event)).await, 204);
        // The id is now committed; a verification carrying it is echoed.
        let body = verification_body(id, &serde_json::json!(CHALLENGE));
        assert_echo(&send(h.addr, &delivery(id, &body)).await);
        let (result, out) = h.finish().await;
        result.unwrap();
        assert_eq!(out.lines().count(), 2, "{out}");
    }

    #[tokio::test]
    async fn an_ordinary_event_with_a_verification_like_id_is_deduped() {
        let h = webhook_harness().await;
        let body = br#"{"id":"msg_verification_x","type":"file.uploaded","data":{}}"#;
        for _ in 0..2 {
            let reply = send(h.addr, &delivery("msg_verification_x", body)).await;
            assert_eq!(reply, 204);
            assert!(reply.body.is_empty());
        }
        // So is a body that only nests the challenge, or names another type.
        let nested = br#"{"type":"file.uploaded","data":{"challenge":"abc"}}"#;
        assert_eq!(send(h.addr, &delivery("whe_nested", nested)).await, 204);
        let (result, out) = h.finish().await;
        result.unwrap();
        assert_eq!(out.lines().count(), 2, "{out}");
    }

    #[tokio::test]
    async fn an_unusable_challenge_is_not_echoed() {
        let h = webhook_harness().await;
        let long = serde_json::json!("a".repeat(MAX_CHALLENGE_LEN + 1));
        for (id, challenge) in [
            ("msg_verification_long", long),
            ("msg_verification_num", serde_json::json!(7)),
            ("msg_verification_sp", serde_json::json!("a b")),
        ] {
            let reply = send(h.addr, &delivery(id, &verification_body(id, &challenge))).await;
            // The ordinary path: printed and acknowledged, nothing echoed.
            assert_eq!(reply, 204, "{id}");
            assert!(reply.body.is_empty(), "{id}: {reply:?}");
        }
        let (result, out) = h.finish().await;
        result.unwrap();
        assert_eq!(out.lines().count(), 3, "{out}");
    }

    #[tokio::test]
    async fn refused_verifications_are_never_answered_or_printed() {
        let limits = Limits {
            max_body: 512,
            ..Limits::WEBHOOK
        };
        let h = Harness::start_as(ListenMode::Webhook, limits, keys()).await;
        let id = "msg_verification_bad";
        let body = verification_body(id, &serde_json::json!(CHALLENGE));
        let headers = |ts: i64, sig: String| {
            vec![
                ("webhook-id", id.to_owned()),
                ("webhook-timestamp", ts.to_string()),
                ("webhook-signature", sig),
            ]
        };
        let mut refused = vec![
            // Forged (another key), stale, and from the future.
            request(
                "POST",
                &headers(NOW, sign_with(OTHER_RAW, id, NOW, &body)),
                &body,
            ),
            request(
                "POST",
                &headers(NOW - 301, sign_with(SECRET_RAW, id, NOW - 301, &body)),
                &body,
            ),
            request(
                "POST",
                &headers(NOW + 301, sign_with(SECRET_RAW, id, NOW + 301, &body)),
                &body,
            ),
            // Signed by the right key for another id.
            request(
                "POST",
                &headers(NOW, sign_with(SECRET_RAW, "msg_other", NOW, &body)),
                &body,
            ),
            // A trailer.
            chunked_delivery(id, &body, 16, &["webhook-id: msg_other"]),
        ];
        // Repeated headers.
        for name in ["webhook-id", "webhook-timestamp", "webhook-signature"] {
            let mut doubled = headers(NOW, sign_with(SECRET_RAW, id, NOW, &body));
            let copy = doubled.iter().find(|(n, _)| *n == name).unwrap().clone();
            doubled.push(copy);
            refused.push(request("POST", &doubled, &body));
        }
        for raw in &refused {
            let reply = send(h.addr, raw).await;
            assert!(
                reply.status >= 400 && !reply.body.contains(CHALLENGE),
                "{reply:?}"
            );
        }
        // A valid, signed verification envelope padded past the cap: 413,
        // whether streamed or declared.
        let mut padded: serde_json::Value = serde_json::from_slice(&body).unwrap();
        padded["pad"] = serde_json::json!("x".repeat(512));
        let padded = padded.to_string().into_bytes();
        assert!(padded.len() > 512);
        for raw in [
            chunked_delivery(id, &padded, 64, &[]),
            delivery(id, &padded),
        ] {
            let reply = send(h.addr, &raw).await;
            assert_eq!(reply.status, 413, "{reply:?}");
            assert!(!reply.body.contains(CHALLENGE), "{reply:?}");
        }
        let (result, out) = h.finish().await;
        result.unwrap();
        assert!(out.is_empty(), "{out}");
    }

    #[tokio::test]
    async fn either_secret_verifies_during_a_rotation() {
        let keys = vec![
            SigningKey::new(Zeroizing::new(OTHER_RAW.to_vec())),
            SigningKey::new(Zeroizing::new(SECRET_RAW.to_vec())),
        ];
        let h = Harness::start_as(ListenMode::Webhook, Limits::WEBHOOK, keys).await;
        // Signed by the previous secret only.
        let id = "msg_verification_old";
        let body = verification_body(id, &serde_json::json!(CHALLENGE));
        let old = request(
            "POST",
            &[
                ("webhook-id", id.to_owned()),
                ("webhook-timestamp", NOW.to_string()),
                ("webhook-signature", sign_with(OTHER_RAW, id, NOW, &body)),
            ],
            &body,
        );
        assert_echo(&send(h.addr, &old).await);
        // Both signatures in one header, new first.
        let body = br#"{"id":"whe_both","type":"file.uploaded","data":{}}"#;
        let both = format!(
            "{} {}",
            sign_with(SECRET_RAW, "whe_both", NOW, body),
            sign_with(OTHER_RAW, "whe_both", NOW, body)
        );
        let raw = request(
            "POST",
            &[
                ("webhook-id", "whe_both".to_owned()),
                ("webhook-timestamp", NOW.to_string()),
                ("webhook-signature", both),
            ],
            body,
        );
        assert_eq!(send(h.addr, &raw).await, 204);
        let (result, out) = h.finish().await;
        result.unwrap();
        assert_eq!(out.lines().count(), 2, "{out}");
    }

    /// A writer that never finishes a write.
    struct Stalled;

    impl AsyncWrite for Stalled {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            _: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    /// A webhook-mode server writing into `out`, never asked to stop.
    async fn webhook_server<W>(
        out: W,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<Result<()>>)
    where
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(
            listener,
            ListenMode::Webhook,
            keys(),
            Limits::WEBHOOK,
            fixed_now,
            out,
            std::future::pending::<()>(),
        ));
        (addr, server)
    }

    #[tokio::test]
    async fn the_echo_never_waits_for_stdout() {
        // Stdout is stuck: the echo is still answered, promptly.
        let (addr, server) = webhook_server(Stalled).await;
        let started = Instant::now();
        assert_echo(&send(addr, &verification("msg_verification_s1")).await);
        assert_echo(&send(addr, &verification("msg_verification_s2")).await);
        assert!(started.elapsed() < Duration::from_secs(10));
        server.abort();

        // Stdout fails: the echo is still answered; the receiver then stops
        // on the output error.
        let (addr, server) = webhook_server(BrokenPipe).await;
        assert_echo(&send(addr, &verification("msg_verification_f")).await);
        let result = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("the receiver stops after an output failure")
            .unwrap();
        assert!(
            format!("{:#}", result.unwrap_err()).contains("failed to write to stdout"),
            "the output error is reported"
        );
    }

    #[tokio::test]
    async fn a_failed_write_of_an_event_is_503_in_webhook_mode() {
        let (addr, server) = webhook_server(BrokenPipe).await;
        let body = br#"{"id":"whe_fail","type":"file.uploaded","data":{}}"#;
        let reply = send(addr, &delivery("whe_fail", body)).await;
        assert_eq!(reply, 503);
        assert!(reply.body.is_empty());
        let result = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("the receiver stops after an output failure")
            .unwrap();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn watch_mode_answers_are_unchanged() {
        let h = Harness::start(Limits::DEFAULT).await;
        let reply = send(h.addr, &delivery("wyabc", BODY)).await;
        assert_eq!(reply, 204);
        assert!(reply.body.is_empty(), "{reply:?}");
        assert!(!reply.head.contains("content-type"), "{reply:?}");
        assert!(!reply.head.contains("content-length"), "{reply:?}");
        // A verification-shaped body is just another delivery in watch mode:
        // printed, 204, no echo, and deduped like any id.
        for _ in 0..2 {
            let reply = send(h.addr, &verification("msg_verification_w")).await;
            assert_eq!(reply, 204);
            assert!(reply.body.is_empty(), "{reply:?}");
        }
        // Refusals carry an empty body.
        let reply = send(h.addr, &request("GET", &[], b"")).await;
        assert_eq!(reply, 405);
        assert!(reply.head.contains("allow: post"), "{reply:?}");
        assert!(reply.head.contains("content-length: 0"), "{reply:?}");
        assert!(reply.body.is_empty());
        let (result, out) = h.finish().await;
        result.unwrap();
        assert_eq!(out.lines().count(), 2, "{out}");
        assert!(out.starts_with(COMPACT));
    }
}
