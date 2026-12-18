//! `fastio watch listen`: receive signed webhook deliveries on 127.0.0.1 and
//! print each verified one to stdout as one compact JSON line.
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
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty};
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
}

/// Run `fastio watch listen`. Needs no login and makes no outbound request.
pub async fn run(port: u16, secret_files: &[PathBuf]) -> Result<()> {
    anyhow::ensure!(
        !secret_files.is_empty() && secret_files.len() <= MAX_SECRETS,
        "pass one --secret-file, or two while a secret is being rotated"
    );
    // Every secret is checked before anything is bound.
    let keys = secret_files
        .iter()
        .map(|path| load_secret_file(path))
        .collect::<Result<Vec<_>>>()?;
    // So is stdout: a receiver that cannot write would acknowledge nothing.
    let out = stdout_writer()?;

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
            note(format_args!("Ctrl-C handling is unavailable ({e})"));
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
    note(format_args!(
        "receiving on http://{addr} (loopback only; put your own HTTPS tunnel or reverse proxy \
         in front of it).{stop_hint}"
    ));
    serve(listener, keys, Limits::DEFAULT, unix_now, out, shutdown).await
}

/// One `watch listen:` line on stderr. A failing stderr is ignored, never a
/// panic.
fn note(message: std::fmt::Arguments<'_>) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr().lock(), "watch listen: {message}");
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
fn stdout_writer() -> Result<tokio::fs::File> {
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
fn stdout_writer() -> Result<tokio::io::Stdout> {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
    const NO_HANDLE: &str = "stdout has no usable handle; run `watch listen` with stdout \
                             attached to a console, file or pipe";
    let stdout = std::io::stdout();
    let handle = stdout.as_raw_handle();
    // INVALID_HANDLE_VALUE is -1.
    anyhow::ensure!(!handle.is_null() && handle.addr() != usize::MAX, NO_HANDLE);
    // A stale handle that is neither sentinel fails to duplicate.
    drop(stdout.as_handle().try_clone_to_owned().context(NO_HANDLE)?);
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
                    note(format_args!("accept failed: {e}"));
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

/// Answer one request.
async fn respond(shared: &Shared, req: Request<Incoming>) -> Response<Empty<Bytes>> {
    let (status, allow_post) = match accept(shared, req).await {
        Ok(status) => (status, false),
        Err(refusal) => {
            note(format_args!(
                "refused a request ({}): {}",
                refusal.status.as_u16(),
                refusal.reason
            ));
            (
                refusal.status,
                refusal.status == StatusCode::METHOD_NOT_ALLOWED,
            )
        }
    };
    let mut response = Response::new(Empty::new());
    *response.status_mut() = status;
    if allow_post {
        response
            .headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
    }
    response
}

/// Steps 1-5 of the module docs. `Ok` is the 2xx to answer with.
async fn accept(shared: &Shared, req: Request<Incoming>) -> Result<StatusCode, Refusal> {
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

    let pending = match Pending::begin(&shared.dedupe, id) {
        Begin::Fresh(pending) => pending,
        Begin::Seen => return Ok(StatusCode::NO_CONTENT),
        Begin::InFlight => {
            return Err(Refusal::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "the same webhook-id is already being written; retry later",
            ));
        }
    };

    let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| {
        Refusal::new(
            StatusCode::BAD_REQUEST,
            "the body is not JSON (the signature was valid)",
        )
    })?;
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
    Ok(StatusCode::NO_CONTENT)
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

    /// Send raw bytes, read the whole answer, return its status (0 if the
    /// connection closed without one).
    async fn send(addr: std::net::SocketAddr, raw: &[u8]) -> u16 {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let _ = stream.write_all(raw).await;
        let mut answer = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer)).await;
        status_of(&answer)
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
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (writer, out) = tokio::io::duplex(1 << 20);
            let (stop, stopped) = oneshot::channel::<()>();
            let server = tokio::spawn(serve(listener, keys(), limits, fixed_now, writer, async {
                let _ = stopped.await;
            }));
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
        let status = send(h.addr, &raw).await;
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
}
