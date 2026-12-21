//! End-to-end locks for `fastio watch listen`, driving the real binary on a
//! loopback port:
//!
//! - it starts with no login or configuration (an empty `HOME`, no token);
//! - a signed delivery is written to stdout as one compact JSON line and
//!   answered 204; a wrong signature is answered 401 and a missing
//!   signature header 400, neither ever written; a retry (same id, newer timestamp, fresh signature) is acknowledged and
//!   not written again;
//! - Ctrl-C exits 0;
//! - bad secret files, and a stdout that cannot be written, are refused
//!   before anything is bound;
//! - a stdout whose reader went away answers 503 and stops the receiver.
//!
//! `fastio webhook listen` runs the same receiver; its locks are at the end:
//!
//! - a signed `endpoint.verification` is answered 200 with a top-level
//!   `challenge` equal to `data.challenge`, every time (never deduped), and
//!   its line is printed so the challenge can be pasted back;
//! - other events are printed once and answered 204, a retry is not printed
//!   again, and a forged one is refused and never printed;
//! - `--quiet` and a zero `--dedupe-ttl` are usage errors.
//!
//! The binary makes no outbound request; `--api-base` still points at a dead
//! loopback port so nothing could ever reach a real API.

use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, ChildStderr, Command};

/// A synthetic 32-byte signing secret.
const SECRET: &str = "whsec_TUFSS0VSLXNpZ25pbmctc2VjcmV0LTMyLWJ5dGVzISE=";
const SECRET_RAW: &[u8] = b"MARKER-signing-secret-32-bytes!!";

const BODY: &str = r#"{"eventId": "wyabc", "name": "share.files.changed", "timestamp": "2027-01-15T10:00:00Z", "data": {"from_cursor": "c1"}, "cursor": "c2"}"#;
#[cfg(unix)]
const COMPACT: &str = r#"{"eventId":"wyabc","name":"share.files.changed","timestamp":"2027-01-15T10:00:00Z","data":{"from_cursor":"c1"},"cursor":"c2"}"#;

/// A new directory with an unpredictable name, created exclusively.
fn scratch(tag: &str) -> PathBuf {
    use std::hash::{BuildHasher as _, Hasher as _};
    for _ in 0..8 {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u32(std::process::id());
        let dir =
            std::env::temp_dir().join(format!("fastio-listen-wire-{tag}-{:016x}", hasher.finish()));
        if std::fs::create_dir(&dir).is_ok() {
            return dir;
        }
    }
    panic!("could not create a scratch directory");
}

/// Create `dir/name` (it must not exist) holding `content`, owner-only.
fn secret_file(dir: &Path, name: &str, content: &str) -> String {
    use std::io::Write as _;
    let path = dir.join(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
        .open(&path)
        .expect("create secret file")
        .write_all(content.as_bytes())
        .expect("write secret file");
    path.to_str().expect("utf-8 path").to_owned()
}

/// The binary, isolated from the developer's environment and credentials.
fn command(home: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_fastio"));
    cmd.arg("--api-base")
        .arg("http://127.0.0.1:9")
        .arg("--no-color")
        .args(args)
        .env("HOME", home)
        .env_remove("FASTIO_TOKEN")
        .env_remove("FASTIO_API_KEY")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("RUST_LOG")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env("NO_PROXY", "*,127.0.0.1,::1,localhost")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

/// Run a command expected to exit on its own, bounded (a receiver that
/// started by mistake is killed when the timeout drops it).
/// Spawned rather than `output()`, which would replace the configured stdout
/// with a pipe.
async fn bounded_output(mut cmd: Command) -> Output {
    let child = cmd.spawn().expect("spawn fastio");
    tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .expect("the command exits on its own")
        .expect("run fastio")
}

/// Read stderr until the receiver reports its address; return the address
/// and the reader (so later lines can be read too).
async fn listening_addr(stderr: ChildStderr) -> (String, tokio::io::Lines<BufReader<ChildStderr>>) {
    let mut lines = BufReader::new(stderr).lines();
    // One deadline for the whole wait, however many lines come first.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let line = tokio::time::timeout_at(deadline, lines.next_line())
            .await
            .expect("the receiver reports its address")
            .expect("read stderr")
            .expect("a stderr line before exit");
        if let Some(rest) = line.split("http://").nth(1) {
            let addr: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ':')
                .collect();
            assert!(addr.starts_with("127.0.0.1:"), "{line}");
            return (addr, lines);
        }
    }
}

fn now() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs();
    i64::try_from(secs).expect("seconds fit")
}

fn sign(id: &str, ts: i64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET_RAW).expect("hmac key");
    mac.update(format!("{id}.{ts}.").as_bytes());
    mac.update(body);
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}

/// An answer: its status (0 when the connection closed without one) and its
/// body (read only by the Unix-only `webhook listen` tests). Compares equal
/// to its status.
#[derive(Debug)]
struct Reply {
    status: u16,
    #[cfg(unix)]
    body: String,
}

impl PartialEq<u16> for Reply {
    fn eq(&self, status: &u16) -> bool {
        self.status == *status
    }
}

/// POST `body` with timestamp `ts` and the given signature header.
async fn post(addr: &str, id: &str, ts: i64, signature: &str, body: &str) -> Reply {
    post_headers(addr, id, ts, Some(signature), body).await
}

/// POST `body`; `signature: None` leaves the signature header out.
async fn post_headers(addr: &str, id: &str, ts: i64, signature: Option<&str>, body: &str) -> Reply {
    let signature = signature
        .map(|s| format!("webhook-signature: {s}\r\n"))
        .unwrap_or_default();
    let raw = format!(
        "POST /in HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\n\
         webhook-id: {id}\r\nwebhook-timestamp: {ts}\r\n{signature}\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(raw.as_bytes()).await.expect("send");
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut answer)).await;
    let text = String::from_utf8_lossy(&answer);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    #[cfg(unix)]
    let body = text
        .split_once("\r\n\r\n")
        .map_or("", |(_, body)| body)
        .to_owned();
    Reply {
        status,
        #[cfg(unix)]
        body,
    }
}

async fn exit_code(child: &mut Child) -> Option<i32> {
    tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("the receiver exits")
        .expect("wait")
        .code()
}

#[cfg(unix)]
#[tokio::test]
async fn listen_emits_verified_deliveries_and_exits_zero_on_ctrl_c() {
    let dir = scratch("emit");
    let secret = secret_file(&dir, "secret", &format!("{SECRET}\n"));
    let mut child = command(
        &dir,
        &["watch", "listen", "--port", "0", "--secret-file", &secret],
    )
    .spawn()
    .expect("spawn fastio");
    let (addr, mut stderr) = listening_addr(child.stderr.take().expect("stderr")).await;
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout")).lines();

    let ts = now();
    // A data delivery's webhook-id is its eventId.
    let id = "wyabc";
    let status = post(&addr, id, ts, &sign(id, ts, BODY.as_bytes()), BODY).await;
    assert_eq!(status, 204);
    let line = tokio::time::timeout(Duration::from_secs(20), stdout.next_line())
        .await
        .expect("a line arrives")
        .expect("read")
        .expect("a line");
    assert_eq!(line, COMPACT);

    // A wrong signature is 401; a missing signature header is 400. Neither
    // is ever written.
    assert_eq!(post(&addr, "wyother", ts, "v1,AAAA", BODY).await, 401);
    let refused = tokio::time::timeout(Duration::from_secs(20), stderr.next_line())
        .await
        .expect("a refusal is reported")
        .expect("read")
        .expect("a line");
    assert!(refused.contains("(401)"), "{refused}");
    assert!(
        !refused.contains("TUFSS0VS") && !refused.contains("eventId"),
        "{refused}"
    );
    assert_eq!(post_headers(&addr, "wyother", ts, None, BODY).await, 400);
    let refused = tokio::time::timeout(Duration::from_secs(20), stderr.next_line())
        .await
        .expect("a refusal is reported")
        .expect("read")
        .expect("a line");
    assert!(
        refused.contains("(400)") && refused.contains("webhook-signature"),
        "{refused}"
    );
    // A retry: same id, a newer timestamp and a fresh signature. It is
    // acknowledged and not written twice.
    let retry_ts = ts + 30;
    let status = post(
        &addr,
        id,
        retry_ts,
        &sign(id, retry_ts, BODY.as_bytes()),
        BODY,
    )
    .await;
    assert_eq!(status, 204);

    let pid = child.id().expect("pid").to_string();
    let killed = std::process::Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .expect("send SIGINT");
    assert!(killed.success());
    assert_eq!(exit_code(&mut child).await, Some(0));
    let mut rest = Vec::new();
    while let Ok(Some(line)) = stdout.next_line().await {
        rest.push(line);
    }
    assert!(rest.is_empty(), "nothing else was written: {rest:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Secret-file cases that need Unix permission bits.
#[cfg(unix)]
fn unix_secret_cases(dir: &Path, good: &str, short: &str) -> Vec<Vec<String>> {
    use std::os::unix::fs::PermissionsExt as _;
    let open = secret_file(dir, "open", SECRET);
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    // One bad file among good ones still refuses.
    vec![vec![open], vec![good.to_owned(), short.to_owned()]]
}

#[cfg(not(unix))]
fn unix_secret_cases(_dir: &Path, _good: &str, _short: &str) -> Vec<Vec<String>> {
    Vec::new()
}

#[tokio::test]
async fn bad_secret_files_are_refused_before_binding() {
    let dir = scratch("refuse");
    let good = secret_file(&dir, "good", SECRET);
    let short = secret_file(&dir, "short", "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw\n");
    let bare = secret_file(
        &dir,
        "bare",
        "TUFSS0VSLXNpZ25pbmctc2VjcmV0LTMyLWJ5dGVzISE=\n",
    );
    let missing = dir.join("missing").to_str().expect("utf-8").to_owned();
    let unix_cases = unix_secret_cases(&dir, &good, &short);
    let cases = [
        vec![short],
        vec![bare],
        vec![missing],
        vec![good.clone(), good.clone(), good.clone()],
    ]
    .into_iter()
    .chain(unix_cases);
    for files in cases {
        let mut args = vec!["watch", "listen", "--port", "0"];
        for f in &files {
            args.extend(["--secret-file", f.as_str()]);
        }
        let out = bounded_output(command(&dir, &args)).await;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_ne!(out.status.code(), Some(0), "{files:?}: {stderr}");
        assert!(
            !stderr.contains("receiving on"),
            "{files:?} bound anyway: {stderr}"
        );
        assert!(
            !stderr.contains("TUFSS0VS") && !stderr.contains("MfKQ9r8"),
            "{stderr}"
        );
        assert!(out.stdout.is_empty());
    }
    // --secret-file is required, and --quiet would silence the records.
    for args in [
        vec!["watch", "listen", "--port", "0"],
        vec![
            "--quiet",
            "watch",
            "listen",
            "--port",
            "0",
            "--secret-file",
            good.as_str(),
        ],
    ] {
        let out = bounded_output(command(&dir, &args)).await;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Stdout open read-only would swallow every write through the standard
/// handle, so the receiver refuses to start rather than acknowledge
/// deliveries it never wrote.
#[cfg(unix)]
#[tokio::test]
async fn a_read_only_stdout_is_refused_before_binding() {
    let dir = scratch("readonly");
    let secret = secret_file(&dir, "secret", SECRET);
    let mut cmd = command(
        &dir,
        &["watch", "listen", "--port", "0", "--secret-file", &secret],
    );
    cmd.stdout(Stdio::from(
        std::fs::File::open("/dev/null").expect("open /dev/null read-only"),
    ));
    let out = bounded_output(cmd).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("stdout is not writable"), "{stderr}");
    assert!(!stderr.contains("receiving on"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_closed_stdout_answers_503_and_stops_the_receiver() {
    let dir = scratch("closed");
    let secret = secret_file(&dir, "secret", SECRET);
    let mut child = command(
        &dir,
        &["watch", "listen", "--port", "0", "--secret-file", &secret],
    )
    .spawn()
    .expect("spawn fastio");
    let (addr, mut stderr) = listening_addr(child.stderr.take().expect("stderr")).await;
    drop(child.stdout.take());

    let id = "wyclosed";
    let ts = now();
    let status = post(&addr, id, ts, &sign(id, ts, BODY.as_bytes()), BODY).await;
    assert_eq!(status, 503);
    assert_ne!(exit_code(&mut child).await, Some(0));
    let mut text = String::new();
    while let Ok(Some(line)) = stderr.next_line().await {
        text.push_str(&line);
        text.push('\n');
    }
    assert!(text.contains("failed to write to stdout"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ─── webhook listen ──────────────────────────────────────────────────────────

#[cfg(unix)]
const CHALLENGE: &str = "Q2hhbGxlbmdlLXZhbHVlLWZvci10ZXN0cy0zMi1ieXRlcyEh";

/// A verification request body with id `id`.
#[cfg(unix)]
fn verification_body(id: &str) -> String {
    format!(
        r#"{{"id": "{id}", "type": "endpoint.verification", "timestamp": "2027-01-15 10:00:00 UTC", "data": {{"endpoint_id": "wh_1", "challenge": "{CHALLENGE}", "instructions": "reply"}}}}"#
    )
}

/// The next stdout line, parsed.
#[cfg(unix)]
async fn next_json(
    stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
) -> serde_json::Value {
    let line = tokio::time::timeout(Duration::from_secs(20), stdout.next_line())
        .await
        .expect("a line arrives")
        .expect("read")
        .expect("a line");
    serde_json::from_str(&line).expect("a JSON line")
}

#[cfg(unix)]
#[tokio::test]
async fn webhook_listen_echoes_verification_and_prints_events() {
    let dir = scratch("webhook");
    let secret = secret_file(&dir, "secret", &format!("{SECRET}\n"));
    let mut child = command(
        &dir,
        &[
            "webhook",
            "listen",
            "--port",
            "0",
            "--secret-file",
            &secret,
            "--dedupe-ttl",
            "1h",
        ],
    )
    .spawn()
    .expect("spawn fastio");
    let (addr, _stderr) = listening_addr(child.stderr.take().expect("stderr")).await;
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let ts = now();

    // Two sends with fresh ids, then a repeat of the second id: each is
    // answered 200 with the challenge at the top level, within 10 seconds.
    for id in [
        "msg_verification_one",
        "msg_verification_two",
        "msg_verification_two",
    ] {
        let body = verification_body(id);
        let started = std::time::Instant::now();
        let reply = post(&addr, id, ts, &sign(id, ts, body.as_bytes()), &body).await;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(reply, 200, "{reply:?}");
        let echoed: serde_json::Value = serde_json::from_str(&reply.body).expect("a JSON body");
        assert_eq!(echoed, serde_json::json!({ "challenge": CHALLENGE }));
        // Printed too, for a paste-back.
        let line = next_json(&mut stdout).await;
        assert_eq!(line["id"], id);
        assert_eq!(line["data"]["challenge"], CHALLENGE);
    }

    // An event: printed once and answered 204; a retry is not printed again.
    let id = "whe_event_1";
    let event = r#"{"id": "whe_event_1", "type": "file.uploaded", "data": {"name": "a.txt"}}"#;
    let reply = post(&addr, id, ts, &sign(id, ts, event.as_bytes()), event).await;
    assert_eq!(reply, 204);
    assert!(reply.body.is_empty());
    assert_eq!(next_json(&mut stdout).await["id"], id);
    let retry = ts + 30;
    let reply = post(&addr, id, retry, &sign(id, retry, event.as_bytes()), event).await;
    assert_eq!(reply, 204);

    // A forged verification is refused, never echoed, never printed.
    let forged = verification_body("msg_verification_forged");
    let reply = post(&addr, "msg_verification_forged", ts, "v1,AAAA", &forged).await;
    assert_eq!(reply, 401);
    assert!(!reply.body.contains(CHALLENGE));

    let pid = child.id().expect("pid").to_string();
    let killed = std::process::Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .expect("send SIGINT");
    assert!(killed.success());
    assert_eq!(exit_code(&mut child).await, Some(0));
    let mut rest = Vec::new();
    while let Ok(Some(line)) = stdout.next_line().await {
        rest.push(line);
    }
    assert!(rest.is_empty(), "nothing else was written: {rest:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A short `--dedupe-ttl` (a bare number is seconds) is honoured: once it
/// has passed, a repeated id is printed again.
#[cfg(unix)]
#[tokio::test]
async fn webhook_listen_reprints_an_id_after_the_dedupe_ttl() {
    let dir = scratch("webhook-ttl");
    let secret = secret_file(&dir, "secret", &format!("{SECRET}\n"));
    let mut child = command(
        &dir,
        &[
            "webhook",
            "listen",
            "--port",
            "0",
            "--secret-file",
            &secret,
            "--dedupe-ttl",
            "1",
        ],
    )
    .spawn()
    .expect("spawn fastio");
    let (addr, _stderr) = listening_addr(child.stderr.take().expect("stderr")).await;
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout")).lines();

    let id = "whe_ttl_1";
    let event = r#"{"id": "whe_ttl_1", "type": "file.uploaded", "data": {}}"#;
    let ts = now();
    let reply = post(&addr, id, ts, &sign(id, ts, event.as_bytes()), event).await;
    assert_eq!(reply, 204);
    assert_eq!(next_json(&mut stdout).await["id"], id);
    // Well past the one-second window: the same id is printed again.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let ts = now();
    let reply = post(&addr, id, ts, &sign(id, ts, event.as_bytes()), event).await;
    assert_eq!(reply, 204);
    assert_eq!(next_json(&mut stdout).await["id"], id);

    let pid = child.id().expect("pid").to_string();
    let killed = std::process::Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .expect("send SIGINT");
    assert!(killed.success());
    assert_eq!(exit_code(&mut child).await, Some(0));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn webhook_listen_usage_errors_are_refused_before_binding() {
    let dir = scratch("webhook-usage");
    let good = secret_file(&dir, "good", SECRET);
    let short = secret_file(&dir, "short", "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw\n");
    let base = ["webhook", "listen", "--port", "0", "--secret-file"];
    // Usage errors: exit 2.
    for extra in [
        vec!["--quiet"],
        vec!["--dedupe-ttl", "0"],
        vec!["--dedupe-ttl", "31d"],
        vec!["--dedupe-ttl", "4w"],
    ] {
        let mut args: Vec<&str> = Vec::new();
        if extra[0] == "--quiet" {
            args.push("--quiet");
            args.extend(base);
            args.push(&good);
        } else {
            args.extend(base);
            args.push(&good);
            args.extend(&extra);
        }
        let out = bounded_output(command(&dir, &args)).await;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(!stderr.contains("receiving on"), "{stderr}");
    }
    // A bad secret file is refused, without echoing it.
    let mut args = base.to_vec();
    args.push(&short);
    let out = bounded_output(command(&dir, &args)).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(!stderr.contains("receiving on"), "{stderr}");
    assert!(!stderr.contains("MfKQ9r8"), "{stderr}");
    assert!(out.stdout.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
