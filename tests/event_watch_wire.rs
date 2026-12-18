//! Wire-level pins for the workspace / share change feeds and `event watch`.
//!
//! The feed's guarantee to a consumer is "resume from your last checkpoint and
//! nothing is skipped". That holds only if every checkpoint is written AFTER
//! the rows it covers, a cut page never checkpoints, and an expired cursor is
//! reported as a gap instead of being silently re-bootstrapped. These tests
//! drive the real binary against a loopback stub that answers by cursor, and
//! read its stdout the way a consumer would.
//!
//! The isolation measures for the binary runs follow
//! `tests/service_account_wire.rs`.

use std::collections::BTreeSet;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fastio_cli::api::event::{
    ChangeScope, ChangesParams, ChangesRefusal, changes, changes_refusal,
};
use fastio_cli::client::ApiClient;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const WORKSPACE: &str = "1000000000000000001";
const SHARE: &str = "1000000000000000002";

/// Exit status `event watch` uses after writing a gap record.
const EXIT_FEED_GAP: i32 = 6;

// ─── Stub server ─────────────────────────────────────────────────────────────

/// One canned answer.
#[derive(Clone)]
enum Reply {
    /// A JSON body with this status.
    Json(u16, String),
    /// An HTML body with this status (a gateway error page).
    Html(u16, String),
    /// Read the request and never answer.
    Hang,
    /// Answer after a delay (only the Unix-only Ctrl-C test uses it).
    #[cfg_attr(not(unix), allow(dead_code))]
    Slow(Duration, Box<Reply>),
}

/// What the stub saw: each request's target (path + query), in order.
#[derive(Clone, Default)]
struct Seen {
    targets: Arc<Mutex<Vec<String>>>,
}

impl Seen {
    fn targets(&self) -> Vec<String> {
        self.targets.lock().map(|t| t.clone()).unwrap_or_default()
    }
}

type Handler = Arc<dyn Fn(&str) -> Reply + Send + Sync>;

/// Serve every connection, answering each request with `handler(target)`.
async fn spawn_stub(handler: Handler) -> (String, Seen) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr").to_string();
    let seen = Seen::default();
    let task_seen = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let handler = Arc::clone(&handler);
            let seen = task_seen.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&raw).to_string();
                let target = head
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_owned();
                if let Ok(mut t) = seen.targets.lock() {
                    t.push(target.clone());
                }
                let mut reply = handler(&target);
                while let Reply::Slow(delay, inner) = reply {
                    tokio::time::sleep(delay).await;
                    reply = *inner;
                }
                let (status, content_type, body) = match reply {
                    Reply::Slow(..) => return,
                    Reply::Json(status, body) => (status, "application/json", body),
                    Reply::Html(status, body) => (status, "text/html", body),
                    Reply::Hang => {
                        tokio::time::sleep(Duration::from_secs(300)).await;
                        return;
                    }
                };
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    (addr, seen)
}

/// The value of `key` in a request target's query string.
fn query_param(target: &str, key: &str) -> Option<String> {
    let query = target.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| v.to_owned())
    })
}

fn page(rows: &[&str], cursor: &str, has_more: bool) -> Reply {
    let rows: Vec<Value> = rows
        .iter()
        .map(|id| {
            json!({
                "event_id": id,
                "event": "workspace_storage_file_added",
                "profile_id": WORKSPACE,
                "profile_type": "workspace",
                "object_id": format!("node-{id}"),
                "created": "2026-12-17 10:00:00 UTC"
            })
        })
        .collect();
    Reply::Json(
        200,
        json!({"result": true, "changes": rows, "cursor": cursor, "has_more": has_more})
            .to_string(),
    )
}

fn refusal(reason: &str) -> Reply {
    Reply::Json(
        406,
        json!({"result": false, "error": {
            "code": 187_907, "text": "The cursor was refused.", "params": {"reason": reason}
        }})
        .to_string(),
    )
}

/// The feed every resume test uses: a bootstrap, two pages, then idle.
///
/// ```text
/// (none) → []        → c0
/// c0     → [e1, e2]  → c1  has_more
/// c1     → [e3, e4]  → c2
/// c2     → []        → c2  (idle: the cursor does not move)
/// ```
fn feed(target: &str) -> Reply {
    match query_param(target, "cursor").as_deref() {
        None => page(&[], "c0", false),
        Some("c0") => page(&["e1", "e2"], "c1", true),
        Some("c1") => page(&["e3", "e4"], "c2", false),
        Some(_) => page(&[], "c2", false),
    }
}

/// Every row the feed delivers strictly after `cursor` (the bootstrap head
/// for `None`).
fn rows_after(cursor: Option<&str>) -> Vec<&'static str> {
    match cursor {
        None | Some("c0") => vec!["e1", "e2", "e3", "e4"],
        Some("c1") => vec!["e3", "e4"],
        _ => vec![],
    }
}

// ─── Binary runner ───────────────────────────────────────────────────────────

fn isolated_home() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fastio-watch-wire-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create isolated home");
    dir
}

fn command(addr: &str, args: &[&str]) -> tokio::process::Command {
    command_with_base(&format!("http://{addr}"), args)
}

fn command_with_base(base: &str, args: &[&str]) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_fastio"));
    cmd.arg("--api-base")
        .arg(base)
        .arg("--token")
        .arg("test-token")
        .arg("--no-color")
        .args(args)
        .env("HOME", isolated_home())
        .env_remove("FASTIO_TOKEN")
        .env_remove("FASTIO_API_KEY")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env("NO_PROXY", "*,127.0.0.1,::1,localhost");
    cmd
}

/// Run to completion, but never longer than a minute.
async fn run(addr: &str, args: &[&str]) -> Output {
    let out = tokio::time::timeout(Duration::from_secs(60), command(addr, args).output())
        .await
        .expect("the fastio binary must finish within the test's own deadline");
    out.expect("run the fastio binary")
}

/// stdout as JSONL records; every line must be one whole JSON object.
fn records(out: &Output) -> Vec<Value> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| {
            serde_json::from_str::<Value>(l)
                .unwrap_or_else(|e| panic!("stdout line is not one JSON object ({e}): {l:?}"))
        })
        .collect()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// ─── Scoped feed: request encoding and refusals (library) ────────────────────

#[tokio::test]
async fn scoped_feed_encodes_every_parameter_once() {
    let (addr, seen) = spawn_stub(Arc::new(|_: &str| page(&[], "next", false))).await;
    let client = ApiClient::new_without_proxy(&format!("http://{addr}"), Some("tok".to_owned()))
        .expect("client builds");
    let value = changes(
        &client,
        &ChangeScope::Workspace(WORKSPACE),
        &ChangesParams {
            cursor: Some("ab+c/d=="),
            limit: Some(7),
            wait: Some(25),
            folder_id: Some("fold/1"),
        },
    )
    .await
    .expect("page parses");
    assert_eq!(value["cursor"], "next");
    let target = &seen.targets()[0];
    assert!(
        target.starts_with(&format!("/workspace/{WORKSPACE}/events/changes/?")),
        "{target}"
    );
    for pair in [
        "cursor=ab%2Bc%2Fd%3D%3D",
        "limit=7",
        "wait=25",
        "folder_id=fold%2F1",
    ] {
        assert!(target.contains(pair), "{pair} missing: {target}");
    }
    assert!(!target.contains("%25"), "double-encoded: {target}");
}

#[tokio::test]
async fn share_bootstrap_sends_no_query() {
    let (addr, seen) = spawn_stub(Arc::new(|_: &str| page(&[], "head", false))).await;
    let client = ApiClient::new_without_proxy(&format!("http://{addr}"), Some("tok".to_owned()))
        .expect("client builds");
    changes(
        &client,
        &ChangeScope::Share(SHARE),
        &ChangesParams::default(),
    )
    .await
    .expect("page parses");
    assert_eq!(
        seen.targets(),
        vec![format!("/share/{SHARE}/events/changes/")]
    );
}

/// `cursor_expired` and `cursor_invalid` arrive with the same status and are
/// told apart by `params.reason` alone.
#[tokio::test]
async fn expired_and_invalid_cursors_are_distinguished_by_reason() {
    for (reason, expected) in [
        ("cursor_expired", ChangesRefusal::CursorExpired),
        ("cursor_invalid", ChangesRefusal::CursorInvalid),
    ] {
        let (addr, _) = spawn_stub(Arc::new(move |_: &str| refusal(reason))).await;
        let client =
            ApiClient::new_without_proxy(&format!("http://{addr}"), Some("tok".to_owned()))
                .expect("client builds");
        let scope = ChangeScope::Workspace(WORKSPACE);
        let err = changes(
            &client,
            &scope,
            &ChangesParams {
                cursor: Some("old"),
                ..ChangesParams::default()
            },
        )
        .await
        .expect_err("406 is an error");
        assert_eq!(changes_refusal(&scope, &err), Some(expected), "{reason}");
    }
}

// ─── `event changes` scope flags (binary) ────────────────────────────────────

/// No scope, two scopes, or a scoped-only flag on the org feed are usage
/// errors, refused before any request.
#[tokio::test]
async fn changes_requires_exactly_one_scope() {
    let (addr, seen) = spawn_stub(Arc::new(|_: &str| page(&[], "c", false))).await;
    for args in [
        vec!["event", "changes"],
        vec![
            "event",
            "changes",
            "--workspace",
            WORKSPACE,
            "--share",
            SHARE,
        ],
        vec![
            "event",
            "changes",
            "--org-id",
            WORKSPACE,
            "--workspace",
            WORKSPACE,
        ],
        vec!["event", "changes", "--org-id", WORKSPACE, "--wait", "5"],
        vec!["event", "changes", "--org-id", WORKSPACE, "--folder", "f1"],
        vec!["event", "changes", "--workspace", WORKSPACE, "--wait", "26"],
        vec!["event", "watch"],
        vec!["event", "watch", "--workspace", WORKSPACE, "--share", SHARE],
        vec!["--quiet", "event", "watch", "--workspace", WORKSPACE],
        vec!["event", "watch", "--workspace", WORKSPACE, "-q"],
    ] {
        let out = run(&addr, &args).await;
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
    }
    assert!(seen.targets().is_empty(), "a refusal must send nothing");
}

#[tokio::test]
async fn changes_scoped_flags_reach_the_wire() {
    let (addr, seen) = spawn_stub(Arc::new(|_: &str| page(&["e1"], "next", false))).await;
    let out = run(
        &addr,
        &[
            "--format", "json", "event", "changes", "--share", SHARE, "--folder", "f1", "--wait",
            "5", "--cursor", "c9", "--limit", "3",
        ],
    )
    .await;
    assert!(out.status.success(), "{}", stderr(&out));
    let target = &seen.targets()[0];
    assert!(
        target.starts_with(&format!("/share/{SHARE}/events/changes/?")),
        "{target}"
    );
    for pair in ["folder_id=f1", "wait=5", "cursor=c9", "limit=3"] {
        assert!(target.contains(pair), "{pair} missing: {target}");
    }
}

/// The scoped expired hint is scope-specific: no `profiles.*` advice.
#[tokio::test]
async fn changes_scoped_expired_cursor_gets_the_scoped_hint() {
    let (addr, _) = spawn_stub(Arc::new(|_: &str| refusal("cursor_expired"))).await;
    let out = run(
        &addr,
        &[
            "event",
            "changes",
            "--workspace",
            WORKSPACE,
            "--cursor",
            "old",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("has expired"), "{err}");
    assert!(!err.contains("profiles.items"), "{err}");
}

// ─── `event watch` ───────────────────────────────────────────────────────────

/// Rows come before the checkpoint that covers them; the bootstrap page and
/// every page whose cursor moved checkpoint; draining uses `wait=0`.
#[tokio::test]
async fn watch_writes_rows_then_checkpoints() {
    let (addr, seen) = spawn_stub(Arc::new(feed)).await;
    let out = run(
        &addr,
        &["event", "watch", "--workspace", WORKSPACE, "--timeout", "3"],
    )
    .await;
    assert!(out.status.success(), "{}", stderr(&out));
    let kinds: Vec<String> = records(&out)
        .iter()
        .map(|r| match r["type"].as_str() {
            Some("checkpoint") => format!("cp:{}", r["cursor"].as_str().unwrap_or("?")),
            Some("change") => r["event_id"].as_str().unwrap_or("?").to_owned(),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(
        kinds,
        vec!["cp:c0", "e1", "e2", "cp:c1", "e3", "e4", "cp:c2"],
        "{}",
        stderr(&out)
    );
    let targets = seen.targets();
    assert_eq!(
        targets[0],
        format!("/workspace/{WORKSPACE}/events/changes/"),
        "bootstrap sends no wait"
    );
    let c1 = targets
        .iter()
        .find(|t| query_param(t, "cursor").as_deref() == Some("c1"))
        .expect("the c1 page was read");
    assert_eq!(query_param(c1, "wait").as_deref(), Some("0"), "{c1}");
    let c0 = targets
        .iter()
        .find(|t| query_param(t, "cursor").as_deref() == Some("c0"))
        .expect("the c0 page was read");
    let wait: u32 = query_param(c0, "wait")
        .and_then(|w| w.parse().ok())
        .expect("a caught-up read long-polls");
    assert!(wait <= 3, "wait must fit the remaining budget: {c0}");
}

/// A consumer that crashes anywhere in the output — including mid-page,
/// after some of a page's rows but before its checkpoint — and resumes from
/// the last checkpoint it saw misses nothing.
#[tokio::test]
async fn watch_resume_after_a_mid_page_crash_skips_nothing() {
    let (addr, _) = spawn_stub(Arc::new(feed)).await;
    let first = run(
        &addr,
        &["event", "watch", "--workspace", WORKSPACE, "--timeout", "3"],
    )
    .await;
    assert!(first.status.success(), "{}", stderr(&first));
    let all = records(&first);
    let every: BTreeSet<&str> = rows_after(None).into_iter().collect();

    // Every prefix the consumer could have processed before crashing.
    for cut in 1..=all.len() {
        let processed = &all[..cut];
        let resume = processed
            .iter()
            .rev()
            .find(|r| r["type"] == "checkpoint")
            .and_then(|r| r["cursor"].as_str());
        let mut have: BTreeSet<&str> = processed
            .iter()
            .filter(|r| r["type"] == "change")
            .filter_map(|r| r["event_id"].as_str())
            .collect();
        have.extend(rows_after(resume));
        assert_eq!(
            have, every,
            "crash after {cut} lines, resume from {resume:?}"
        );
    }

    // And for real: crash after `e3` (mid-page), resume from `c1`.
    let second = run(
        &addr,
        &[
            "event",
            "watch",
            "--workspace",
            WORKSPACE,
            "--cursor",
            "c1",
            "--timeout",
            "2",
        ],
    )
    .await;
    assert!(second.status.success(), "{}", stderr(&second));
    let resumed = records(&second);
    assert_eq!(resumed.len(), 3, "{resumed:?}");
    assert_eq!(
        resumed[0]["event_id"], "e3",
        "e3 is redelivered, not skipped"
    );
    assert_eq!(resumed[1]["event_id"], "e4");
    assert_eq!(resumed[2]["type"], "checkpoint");
    assert_eq!(resumed[2]["cursor"], "c2");
}

/// An expired cursor writes a gap record, exits with its own status, and is
/// NOT silently re-bootstrapped.
#[tokio::test]
async fn watch_expired_cursor_writes_a_gap_and_exits_6() {
    let (addr, seen) = spawn_stub(Arc::new(|target: &str| {
        if query_param(target, "cursor").is_some() {
            refusal("cursor_expired")
        } else {
            page(&[], "fresh", false)
        }
    }))
    .await;
    let out = run(
        &addr,
        &[
            "event",
            "watch",
            "--share",
            SHARE,
            "--cursor",
            "old",
            "--timeout",
            "10",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(EXIT_FEED_GAP), "{}", stderr(&out));
    let recs = records(&out);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0]["type"], "gap");
    assert_eq!(recs[0]["reason"], "cursor_expired");
    assert_eq!(recs[0]["cursor"], "old");
    assert_eq!(seen.targets().len(), 1, "no automatic re-bootstrap");
    assert!(stderr(&out).contains("has expired"), "{}", stderr(&out));
}

/// An invalid cursor is a plain failure: non-zero, no gap record.
#[tokio::test]
async fn watch_invalid_cursor_exits_1_without_a_gap() {
    let (addr, seen) = spawn_stub(Arc::new(|_: &str| refusal("cursor_invalid"))).await;
    let out = run(
        &addr,
        &[
            "event",
            "watch",
            "--workspace",
            WORKSPACE,
            "--cursor",
            "bad",
            "--timeout",
            "10",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(records(&out).is_empty());
    assert_eq!(seen.targets().len(), 1);
    assert!(stderr(&out).contains("not valid"), "{}", stderr(&out));
}

/// A cursor that comes back unchanged is not asked again for ~10 s, even
/// when the server says `has_more` and answers instantly.
#[tokio::test]
async fn watch_unchanged_cursor_is_paced() {
    let (addr, seen) = spawn_stub(Arc::new(|_: &str| page(&[], "same", true))).await;
    let started = Instant::now();
    let out = run(
        &addr,
        &[
            "event",
            "watch",
            "--workspace",
            WORKSPACE,
            "--cursor",
            "same",
            "--timeout",
            "3",
        ],
    )
    .await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        seen.targets().len(),
        1,
        "an unchanged cursor must not be re-requested inside the settle window"
    );
    assert!(
        records(&out).is_empty(),
        "nothing moved, nothing to checkpoint"
    );
    assert!(
        started.elapsed() < Duration::from_secs(9),
        "the deadline ends the pause"
    );
}

/// `--timeout` bounds a request the server never answers.
#[tokio::test]
async fn watch_deadline_bounds_a_hung_request() {
    let (addr, seen) = spawn_stub(Arc::new(|_: &str| Reply::Hang)).await;
    let started = Instant::now();
    let out = run(
        &addr,
        &["event", "watch", "--workspace", WORKSPACE, "--timeout", "2"],
    )
    .await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(seen.targets().len(), 1);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "took {:?}",
        started.elapsed()
    );
}

/// `--max-events` caps each request's `limit` to what remains, and a page cut
/// short is not checkpointed (so resuming redelivers the rest).
#[tokio::test]
async fn watch_max_events_caps_limit_and_withholds_a_cut_checkpoint() {
    let (addr, seen) = spawn_stub(Arc::new(|target: &str| {
        match query_param(target, "cursor").as_deref() {
            Some("c0") => page(&["e1", "e2", "e3"], "c1", true),
            Some("c1") => page(&["e4", "e5"], "c2", false),
            _ => page(&[], "c0", false),
        }
    }))
    .await;
    let out = run(
        &addr,
        &[
            "event",
            "watch",
            "--workspace",
            WORKSPACE,
            "--cursor",
            "c0",
            "--max-events",
            "4",
            "--timeout",
            "10",
        ],
    )
    .await;
    assert!(out.status.success(), "{}", stderr(&out));
    let recs = records(&out);
    let shape: Vec<String> = recs
        .iter()
        .map(|r| {
            r["event_id"]
                .as_str()
                .map_or_else(|| format!("cp:{}", r["cursor"]), str::to_owned)
        })
        .collect();
    assert_eq!(shape, vec!["e1", "e2", "e3", "cp:\"c1\"", "e4"]);
    let limits: Vec<Option<String>> = seen
        .targets()
        .iter()
        .map(|t| query_param(t, "limit"))
        .collect();
    assert_eq!(limits, vec![Some("4".to_owned()), Some("1".to_owned())]);
}

/// An HTML error page (not JSON) is retried after a pause, not fatal.
#[tokio::test]
async fn watch_retries_an_html_5xx() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let (addr, seen) = spawn_stub(Arc::new(move |_: &str| {
        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
            Reply::Html(500, "<html>upstream error</html>".to_owned())
        } else {
            page(&[], "c0", false)
        }
    }))
    .await;
    let out = run(
        &addr,
        &["event", "watch", "--workspace", WORKSPACE, "--timeout", "4"],
    )
    .await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(seen.targets().len() >= 2);
    let recs = records(&out);
    assert_eq!(recs[0]["type"], "checkpoint", "{recs:?}");
    assert_eq!(recs[0]["cursor"], "c0");
}

/// Ctrl-C ends the watch with exit 0 and whole lines only.
#[cfg(unix)]
#[tokio::test]
async fn watch_ctrl_c_exits_zero_with_whole_lines() {
    use tokio::io::AsyncBufReadExt as _;

    let (addr, _) = spawn_stub(Arc::new(feed)).await;
    let mut child = command(&addr, &["event", "watch", "--workspace", WORKSPACE])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn fastio");
    let stdout = child.stdout.take().expect("stdout");
    let mut lines = tokio::io::BufReader::new(stdout).lines();
    let first = tokio::time::timeout(Duration::from_secs(20), lines.next_line())
        .await
        .expect("a first record arrives")
        .expect("read")
        .expect("a line");
    serde_json::from_str::<Value>(&first).expect("whole JSON line");

    let pid = child.id().expect("pid").to_string();
    let killed = std::process::Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .expect("send SIGINT");
    assert!(killed.success());

    let mut rest = Vec::new();
    while let Ok(Ok(Some(line))) =
        tokio::time::timeout(Duration::from_secs(20), lines.next_line()).await
    {
        rest.push(line);
    }
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("exits after Ctrl-C")
        .expect("wait");
    assert_eq!(status.code(), Some(0));
    for line in rest {
        serde_json::from_str::<Value>(&line).expect("every line is whole JSON");
    }
}

// ─── Failure paths ───────────────────────────────────────────────────────────

/// A feed that always has one more row: `n{k}` → `e{k}`, cursor `n{k+1}`.
fn endless(target: &str) -> Reply {
    let k: u64 = query_param(target, "cursor")
        .and_then(|c| c.strip_prefix('n').and_then(|n| n.parse().ok()))
        .unwrap_or(0);
    let id = format!("e{k}");
    page(&[id.as_str()], &format!("n{}", k + 1), true)
}

/// Spawn `event watch` with piped output, read its first record, then close
/// the read end of stdout the way `| head -1` does.
#[cfg(unix)]
async fn watch_then_close_stdout(addr: &str, args: &[&str]) -> (Output, Duration) {
    use tokio::io::AsyncBufReadExt as _;

    let started = Instant::now();
    let mut child = command(addr, args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn fastio");
    let stdout = child.stdout.take().expect("stdout");
    let mut lines = tokio::io::BufReader::new(stdout).lines();
    let first = tokio::time::timeout(Duration::from_secs(20), lines.next_line())
        .await
        .expect("a first record arrives")
        .expect("read")
        .expect("a line");
    serde_json::from_str::<Value>(&first).expect("whole JSON line");
    drop(lines);
    let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .expect("exits once stdout is gone")
        .expect("wait");
    (out, started.elapsed())
}

/// A closed stdout ends the watch with a clean error and exit 1 — never a
/// panic on the shutdown path.
#[cfg(unix)]
#[tokio::test]
async fn watch_closed_stdout_fails_cleanly() {
    let (addr, _) = spawn_stub(Arc::new(endless)).await;
    let (out, _) = watch_then_close_stdout(
        &addr,
        &[
            "event",
            "watch",
            "--workspace",
            WORKSPACE,
            "--timeout",
            "30",
        ],
    )
    .await;
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("failed to write to stdout"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
}

/// A write that fails just before the feed goes idle is still noticed: the
/// watch stops promptly instead of polling an unchanged cursor until
/// `--timeout`.
#[cfg(unix)]
#[tokio::test]
async fn watch_notices_a_failed_stdout_while_idle() {
    let (addr, _) = spawn_stub(Arc::new(|target: &str| {
        match query_param(target, "cursor").as_deref() {
            None => page(&[], "c0", false),
            Some("c0") => Reply::Slow(
                Duration::from_millis(1500),
                Box::new(page(&["e1"], "c1", false)),
            ),
            Some(_) => page(&[], "c1", false),
        }
    }))
    .await;
    let (out, took) = watch_then_close_stdout(
        &addr,
        &[
            "event",
            "watch",
            "--workspace",
            WORKSPACE,
            "--timeout",
            "40",
        ],
    )
    .await;
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("failed to write to stdout"), "{err}");
    assert!(
        took < Duration::from_secs(15),
        "noticed only after {took:?}"
    );
}

/// A page whose shape is not fully understood stops the watch before any of
/// it — rows or checkpoint — is written.
#[tokio::test]
async fn watch_malformed_page_fails_before_writing_it() {
    let (addr, _) = spawn_stub(Arc::new(|target: &str| {
        match query_param(target, "cursor").as_deref() {
            None => page(&[], "c0", false),
            Some(_) => Reply::Json(
                200,
                json!({"result": true, "changes": [{"event_id": "e1"}], "cursor": "c1"})
                    .to_string(),
            ),
        }
    }))
    .await;
    let out = run(
        &addr,
        &[
            "event",
            "watch",
            "--workspace",
            WORKSPACE,
            "--timeout",
            "10",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let recs = records(&out);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0]["cursor"], "c0");
    assert!(stderr(&out).contains("has_more"), "{}", stderr(&out));
}

/// Only a non-JSON 5xx is retried: an HTML 403 or a malformed 200 fails at
/// once, after a single request.
#[tokio::test]
async fn watch_non_json_4xx_or_200_is_fatal() {
    for reply in [
        Reply::Html(403, "<html>forbidden</html>".to_owned()),
        Reply::Json(200, "<html>not json</html>".to_owned()),
    ] {
        let (addr, seen) = spawn_stub(Arc::new(move |_: &str| reply.clone())).await;
        let started = Instant::now();
        let out = run(
            &addr,
            &[
                "event",
                "watch",
                "--workspace",
                WORKSPACE,
                "--timeout",
                "10",
            ],
        )
        .await;
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert_eq!(seen.targets().len(), 1);
        assert!(started.elapsed() < Duration::from_secs(8));
    }
}

/// A request that can never be built (a malformed base URL) fails at once
/// instead of being retried silently until `--timeout` and exiting 0.
#[tokio::test]
async fn watch_unbuildable_request_is_fatal() {
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        command_with_base(
            "not a url",
            &["event", "watch", "--workspace", WORKSPACE, "--timeout", "3"],
        )
        .output(),
    )
    .await
    .expect("finishes")
    .expect("run");
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
}

/// A `--timeout` too large to represent is no deadline — not a panic.
#[tokio::test]
async fn watch_huge_timeout_does_not_panic() {
    let (addr, _) = spawn_stub(Arc::new(endless)).await;
    let out = run(
        &addr,
        &[
            "event",
            "watch",
            "--workspace",
            WORKSPACE,
            "--cursor",
            "n1",
            "--max-events",
            "1",
            "--timeout",
            "18446744073709551615",
        ],
    )
    .await;
    assert!(out.status.success(), "{}", stderr(&out));
    let recs = records(&out);
    assert_eq!(recs[0]["event_id"], "e1");
}
