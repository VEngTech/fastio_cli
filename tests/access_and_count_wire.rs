//! Wire-level pins for what is left after a member removal or a leave, for
//! folder counts, for reading the payment method, and for how a paged list and
//! an error are printed: the real binary against a loopback stub.
//!
//! The isolation measures for the binary runs follow
//! `tests/service_account_wire.rs`.

use std::path::PathBuf;
use std::process::Output;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const WS: &str = "1000000000000000001";
const SHARE: &str = "1000000000000000002";
const USER: &str = "1000000000000000003";
const ORG: &str = "1000000000000000004";
const FOLDER: &str = "2abcd-efghj-kmnpq-rstuv-wxyz3-4567";

/// One canned reply.
#[derive(Clone)]
struct Reply {
    status: u16,
    body: Vec<u8>,
    /// Announce more bytes than are sent, so the body never fully arrives.
    cut_short: bool,
    /// Accept the request and answer nothing for a minute.
    stall: bool,
}

fn reply(status: u16, body: &Value) -> Reply {
    raw_reply(status, &body.to_string())
}

/// A reply whose body need not be JSON.
fn raw_reply(status: u16, body: &str) -> Reply {
    Reply {
        status,
        body: body.as_bytes().to_vec(),
        cut_short: false,
        stall: false,
    }
}

/// What the stub saw: `(request line, body)`.
#[derive(Clone, Default)]
struct Seen {
    requests: Arc<Mutex<Vec<(String, String)>>>,
}

impl Seen {
    fn all(&self) -> Vec<(String, String)> {
        self.requests.lock().map(|r| r.clone()).unwrap_or_default()
    }

    fn lines(&self) -> Vec<String> {
        self.all().into_iter().map(|(line, _)| line).collect()
    }
}

/// Serve every connection: a request goes to the FIRST route whose prefix its
/// path starts with, and gets that route's replies in order (the last
/// repeats). List longer prefixes first.
async fn spawn_stub(routes: Vec<(String, Vec<Reply>)>) -> (String, Seen) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr").to_string();
    let seen = Seen::default();
    let task_seen = seen.clone();
    let cursors: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(vec![0; routes.len()]));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            let header_end = loop {
                let Ok(n) = sock.read(&mut buf).await else {
                    break None;
                };
                if n == 0 {
                    break None;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos + 4);
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
            let content_length = head
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while raw.len() < header_end + content_length {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
            let method = parts.next().unwrap_or_default().to_owned();
            let path = parts.next().unwrap_or_default().to_owned();
            let body = String::from_utf8_lossy(&raw[header_end..]).to_string();
            if let Ok(mut r) = task_seen.requests.lock() {
                r.push((format!("{method} {path}"), body));
            }
            let chosen = routes
                .iter()
                .position(|(prefix, _)| path.starts_with(prefix.as_str()))
                .and_then(|i| {
                    let mut cursors = cursors.lock().ok()?;
                    let replies = &routes[i].1;
                    let at = cursors[i].min(replies.len().saturating_sub(1));
                    cursors[i] += 1;
                    replies.get(at).cloned()
                });
            let Some(chosen) = chosen else {
                continue;
            };
            if chosen.stall {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                continue;
            }
            let header = format!(
                "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                chosen.status,
                chosen.body.len() + if chosen.cut_short { 100 } else { 0 },
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&chosen.body).await;
            let _ = sock.flush().await;
        }
    });
    (addr, seen)
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json_out(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", stdout(output), stderr(output)))
}

/// A stub that answers every request with `replies` in order.
async fn stub(replies: Vec<Reply>) -> (String, Seen) {
    spawn_stub(vec![("/".to_owned(), replies)]).await
}

// ─── Paged lists and printed errors ───────────────────────────────────────────

const LIST: &[&str] = &["files", "list", "--workspace", WS];

fn paged_list() -> Value {
    json!({
        "result": true,
        "nodes": {"count": 1, "items": [{"id": "n1", "name": "=1+1", "size": -5}]},
        "pagination": {"has_more": true, "next_cursor": "c\u{9b}2", "page_size": 100}
    })
}

#[tokio::test]
async fn a_partial_table_or_csv_list_names_the_next_page_on_stderr() {
    for format in ["csv", "table"] {
        for fields in [&[][..], &["--fields", "id,name"]] {
            let (addr, _) = stub(vec![reply(200, &paged_list())]).await;
            let args = [LIST, &["--format", format], fields].concat();
            let out = run(&addr, &args).await;
            assert!(out.status.success(), "{}", stderr(&out));
            assert_eq!(
                stderr(&out),
                "more results are available; next page: --cursor c2\n"
            );
            assert!(!stdout(&out).contains("more"), "{}", stdout(&out));
            if format == "csv" {
                assert!(stdout(&out).contains("n1,'=1+1"), "{}", stdout(&out));
            }
        }
    }
    let (addr, _) = stub(vec![reply(200, &paged_list())]).await;
    let out = run(&addr, &[LIST, &["--format", "csv", "--quiet"]].concat()).await;
    assert_eq!((stdout(&out), stderr(&out)), (String::new(), String::new()));
}

#[tokio::test]
async fn json_fields_keep_the_cursor_and_escape_hidden_characters() {
    let (addr, _) = stub(vec![reply(200, &paged_list())]).await;
    let out = run(
        &addr,
        &[LIST, &["--format", "json", "--fields", "id"]].concat(),
    )
    .await;
    assert_eq!(json_out(&out)["pagination"], paged_list()["pagination"]);
    assert!(stdout(&out).contains("c\\u009b2"), "{}", stdout(&out));
    assert_eq!(stderr(&out), "");
}

#[tokio::test]
async fn a_server_error_cannot_send_escape_sequences() {
    let body = json!({"result": false, "error": {"code": 1, "text": "x\u{1b}[2Jy"}});
    let (addr, _) = stub(vec![reply(400, &body)]).await;
    let out = run(&addr, LIST).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("x[2Jy"), "{:?}", stderr(&out));
    assert!(!stderr(&out).contains('\u{1b}'), "{:?}", stderr(&out));
}

// ─── Removal and leave ────────────────────────────────────────────────────────

fn access_left() -> Value {
    json!({
        "result": true,
        "permissions": "member",
        "direct_permission": null,
        "via_roles": [{"id": "role1", "name": "Editors", "permissions": "member"}]
    })
}

fn no_access_left() -> Value {
    json!({"result": true, "permissions": null, "direct_permission": null, "via_roles": []})
}

/// Each command that drops direct access: arguments, route, and who the
/// warning is about.
fn removals() -> Vec<(Vec<&'static str>, String, String)> {
    vec![
        (
            vec!["member", "remove", USER, "--workspace", WS],
            format!("DELETE /workspace/{WS}/members/{USER}/"),
            format!("member {USER} still has"),
        ),
        (
            vec!["share", "members", "remove", SHARE, USER],
            format!("DELETE /share/{SHARE}/members/{USER}/"),
            format!("member {USER} still has"),
        ),
        (
            vec!["share", "members", "leave", SHARE],
            format!("DELETE /share/{SHARE}/member/"),
            "you still have".to_owned(),
        ),
    ]
}

/// The original keys of a removal, which scripts read.
fn assert_removal_keys(args: &[&str], value: &Value) {
    if args.contains(&"remove") {
        assert_eq!(value["status"], "removed", "{args:?}");
        assert_eq!(value["member_id"], USER, "{args:?}");
    }
}

#[tokio::test]
async fn a_removal_that_leaves_role_access_says_so() {
    for (args, route, subject) in removals() {
        let (addr, seen) = stub(vec![reply(200, &access_left())]).await;
        let out = run(&addr, &[&args[..], &["--format", "json"]].concat()).await;
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(seen.lines(), [route]);

        let value = json_out(&out);
        assert_removal_keys(&args, &value);
        assert_eq!(value["permissions"], "member", "{args:?}");
        assert_eq!(value.get("direct_permission"), Some(&Value::Null));
        assert_eq!(value["via_roles"][0]["name"], "Editors");

        let err = stderr(&out);
        assert!(err.contains(&subject), "{args:?}: {err}");
        assert!(err.contains("`member` access"), "{args:?}: {err}");
        assert!(
            err.contains("\"Editors\" (role1, member)"),
            "{args:?}: {err}"
        );
    }
}

#[tokio::test]
async fn a_removal_that_leaves_nothing_reports_null_access() {
    for (args, _, _) in removals() {
        let (addr, _) = stub(vec![reply(200, &no_access_left())]).await;
        let out = run(&addr, &[&args[..], &["--format", "json"]].concat()).await;
        assert!(out.status.success(), "{}", stderr(&out));
        let value = json_out(&out);
        assert_removal_keys(&args, &value);
        assert_eq!(value.get("permissions"), Some(&Value::Null), "{args:?}");
        assert_eq!(value.get("direct_permission"), Some(&Value::Null));
        assert_eq!(value.get("via_roles"), Some(&json!([])));
        assert_eq!(stderr(&out), "", "{args:?}");
    }
}

/// Fields the server left out stay out: they never turn into nulls, which
/// would claim that no access is left.
#[tokio::test]
async fn a_removal_without_access_fields_claims_nothing() {
    for (args, _, _) in removals() {
        let (addr, _) = stub(vec![reply(200, &json!({"result": true}))]).await;
        let out = run(&addr, &[&args[..], &["--format", "json"]].concat()).await;
        assert!(out.status.success(), "{}", stderr(&out));
        let value = json_out(&out);
        assert_removal_keys(&args, &value);
        for key in ["permissions", "direct_permission", "via_roles"] {
            assert!(value.get(key).is_none(), "{args:?} invented {key}: {value}");
        }
        assert_eq!(stderr(&out), "", "{args:?}");
    }
}

/// Table and CSV render one array of a response as rows. The roles must not
/// become those rows and push out everything else.
#[tokio::test]
async fn tabular_removals_keep_the_status_beside_the_roles() {
    for format in ["csv", "table"] {
        for (args, _, _) in removals() {
            let (addr, _) = stub(vec![reply(200, &access_left())]).await;
            let out = run(&addr, &[&args[..], &["--format", format]].concat()).await;
            assert!(out.status.success(), "{}", stderr(&out));
            let text = stdout(&out);
            assert!(text.contains("direct_permission"), "{format}: {text}");
            assert!(text.contains("Editors"), "{format}: {text}");
            if args.contains(&"remove") {
                assert!(text.contains("removed"), "{format}: {text}");
            }
            assert!(!stderr(&out).contains("not shown"), "{}", stderr(&out));
        }
    }
}

// ─── Folder count ─────────────────────────────────────────────────────────────

fn ready(complete: bool) -> Value {
    json!({"result": true, "count": {
        "state": "ready",
        "folder_id": "root",
        "counts": {"files": 18342, "folders": 911, "notes": 27, "links": 3, "total": 19283},
        "complete": complete,
        "incomplete_reason": if complete { Value::Null } else { json!("time_limit") },
        "counted_at": "2025-01-20 14:45:00 UTC"
    }})
}

fn counting(retry_after: &Value) -> Value {
    json!({"result": true, "count": {
        "state": "counting",
        "folder_id": "root",
        "progress": {"files": 250_120, "folders": 4100, "notes": 12, "links": 0, "total": 254_232},
        "started_at": "2025-01-20 14:44:30 UTC",
        "retry_after_seconds": retry_after
    }})
}

fn failed() -> Value {
    json!({"result": true, "count": {
        "state": "failed", "folder_id": "root", "retry_after_seconds": 30
    }})
}

#[tokio::test]
async fn a_count_ready_at_once_takes_one_request() {
    for (args, route) in [
        (
            vec!["files", "count", "--workspace", WS],
            format!("GET /workspace/{WS}/storage/root/count/"),
        ),
        (
            vec![
                "files", "count", FOLDER, "--share", SHARE, "--detail", "terse",
            ],
            format!("GET /share/{SHARE}/storage/{FOLDER}/count/"),
        ),
    ] {
        let (addr, seen) = stub(vec![reply(200, &ready(true))]).await;
        let out = run(&addr, &[&args[..], &["--format", "json"]].concat()).await;
        assert!(out.status.success(), "{}", stderr(&out));
        // The endpoint refuses any query parameter, so `--detail` adds none.
        assert_eq!(seen.lines(), [route]);
        let value = json_out(&out);
        assert_eq!(value["counts"]["total"], 19283);
        assert_eq!(value["complete"], true);
        assert_eq!(stderr(&out), "");
    }
}

#[tokio::test]
async fn a_running_count_is_asked_again_after_the_wait_it_names() {
    let (addr, seen) = stub(vec![
        reply(200, &counting(&json!(3))),
        reply(200, &ready(true)),
    ])
    .await;
    let started = std::time::Instant::now();
    let out = run(
        &addr,
        &["files", "count", "--workspace", WS, "--format", "json"],
    )
    .await;
    assert!(out.status.success(), "{}", stderr(&out));
    // Longer than the client's own first pause of two seconds.
    assert!(started.elapsed() >= std::time::Duration::from_secs(3));
    assert_eq!(seen.lines().len(), 2);
    let value = json_out(&out);
    assert_eq!(value["state"], "ready");
    assert_eq!(value["counts"]["files"], 18342);
}

#[tokio::test]
async fn a_running_count_without_a_wait_is_still_polled() {
    let (addr, seen) = stub(vec![
        reply(200, &counting(&Value::Null)),
        reply(200, &ready(true)),
    ])
    .await;
    let out = run(&addr, &["files", "count", "--workspace", WS]).await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(seen.lines().len(), 2);
}

#[tokio::test]
async fn a_failed_count_exits_non_zero_and_prints_no_numbers() {
    for extra in [&[][..], &["--no-wait"]] {
        let (addr, seen) = stub(vec![reply(200, &failed())]).await;
        let args = [&["files", "count", "--workspace", WS], extra].concat();
        let out = run(&addr, &args).await;
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(stdout(&out), "");
        let err = stderr(&out);
        assert!(err.contains("failed") && err.contains("after 30s"), "{err}");
        assert_eq!(seen.lines().len(), 1, "a failed count is not restarted");
    }
}

#[tokio::test]
async fn a_count_that_times_out_reports_progress_as_unfinished() {
    let (addr, seen) = stub(vec![reply(200, &counting(&json!(1)))]).await;
    let out = run(
        &addr,
        &["files", "count", "--workspace", WS, "--timeout", "4"],
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "", "progress must never reach stdout");
    let err = stderr(&out);
    assert!(
        err.contains("unfinished") && err.contains("4s timeout"),
        "{err}"
    );
    assert!(err.contains("again after 1s"), "{err}");
    assert!(err.contains("not a result: 250120 files"), "{err}");
    assert!(seen.lines().len() >= 2, "{:?}", seen.lines());
}

#[tokio::test]
async fn no_wait_reads_once_and_labels_a_running_count() {
    let (addr, seen) = stub(vec![reply(200, &counting(&json!(1)))]).await;
    let args = [
        "files",
        "count",
        "--workspace",
        WS,
        "--no-wait",
        "--format",
        "json",
    ];
    let out = run(&addr, &args).await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(seen.lines().len(), 1);
    let value = json_out(&out);
    assert_eq!(value["state"], "counting");
    assert!(value.get("counts").is_none());
    assert!(stderr(&out).contains("still running"), "{}", stderr(&out));
}

#[tokio::test]
async fn an_incomplete_count_is_marked_as_a_minimum() {
    for format in ["json", "csv", "table", "markdown"] {
        let (addr, _) = stub(vec![reply(200, &ready(false))]).await;
        let out = run(
            &addr,
            &["files", "count", "--workspace", WS, "--format", format],
        )
        .await;
        assert!(out.status.success(), "{}", stderr(&out));
        let text = stdout(&out);
        assert!(text.contains("time_limit"), "{format}: {text}");
        let err = stderr(&out);
        assert!(err.contains("incomplete"), "{format}: {err}");
        assert!(err.contains("at least 18342 files"), "{format}: {err}");
    }
}

/// The numbers get columns of their own in CSV.
#[tokio::test]
async fn csv_counts_have_one_column_per_number() {
    let (addr, _) = stub(vec![reply(200, &ready(true))]).await;
    let args = ["files", "count", "--workspace", WS, "--format", "csv"];
    let out = run(&addr, &[&args[..], &["--fields", "files,total"]].concat()).await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out).trim(), "files,total\n18342,19283");

    // Unfinished numbers get columns only when they are asked for.
    let (addr, _) = stub(vec![reply(200, &counting(&json!(3)))]).await;
    let out = run(&addr, &[&args[..], &["--no-wait"]].concat()).await;
    let text = stdout(&out);
    assert!(text.starts_with("state,folder_id,progress,"), "{text}");
    let out = run(
        &addr,
        &[&args[..], &["--no-wait", "--fields", "files"]].concat(),
    )
    .await;
    assert_eq!(stdout(&out).trim(), "files\n250120");
    assert!(stderr(&out).contains("not a result"), "{}", stderr(&out));
}

/// `--fields` keeps every field it names, beside a nested one too.
#[tokio::test]
async fn tabular_counts_keep_every_requested_field() {
    for format in ["csv", "table"] {
        for (record, fields, wanted) in [
            (
                counting(&json!(3)),
                "state,progress",
                ["counting", "250120"],
            ),
            (ready(true), "state,counts", ["ready", "18342"]),
            (counting(&json!(3)), "state,files", ["counting", "250120"]),
            (counting(&json!(3)), "progress,total", ["250120", "254232"]),
            (ready(true), "counts,files", ["19283", "18342"]),
        ] {
            let (addr, _) = stub(vec![reply(200, &record)]).await;
            let args = [
                "files",
                "count",
                "--workspace",
                WS,
                "--no-wait",
                "--format",
                format,
                "--fields",
                fields,
            ];
            let out = run(&addr, &args).await;
            assert!(out.status.success(), "{}", stderr(&out));
            let text = stdout(&out);
            for want in wanted.iter().copied().chain(fields.split(',')) {
                assert!(text.contains(want), "{format} {fields}: {text}");
            }
            if format == "csv" {
                assert_eq!(text.lines().next(), Some(fields), "{text}");
            }
        }
    }
}

/// Another running count is refused at once, naming it; it is not waited for.
#[tokio::test]
async fn a_second_count_is_refused_with_the_running_folder() {
    let body = json!({"result": false, "error": {
        "code": 130_494,
        "text": "You already have a folder count running.",
        "params": {
            "reason": "count_in_progress",
            "running": {"container": "workspace", "container_id": WS, "folder_id": FOLDER},
            "retry_after_seconds": 10
        }
    }});
    let (addr, seen) = stub(vec![reply(409, &body)]).await;
    let out = run(&addr, &["files", "count", "--workspace", WS]).await;
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains(FOLDER) && err.contains("one of your"), "{err}");
    assert_eq!(seen.lines().len(), 1);
}

fn busy(reason: &str, retry_after: u64) -> Value {
    json!({"result": false, "error": {
        "code": 140_111,
        "text": "Too many counts are running.",
        "params": {"reason": reason, "retry_after_seconds": retry_after}
    }})
}

/// Counting that is only busy is asked for again, once, after the wait it
/// names.
#[tokio::test]
async fn a_busy_count_is_retried_after_the_wait_it_names() {
    for reason in ["count_capacity", "count_unavailable"] {
        let (addr, seen) = stub(vec![reply(503, &busy(reason, 3)), reply(200, &ready(true))]).await;
        let started = std::time::Instant::now();
        let args = ["files", "count", "--workspace", WS, "--format", "json"];
        let out = run(&addr, &args).await;
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(started.elapsed() >= std::time::Duration::from_secs(3));
        assert_eq!(json_out(&out)["state"], "ready");
        assert_eq!(seen.lines().len(), 2, "{reason}");
    }
}

#[tokio::test]
async fn a_busy_count_is_asked_for_once_with_no_wait() {
    let (addr, seen) = stub(vec![
        reply(503, &busy("count_capacity", 30)),
        reply(200, &ready(true)),
    ])
    .await;
    let out = run(&addr, &["files", "count", "--workspace", WS, "--no-wait"]).await;
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("retry_after_seconds: 30"), "{err}");
    assert_eq!(seen.lines().len(), 1);
}

/// A wait that does not fit in the timeout ends the command at once, however
/// large it is, without another request.
#[tokio::test]
async fn a_wait_longer_than_the_timeout_is_not_cut_short() {
    for (first, shown) in [
        (reply(200, &counting(&json!(30))), "again after 30s"),
        (reply(200, &counting(&json!(900))), "again after 900s"),
        (
            reply(503, &busy("count_capacity", 30)),
            "Too many counts are running",
        ),
        (
            reply(503, &busy("count_capacity", u64::MAX)),
            "again after 18446744073709551615s",
        ),
        (
            reply(
                429,
                &json!({"result": false, "error": {
                    "code": 1, "text": "Slow down.",
                    "params": {"retry_after_seconds": u64::MAX}
                }}),
            ),
            "again after 18446744073709551615s",
        ),
    ] {
        let (addr, seen) = stub(vec![first, reply(200, &ready(true))]).await;
        let started = std::time::Instant::now();
        let args = ["files", "count", "--workspace", WS, "--timeout", "15"];
        let out = run(&addr, &args).await;
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        assert!(err.contains("unfinished") && err.contains(shown), "{err}");
        assert_eq!(seen.lines().len(), 1, "{err}");
    }
}

/// Neither a gateway page nor a body lost on the way is an answer: both are
/// asked for again, also by a single read.
#[tokio::test]
async fn a_count_without_an_answer_is_retried() {
    let lost = Reply {
        cut_short: true,
        ..reply(200, &ready(true))
    };
    for miss in [raw_reply(502, "<html>"), raw_reply(503, "<html>"), lost] {
        for extra in [&[][..], &["--no-wait"]] {
            let (addr, seen) = stub(vec![miss.clone(), reply(200, &ready(true))]).await;
            let args = [&["files", "count", "--workspace", WS], extra].concat();
            let out = run(&addr, &args).await;
            assert!(out.status.success(), "{}", stderr(&out));
            assert_eq!(seen.lines().len(), 2);
        }
    }
}

/// Waiting outlasts the client's own four attempts at a lost body.
#[tokio::test]
async fn waiting_for_a_count_outlasts_a_run_of_lost_bodies() {
    let lost = Reply {
        cut_short: true,
        ..reply(200, &ready(true))
    };
    let mut replies = vec![lost; 4];
    replies.push(reply(200, &ready(true)));
    let (addr, seen) = stub(replies).await;
    let out = run(&addr, &["files", "count", "--workspace", WS]).await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(seen.lines().len(), 5);
}

/// A page that is not JSON on a success status is a wrong address, not a
/// passing failure.
#[tokio::test]
async fn a_count_answered_by_a_web_page_fails_at_once() {
    let (addr, seen) = stub(vec![raw_reply(200, "<html>")]).await;
    let out = run(&addr, &["files", "count", "--workspace", WS]).await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(seen.lines().len(), 1);
}

/// Renewing an expired session counts against `--timeout` too.
// Needs a config directory that follows HOME.
#[cfg(unix)]
#[tokio::test]
async fn a_stalled_session_renewal_does_not_outlast_the_timeout() {
    // Expiring soon, so the 401 below asks for another renewal.
    let renewed = json!({
        "access_token": "second", "token_type": "Bearer",
        "expires_in": 60, "refresh_token": "refresh"
    });
    let stalled = Reply {
        stall: true,
        ..raw_reply(200, "")
    };
    let expired = json!({"result": false, "error": {"code": 1650, "text": "Expired."}});
    let (addr, seen) = spawn_stub(vec![
        (
            "/oauth/token/".to_owned(),
            vec![reply(200, &renewed), stalled],
        ),
        ("/".to_owned(), vec![reply(401, &expired)]),
    ])
    .await;

    let home = std::env::temp_dir().join(format!(
        "fastio-access-count-wire-renewal-{}",
        std::process::id()
    ));
    let stored = json!({"profiles": {"default": {
        "token": "first", "refresh_token": "refresh",
        "expires_at": 1, "auth_method": "pkce"
    }}});
    // The config directory of Linux, then of macOS.
    for dir in [".config", "Library/Application Support"] {
        let dir = home.join(dir).join("fastio-cli");
        std::fs::create_dir_all(&dir).expect("create config dir");
        std::fs::write(dir.join("credentials.json"), stored.to_string()).expect("write");
    }

    let started = std::time::Instant::now();
    let out = binary(&addr, &home)
        .args(["files", "count", "--workspace", WS, "--timeout", "4"])
        .output()
        .await
        .expect("run the fastio binary");
    let _ = std::fs::remove_dir_all(&home);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("unfinished"), "{err}");
    assert!(started.elapsed() < std::time::Duration::from_secs(15));
    let lines = seen.lines();
    assert_eq!(lines.len(), 3, "two renewals around one count: {lines:?}");
    assert!(lines[2].contains("/oauth/token/"), "{lines:?}");
}

/// `invalidate-all` renews an expired login first, then ends and removes the
/// renewed one.
// Needs a config directory that follows HOME.
#[cfg(unix)]
#[tokio::test]
async fn invalidate_all_renews_an_expired_login_first() {
    let renewed = json!({
        "access_token": "second", "token_type": "Bearer",
        "expires_in": 3600, "refresh_token": "refresh-1"
    });
    let (addr, seen) = spawn_stub(vec![
        ("/oauth/token/".to_owned(), vec![reply(200, &renewed)]),
        (
            "/".to_owned(),
            vec![reply(200, &json!({"result": true, "response": {}}))],
        ),
    ])
    .await;

    let home = std::env::temp_dir().join(format!("fastio-invalidate-wire-{}", std::process::id()));
    let stored = json!({"profiles": {
        "default": {
            "token": "first", "refresh_token": "refresh-1",
            "expires_at": 1, "auth_method": "pkce"
        },
        "other": {"api_key": "other-key"}
    }});
    // The config directory of Linux, then of macOS.
    let files = [".config", "Library/Application Support"].map(|dir| {
        let dir = home.join(dir).join("fastio-cli");
        std::fs::create_dir_all(&dir).expect("create config dir");
        let file = dir.join("credentials.json");
        std::fs::write(&file, stored.to_string()).expect("write");
        file
    });

    let out = binary(&addr, &home)
        .args(["--format", "json", "auth", "invalidate-all"])
        .output()
        .await
        .expect("run the fastio binary");
    let left: Vec<Value> = files
        .iter()
        .map(|file| std::fs::read_to_string(file).expect("read"))
        .map(|text| serde_json::from_str(&text).expect("JSON"))
        .filter(|left| *left != stored)
        .collect();
    let _ = std::fs::remove_dir_all(&home);

    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(json_out(&out)["refresh_token_revoked"], true);
    let sent = seen.all();
    let lines = seen.lines();
    assert_eq!(
        lines,
        [
            "POST /oauth/token/",
            "POST /user/auth/invalidate-all/",
            "POST /oauth/revoke/"
        ]
    );
    assert!(sent[2].1.contains("token=refresh-1"), "{sent:?}");
    assert_eq!(left.len(), 1, "one file is the one in use");
    assert!(left[0]["profiles"].get("default").is_none(), "{left:?}");
    assert_eq!(left[0]["profiles"]["other"]["api_key"], "other-key");
}

#[tokio::test]
async fn bad_count_arguments_are_refused_before_any_request() {
    let (addr, seen) = stub(vec![reply(200, &ready(true))]).await;
    for (extra, code) in [
        (vec!["--workspace", WS, "trash"], 1),
        (vec![], 2),
        (vec!["--workspace", WS, "--share", SHARE], 2),
        (vec!["--workspace", WS, "--timeout", "0"], 2),
        (vec!["--workspace", WS, "--timeout", "9", "--no-wait"], 2),
    ] {
        let out = run(&addr, &[&["files", "count"], &extra[..]].concat()).await;
        assert_eq!(out.status.code(), Some(code), "{extra:?}: {}", stderr(&out));
    }
    assert!(seen.lines().is_empty(), "{:?}", seen.lines());
}

// ─── Payment method ───────────────────────────────────────────────────────────

#[tokio::test]
async fn payment_method_is_a_single_get() {
    let body = json!({
        "result": true,
        "payment_method": {
            "type": "card", "brand": "visa", "last4": "4242",
            "exp_month": 4, "exp_year": 2028, "email": null
        },
        "can_replace": false,
        "reason": "payment_due"
    });
    let (addr, seen) = stub(vec![reply(200, &body)]).await;
    let args = ["org", "billing", "payment-method", ORG, "--format", "json"];
    let out = run(&addr, &args).await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        seen.lines(),
        [format!("GET /org/{ORG}/billing/payment-method/")]
    );
    assert_eq!(json_out(&out), body);

    for format in ["csv", "table"] {
        let args = ["org", "billing", "payment-method", ORG, "--format", format];
        let fields = ["--fields", "payment_method,can_replace"];
        let out = run(&addr, &[&args[..], &fields].concat()).await;
        assert!(out.status.success(), "{}", stderr(&out));
        let text = stdout(&out);
        for want in ["payment_method", "can_replace", "4242", "false"] {
            assert!(text.contains(want), "{format}: {text}");
        }
        for (fields, wanted) in [
            (&["--fields", "last4"][..], &["last4", "4242"][..]),
            (
                &["--fields", "payment_method,last4"],
                &["payment_method", "last4", "visa"],
            ),
            (&[], &["last4", "4242", "can_replace", "payment_due"]),
        ] {
            let out = run(&addr, &[&args[..], fields].concat()).await;
            assert!(out.status.success(), "{}", stderr(&out));
            let text = stdout(&out);
            for want in wanted {
                assert!(text.contains(want), "{format} {fields:?}: {text}");
            }
            if let ("csv", [_, names]) = (format, fields) {
                assert_eq!(text.lines().next(), Some(*names), "{text}");
            }
        }
    }
}

// ─── Binary runner ────────────────────────────────────────────────────────────

fn isolated_home() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fastio-access-count-wire-home-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create isolated home");
    dir
}

async fn run(addr: &str, args: &[&str]) -> Output {
    binary(addr, &isolated_home())
        .arg("--token")
        .arg("test-token")
        .args(args)
        .output()
        .await
        .expect("run the fastio binary")
}

/// The binary against the stub, without a credential, homed in `home`.
fn binary(addr: &str, home: &std::path::Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_fastio"));
    command
        .arg("--api-base")
        .arg(format!("http://{addr}"))
        .arg("--no-color")
        .env("HOME", home)
        .env_remove("FASTIO_TOKEN")
        .env_remove("FASTIO_API_KEY")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env("NO_PROXY", "*,127.0.0.1,::1,localhost")
        .stdin(std::process::Stdio::null());
    command
}
