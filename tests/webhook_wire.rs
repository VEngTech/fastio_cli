//! End-to-end locks for `fastio webhook`.
//!
//! These drive the real `fastio` binary against a loopback stub, because the
//! guarantees live in the WIRING, not in any one helper:
//!
//! - every verb reaches its route (`/{org|workspace|share}/{id}/webhooks/…`)
//!   with the documented method, form body or query;
//! - the scope flag is required and exclusive;
//! - list output keeps `counts`, `hidden_above` and the paging fields;
//! - every documented refusal `reason` prints its hint, and only allowlisted
//!   refusal parameters are relayed;
//! - the `whsec_` secret is printed exactly once in every format, or written
//!   to a NEW `--secret-file` reserved before the request;
//! - the secret, the paste-back code and the receiver URL never reach stderr,
//!   error text or a `-vvv` trace;
//! - create / update / rotate-secret / verify / test / resend are sent once
//!   (no retry after a gateway error, no redirect followed).
//!
//! The harness is the one in `tests/watch_wire.rs`.

use std::collections::BTreeMap;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

const ORG: &str = "1000000000000000001";
const WS: &str = "1000000000000000002";
const SHARE: &str = "1000000000000000003";
const HOOK: &str = "whabcdefghijklmnopqrstuvwxyz12";
const DELIVERY: &str = "wdabcdefghijklmnopqrstuvwxyz12";
/// A synthetic signing secret in the documented shape: 32 bytes, standard
/// padded base64, so a receiver given it (via `--secret-file`) accepts it.
const SECRET: &str = "whsec_TUFSS0VSLXdlYmhvb2stc2lnbmluZy1zZWNyZXQtMzI=";
/// A secret-prefixed marker shaped as a plain token (no `=`) for the refusal
/// tests, so no relay filter can drop it for its shape: only the secret
/// scrub keeps it out.
const LEAK_SECRET: &str = "whsec_MARKERLEAKTOKEN_abcdefghijklmnopqrstuvwxyz";
/// A receiver URL carrying a capability-like marker.
const URL: &str = "https://hooks.example.com/in/MARKERURL";
/// A synthetic paste-back code.
const CODE: &str = "MARKERCODE_abcdefghijklmnopqrstuvwxyz012345";
const ALL_FORMATS: [&str; 4] = ["json", "markdown", "table", "csv"];

/// One request the stub saw.
#[derive(Clone, Debug)]
struct Request {
    /// `METHOD /path?query`.
    line: String,
    /// The raw body.
    body: String,
}

/// What the stub saw.
#[derive(Clone, Default)]
struct Seen {
    count: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Request>>>,
    /// For [`spawn_stub_observing`]: whether the observed path existed when
    /// each request arrived.
    observed: Arc<Mutex<Vec<bool>>>,
}

impl Seen {
    fn observed(&self) -> Vec<bool> {
        self.observed.lock().map(|o| o.clone()).unwrap_or_default()
    }

    fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<Request> {
        self.requests.lock().map(|r| r.clone()).unwrap_or_default()
    }

    fn only(&self) -> Request {
        let requests = self.requests();
        assert_eq!(
            requests.len(),
            1,
            "expected exactly one request: {requests:?}"
        );
        requests[0].clone()
    }
}

/// Serve `status` + `body` (plus `location`, when set) to EVERY connection on
/// a fresh loopback port, recording each request.
async fn spawn_stub(status: u16, body: String, location: Option<&str>) -> (String, Seen) {
    spawn_stub_observing(status, body, location, None).await
}

/// [`spawn_stub`] that also records, as each request arrives, whether
/// `observe` exists on disk.
async fn spawn_stub_observing(
    status: u16,
    body: String,
    location: Option<&str>,
    observe: Option<std::path::PathBuf>,
) -> (String, Seen) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr").to_string();
    let seen = Seen::default();
    let task_seen = seen.clone();
    let location = location.map(str::to_owned);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            task_seen.count.fetch_add(1, Ordering::SeqCst);
            if let Some(path) = &observe
                && let Ok(mut o) = task_seen.observed.lock()
            {
                o.push(path.exists());
            }
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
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
            let line = format!(
                "{} {}",
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default()
            );
            let req_body = String::from_utf8_lossy(&raw[header_end..]).to_string();
            if let Ok(mut r) = task_seen.requests.lock() {
                r.push(Request {
                    line,
                    body: req_body,
                });
            }
            let reason = match status {
                200 => "OK",
                307 => "Temporary Redirect",
                308 => "Permanent Redirect",
                400 => "Bad Request",
                403 => "Forbidden",
                404 => "Not Found",
                406 => "Not Acceptable",
                409 => "Conflict",
                429 => "Too Many Requests",
                _ => "Bad Gateway",
            };
            let content_type = if status == 502 {
                "text/html"
            } else {
                "application/json"
            };
            let location_header = location
                .as_deref()
                .map(|l| format!("Location: {l}\r\n"))
                .unwrap_or_default();
            let header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n\
                 {location_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(body.as_bytes()).await;
            let _ = sock.flush().await;
        }
    });
    (addr, seen)
}

/// A 200 body in the contract's shape: `{"result": true, …fields}` with no
/// `response` wrapper.
fn ok(fields: &Value) -> String {
    let mut body = serde_json::Map::new();
    body.insert("result".to_owned(), Value::Bool(true));
    if let Value::Object(map) = fields {
        body.extend(map.clone());
    }
    Value::Object(body).to_string()
}

/// A refusal envelope.
fn refusal(text: &str, params: &Value) -> String {
    json!({"result": "no", "error": {"code": 123_456, "text": text, "params": params}}).to_string()
}

/// A throwaway directory unique to this test process and `tag`.
fn scratch(tag: &str) -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("fastio-webhook-wire-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// The binary, pointed at `addr`, isolated from the developer's environment.
fn command(addr: &str, args: &[&str]) -> tokio::process::Command {
    let home =
        std::env::temp_dir().join(format!("fastio-webhook-wire-home-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&home);
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_fastio"));
    cmd.arg("--api-base")
        .arg(format!("http://{addr}"))
        .arg("--token")
        .arg("test-token")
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
        .env("NO_PROXY", "*,127.0.0.1,::1,localhost");
    cmd
}

/// Run the binary with `args`.
async fn run(addr: &str, args: &[&str]) -> Output {
    command(addr, args)
        .output()
        .await
        .expect("run the fastio binary")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn success(output: &Output, what: &str) -> String {
    assert!(
        output.status.success(),
        "{what} failed:\n{}",
        stderr(output)
    );
    stdout(output)
}

/// Decode a form body into sorted pairs.
fn form(body: &str) -> BTreeMap<String, String> {
    body.split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((decode(k), decode(v)))
        })
        .collect()
}

/// A request line split into `METHOD /path` and its decoded query pairs.
fn split_query(line: &str) -> (String, BTreeMap<String, String>) {
    match line.split_once('?') {
        Some((head, query)) => (head.to_owned(), form(query)),
        None => (line.to_owned(), BTreeMap::new()),
    }
}

/// Percent-decode a form component (`+` is a space).
fn decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("00");
                out.push(u8::from_str_radix(hex, 16).unwrap_or(0));
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Owned args from string slices.
fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// Sorted string pairs.
fn pairs(items: &[(&str, &str)]) -> BTreeMap<String, String> {
    items
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// Run with owned args.
async fn run_owned(addr: &str, items: &[String]) -> Output {
    let refs: Vec<&str> = items.iter().map(String::as_str).collect();
    run(addr, &refs).await
}

fn webhook_row() -> Value {
    json!({
        "id": HOOK,
        "org_id": ORG,
        "scope": {"type": "workspace", "id": WS, "name": "Docs", "share_kind": null},
        "relation": "own",
        "url": URL,
        "description": "CRM sync",
        "events": ["file.uploaded", "comment.*"],
        "state": "active",
        "state_reason": null,
        "state_changed_at": null,
        "state_changed_by": null,
        "verification": {"status": "verified", "method": "echo", "verified_at": "2026-12-19 15:04:05 UTC",
                         "verified_by": {"type": "user", "id": "1111111111111111111", "name": "Ana"},
                         "expires_at": null, "next_attempt_at": null, "last_attempt": null},
        "secret_masked": "whsec_****a1b2",
        "secret_rotating_until": null,
        "secret_issued_to": {"type": "user", "id": "1111111111111111111", "name": "Ana"},
        "created_by": {"type": "user", "id": "1111111111111111111", "name": "Ana", "user": null},
        "origin": "user",
        "created_at": "2026-12-19 15:00:00 UTC",
        "updated_at": "2026-12-19 15:00:00 UTC",
        "health": {"last_attempt_at": null, "last_success_at": null, "last_status_code": null,
                   "last_outcome": "none", "failing_since": null, "consecutive_failures": 0},
        "last_24h": {"total": 0, "success_rate": null},
        "can_manage": true,
        "can_resume": true,
        "unvetted_field": "UNVETTED"
    })
}

fn delivery_row() -> Value {
    json!({
        "id": DELIVERY,
        "event_id": "whe-abc",
        "event_type": "file.uploaded",
        "status": "delivered",
        "status_reason": null,
        "attempt": 1,
        "max_attempts": 12,
        "created_at": "2026-12-19 15:00:00 UTC",
        "last_attempt_at": "2026-12-19 15:00:01 UTC",
        "next_attempt_at": null,
        "response_status_code": 200,
        "latency_ms": 41,
        "outcome": "delivered",
        "kind": "event"
    })
}

fn created() -> String {
    ok(&json!({"webhook": webhook_row(), "secret": SECRET}))
}

fn single() -> String {
    ok(&json!({"webhook": webhook_row()}))
}

/// One verb: its argv, the request line it must send (path without query),
/// the form body and query it must carry, the stub's answer, and a string
/// the output must contain.
struct Case {
    argv: Vec<String>,
    line: String,
    form: BTreeMap<String, String>,
    query: BTreeMap<String, String>,
    response: String,
    needle: &'static str,
}

#[allow(clippy::too_many_lines)]
fn verb_cases() -> Vec<Case> {
    let ws = format!("/workspace/{WS}/webhooks/");
    let org = format!("/org/{ORG}/webhooks/");
    let share = format!("/share/{SHARE}/webhooks/");
    let none = BTreeMap::new;
    vec![
        Case {
            argv: args(&[
                "webhook",
                "create",
                "--workspace",
                WS,
                "--url",
                URL,
                "--events",
                "file.uploaded, comment.*",
                "--description",
                "CRM sync",
            ]),
            line: format!("POST {ws}"),
            form: pairs(&[
                ("url", URL),
                ("events", r#"["file.uploaded","comment.*"]"#),
                ("description", "CRM sync"),
            ]),
            query: none(),
            response: created(),
            needle: SECRET,
        },
        Case {
            argv: args(&[
                "webhook",
                "list",
                "--org",
                ORG,
                "--relation",
                "own,inside",
                "--scope-type",
                "share",
                "--share-kind",
                "portal",
                "--state",
                "active",
                "--failing",
                "--query",
                "crm",
                "--limit",
                "10",
                "--offset",
                "20",
            ]),
            line: format!("GET {org}list/"),
            form: none(),
            query: pairs(&[
                ("relation", r#"["own","inside"]"#),
                ("scope_type", "share"),
                ("share_kind", "portal"),
                ("state", "active"),
                ("failing", "true"),
                ("q", "crm"),
                ("limit", "10"),
                ("offset", "20"),
            ]),
            response: list_response(),
            needle: "hidden_above",
        },
        Case {
            argv: args(&["webhook", "events", "--share", SHARE]),
            line: format!("GET {share}events/"),
            form: none(),
            query: none(),
            response: catalogue(),
            needle: "catalog_version",
        },
        Case {
            argv: args(&["webhook", "limits", "--workspace", WS]),
            line: format!("GET {ws}limits/"),
            form: none(),
            query: none(),
            response: limits(),
            needle: "can_create",
        },
        // An item route through an ancestor scope: the caller's path is used.
        Case {
            argv: args(&["webhook", "details", HOOK, "--org", ORG]),
            line: format!("GET {org}{HOOK}/"),
            form: none(),
            query: none(),
            response: single(),
            needle: "secret_masked",
        },
        Case {
            argv: args(&[
                "webhook",
                "update",
                HOOK,
                "--share",
                SHARE,
                "--url",
                URL,
                "--description",
                "",
                "--events",
                "file.*",
            ]),
            line: format!("POST {share}{HOOK}/"),
            form: pairs(&[
                ("url", URL),
                ("description", ""),
                ("events", r#"["file.*"]"#),
            ]),
            query: none(),
            response: single(),
            needle: HOOK,
        },
        Case {
            argv: args(&["webhook", "delete", HOOK, "--workspace", WS, "--yes"]),
            line: format!("DELETE {ws}{HOOK}/"),
            form: none(),
            query: none(),
            response: ok(&json!({})),
            needle: "deleted",
        },
        Case {
            argv: args(&["webhook", "verify", HOOK, "--workspace", WS]),
            line: format!("POST {ws}{HOOK}/verify/"),
            form: none(),
            query: none(),
            response: single(),
            needle: HOOK,
        },
        Case {
            argv: args(&["webhook", "verify", HOOK, "--workspace", WS, "--code", CODE]),
            line: format!("POST {ws}{HOOK}/verify/"),
            form: pairs(&[("code", CODE)]),
            query: none(),
            response: single(),
            needle: HOOK,
        },
        Case {
            argv: args(&["webhook", "rotate-secret", HOOK, "--org", ORG]),
            line: format!("POST {org}{HOOK}/rotate-secret/"),
            form: none(),
            query: none(),
            response: created(),
            needle: SECRET,
        },
        Case {
            argv: args(&["webhook", "test", HOOK, "--workspace", WS]),
            line: format!("POST {ws}{HOOK}/test/"),
            form: none(),
            query: none(),
            response: ok(
                &json!({"delivered": true, "status_code": 200, "latency_ms": 41, "error": null}),
            ),
            needle: "delivered",
        },
        Case {
            argv: args(&["webhook", "pause", HOOK, "--workspace", WS]),
            line: format!("POST {ws}{HOOK}/pause/"),
            form: none(),
            query: none(),
            response: single(),
            needle: HOOK,
        },
        Case {
            argv: args(&["webhook", "resume", HOOK, "--share", SHARE]),
            line: format!("POST {share}{HOOK}/resume/"),
            form: none(),
            query: none(),
            response: single(),
            needle: HOOK,
        },
        Case {
            argv: args(&[
                "webhook",
                "deliveries",
                "list",
                HOOK,
                "--workspace",
                WS,
                "--status",
                "failed",
                "--event",
                "file.uploaded",
                "--kind",
                "event",
                "--limit",
                "5",
            ]),
            line: format!("GET {ws}{HOOK}/deliveries/list/"),
            form: none(),
            query: pairs(&[
                ("status", "failed"),
                ("event", "file.uploaded"),
                ("kind", "event"),
                ("limit", "5"),
            ]),
            response: ok(
                &json!({"deliveries": [delivery_row()], "total": 1, "limit": 5,
                                 "offset": 0, "has_more": false}),
            ),
            needle: "max_attempts",
        },
        Case {
            argv: args(&["webhook", "deliveries", "stats", HOOK, "--workspace", WS]),
            line: format!("GET {ws}{HOOK}/deliveries/stats/"),
            form: none(),
            query: none(),
            response: ok(
                &json!({"stats": {"total": 10, "delivered": 9, "failed": 1, "pending": 0,
                "success_rate": 90.0, "latency_p95_ms": 340,
                "hourly": [{"hour": "2026-12-18 21:00:00 UTC", "delivered": 9, "failed": 1}]}}),
            ),
            needle: "success_rate",
        },
        Case {
            argv: args(&[
                "webhook",
                "deliveries",
                "details",
                HOOK,
                DELIVERY,
                "--workspace",
                WS,
            ]),
            line: format!("GET {ws}{HOOK}/deliveries/{DELIVERY}/"),
            form: none(),
            query: none(),
            response: delivery_details("ok"),
            needle: "response_body_excerpt",
        },
        Case {
            argv: args(&[
                "webhook",
                "deliveries",
                "resend",
                HOOK,
                DELIVERY,
                "--workspace",
                WS,
            ]),
            line: format!("POST {ws}{HOOK}/deliveries/{DELIVERY}/resend/"),
            form: none(),
            query: none(),
            response: ok(
                &json!({"delivery": {"id": "wdnewresendrowabcdefghijklmn", "event_id": "whe-abc",
                "kind": "resend", "status": "pending"}}),
            ),
            needle: "resend",
        },
    ]
}

fn list_response() -> String {
    ok(&json!({
        "webhooks": [webhook_row()],
        "counts": {"all": 3, "org": 1, "workspace": 1, "share": 1, "failing": 0},
        "hidden_above": {"org": 1, "workspace": 0},
        "total": 1, "limit": 10, "offset": 20, "has_more": false
    }))
}

fn catalogue() -> String {
    ok(&json!({
        "catalog_version": "1",
        "scope": {"type": "share", "share_kind": "portal"},
        "categories": [{"key": "files", "label": "Files", "events": [
            {"type": "file.uploaded", "description": "A new file is added", "example": {"id": "whe-x"}}
        ]}],
        "wildcards": [{"pattern": "file.*", "events": ["file.uploaded"]}],
        "hidden": [{"type": "share.created", "reason": "scope_is_share", "message": "Not at a share."}]
    }))
}

fn limits() -> String {
    ok(&json!({
        "limits": {"entitled": true,
                   "endpoints_per_org": {"max": 25, "used": 7},
                   "endpoints_per_scope": {"max": 10, "used": 3},
                   "deliveries_per_day": {"max": 20000, "used": 1234, "resets_at": "2026-12-20 00:00:00 UTC"}},
        "permissions": {"can_view": true, "can_create": true}
    }))
}

fn delivery_details(excerpt: &str) -> String {
    let mut row = delivery_row();
    if let Value::Object(map) = &mut row {
        map.insert(
            "attempts".to_owned(),
            json!([{"attempt": 1, "at": "2026-12-19 15:00:01 UTC", "status_code": 200,
                    "latency_ms": 41, "outcome": "delivered"}]),
        );
        map.insert(
            "request".to_owned(),
            json!({"method": "POST", "url": "https://hooks.example.com/…",
                   "headers": {"webhook-id": "whe-abc", "webhook-signature": "v1,****"},
                   "body": "{\"id\":\"whe-abc\"}"}),
        );
        map.insert("response_body_excerpt".to_owned(), json!(excerpt));
    }
    ok(&json!({"delivery": row}))
}

// ─── every verb ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn every_verb_reaches_its_route_with_its_body() {
    for case in verb_cases() {
        let (addr, seen) = spawn_stub(200, case.response.clone(), None).await;
        let mut argv = args(&["--format", "json"]);
        argv.extend(case.argv.iter().cloned());
        let out = run_owned(&addr, &argv).await;
        let text = success(&out, &case.argv.join(" "));
        let req = seen.only();
        let (line, query) = split_query(&req.line);
        assert_eq!(line, case.line, "{:?}", case.argv);
        assert_eq!(query, case.query, "{:?}", case.argv);
        assert_eq!(form(&req.body), case.form, "{:?}", case.argv);
        assert!(text.contains(case.needle), "{:?}:\n{text}", case.argv);
        let parsed: Value = serde_json::from_str(&text).expect("json output");
        assert!(parsed.is_object(), "{:?}: {text}", case.argv);
        // Projection: an unvetted server field is never rendered.
        assert!(!text.contains("UNVETTED"), "{:?}:\n{text}", case.argv);
    }
}

/// Every verb renders in every format without failing.
#[tokio::test]
async fn every_verb_renders_in_every_format() {
    for case in verb_cases() {
        let (addr, _) = spawn_stub(200, case.response.clone(), None).await;
        for format in ALL_FORMATS {
            let mut argv = args(&["--format", format]);
            argv.extend(case.argv.iter().cloned());
            let out = run_owned(&addr, &argv).await;
            let text = success(&out, &format!("{format} {}", case.argv.join(" ")));
            assert!(!text.trim().is_empty(), "{format} {:?}", case.argv);
        }
    }
}

#[tokio::test]
async fn the_scope_flag_is_required_and_exclusive() {
    let (addr, seen) = spawn_stub(200, single(), None).await;
    for argv in [
        args(&["webhook", "list"]),
        args(&["webhook", "details", HOOK]),
        args(&["webhook", "list", "--org", ORG, "--share", SHARE]),
        args(&["webhook", "pause", HOOK, "--workspace", WS, "--org", ORG]),
    ] {
        let out = run_owned(&addr, &argv).await;
        assert_eq!(out.status.code(), Some(2), "{argv:?}: {}", stderr(&out));
    }
    // scope-type is for the org list only: refused before any request.
    let out = run(
        &addr,
        &[
            "webhook",
            "list",
            "--workspace",
            WS,
            "--scope-type",
            "share",
        ],
    )
    .await;
    assert!(!out.status.success());
    assert!(stderr(&out).contains("org list only"), "{}", stderr(&out));
    assert_eq!(seen.count(), 0);
}

#[tokio::test]
async fn list_keeps_counts_and_paging() {
    let (addr, _) = spawn_stub(200, list_response(), None).await;
    let out = run(
        &addr,
        &["--format", "json", "webhook", "list", "--org", ORG],
    )
    .await;
    let v: Value = serde_json::from_str(&success(&out, "list")).expect("json");
    assert_eq!(v["webhooks"][0]["id"], HOOK);
    assert_eq!(v["webhooks"][0]["relation"], "own");
    assert_eq!(v["webhooks"][0]["health"]["last_outcome"], "none");
    assert_eq!(v["counts"]["failing"], 0);
    assert_eq!(v["hidden_above"]["org"], 1);
    for key in ["total", "limit", "offset", "has_more"] {
        assert!(v.get(key).is_some(), "{key}: {v}");
    }
    // Table / CSV: curated columns, the URL as its host only, and the page
    // counts once on stderr rather than on every row.
    for format in ["table", "csv"] {
        let out = run(
            &addr,
            &["--format", format, "webhook", "list", "--org", ORG],
        )
        .await;
        let text = success(&out, format);
        assert!(text.contains(HOOK), "{format}:\n{text}");
        for column in [
            "scope",
            "relation",
            "state_reason",
            "description",
            "events",
            "url_host",
            "health_last_outcome",
            "created_at",
        ] {
            assert!(text.contains(column), "{format} {column}:\n{text}");
        }
        assert_eq!(
            rendered_value(format, &text, "scope").as_deref(),
            Some("workspace:Docs"),
            "{format}:\n{text}"
        );
        // (The CSV helper splits on every comma, so the host is checked
        // as text: the joined events cell before it contains one.)
        assert!(text.contains("hooks.example.com"), "{format}:\n{text}");
        for absent in [
            "hidden_above",
            "counts_",
            "has_more",
            "MARKERURL",
            "verification",
        ] {
            assert!(!text.contains(absent), "{format} {absent}:\n{text}");
        }
        assert!(
            stderr(&out).contains("total: 1, has_more: false"),
            "{format}: {}",
            stderr(&out)
        );
    }
    // --fields still picks the columns.
    let out = run(
        &addr,
        &[
            "--format", "csv", "--fields", "id,url", "webhook", "list", "--org", ORG,
        ],
    )
    .await;
    let text = success(&out, "csv --fields");
    assert!(text.starts_with("id,url"), "{text}");
    assert!(text.contains("MARKERURL"), "{text}");
}

/// Delivery lists in table / CSV show the curated columns.
#[tokio::test]
async fn delivery_lists_show_curated_columns() {
    let (addr, _) = spawn_stub(
        200,
        ok(
            &json!({"deliveries": [delivery_row()], "total": 1, "has_more": false,
                   "limit": 50, "offset": 0}),
        ),
        None,
    )
    .await;
    for format in ["table", "csv"] {
        let out = run(
            &addr,
            &[
                "--format",
                format,
                "webhook",
                "deliveries",
                "list",
                HOOK,
                "--workspace",
                WS,
            ],
        )
        .await;
        let text = success(&out, format);
        for (column, want) in [
            ("id", DELIVERY),
            ("event_id", "whe-abc"),
            ("event", "file.uploaded"),
            ("kind", "event"),
            ("status", "delivered"),
            ("status_code", "200"),
            ("attempt", "1"),
            ("created_at", "2026-12-19 15:00:00 UTC"),
        ] {
            assert_eq!(
                rendered_value(format, &text, column).as_deref(),
                Some(want),
                "{format} {column}:\n{text}"
            );
        }
        for absent in ["latency_ms", "max_attempts", "total", "offset"] {
            assert!(!text.contains(absent), "{format} {absent}:\n{text}");
        }
    }
}

/// An empty page in table / CSV shows the curated header only (no summary
/// row), with the page counts still on stderr unless `--quiet`.
#[tokio::test]
async fn empty_lists_show_the_curated_header_only() {
    let empty = |key: &str| {
        ok(
            &json!({key: [], "counts": {"failing": 0}, "hidden_above": {"org": 0},
                   "total": 0, "has_more": false, "limit": 50, "offset": 0}),
        )
    };
    let (hooks_addr, _) = spawn_stub(200, empty("webhooks"), None).await;
    let (deliveries_addr, _) = spawn_stub(200, empty("deliveries"), None).await;
    let hooks: &[&str] = &["webhook", "list", "--org", ORG];
    let deliveries: &[&str] = &["webhook", "deliveries", "list", HOOK, "--workspace", WS];
    for (addr, args, header) in [
        (
            &hooks_addr,
            hooks,
            "id,scope,relation,state,state_reason,description,events,url_host,\
             health_last_outcome,created_at",
        ),
        (
            &deliveries_addr,
            deliveries,
            "id,event_id,event,kind,status,status_code,attempt,created_at",
        ),
    ] {
        for format in ["table", "csv"] {
            let mut argv = vec!["--format", format];
            argv.extend_from_slice(args);
            let out = run(addr, &argv).await;
            let text = success(&out, format);
            if format == "csv" {
                assert_eq!(text.trim_end(), header, "{text}");
            } else {
                for column in header.split(',') {
                    assert!(text.contains(column), "{column}:\n{text}");
                }
            }
            for absent in ["total", "has_more", "counts", "hidden_above", "offset"] {
                assert!(!text.contains(absent), "{format} {absent}:\n{text}");
            }
            assert!(
                stderr(&out).contains("total: 0, has_more: false"),
                "{format}: {}",
                stderr(&out)
            );
            argv.insert(0, "--quiet");
            let out = run(addr, &argv).await;
            assert_eq!(success(&out, "quiet"), "", "{format} --quiet");
            assert!(!stderr(&out).contains("total:"), "{}", stderr(&out));
        }
    }
}

/// A full signing secret planted in any result string is redacted in every
/// format; the masked form is kept.
#[tokio::test]
async fn planted_secrets_are_redacted_in_every_format() {
    let mut row = webhook_row();
    row["description"] = json!(format!("old {LEAK_SECRET}"));
    row["verification"]["last_attempt"] = json!({"note": LEAK_SECRET});
    let (details_addr, _) = spawn_stub(200, ok(&json!({"webhook": row})), None).await;
    let excerpt = format!("{{\"echo\":\"{LEAK_SECRET}\"}}");
    let (delivery_addr, _) = spawn_stub(200, delivery_details(&excerpt), None).await;
    for format in ALL_FORMATS {
        let out = run(
            &details_addr,
            &[
                "--format",
                format,
                "webhook",
                "details",
                HOOK,
                "--workspace",
                WS,
            ],
        )
        .await;
        let text = success(&out, format);
        assert!(!text.contains("MARKERLEAKTOKEN"), "{format}:\n{text}");
        assert!(text.contains("whsec_[redacted]"), "{format}:\n{text}");
        assert!(text.contains("whsec_****a1b2"), "{format}:\n{text}");
        let out = run(
            &delivery_addr,
            &[
                "--format",
                format,
                "webhook",
                "deliveries",
                "details",
                HOOK,
                DELIVERY,
                "--workspace",
                WS,
            ],
        )
        .await;
        let text = success(&out, format);
        assert!(!text.contains("MARKERLEAKTOKEN"), "{format}:\n{text}");
    }
}

/// An explicit empty relation is refused before any request.
#[tokio::test]
async fn an_empty_relation_is_refused() {
    let (addr, seen) = spawn_stub(200, list_response(), None).await;
    for flag in [["--relation", ""], ["--relation", ","]] {
        let mut argv = vec!["webhook", "list", "--org", ORG];
        argv.extend(flag);
        let out = run(&addr, &argv).await;
        assert!(!out.status.success(), "{argv:?}: {}", stdout(&out));
    }
    assert_eq!(seen.count(), 0);
}

/// Table and CSV list the wildcards and their expansion; a catalogue
/// without `categories` is an error in every format.
#[tokio::test]
async fn events_list_wildcards_and_refuse_a_catalogue_without_categories() {
    let (addr, _) = spawn_stub(200, catalogue(), None).await;
    for format in ["table", "csv"] {
        let out = run(
            &addr,
            &["--format", format, "webhook", "events", "--share", SHARE],
        )
        .await;
        let text = success(&out, format);
        assert!(
            text.contains("wildcard") && text.contains("file.*"),
            "{format}:\n{text}"
        );
    }
    let (bare, _) = spawn_stub(200, ok(&json!({"catalog_version": "1"})), None).await;
    for format in ALL_FORMATS {
        let out = run(
            &bare,
            &["--format", format, "webhook", "events", "--share", SHARE],
        )
        .await;
        assert!(!out.status.success(), "{format}");
        assert!(
            stderr(&out).contains("categories"),
            "{format}: {}",
            stderr(&out)
        );
        assert!(!stdout(&out).contains("\"events\""), "{format}");
    }
}

/// A caller who cannot view a scope's limits still sees the capability flag
/// and the permissions, in every format.
#[tokio::test]
async fn restricted_limits_keep_the_entitlement_flag() {
    let restricted = ok(&json!({
        "limits": {"entitled": false},
        "permissions": {"can_view": false, "can_create": false}
    }));
    let (addr, _) = spawn_stub(200, restricted, None).await;
    for format in ALL_FORMATS {
        let out = run(
            &addr,
            &["--format", format, "webhook", "limits", "--workspace", WS],
        )
        .await;
        let text = success(&out, format);
        if format == "json" {
            let v: Value = serde_json::from_str(&text).expect("json");
            assert_eq!(v["limits"]["entitled"], false);
            assert_eq!(v["permissions"]["can_view"], false);
            assert_eq!(v["permissions"]["can_create"], false);
        } else {
            // Each field is read WITH its own value, never as independent
            // substrings.
            for field in ["entitled", "can_view", "can_create"] {
                assert_eq!(
                    rendered_value(format, &text, field).as_deref(),
                    Some("false"),
                    "{format}: {field}\n{text}"
                );
            }
        }
    }
}

/// The value rendered for `field` in single-object `markdown`, `table` or
/// `csv` output.
fn rendered_value(format: &str, text: &str, field: &str) -> Option<String> {
    let column = |header: Vec<&str>, row: Vec<&str>| {
        let idx = header.iter().position(|h| *h == field)?;
        row.get(idx).map(|v| (*v).to_owned())
    };
    match format {
        "markdown" => {
            let label = format!("- **{field}:** ");
            text.lines()
                .find_map(|l| l.strip_prefix(&label))
                .map(|v| v.trim().to_owned())
        }
        "csv" => {
            let mut lines = text.lines();
            let header = lines.next()?.split(',').collect();
            column(header, lines.next()?.split(',').collect())
        }
        "table" => {
            let cells = |line: &str| -> Vec<String> {
                let parts: Vec<&str> = line.split('|').map(str::trim).collect();
                parts[1..parts.len().saturating_sub(1)]
                    .iter()
                    .map(|c| (*c).to_owned())
                    .collect()
            };
            let mut rows = text.lines().filter(|l| l.starts_with('|')).map(cells);
            let header = rows.next()?;
            let row = rows.next()?;
            column(
                header.iter().map(String::as_str).collect(),
                row.iter().map(String::as_str).collect(),
            )
        }
        _ => None,
    }
}

#[tokio::test]
async fn delete_confirms_first() {
    let (addr, seen) = spawn_stub(200, ok(&json!({})), None).await;
    let out = run(&addr, &["webhook", "delete", HOOK, "--workspace", WS]).await;
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("--yes") && err.contains("delivery log"),
        "{err}"
    );
    assert_eq!(seen.count(), 0);
}

/// A single-endpoint answer whose endpoint is in `state`.
fn single_in_state(state: &str) -> String {
    let mut row = webhook_row();
    row["state"] = json!(state);
    ok(&json!({"webhook": row}))
}

#[tokio::test]
async fn verify_without_a_code_says_it_is_asynchronous() {
    let (addr, _) = spawn_stub(200, single_in_state("pending_verification"), None).await;
    let out = run(&addr, &["webhook", "verify", HOOK, "--workspace", WS]).await;
    success(&out, "verify");
    let err = stderr(&out);
    assert!(err.contains("asynchronous"), "{err}");
    assert!(
        err.contains(&format!(
            "fastio webhook verify {HOOK} --workspace {WS} --code=<challenge>"
        )),
        "{err}"
    );
    // Already active: nothing is pending, so no notice.
    let (active, _) = spawn_stub(200, single(), None).await;
    let out = run(&active, &["webhook", "verify", HOOK, "--workspace", WS]).await;
    success(&out, "verify (active)");
    assert!(!stderr(&out).contains("asynchronous"), "{}", stderr(&out));
    let out = run(
        &addr,
        &["webhook", "verify", HOOK, "--workspace", WS, "--code", CODE],
    )
    .await;
    success(&out, "verify --code");
    assert!(!stderr(&out).contains("asynchronous"));
    assert!(!stderr(&out).contains(CODE) && !stdout(&out).contains(CODE));
}

#[tokio::test]
async fn test_exit_code_follows_delivery() {
    let failed = ok(
        &json!({"delivered": false, "status_code": 500, "latency_ms": 12,
                            "error": "http_status"}),
    );
    let (addr, _) = spawn_stub(200, failed, None).await;
    let out = run(&addr, &["webhook", "test", HOOK, "--workspace", WS]).await;
    assert!(!out.status.success());
    assert!(stderr(&out).contains("HTTP 500"), "{}", stderr(&out));
    let unknown = ok(&json!({"status_code": 200}));
    let (addr, _) = spawn_stub(200, unknown, None).await;
    let out = run(&addr, &["webhook", "test", HOOK, "--workspace", WS]).await;
    assert!(!out.status.success());
    assert!(stderr(&out).contains("unknown"), "{}", stderr(&out));
}

/// The third-party excerpt reaches the terminal without control characters.
#[tokio::test]
async fn delivery_excerpts_are_sanitized_for_the_terminal() {
    let (addr, _) = spawn_stub(
        200,
        delivery_details("bad \u{1b}[31mred\u{1b}[0m \u{202e}gnp.exe <script>x</script>"),
        None,
    )
    .await;
    for format in ["table", "markdown", "csv"] {
        let out = run(
            &addr,
            &[
                "--format",
                format,
                "webhook",
                "deliveries",
                "details",
                HOOK,
                DELIVERY,
                "--workspace",
                WS,
            ],
        )
        .await;
        let text = success(&out, format);
        assert!(!text.contains('\u{1b}'), "{format}: {text:?}");
        assert!(!text.contains('\u{202e}'), "{format}: {text:?}");
    }
}

#[tokio::test]
async fn bad_ids_are_refused_before_any_request() {
    let (addr, seen) = spawn_stub(200, single(), None).await;
    for argv in [
        args(&["webhook", "details", "wh/../x", "--workspace", WS]),
        args(&["webhook", "details", "wh%2F..", "--workspace", WS]),
        args(&["webhook", "details", HOOK, "--workspace", "123"]),
        args(&["webhook", "list", "--org", "1/../2"]),
        args(&[
            "webhook",
            "deliveries",
            "details",
            HOOK,
            "d/../x",
            "--workspace",
            WS,
        ]),
        args(&[
            "webhook",
            "deliveries",
            "resend",
            HOOK,
            "..",
            "--workspace",
            WS,
        ]),
        args(&[
            "webhook",
            "create",
            "--workspace",
            WS,
            "--url",
            URL,
            "--events",
            "file.uploaded,",
        ]),
        args(&[
            "webhook",
            "create",
            "--workspace",
            WS,
            "--url",
            " ",
            "--events",
            "file.uploaded",
        ]),
        // Route words are never ids.
        args(&["webhook", "details", "list", "--workspace", WS]),
        args(&["webhook", "pause", "events", "--workspace", WS]),
        args(&[
            "webhook",
            "deliveries",
            "details",
            HOOK,
            "stats",
            "--workspace",
            WS,
        ]),
        args(&[
            "webhook",
            "deliveries",
            "resend",
            HOOK,
            "list",
            "--workspace",
            WS,
        ]),
        // The delivery event filter takes one event type, never a wildcard.
        args(&[
            "webhook",
            "deliveries",
            "list",
            HOOK,
            "--workspace",
            WS,
            "--event",
            "file.*",
        ]),
    ] {
        let out = run_owned(&addr, &argv).await;
        assert!(!out.status.success(), "{argv:?}");
        assert!(!stderr(&out).contains("MARKERURL"), "{argv:?}");
    }
    assert_eq!(seen.count(), 0);
}

/// A paste-back code may start with `-` or `--` (base64url): in the attached
/// `--code=<challenge>` form it is taken as the value, sent once, and never
/// echoed.
#[tokio::test]
async fn hyphen_leading_codes_are_accepted_and_never_echoed() {
    for code in ["-xMARKERCODE_abc", "--xMARKERCODE_abc"] {
        let (addr, seen) = spawn_stub(200, single(), None).await;
        let attached = format!("--code={code}");
        let out = run(
            &addr,
            &["webhook", "verify", HOOK, "--workspace", WS, &attached],
        )
        .await;
        success(&out, code);
        assert_eq!(
            form(&seen.only().body).get("code").map(String::as_str),
            Some(code)
        );
        assert!(!stdout(&out).contains("MARKERCODE"), "{code}");
        assert!(!stderr(&out).contains("MARKERCODE"), "{code}");
    }
}

/// A `--code` with its value missing never swallows the next flag: the
/// following `--token VALUE` is not taken as the code, nothing is sent, and
/// the credential is not shown.
#[tokio::test]
async fn a_missing_code_value_never_consumes_the_next_flag() {
    let (addr, seen) = spawn_stub(200, single(), None).await;
    let out = run(
        &addr,
        &[
            "webhook",
            "verify",
            HOOK,
            "--workspace",
            WS,
            "--code",
            "--token",
            "MARKERTOKENVALUE",
        ],
    )
    .await;
    assert!(!out.status.success());
    assert_eq!(seen.count(), 0);
    let err = stderr(&out);
    assert!(err.contains("--code"), "{err}");
    assert!(!err.contains("MARKERTOKENVALUE"), "{err}");
    assert!(!stdout(&out).contains("MARKERTOKENVALUE"));
}

/// A response without its documented wrapper is never shown as a success.
#[tokio::test]
async fn a_response_without_its_wrapper_is_an_error() {
    let empty = ok(&json!({}));
    for argv in [
        args(&["webhook", "details", HOOK, "--workspace", WS]),
        args(&[
            "webhook",
            "update",
            HOOK,
            "--workspace",
            WS,
            "--description",
            "x",
        ]),
        args(&["webhook", "verify", HOOK, "--workspace", WS]),
        args(&["webhook", "pause", HOOK, "--workspace", WS]),
        args(&["webhook", "resume", HOOK, "--workspace", WS]),
        args(&["webhook", "deliveries", "stats", HOOK, "--workspace", WS]),
        args(&[
            "webhook",
            "deliveries",
            "details",
            HOOK,
            DELIVERY,
            "--workspace",
            WS,
        ]),
        args(&[
            "webhook",
            "deliveries",
            "resend",
            HOOK,
            DELIVERY,
            "--workspace",
            WS,
        ]),
    ] {
        let (addr, _) = spawn_stub(200, empty.clone(), None).await;
        let mut full = args(&["--format", "json"]);
        full.extend(argv.iter().cloned());
        let out = run_owned(&addr, &full).await;
        assert!(!out.status.success(), "{argv:?}");
        let err = stderr(&out);
        assert!(err.contains("could not be confirmed"), "{argv:?}: {err}");
        // Resend: the ORIGINAL delivery id is never shown as the queued one.
        assert!(!stdout(&out).contains(DELIVERY), "{argv:?}");
    }
}

/// A resend is confirmed only by a NEW delivery row: an empty `delivery`, or
/// one carrying the requested delivery's own id, is never shown as queued.
#[tokio::test]
async fn a_resend_without_a_new_delivery_id_is_not_confirmed() {
    let resend = args(&[
        "--format",
        "json",
        "webhook",
        "deliveries",
        "resend",
        HOOK,
        DELIVERY,
        "--workspace",
        WS,
    ]);
    for delivery in [
        json!({}),
        json!({"id": ""}),
        json!({"id": DELIVERY, "kind": "resend", "status": "pending"}),
    ] {
        let (addr, seen) = spawn_stub(200, ok(&json!({"delivery": delivery})), None).await;
        let out = run_owned(&addr, &resend).await;
        assert!(!out.status.success(), "{delivery}");
        assert_eq!(seen.count(), 1, "{delivery} must not be retried");
        let err = stderr(&out);
        assert!(err.contains("could not be confirmed"), "{delivery}: {err}");
        assert!(err.contains("--kind resend"), "{err}");
        assert!(!stdout(&out).contains(DELIVERY), "{delivery}");
    }
}

// ─── refusals ────────────────────────────────────────────────────────────────

/// Every documented refusal prints its hint (reasons, never codes).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn every_refusal_reason_prints_its_hint() {
    let create = args(&[
        "webhook",
        "create",
        "--workspace",
        WS,
        "--url",
        URL,
        "--events",
        "file.uploaded",
    ]);
    let resend = args(&[
        "webhook",
        "deliveries",
        "resend",
        HOOK,
        DELIVERY,
        "--workspace",
        WS,
    ]);
    let verify_code = args(&["webhook", "verify", HOOK, "--workspace", WS, "--code", CODE]);
    let cases: Vec<(u16, Value, Vec<String>, &str)> = vec![
        (
            403,
            json!({"reason": "plan_required"}),
            create.clone(),
            "fastio webhook limits",
        ),
        (
            403,
            json!({"reason": "webhook_limit_reached", "limit": 10, "limit_scope": "scope"}),
            create.clone(),
            "endpoint limit",
        ),
        (
            406,
            json!({"reason": "url_rejected", "detail": "bad_port"}),
            create.clone(),
            "443",
        ),
        (
            406,
            json!({"reason": "event_not_available", "events": ["share.created"]}),
            create.clone(),
            "fastio webhook events",
        ),
        (
            409,
            json!({"reason": "unverified"}),
            args(&["webhook", "test", HOOK, "--workspace", WS]),
            "--code",
        ),
        (
            406,
            json!({"reason": "event_not_available", "events": ["https://x/MARKERURL"]}),
            args(&[
                "webhook",
                "update",
                HOOK,
                "--org",
                ORG,
                "--events",
                "share.created",
            ]),
            "The server named events",
        ),
        (
            409,
            json!({"reason": "paused"}),
            resend.clone(),
            "fastio webhook details",
        ),
        (
            409,
            json!({"reason": "paused"}),
            args(&["webhook", "resume", HOOK, "--workspace", WS]),
            "cannot be resumed by hand",
        ),
        (
            403,
            json!({"reason": "paused_by_ancestor"}),
            args(&["webhook", "resume", HOOK, "--share", SHARE]),
            "that level or above",
        ),
        (
            403,
            json!({"reason": "service_account_not_permitted"}),
            args(&["webhook", "list", "--workspace", WS]),
            "Service accounts cannot",
        ),
        (
            403,
            json!({"reason": "tool_disabled"}),
            create.clone(),
            "admin tools are turned off",
        ),
        (
            406,
            json!({"reason": "verification_failed", "detail": "code_mismatch"}),
            verify_code.clone(),
            "does not match",
        ),
        (
            406,
            json!({"reason": "verification_failed", "detail": "code_expired"}),
            verify_code.clone(),
            "expired",
        ),
        (
            409,
            json!({"reason": "not_resendable"}),
            resend.clone(),
            "cannot be resent",
        ),
        (
            409,
            json!({"reason": "in_progress"}),
            resend.clone(),
            "still being retried",
        ),
        (
            404,
            json!({"reason": "webhook_not_found"}),
            args(&["webhook", "details", HOOK, "--share", SHARE]),
            "never from below",
        ),
        (
            404,
            json!({"reason": "delivery_not_found"}),
            args(&[
                "webhook",
                "deliveries",
                "details",
                HOOK,
                DELIVERY,
                "--workspace",
                WS,
            ]),
            "30 days",
        ),
        (
            403,
            json!({"reason": "admin_required"}),
            args(&["webhook", "list", "--workspace", WS]),
            "Service accounts",
        ),
        (
            406,
            json!({"reason": "scope_not_supported"}),
            create.clone(),
            "org-owned",
        ),
    ];
    for (status, params, argv, needle) in cases {
        let (addr, seen) = spawn_stub(status, refusal("Refused.", &params), None).await;
        let out = run_owned(&addr, &argv).await;
        assert!(!out.status.success(), "{params}");
        assert_eq!(seen.count(), 1, "{params}");
        let err = stderr(&out);
        assert!(err.contains("hint:"), "{params}: {err}");
        assert!(err.contains(needle), "{params}: {err}");
        assert!(err.contains(&format!("HTTP {status}")), "{params}: {err}");
        // The relayed parameters render on their own lines.
        if params.get("limit").is_some() {
            assert!(err.contains("param limit: 10"), "{params}: {err}");
            assert!(err.contains("param limit_scope: scope"), "{params}: {err}");
        }
        if params["events"][0] == "share.created" {
            assert!(err.contains("param events:"), "{params}: {err}");
            assert!(err.contains("share.created"), "{params}: {err}");
        }
        for word in ["Free", "Business", "Enterprise", "upgrade"] {
            assert!(!err.contains(word), "{params}: {err}");
        }
        assert!(!err.contains(CODE) && !err.contains("MARKERURL"), "{err}");
    }
}

/// A throttled call (429 `rate_limited` / `test_throttled`) fails once with
/// the wait and its own hint, and is not retried.
#[tokio::test]
async fn throttled_calls_fail_once_with_the_wait() {
    let test_hint = "Test deliveries to one endpoint are throttled";
    let rate_hint = "Too many requests for this endpoint";
    for (reason, argv, hint, other) in [
        (
            "test_throttled",
            args(&["webhook", "test", HOOK, "--workspace", WS]),
            test_hint,
            rate_hint,
        ),
        (
            "rate_limited",
            args(&["webhook", "verify", HOOK, "--workspace", WS]),
            rate_hint,
            test_hint,
        ),
        (
            "rate_limited",
            args(&[
                "webhook",
                "deliveries",
                "resend",
                HOOK,
                DELIVERY,
                "--workspace",
                WS,
            ]),
            rate_hint,
            test_hint,
        ),
    ] {
        let (addr, seen) =
            spawn_stub(429, refusal("Slow down.", &json!({"reason": reason})), None).await;
        let out = run_owned(&addr, &argv).await;
        assert!(!out.status.success(), "{argv:?}");
        assert_eq!(seen.count(), 1, "{argv:?} must not be retried");
        let err = stderr(&out);
        assert!(
            err.to_lowercase().contains("retry after"),
            "{argv:?}: {err}"
        );
        assert!(err.contains(hint), "{argv:?}: {err}");
        assert!(!err.contains(other), "{argv:?}: {err}");
        assert!(!err.contains("rate limit window"), "{argv:?}: {err}");
    }
}

/// A refusal without a documented webhook reason gets only the status hint,
/// even when its numeric code means something to another feature.
#[tokio::test]
async fn unknown_refusals_never_borrow_a_code_keyed_hint() {
    let body = json!({"result": "no", "error": {"code": 10587, "text": "No.",
                       "params": {"reason": "admin_needed"}}})
    .to_string();
    let (addr, _) = spawn_stub(403, body, None).await;
    let out = run(&addr, &["webhook", "details", HOOK, "--workspace", WS]).await;
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("admin_needed"), "{err}");
    assert!(!err.contains("auth verify"), "{err}");
}

/// A failed test relays only a documented error class, never server text.
#[tokio::test]
async fn test_errors_are_relayed_only_as_documented_classes() {
    for (error, shown) in [
        ("unreachable", "unreachable"),
        (
            "see https://192.0.2.1/MARKERERR \u{1b}[31m",
            "unrecognised_error",
        ),
    ] {
        let body = ok(&json!({"delivered": false, "status_code": null,
                              "latency_ms": null, "error": error}));
        let (addr, _) = spawn_stub(200, body, None).await;
        for format in ALL_FORMATS {
            let out = run(
                &addr,
                &[
                    "--format",
                    format,
                    "webhook",
                    "test",
                    HOOK,
                    "--workspace",
                    WS,
                ],
            )
            .await;
            assert!(!out.status.success(), "{format}");
            let (text, err) = (stdout(&out), stderr(&out));
            assert!(err.contains(shown), "{format}: {err}");
            assert!(text.contains(shown), "{format}: {text}");
            for leak in ["MARKERERR", "\u{1b}"] {
                assert!(!err.contains(leak) && !text.contains(leak), "{format}");
            }
        }
    }
}

/// Only allowlisted refusal parameters are shown: a URL, secret or code in
/// the server's params or message never is.
#[tokio::test]
async fn refusals_never_echo_a_url_secret_or_code() {
    let params = json!({
        "reason": "url_rejected",
        "detail": "private_address",
        "url": URL,
        "secret": LEAK_SECRET,
        "code": CODE,
    });
    let (addr, _) = spawn_stub(
        406,
        refusal(
            &format!("The URL {URL} is private (signed with {LEAK_SECRET})"),
            &params,
        ),
        None,
    )
    .await;
    for argv in [
        args(&[
            "webhook",
            "create",
            "--workspace",
            WS,
            "--url",
            URL,
            "--events",
            "file.uploaded",
        ]),
        args(&[
            "-vvv",
            "webhook",
            "verify",
            HOOK,
            "--workspace",
            WS,
            "--code",
            CODE,
        ]),
        args(&["webhook", "update", HOOK, "--workspace", WS, "--url", URL]),
    ] {
        let out = run_owned(&addr, &argv).await;
        assert!(!out.status.success());
        let err = stderr(&out);
        for marker in ["MARKERURL", "MARKERLEAKTOKEN", CODE] {
            assert!(!err.contains(marker), "{argv:?}: {marker} in\n{err}");
        }
        assert!(err.contains("private_address"), "{err}");
        assert!(err.contains("publicly reachable"), "{err}");
    }
    // A secret-shaped token in a RELAYED field (an events entry, the detail,
    // the limit scope) is dropped; the other entries still are relayed.
    let relayed = json!({
        "reason": "event_not_available",
        "detail": LEAK_SECRET,
        "limit_scope": LEAK_SECRET,
        "events": ["file.uploaded", LEAK_SECRET],
    });
    let (addr, _) = spawn_stub(406, refusal("not available", &relayed), None).await;
    let out = run_owned(
        &addr,
        &args(&[
            "webhook",
            "create",
            "--workspace",
            WS,
            "--url",
            URL,
            "--events",
            "file.uploaded",
        ]),
    )
    .await;
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(!err.contains("MARKERLEAKTOKEN"), "{err}");
    assert!(!stdout(&out).contains("MARKERLEAKTOKEN"));
    assert!(err.contains("file.uploaded"), "{err}");
    assert!(err.contains("fastio webhook events"), "{err}");
}

// ─── the one-time secret ─────────────────────────────────────────────────────

fn create_args(secret_file: Option<&str>) -> Vec<String> {
    let mut argv = args(&[
        "webhook",
        "create",
        "--workspace",
        WS,
        "--url",
        URL,
        "--events",
        "file.uploaded",
    ]);
    if let Some(path) = secret_file {
        argv.extend(args(&["--secret-file", path]));
    }
    argv
}

fn rotate_args(secret_file: Option<&str>) -> Vec<String> {
    let mut argv = args(&["webhook", "rotate-secret", HOOK, "--workspace", WS]);
    if let Some(path) = secret_file {
        argv.extend(args(&["--secret-file", path]));
    }
    argv
}

/// The secret appears exactly once on stdout in every format (last in JSON),
/// never on stderr.
#[tokio::test]
async fn the_secret_is_printed_once_in_every_format() {
    let (addr, _) = spawn_stub(200, created(), None).await;
    for base in [create_args(None), rotate_args(None)] {
        for format in ALL_FORMATS {
            let mut argv = args(&["--format", format]);
            argv.extend(base.iter().cloned());
            let out = run_owned(&addr, &argv).await;
            let text = success(&out, format);
            assert_eq!(
                text.matches(SECRET).count(),
                1,
                "{format} {base:?}:\n{text}"
            );
            assert!(!stderr(&out).contains(SECRET), "{format}");
            assert!(stderr(&out).contains("shown only once"), "{format}");
            assert!(!text.contains("UNVETTED"), "{format}");
            if format == "json" {
                let v: Value = serde_json::from_str(&text).expect("json");
                let obj = v.as_object().expect("object");
                assert_eq!(obj.keys().next_back().map(String::as_str), Some("secret"));
                assert_eq!(obj["secret_masked"], "whsec_****a1b2");
            }
            if format == "table" {
                assert!(
                    text.lines().any(|l| l == format!("secret: {SECRET}")),
                    "{text}"
                );
            }
        }
    }
}

#[tokio::test]
async fn secret_file_is_new_0600_and_keeps_stdout_clean() {
    let dir = scratch("secret-file");
    for (i, base) in [create_args, rotate_args].into_iter().enumerate() {
        let path = dir.join(format!("hook-{i}.secret"));
        let path_str = path.to_str().expect("utf-8 path");
        let (addr, _) = spawn_stub(200, created(), None).await;
        let out = run_owned(&addr, &base(Some(path_str))).await;
        let text = success(&out, "--secret-file");
        assert!(!text.contains(SECRET), "{text}");
        assert!(!stderr(&out).contains(SECRET));
        assert!(text.contains("secret_file"), "{text}");
        assert_eq!(std::fs::read_to_string(&path).expect("read secret"), SECRET);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{mode:o}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn secret_file_is_never_clobbered() {
    let dir = scratch("no-clobber");
    let path = dir.join("existing.secret");
    std::fs::write(&path, "the earlier secret").expect("seed");
    let path_str = path.to_str().expect("utf-8 path");
    let (addr, seen) = spawn_stub(200, created(), None).await;
    for argv in [create_args(Some(path_str)), rotate_args(Some(path_str))] {
        let out = run_owned(&addr, &argv).await;
        assert!(!out.status.success(), "{argv:?}");
    }
    assert_eq!(seen.count(), 0, "refused before any request");
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        "the earlier secret"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn quiet_and_fields_are_refused_on_secret_bearing_calls() {
    let (addr, seen) = spawn_stub(200, created(), None).await;
    for global in [&["--quiet"][..], &["--fields", "id"]] {
        for base in [create_args(None), rotate_args(None)] {
            let mut argv = args(global);
            argv.extend(base);
            let out = run_owned(&addr, &argv).await;
            assert!(!out.status.success(), "{argv:?}");
            assert!(stderr(&out).contains("once"), "{}", stderr(&out));
        }
    }
    assert_eq!(seen.count(), 0);
}

/// With `--secret-file`, `--quiet` and `--fields` are allowed: the secret goes
/// only to the file, `--quiet` silences stdout, `--fields` shapes it.
#[tokio::test]
async fn quiet_and_fields_are_allowed_with_a_secret_file() {
    let dir = scratch("quiet-file");
    for (i, global) in [&["--quiet"][..], &["--fields", "id"]].iter().enumerate() {
        for (j, base) in [create_args, rotate_args].into_iter().enumerate() {
            let path = dir.join(format!("hook-{i}-{j}.secret"));
            let path_str = path.to_str().expect("utf-8 path");
            let (addr, seen) = spawn_stub(200, created(), None).await;
            let mut argv = args(&["--format", "json"]);
            argv.extend(args(global));
            argv.extend(base(Some(path_str)));
            let out = run_owned(&addr, &argv).await;
            let text = success(&out, &argv.join(" "));
            assert_eq!(seen.count(), 1);
            assert!(!text.contains(SECRET), "{argv:?}: {text}");
            assert!(!stderr(&out).contains(SECRET), "{argv:?}");
            assert_eq!(std::fs::read_to_string(&path).expect("read"), SECRET);
            if global[0] == "--quiet" {
                assert!(text.trim().is_empty(), "{argv:?}: {text}");
            } else {
                let v: Value = serde_json::from_str(&text).expect("json");
                assert_eq!(v, json!({"id": HOOK}), "{argv:?}");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A secret that is not at the top level is not accepted: the command fails
/// with recovery text, prints no secret, and removes the reserved file.
#[tokio::test]
async fn a_nested_or_missing_secret_is_an_error() {
    let dir = scratch("nested");
    let path = dir.join("hook.secret");
    let path_str = path.to_str().expect("utf-8 path");
    let nested = ok(&json!({"webhook": {"id": HOOK, "secret": SECRET}}));
    for (argv, needle) in [
        (
            create_args(Some(path_str)),
            "did not include its signing secret",
        ),
        (
            rotate_args(Some(path_str)),
            "was rotated, but the response did not include the new secret",
        ),
    ] {
        let (addr, seen) = spawn_stub(200, nested.clone(), None).await;
        let out = run_owned(&addr, &argv).await;
        assert!(!out.status.success(), "{argv:?}");
        assert_eq!(seen.count(), 1);
        let err = stderr(&out);
        assert!(err.contains(needle), "{argv:?}: {err}");
        assert!(err.contains("rotate-secret"), "{err}");
        assert!(!err.contains(SECRET) && !stdout(&out).contains(SECRET));
        assert!(
            !path.exists(),
            "{argv:?}: the reserved file must be removed"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The secret file is created BEFORE the request, and removed again when
/// the call fails or its outcome is unknown.
#[tokio::test]
async fn secret_file_is_reserved_before_the_request_and_removed_on_failure() {
    let dir = scratch("reserve");
    let path = dir.join("hook.secret");
    let path_str = path.to_str().expect("utf-8 path");
    for (status, body) in [
        (502, "<html>bad gateway</html>".to_owned()),
        (
            403,
            refusal("Not available.", &json!({"reason": "plan_required"})),
        ),
    ] {
        for argv in [create_args(Some(path_str)), rotate_args(Some(path_str))] {
            let (addr, seen) =
                spawn_stub_observing(status, body.clone(), None, Some(path.clone())).await;
            let out = run_owned(&addr, &argv).await;
            assert!(!out.status.success(), "{status} {argv:?}");
            assert_eq!(seen.observed(), vec![true], "{status} {argv:?}");
            assert!(!path.exists(), "{status} {argv:?}: must be removed");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Mints and one-shot calls go out once: no retry after a gateway error, no
/// redirect followed (307 or 308), and the error says how to find out what
/// happened.
#[tokio::test]
async fn single_attempt_calls_are_never_retried_or_redirected() {
    let cases: Vec<(Vec<String>, &str)> = vec![
        (create_args(None), "may have been created"),
        (rotate_args(None), "may have been rotated"),
        (
            args(&["webhook", "update", HOOK, "--workspace", WS, "--url", URL]),
            "may have been applied",
        ),
        (
            args(&["webhook", "verify", HOOK, "--workspace", WS]),
            "may have been sent",
        ),
        (
            args(&["webhook", "verify", HOOK, "--workspace", WS, "--code", CODE]),
            "may have been accepted",
        ),
        (
            args(&["webhook", "test", HOOK, "--workspace", WS]),
            "may have been sent",
        ),
        (
            args(&[
                "webhook",
                "deliveries",
                "resend",
                HOOK,
                DELIVERY,
                "--workspace",
                WS,
            ]),
            "may have been queued",
        ),
    ];
    for (argv, needle) in cases {
        let (addr, seen) = spawn_stub(502, "<html>bad gateway</html>".to_owned(), None).await;
        let out = run_owned(&addr, &argv).await;
        assert!(!out.status.success(), "{argv:?}");
        assert_eq!(seen.count(), 1, "{argv:?} must not be retried");
        let err = stderr(&out);
        assert!(err.contains(needle), "{argv:?}: {err}");
        assert!(!err.contains(CODE) && !err.contains("MARKERURL"), "{err}");

        for status in [307, 308] {
            let (addr, seen) = spawn_stub(status, String::new(), Some("/elsewhere/")).await;
            let out = run_owned(&addr, &argv).await;
            assert!(!out.status.success(), "{status} {argv:?}");
            assert_eq!(
                seen.count(),
                1,
                "{status} {argv:?} must not follow a redirect"
            );
        }
    }
}

/// A 503 the server documents as refused before any effect is a plain
/// refusal with its hint, never an unknown outcome; a bare 503 (no reason),
/// that reason on another status, or a per-field (array) `params` stays
/// unknown, without the availability hint. Either way the call is sent once.
#[tokio::test]
async fn refused_before_effect_503s_are_plain_refusals() {
    let cases: Vec<(Vec<String>, &str)> = vec![
        (create_args(None), "may have been created"),
        (rotate_args(None), "may have been rotated"),
        (
            args(&["webhook", "update", HOOK, "--workspace", WS, "--url", URL]),
            "may have been applied",
        ),
    ];
    for (argv, unknown) in cases {
        for reason in [
            "temporarily_unavailable",
            "limits_unavailable",
            "secret_unavailable",
        ] {
            let body = refusal("Unavailable.", &json!({"reason": reason}));
            let (addr, seen) = spawn_stub(503, body, None).await;
            let out = run_owned(&addr, &argv).await;
            assert!(!out.status.success(), "{reason} {argv:?}");
            assert_eq!(seen.count(), 1, "{reason} {argv:?} must not be retried");
            let err = stderr(&out);
            assert!(
                err.contains("temporarily unavailable. Try again later"),
                "{reason} {argv:?}: {err}"
            );
            assert!(!err.contains(unknown), "{reason} {argv:?}: {err}");
            assert!(!err.contains("MARKERURL"), "{err}");
        }
        let (addr, seen) = spawn_stub(503, "<html>unavailable</html>".to_owned(), None).await;
        let out = run_owned(&addr, &argv).await;
        assert!(!out.status.success(), "{argv:?}");
        assert_eq!(seen.count(), 1, "{argv:?} must not be retried");
        let err = stderr(&out);
        assert!(err.contains(unknown), "bare 503 {argv:?}: {err}");
        assert!(!err.contains("temporarily unavailable"), "{err}");

        let mismatched = [
            (
                502,
                refusal(
                    "Unavailable.",
                    &json!({"reason": "temporarily_unavailable"}),
                ),
            ),
            (
                503,
                refusal(
                    "Unavailable.",
                    &json!([
                        {"name": "url", "reason": "temporarily_unavailable"},
                        {"reason": "internal_error"}
                    ]),
                ),
            ),
        ];
        for (status, body) in mismatched {
            let (addr, seen) = spawn_stub(status, body, None).await;
            let out = run_owned(&addr, &argv).await;
            assert!(!out.status.success(), "{status} {argv:?}");
            assert_eq!(seen.count(), 1, "{status} {argv:?} must not be retried");
            let err = stderr(&out);
            assert!(err.contains(unknown), "{status} {argv:?}: {err}");
            assert!(
                !err.contains("temporarily unavailable"),
                "{status} {argv:?}: {err}"
            );
        }
    }
}

/// A wrapper that is present but EMPTY does not confirm the call either.
#[tokio::test]
async fn an_empty_wrapper_is_not_a_confirmation() {
    for (argv, wrapper) in [
        (
            args(&["webhook", "details", HOOK, "--workspace", WS]),
            "webhook",
        ),
        (
            args(&["webhook", "pause", HOOK, "--workspace", WS]),
            "webhook",
        ),
        (
            args(&["webhook", "deliveries", "stats", HOOK, "--workspace", WS]),
            "stats",
        ),
    ] {
        let (addr, _) = spawn_stub(200, ok(&json!({wrapper: {}})), None).await;
        let mut full = args(&["--format", "json"]);
        full.extend(argv.iter().cloned());
        let out = run_owned(&addr, &full).await;
        assert!(!out.status.success(), "{argv:?}");
        assert!(
            stderr(&out).contains("could not be confirmed"),
            "{argv:?}: {}",
            stderr(&out)
        );
    }
}

/// A 200 whose envelope lacks `result` may still have minted.
#[tokio::test]
async fn a_success_status_without_a_result_is_an_unknown_outcome() {
    let garbled = json!({"webhook": webhook_row(), "secret": SECRET}).to_string();
    for (argv, needle) in [
        (create_args(None), "may have been created"),
        (rotate_args(None), "may have been rotated"),
    ] {
        let (addr, seen) = spawn_stub(200, garbled.clone(), None).await;
        let out = run_owned(&addr, &argv).await;
        assert!(!out.status.success(), "{argv:?}");
        assert_eq!(seen.count(), 1);
        assert!(stderr(&out).contains(needle), "{}", stderr(&out));
        assert!(!stderr(&out).contains(SECRET) && !stdout(&out).contains(SECRET));
    }
}

/// At `-vvv`, no verb traces the secret, the code or the receiver URL.
#[tokio::test]
async fn trace_output_never_carries_secrets_codes_or_urls() {
    let dir = scratch("trace");
    let secret_path = dir.join("rotated.secret");
    let secret_file = secret_path.to_str().expect("utf-8 path");
    let markers = [SECRET, CODE, "MARKERURL"];
    for case in verb_cases() {
        let mut argv = args(&["-vvv", "--format", "json"]);
        let rotating = case.argv.iter().any(|a| a == "rotate-secret");
        argv.extend(case.argv.iter().cloned());
        if rotating {
            argv.extend(args(&["--secret-file", secret_file]));
        }
        let (addr, seen) = spawn_stub(200, case.response.clone(), None).await;
        let out = run_owned(&addr, &argv).await;
        let err = stderr(&out);
        assert!(
            err.contains("api request (body not traced)"),
            "{argv:?}: trace not active?\n{err}"
        );
        for marker in markers {
            assert!(
                !err.contains(marker),
                "{argv:?}: {marker} in stderr:\n{err}"
            );
        }
        let text = stdout(&out);
        if case.argv.iter().any(|a| a == "create") {
            assert_eq!(text.matches(SECRET).count(), 1, "{argv:?}");
        } else {
            assert!(!text.contains(SECRET), "{argv:?}:\n{text}");
        }
        assert!(!text.contains(CODE), "{argv:?}");
        // Positive control: the code really was sent when given.
        if case.argv.iter().any(|a| a == "--code") {
            assert_eq!(
                form(&seen.only().body).get("code").map(String::as_str),
                Some(CODE)
            );
        }
    }
    assert_eq!(
        std::fs::read_to_string(&secret_path).expect("rotated secret"),
        SECRET
    );
    let _ = std::fs::remove_dir_all(&dir);
}
