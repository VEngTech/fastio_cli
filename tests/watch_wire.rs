//! End-to-end locks for `fastio watch` and `fastio destination`.
//!
//! These drive the real `fastio` binary against a loopback stub, because the
//! guarantees live in the WIRING, not in any one helper:
//!
//! - every flag reaches the wire with the documented encoding (form bodies,
//!   JSON-array strings, list queries);
//! - list output carries the rows plus `total` / `has_more` in every format,
//!   and never renders a row's nested array as the rows;
//! - a webhook signing secret is printed exactly once, or written to a NEW
//!   `--secret-file` (an existing path is refused before any request);
//! - the Anthropic key is read only from a file (0600 on Unix) or piped stdin and never
//!   appears in output or in a `-vvv` trace;
//! - create / rotate / replace-key / test are sent once (no retry after a
//!   gateway error, no redirect followed);
//! - `destination test` exits non-zero when nothing was delivered;
//! - cap refusals are relayed verbatim (no CLI-added hint), and `url_rejected`
//!   gets a hint per `detail`;
//! - traversal-shaped ids are refused before any request.
//!
//! The isolation measures (throwaway `HOME`, removed proxy variables, explicit
//! loopback `NO_PROXY`) follow `tests/service_account_wire.rs`.

use std::collections::BTreeMap;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

const ORG: &str = "1000000000000000001";
const WS: &str = "1000000000000000002";
const WATCH: &str = "wwabcdefghijklmnopqrstuvwxyz12";
const DEST: &str = "wxabcdefghijklmnopqrstuvwxyz12";
/// A synthetic signing secret in the documented shape.
const SECRET: &str = "whsec_TUFSS0VSLXNpZ25pbmctc2VjcmV0LTMyLWJ5dGVzISE=";
/// A synthetic Anthropic key.
const KEY: &str = "sk-ant-MARKERKEY-0123456789";
/// A receiver URL carrying a capability-like marker.
const URL: &str = "https://hooks.example.com/in/MARKERURL";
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
                400 => "Bad Request",
                403 => "Forbidden",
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

/// A 200 envelope around `response`.
fn ok(response: &Value) -> String {
    json!({"result": "yes", "response": response}).to_string()
}

/// A refusal envelope.
fn refusal(text: &str, params: &Value) -> String {
    json!({"result": "no", "error": {"code": 123_456, "text": text, "params": params}}).to_string()
}

/// A throwaway directory unique to this test process and `tag`.
fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fastio-watch-wire-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// The binary, pointed at `addr`, isolated from the developer's environment.
fn command(addr: &str, args: &[&str]) -> tokio::process::Command {
    let home = std::env::temp_dir().join(format!("fastio-watch-wire-home-{}", std::process::id()));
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

/// Run the binary with `input` piped to stdin.
async fn run_with_stdin(addr: &str, args: &[&str], input: &str) -> Output {
    use tokio::io::AsyncWriteExt as _;
    let mut child = command(addr, args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the fastio binary");
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .await
            .expect("write stdin");
    }
    child.wait_with_output().await.expect("wait for fastio")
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

fn watch_row() -> Value {
    json!({
        "id": WATCH,
        "org_id": ORG,
        "scope": {"type": "workspace", "id": WS, "folder_id": null, "name": "Docs", "folder_name": null},
        "events": ["added", "moved"],
        "destination_id": DEST,
        "target": null,
        "owner": {"user_id": "1111111111111111111", "credential_type": "user", "credential_id": null, "agent_name": null},
        "debounce_seconds": 30,
        "max_wait_seconds": 120,
        "exclude_self": true,
        "state": "active",
        "state_reason": null,
        "expires_at": null,
        "created_at": "2026-12-17T10:00:00Z",
        "can_manage": true
    })
}

fn destination_row() -> Value {
    json!({
        "id": DEST,
        "org_id": ORG,
        "type": "webhook",
        "name": "hook",
        "origin": "user",
        "created_by": {"user_id": "1111111111111111111", "credential_type": "user", "credential_id": null, "agent_name": null},
        "created_at": "2026-12-17T10:00:00Z",
        "url": URL,
        "allowed_agent_ids": ["agent_1", "agent_2"],
        "secret_masked": "whsec_****a1b2",
        "key_set": false,
        "key_last4": null,
        "state": "pending_verification",
        "state_reason": null,
        "can_manage": true
    })
}

// ─── watch ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn watch_create_encodes_every_flag_once() {
    let (addr, seen) = spawn_stub(200, ok(&json!({"watch": watch_row()})), None).await;
    let out = run(
        &addr,
        &[
            "--format",
            "json",
            "watch",
            "create",
            "--workspace",
            WS,
            "--events",
            "added,moved",
            "--folder",
            "fold1",
            "--destination",
            DEST,
            "--debounce",
            "15",
            "--max-wait",
            "60",
            "--exclude-self",
            "false",
            "--session-id",
            "sesn_1",
        ],
    )
    .await;
    let text = success(&out, "watch create");
    let req = seen.only();
    assert_eq!(req.line, format!("POST /workspace/{WS}/watches/"));
    let want: BTreeMap<String, String> = [
        ("events", r#"["added","moved"]"#),
        ("folder_id", "fold1"),
        ("destination_id", DEST),
        ("debounce_seconds", "15"),
        ("max_wait_seconds", "60"),
        ("exclude_self", "false"),
        ("session_id", "sesn_1"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    assert_eq!(form(&req.body), want);
    let v: Value = serde_json::from_str(&text).expect("json output");
    assert_eq!(v["id"], WATCH);
    assert_eq!(v["events"], json!(["added", "moved"]));
}

#[tokio::test]
async fn watch_create_on_a_share_sends_only_what_was_given() {
    let (addr, seen) = spawn_stub(200, ok(&json!({"watch": watch_row()})), None).await;
    let out = run(&addr, &["watch", "create", "--share", WS]).await;
    success(&out, "watch create --share");
    let req = seen.only();
    assert_eq!(req.line, format!("POST /share/{WS}/watches/"));
    assert!(form(&req.body).is_empty(), "{}", req.body);
}

#[tokio::test]
async fn watch_create_refuses_bad_values_before_any_request() {
    let (addr, seen) = spawn_stub(200, ok(&json!({})), None).await;
    for args in [
        &["watch", "create", "--workspace", WS, "--events", "renamed"][..],
        &[
            "watch",
            "create",
            "--workspace",
            WS,
            "--events",
            "added,added",
        ],
        &["watch", "create", "--workspace", WS, "--debounce", "9"],
        &["watch", "create", "--workspace", WS, "--max-wait", "601"],
        &[
            "watch",
            "create",
            "--workspace",
            WS,
            "--debounce",
            "120",
            "--max-wait",
            "60",
        ],
        &["watch", "create", "--workspace", WS, "--share", WS],
        &["watch", "create"],
        &[
            "watch",
            "create",
            "--workspace",
            WS,
            "--exclude-self",
            "maybe",
        ],
    ] {
        let out = run(&addr, args).await;
        assert!(!out.status.success(), "{args:?} must fail");
    }
    assert_eq!(seen.count(), 0);
}

#[tokio::test]
async fn watch_list_encodes_scope_paging_and_org_filters() {
    let page = ok(&json!({"watches": [watch_row()], "total": 1, "has_more": false}));
    let cases: [(&[&str], String); 3] = [
        (
            &["watch", "list", "--workspace", WS],
            format!("GET /workspace/{WS}/watches/list/"),
        ),
        (
            &[
                "watch", "list", "--share", WS, "--limit", "200", "--offset", "400",
            ],
            format!("GET /share/{WS}/watches/list/?limit=200&offset=400"),
        ),
        (
            &[
                "watch",
                "list",
                "--org-id",
                ORG,
                "--destination",
                DEST,
                "--state",
                "paused",
            ],
            format!("GET /org/{ORG}/watches/list/?destination_id={DEST}&state=paused"),
        ),
    ];
    for (args, want) in cases {
        let (addr, seen) = spawn_stub(200, page.clone(), None).await;
        success(&run(&addr, args).await, &format!("{args:?}"));
        // Query parameter order is not part of the contract.
        assert_eq!(split_query(&seen.only().line), split_query(&want));
    }
    // Filters without --org-id, a limit above 200, and no scope: clap refuses.
    let (addr, seen) = spawn_stub(200, page, None).await;
    for args in [
        &["watch", "list", "--workspace", WS, "--state", "active"][..],
        &["watch", "list", "--workspace", WS, "--limit", "201"],
        &["watch", "list"],
    ] {
        assert!(!run(&addr, args).await.status.success(), "{args:?}");
    }
    assert_eq!(seen.count(), 0);
}

/// The rows plus `total` / `has_more` in every format, and a row's `events`
/// array is one cell, never the rows.
#[tokio::test]
async fn watch_list_renders_rows_and_paging_in_every_format() {
    let page = ok(&json!({"watches": [watch_row()], "total": 7, "has_more": true}));
    let (addr, _) = spawn_stub(200, page, None).await;
    for format in ALL_FORMATS {
        let text = success(
            &run(
                &addr,
                &["--format", format, "watch", "list", "--workspace", WS],
            )
            .await,
            format,
        );
        assert!(text.contains(WATCH), "{format}:\n{text}");
        assert!(text.contains("has_more"), "{format}:\n{text}");
        assert!(text.contains('7'), "{format}:\n{text}");
    }
    let csv = success(
        &run(
            &addr,
            &["--format", "csv", "watch", "list", "--workspace", WS],
        )
        .await,
        "csv",
    );
    let mut lines = csv.lines();
    let header = lines.next().unwrap_or_default();
    for column in [
        "id",
        "events",
        "scope_type",
        "scope_id",
        "total",
        "has_more",
    ] {
        assert!(header.split(',').any(|c| c == column), "{column}: {header}");
    }
    let rows: Vec<&str> = lines.collect();
    assert_eq!(rows.len(), 1, "one watch, one row:\n{csv}");
    assert!(rows[0].contains("\"added, moved\""), "{csv}");

    let json_text = success(
        &run(
            &addr,
            &["--format", "json", "watch", "list", "--workspace", WS],
        )
        .await,
        "json",
    );
    let v: Value = serde_json::from_str(&json_text).expect("json");
    assert_eq!(v["total"], 7);
    assert_eq!(v["has_more"], true);
    assert_eq!(v["watches"][0]["events"], json!(["added", "moved"]));

    // A single watch in table / CSV: one row, not one row per event.
    let (addr, _) = spawn_stub(200, ok(&json!({"watch": watch_row()})), None).await;
    let csv = success(
        &run(&addr, &["--format", "csv", "watch", "info", WATCH]).await,
        "info csv",
    );
    assert_eq!(csv.lines().count(), 2, "header + one row:\n{csv}");
    assert!(csv.contains(WATCH), "{csv}");
}

#[tokio::test]
async fn watch_info_pause_resume_delete_reach_their_routes() {
    for (args, want) in [
        (
            &["watch", "info", WATCH][..],
            format!("GET /watch/{WATCH}/"),
        ),
        (
            &["watch", "pause", WATCH],
            format!("POST /watch/{WATCH}/pause/"),
        ),
        (
            &["watch", "resume", WATCH],
            format!("POST /watch/{WATCH}/resume/"),
        ),
        (
            &["watch", "delete", WATCH, "--yes"],
            format!("DELETE /watch/{WATCH}/"),
        ),
    ] {
        let (addr, seen) = spawn_stub(200, ok(&json!({})), None).await;
        let text = success(&run(&addr, args).await, &format!("{args:?}"));
        assert_eq!(seen.only().line, want);
        assert!(text.contains(WATCH), "{args:?}: {text}");
    }
    // Without --yes, a non-interactive delete is refused before any request.
    let (addr, seen) = spawn_stub(200, ok(&json!({})), None).await;
    let out = run(&addr, &["watch", "delete", WATCH]).await;
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--yes"), "{}", stderr(&out));
    assert_eq!(seen.count(), 0);
}

/// A gateway error after a create may mean it happened: never retried, and
/// the error says to list first.
#[tokio::test]
async fn watch_create_is_sent_once_and_never_redirected() {
    let (addr, seen) = spawn_stub(502, "<html>bad gateway</html>".to_owned(), None).await;
    let out = run(&addr, &["watch", "create", "--workspace", WS]).await;
    assert!(!out.status.success());
    assert_eq!(seen.count(), 1, "a create must not be retried");
    let err = stderr(&out);
    assert!(err.contains("may have been created"), "{err}");
    assert!(
        err.contains(&format!("watch list --workspace {WS}")),
        "{err}"
    );

    let (addr, seen) = spawn_stub(307, String::new(), Some("/elsewhere/")).await;
    let out = run(&addr, &["watch", "create", "--workspace", WS]).await;
    assert!(!out.status.success());
    assert_eq!(seen.count(), 1, "a redirect must not be followed");
}

/// Traversal-shaped ids never reach a path: refused before any request.
#[tokio::test]
async fn traversal_shaped_ids_are_refused_before_any_request() {
    let (addr, seen) = spawn_stub(200, ok(&json!({})), None).await;
    for bad in [
        "x%2F..%2F..%2Fping",
        "../ping",
        "ww/../x",
        "..",
        "ww.x",
        "ww x",
    ] {
        for args in [
            &["watch", "info", bad][..],
            &["watch", "pause", bad],
            &["watch", "delete", bad, "--yes"],
            &["destination", "info", bad, "--org-id", ORG],
            &["destination", "test", bad, "--org-id", ORG],
            &["destination", "rotate", bad, "--org-id", ORG],
            &["destination", "delete", bad, "--org-id", ORG, "--yes"],
            &["destination", "list", "--org-id", bad],
            &["watch", "list", "--org-id", bad],
            &["watch", "list", "--workspace", bad],
            &["watch", "create", "--share", bad],
            &["destination", "info", DEST, "--org-id", bad],
        ] {
            let out = run(&addr, args).await;
            assert!(!out.status.success(), "{args:?} must fail");
        }
    }
    assert_eq!(seen.count(), 0, "{:?}", seen.requests());
}

// ─── destination ─────────────────────────────────────────────────────────────

fn created_webhook() -> String {
    ok(&json!({"destination": destination_row(), "secret": SECRET}))
}

#[tokio::test]
async fn destination_create_webhook_encodes_every_flag() {
    let (addr, seen) = spawn_stub(200, created_webhook(), None).await;
    let out = run(
        &addr,
        &[
            "--format",
            "json",
            "destination",
            "create",
            "--org-id",
            ORG,
            "--type",
            "webhook",
            "--name",
            "hook",
            "--url",
            URL,
            "--allowed-agent-id",
            "agent_1",
            "--allowed-agent-id",
            "agent_2",
        ],
    )
    .await;
    success(&out, "destination create");
    let req = seen.only();
    assert_eq!(req.line, format!("POST /org/{ORG}/watch-destinations/"));
    let want: BTreeMap<String, String> = [
        ("type", "webhook"),
        ("name", "hook"),
        ("url", URL),
        ("allowed_agent_ids", r#"["agent_1","agent_2"]"#),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    assert_eq!(form(&req.body), want);
}

/// The secret appears exactly once on stdout in every format (last in JSON),
/// never on stderr.
#[tokio::test]
async fn destination_create_prints_the_secret_once_in_every_format() {
    let (addr, _) = spawn_stub(200, created_webhook(), None).await;
    for format in ALL_FORMATS {
        let out = run(
            &addr,
            &[
                "--format",
                format,
                "destination",
                "create",
                "--org-id",
                ORG,
                "--type",
                "webhook",
                "--name",
                "hook",
                "--url",
                URL,
            ],
        )
        .await;
        let text = success(&out, format);
        assert_eq!(text.matches(SECRET).count(), 1, "{format}:\n{text}");
        assert!(!stderr(&out).contains(SECRET), "{format}");
        assert!(stderr(&out).contains("shown only once"), "{format}");
        if format == "json" {
            let v: Value = serde_json::from_str(&text).expect("json");
            let obj = v.as_object().expect("object");
            assert_eq!(obj.keys().next_back().map(String::as_str), Some("secret"));
        }
        if format == "table" {
            assert!(
                text.lines().any(|l| l == format!("secret: {SECRET}")),
                "{text}"
            );
        }
    }
}

#[tokio::test]
async fn destination_secret_file_is_new_0600_and_keeps_stdout_clean() {
    let dir = scratch("secret-file");
    let path = dir.join("hook.secret");
    let path_str = path.to_str().expect("utf-8 path");
    let (addr, _) = spawn_stub(200, created_webhook(), None).await;
    let out = run(
        &addr,
        &[
            "destination",
            "create",
            "--org-id",
            ORG,
            "--type",
            "webhook",
            "--name",
            "hook",
            "--url",
            URL,
            "--secret-file",
            path_str,
        ],
    )
    .await;
    let text = success(&out, "create --secret-file");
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
    let _ = std::fs::remove_dir_all(&dir);
}

/// An existing `--secret-file` path (or a missing directory) is refused
/// BEFORE the request, and an existing file is left untouched.
#[tokio::test]
async fn destination_secret_file_is_never_clobbered() {
    let dir = scratch("no-clobber");
    let path = dir.join("existing.secret");
    std::fs::write(&path, "the earlier secret").expect("seed");
    let missing_dir = dir.join("nope").join("x.secret");
    let (addr, seen) = spawn_stub(200, created_webhook(), None).await;
    for target in [&path, &missing_dir] {
        let target = target.to_str().expect("utf-8 path");
        for args in [
            &[
                "destination",
                "create",
                "--org-id",
                ORG,
                "--type",
                "webhook",
                "--name",
                "hook",
                "--url",
                URL,
                "--secret-file",
                target,
            ][..],
            &[
                "destination",
                "rotate",
                DEST,
                "--org-id",
                ORG,
                "--secret-file",
                target,
            ],
        ] {
            let out = run(&addr, args).await;
            assert!(!out.status.success(), "{args:?}");
        }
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
    let (addr, seen) = spawn_stub(200, created_webhook(), None).await;
    let create = [
        "destination",
        "create",
        "--org-id",
        ORG,
        "--type",
        "webhook",
        "--name",
        "hook",
        "--url",
        URL,
    ];
    let rotate = ["destination", "rotate", DEST, "--org-id", ORG];
    for global in [&["--quiet"][..], &["--fields", "id"]] {
        for args in [&create[..], &rotate[..]] {
            let all: Vec<&str> = global.iter().chain(args.iter()).copied().collect();
            let out = run(&addr, &all).await;
            assert!(!out.status.success(), "{all:?}");
            assert!(stderr(&out).contains("once"), "{}", stderr(&out));
        }
    }
    assert_eq!(seen.count(), 0);
}

#[tokio::test]
async fn destination_rotate_prints_the_new_secret_once() {
    let (addr, seen) = spawn_stub(200, ok(&json!({"secret": SECRET})), None).await;
    let out = run(
        &addr,
        &[
            "--format",
            "json",
            "destination",
            "rotate",
            DEST,
            "--org-id",
            ORG,
        ],
    )
    .await;
    let text = success(&out, "rotate");
    assert_eq!(
        seen.only().line,
        format!("POST /org/{ORG}/watch-destinations/{DEST}/rotate-secret/")
    );
    assert_eq!(text.matches(SECRET).count(), 1, "{text}");
    let v: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(v["destination_id"], DEST);
}

/// A key file: 0600 only on Unix, read once into the form, never in output.
#[tokio::test]
async fn anthropic_key_comes_only_from_an_owner_only_file_or_piped_stdin() {
    let dir = scratch("key");
    let key_path = dir.join("anthropic.key");
    std::fs::write(&key_path, format!("{KEY}\n")).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 600");
    }
    let key_file = key_path.to_str().expect("utf-8 path");
    let created = ok(&json!({"destination": {
        "id": DEST, "type": "anthropic_session", "name": "agent", "key_set": true, "key_last4": "6789"
    }}));
    let base = [
        "destination",
        "create",
        "--org-id",
        ORG,
        "--type",
        "anthropic_session",
        "--name",
        "agent",
        "--anthropic-key-file",
    ];

    // From a file.
    let (addr, seen) = spawn_stub(200, created.clone(), None).await;
    let mut args = base.to_vec();
    args.push(key_file);
    let out = run(&addr, &args).await;
    let text = success(&out, "create anthropic_session");
    let body = form(&seen.only().body);
    assert_eq!(body.get("anthropic_api_key").map(String::as_str), Some(KEY));
    assert_eq!(
        body.get("type").map(String::as_str),
        Some("anthropic_session")
    );
    assert!(!body.contains_key("url"));
    assert!(!text.contains(KEY) && !stderr(&out).contains(KEY));

    // From piped stdin.
    let (addr, seen) = spawn_stub(200, created.clone(), None).await;
    let mut args = base.to_vec();
    args.push("-");
    let out = run_with_stdin(&addr, &args, &format!("{KEY}\n")).await;
    success(&out, "create from stdin");
    assert_eq!(
        form(&seen.only().body)
            .get("anthropic_api_key")
            .map(String::as_str),
        Some(KEY)
    );

    // replace-key, from the file.
    let (addr, seen) = spawn_stub(200, created, None).await;
    let out = run(
        &addr,
        &[
            "destination",
            "replace-key",
            DEST,
            "--org-id",
            ORG,
            "--anthropic-key-file",
            key_file,
        ],
    )
    .await;
    success(&out, "replace-key");
    let req = seen.only();
    assert_eq!(
        req.line,
        format!("POST /org/{ORG}/watch-destinations/{DEST}/replace-key/")
    );
    assert_eq!(
        form(&req.body).get("anthropic_api_key").map(String::as_str),
        Some(KEY)
    );
    assert!(!stdout(&out).contains(KEY) && !stderr(&out).contains(KEY));

    // Refused before any request: a group-readable file, a missing file, an
    // empty stdin, and a URL / secret file on the wrong kind.
    let (addr, seen) = spawn_stub(200, ok(&json!({})), None).await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640))
            .expect("chmod 640");
        let mut args = base.to_vec();
        args.push(key_file);
        let out = run(&addr, &args).await;
        assert!(!out.status.success());
        assert!(stderr(&out).contains("chmod 600"), "{}", stderr(&out));
        assert!(!stderr(&out).contains(KEY));
    }
    let missing = dir.join("missing.key");
    let mut args = base.to_vec();
    args.push(missing.to_str().expect("utf-8 path"));
    assert!(!run(&addr, &args).await.status.success());
    let mut args = base.to_vec();
    args.push("-");
    assert!(!run_with_stdin(&addr, &args, "").await.status.success());
    let mut args = base.to_vec();
    args.extend(["-", "--url", URL]);
    assert!(!run_with_stdin(&addr, &args, KEY).await.status.success());
    assert_eq!(seen.count(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// list / info show only the documented, masked fields — a stray secret in
/// a response is never rendered.
#[tokio::test]
async fn destination_list_and_info_show_only_masked_fields() {
    let mut leaky = destination_row();
    leaky["secret"] = json!(SECRET);
    leaky["anthropic_api_key"] = json!(KEY);
    let page = ok(&json!({"destinations": [leaky.clone()], "total": 1, "has_more": false}));
    let (addr, seen) = spawn_stub(200, page, None).await;
    let out = run(
        &addr,
        &[
            "--format",
            "json",
            "destination",
            "list",
            "--org-id",
            ORG,
            "--all",
            "--limit",
            "5",
            "--offset",
            "10",
        ],
    )
    .await;
    let text = success(&out, "destination list");
    assert_eq!(
        seen.only().line,
        format!("GET /org/{ORG}/watch-destinations/list/?limit=5&offset=10&all=true")
    );
    assert!(!text.contains(SECRET) && !text.contains(KEY), "{text}");
    let v: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(v["total"], 1);
    assert_eq!(v["has_more"], false);
    assert_eq!(v["destinations"][0]["secret_masked"], "whsec_****a1b2");
    assert_eq!(
        v["destinations"][0]["allowed_agent_ids"],
        json!(["agent_1", "agent_2"])
    );
    for format in ALL_FORMATS {
        let text = success(
            &run(
                &addr,
                &["--format", format, "destination", "list", "--org-id", ORG],
            )
            .await,
            format,
        );
        assert!(
            !text.contains(SECRET) && !text.contains(KEY),
            "{format}: {text}"
        );
        assert!(text.contains("hook"), "{format}: {text}");
    }

    let (addr, seen) = spawn_stub(200, ok(&json!({"destination": leaky})), None).await;
    for format in ALL_FORMATS {
        let text = success(
            &run(
                &addr,
                &[
                    "--format",
                    format,
                    "destination",
                    "info",
                    DEST,
                    "--org-id",
                    ORG,
                ],
            )
            .await,
            format,
        );
        assert!(
            !text.contains(SECRET) && !text.contains(KEY),
            "{format}: {text}"
        );
        assert!(text.contains("pending_verification"), "{format}: {text}");
    }
    assert!(
        seen.requests()
            .iter()
            .all(|r| r.line == format!("GET /org/{ORG}/watch-destinations/{DEST}/"))
    );
}

#[tokio::test]
async fn destination_update_pause_resume_delete_reach_their_routes() {
    let (addr, seen) = spawn_stub(200, ok(&json!({"destination": destination_row()})), None).await;
    success(
        &run(
            &addr,
            &[
                "destination",
                "update",
                DEST,
                "--org-id",
                ORG,
                "--name",
                "renamed",
                "--allowed-agent-id",
                "agent_9",
            ],
        )
        .await,
        "update",
    );
    let req = seen.only();
    assert_eq!(
        req.line,
        format!("POST /org/{ORG}/watch-destinations/{DEST}/")
    );
    let want: BTreeMap<String, String> =
        [("name", "renamed"), ("allowed_agent_ids", r#"["agent_9"]"#)]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
    assert_eq!(form(&req.body), want);

    for (args, want) in [
        (
            &["destination", "pause", DEST, "--org-id", ORG][..],
            format!("POST /org/{ORG}/watch-destinations/{DEST}/pause/"),
        ),
        (
            &["destination", "resume", DEST, "--org-id", ORG],
            format!("POST /org/{ORG}/watch-destinations/{DEST}/resume/"),
        ),
        (
            &["destination", "delete", DEST, "--org-id", ORG, "--yes"],
            format!("DELETE /org/{ORG}/watch-destinations/{DEST}/"),
        ),
    ] {
        let (addr, seen) = spawn_stub(200, ok(&json!({})), None).await;
        success(&run(&addr, args).await, &format!("{args:?}"));
        assert_eq!(seen.only().line, want);
    }
    // update needs a change; delete needs --yes when not interactive.
    let (addr, seen) = spawn_stub(200, ok(&json!({})), None).await;
    assert!(
        !run(&addr, &["destination", "update", DEST, "--org-id", ORG])
            .await
            .status
            .success()
    );
    assert!(
        !run(&addr, &["destination", "delete", DEST, "--org-id", ORG])
            .await
            .status
            .success()
    );
    assert_eq!(seen.count(), 0);
}

/// `test` exits non-zero unless delivered — decided before `--quiet`.
#[tokio::test]
async fn destination_test_exit_code_follows_delivery() {
    let delivered = ok(&json!({"delivered": true, "status_code": 200, "latency_ms": 41}));
    let (addr, seen) = spawn_stub(200, delivered, None).await;
    let text = success(
        &run(
            &addr,
            &[
                "--format",
                "json",
                "destination",
                "test",
                DEST,
                "--org-id",
                ORG,
            ],
        )
        .await,
        "test",
    );
    assert_eq!(
        seen.only().line,
        format!("POST /org/{ORG}/watch-destinations/{DEST}/test/")
    );
    let v: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(v["delivered"], true);
    assert_eq!(v["latency_ms"], 41);

    let failed = ok(
        &json!({"delivered": false, "status_code": 503, "latency_ms": 900, "error": "receiver unavailable"}),
    );
    let (addr, _) = spawn_stub(200, failed, None).await;
    for global in [&[][..], &["--quiet"], &["--fields", "latency_ms"]] {
        let mut args: Vec<&str> = global.to_vec();
        args.extend(["destination", "test", DEST, "--org-id", ORG]);
        let out = run(&addr, &args).await;
        assert!(!out.status.success(), "{args:?}");
        assert!(stderr(&out).contains("HTTP 503"), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("receiver unavailable"),
            "{}",
            stderr(&out)
        );
    }
}

/// create / rotate / replace-key / test go out once: a gateway error is not
/// retried and a redirect is not followed. The recovery text is per operation.
#[tokio::test]
async fn single_attempt_calls_are_never_retried_or_redirected() {
    let dir = scratch("once");
    let key_path = dir.join("k");
    std::fs::write(&key_path, KEY).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let key_file = key_path.to_str().expect("utf-8 path");
    let cases: [(&[&str], &str); 4] = [
        (
            &[
                "destination",
                "create",
                "--org-id",
                ORG,
                "--type",
                "webhook",
                "--name",
                "hook",
                "--url",
                URL,
            ],
            "may have been created",
        ),
        (
            &["destination", "rotate", DEST, "--org-id", ORG],
            "may have been rotated",
        ),
        (
            &[
                "destination",
                "replace-key",
                DEST,
                "--org-id",
                ORG,
                "--anthropic-key-file",
                key_file,
            ],
            "may have been replaced",
        ),
        (
            &["destination", "test", DEST, "--org-id", ORG],
            "may have been sent",
        ),
    ];
    for (args, needle) in cases {
        let (addr, seen) = spawn_stub(502, "<html>bad gateway</html>".to_owned(), None).await;
        let out = run(&addr, args).await;
        assert!(!out.status.success(), "{args:?}");
        assert_eq!(seen.count(), 1, "{args:?} must not be retried");
        let err = stderr(&out);
        assert!(err.contains(needle), "{args:?}: {err}");
        assert!(!err.contains("service-account"), "{err}");
        assert!(!err.contains(KEY), "{err}");

        let (addr, seen) = spawn_stub(307, String::new(), Some("/elsewhere/")).await;
        let out = run(&addr, args).await;
        assert!(!out.status.success(), "{args:?}");
        assert_eq!(seen.count(), 1, "{args:?} must not follow a redirect");
    }
    // An update can carry the receiver URL: a redirect is never followed.
    let update = ["destination", "update", DEST, "--org-id", ORG, "--url", URL];
    let (addr, seen) = spawn_stub(307, String::new(), Some("/elsewhere/")).await;
    let out = run(&addr, &update).await;
    assert!(!out.status.success());
    assert_eq!(seen.count(), 1, "update must not follow a redirect");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A create refused locally (blank name, blank agent id) sends nothing and
/// never claims the destination "may have been created".
#[tokio::test]
async fn locally_invalid_creates_send_nothing() {
    let dir = scratch("invalid-create");
    let secret_path = dir.join("secret");
    let secret_file = secret_path.to_str().expect("utf-8 path");
    let webhook = |name: &'static str, url: &'static str, agent: Option<&'static str>| {
        let mut args = vec![
            "destination",
            "create",
            "--org-id",
            ORG,
            "--type",
            "webhook",
            "--name",
            name,
            "--url",
            url,
        ];
        if let Some(agent) = agent {
            args.extend(["--allowed-agent-id", agent]);
        }
        args.extend(["--secret-file", secret_file]);
        args
    };
    let creates = [
        webhook("  ", URL, None),
        webhook("hook", URL, Some(" ")),
        webhook("hook", "  ", None),
    ];
    let updates: [&[&str]; 2] = [
        &[
            "destination",
            "update",
            DEST,
            "--org-id",
            ORG,
            "--name",
            " ",
        ],
        &["destination", "update", DEST, "--org-id", ORG, "--url", ""],
    ];
    let all = creates
        .iter()
        .map(Vec::as_slice)
        .chain(updates.iter().copied());
    for args in all {
        let (addr, seen) = spawn_stub(200, ok(&json!({})), None).await;
        let out = run(&addr, args).await;
        assert!(!out.status.success(), "{args:?}");
        assert_eq!(seen.count(), 0, "{args:?} must send nothing");
        let err = stderr(&out);
        assert!(!err.contains("may have been"), "{args:?}: {err}");
        assert!(err.contains("must not be empty"), "{args:?}: {err}");
        assert!(!secret_path.exists(), "{args:?} reserved the secret file");
    }
    // With the --secret-file path already taken, the validation error still
    // wins: validation runs before the file is reserved.
    std::fs::write(&secret_path, "existing").expect("seed");
    for args in &creates {
        let (addr, seen) = spawn_stub(200, ok(&json!({})), None).await;
        let out = run(&addr, args).await;
        assert!(!out.status.success(), "{args:?}");
        assert_eq!(seen.count(), 0, "{args:?} must send nothing");
        let err = stderr(&out);
        assert!(err.contains("must not be empty"), "{args:?}: {err}");
        assert!(!err.contains("exists"), "{args:?}: {err}");
        assert_eq!(
            std::fs::read_to_string(&secret_path).expect("read"),
            "existing"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A plan cap is a 403 relayed as the server sent it: reason, limit and
/// message, no CLI hint, and never a rate-limit error.
#[tokio::test]
async fn cap_refusals_are_relayed_verbatim() {
    for (reason, args) in [
        (
            "watch_limit_reached",
            &["watch", "create", "--workspace", WS][..],
        ),
        (
            "destination_limit_reached",
            &[
                "destination",
                "create",
                "--org-id",
                ORG,
                "--type",
                "webhook",
                "--name",
                "hook",
                "--url",
                URL,
            ],
        ),
    ] {
        let body = refusal(
            "You have reached the maximum for this organization.",
            &json!({"reason": reason, "limit": 5}),
        );
        let (addr, seen) = spawn_stub(403, body, None).await;
        let out = run(&addr, args).await;
        assert!(!out.status.success());
        assert_eq!(seen.count(), 1);
        let err = stderr(&out);
        assert!(err.contains("[HTTP 403]"), "{err}");
        assert!(err.contains(reason), "{err}");
        assert!(err.contains("limit: 5"), "{err}");
        assert!(
            err.contains("You have reached the maximum for this organization."),
            "{err}"
        );
        assert!(!err.contains("hint:"), "no CLI-added hint: {err}");
        assert!(!err.to_ascii_lowercase().contains("rate limit"), "{err}");
        assert!(
            !err.contains("may have been created"),
            "a 403 is definite: {err}"
        );
    }
}

#[tokio::test]
async fn url_rejected_gets_a_hint_per_detail() {
    for (detail, needle) in [
        ("private_address", "publicly reachable"),
        ("not_https", "https://"),
        ("has_credentials", "user name and password"),
        ("has_fragment", "#fragment"),
        ("bad_port", "port"),
        ("unresolvable", "DNS"),
    ] {
        let body = refusal(
            "The URL was rejected.",
            &json!({"reason": "url_rejected", "detail": detail}),
        );
        let (addr, _) = spawn_stub(400, body, None).await;
        let out = run(
            &addr,
            &[
                "destination",
                "create",
                "--org-id",
                ORG,
                "--type",
                "webhook",
                "--name",
                "hook",
                "--url",
                URL,
            ],
        )
        .await;
        assert!(!out.status.success());
        let err = stderr(&out);
        let hint = err
            .lines()
            .find(|l| l.contains("hint:"))
            .unwrap_or_default();
        assert!(hint.contains(needle), "{detail}: {err}");
    }
}

// ─── -vvv traces ─────────────────────────────────────────────────────────────

/// At `-vvv` the destination calls trace their method and path, but never a
/// body: the signing secret, the receiver URL and the Anthropic key stay out
/// of stderr. The secret's one intended appearance is stdout.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn trace_output_never_carries_destination_secrets() {
    let dir = scratch("trace");
    let key_path = dir.join("k");
    std::fs::write(&key_path, format!("{KEY}\n")).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let key_file = key_path.to_str().expect("utf-8 path");
    let secret_path = dir.join("rotated.secret");
    let secret_file = secret_path.to_str().expect("utf-8 path");
    let markers = [SECRET, KEY, "MARKERURL"];

    let response = ok(&json!({"destination": destination_row(), "secret": SECRET}));
    let (addr, seen) = spawn_stub(200, response, None).await;
    let runs: Vec<(Vec<&str>, bool)> = vec![
        (
            vec![
                "destination",
                "create",
                "--org-id",
                ORG,
                "--type",
                "webhook",
                "--name",
                "hook",
                "--url",
                URL,
            ],
            true,
        ),
        (
            vec![
                "destination",
                "create",
                "--org-id",
                ORG,
                "--type",
                "anthropic_session",
                "--name",
                "agent",
                "--anthropic-key-file",
                key_file,
            ],
            false,
        ),
        (
            vec![
                "destination",
                "rotate",
                DEST,
                "--org-id",
                ORG,
                "--secret-file",
                secret_file,
            ],
            false,
        ),
        (
            vec![
                "destination",
                "replace-key",
                DEST,
                "--org-id",
                ORG,
                "--anthropic-key-file",
                key_file,
            ],
            false,
        ),
        (vec!["destination", "list", "--org-id", ORG], false),
        (vec!["destination", "info", DEST, "--org-id", ORG], false),
        (
            vec!["destination", "update", DEST, "--org-id", ORG, "--url", URL],
            false,
        ),
        (vec!["destination", "test", DEST, "--org-id", ORG], false),
        (vec!["destination", "pause", DEST, "--org-id", ORG], false),
    ];
    for (args, prints_secret) in runs {
        let mut all = vec!["-vvv", "--format", "json"];
        all.extend(args.iter().copied());
        let out = run(&addr, &all).await;
        let err = stderr(&out);
        // Positive control: tracing really ran and saw the request.
        assert!(
            err.contains("api request (body not traced)"),
            "{args:?}: trace not active?\n{err}"
        );
        for marker in markers {
            assert!(
                !err.contains(marker),
                "{args:?}: {marker} in stderr:\n{err}"
            );
        }
        let text = stdout(&out);
        if prints_secret {
            assert_eq!(text.matches(SECRET).count(), 1, "{args:?}:\n{text}");
        } else {
            assert!(!text.contains(SECRET), "{args:?}:\n{text}");
        }
        assert!(!text.contains(KEY), "{args:?}:\n{text}");
    }
    // The key really was sent (so its absence from the trace means something).
    assert!(
        seen.requests()
            .iter()
            .any(|r| form(&r.body).get("anthropic_api_key").map(String::as_str) == Some(KEY))
    );
    assert_eq!(
        std::fs::read_to_string(&secret_path).expect("rotated secret"),
        SECRET
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ─── outcome, reservation, shape and test-result edge cases ─────────────────

fn create_webhook_args(secret_file: Option<&str>) -> Vec<&str> {
    let mut args = vec![
        "destination",
        "create",
        "--org-id",
        ORG,
        "--type",
        "webhook",
        "--name",
        "hook",
        "--url",
        URL,
    ];
    if let Some(path) = secret_file {
        args.extend(["--secret-file", path]);
    }
    args
}

/// A 200 whose envelope lacks `result` may still have minted: the recovery
/// text is the per-operation "may have been …" one, not a plain failure.
#[tokio::test]
async fn a_success_status_without_a_result_is_an_unknown_outcome() {
    let garbled =
        json!({"response": {"destination": destination_row(), "secret": SECRET}}).to_string();
    for (args, needle) in [
        (create_webhook_args(None), "may have been created"),
        (
            vec!["destination", "rotate", DEST, "--org-id", ORG],
            "may have been rotated",
        ),
        (
            vec!["watch", "create", "--workspace", WS],
            "may have been created",
        ),
    ] {
        let (addr, seen) = spawn_stub(200, garbled.clone(), None).await;
        let out = run(&addr, &args).await;
        assert!(!out.status.success(), "{args:?}");
        assert_eq!(seen.count(), 1);
        let err = stderr(&out);
        assert!(err.contains(needle), "{args:?}: {err}");
        assert!(!err.contains(SECRET) && !stdout(&out).contains(SECRET));
    }
}

/// The secret file is created (empty, 0600 on Unix) BEFORE the request, and removed
/// again when the call fails or its outcome is unknown.
#[tokio::test]
async fn secret_file_is_reserved_before_the_request_and_removed_on_failure() {
    let dir = scratch("reserve");
    let path = dir.join("hook.secret");
    let path_str = path.to_str().expect("utf-8 path");
    for (status, body) in [
        (502, "<html>bad gateway</html>".to_owned()),
        (
            403,
            refusal(
                "Limit reached.",
                &json!({"reason": "destination_limit_reached", "limit": 1}),
            ),
        ),
    ] {
        for args in [
            create_webhook_args(Some(path_str)),
            vec![
                "destination",
                "rotate",
                DEST,
                "--org-id",
                ORG,
                "--secret-file",
                path_str,
            ],
        ] {
            let (addr, seen) =
                spawn_stub_observing(status, body.clone(), None, Some(path.clone())).await;
            let out = run(&addr, &args).await;
            assert!(!out.status.success(), "{status} {args:?}");
            assert_eq!(
                seen.observed(),
                vec![true],
                "{status} {args:?}: the file must exist when the request is sent"
            );
            assert!(
                !path.exists(),
                "{status} {args:?}: the empty file must be removed"
            );
        }
    }
    // Success keeps it, with the secret.
    let (addr, seen) = spawn_stub_observing(200, created_webhook(), None, Some(path.clone())).await;
    success(
        &run(&addr, &create_webhook_args(Some(path_str))).await,
        "create",
    );
    assert_eq!(seen.observed(), vec![true]);
    assert_eq!(std::fs::read_to_string(&path).expect("read"), SECRET);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `--secret-file` in a directory that cannot be written is refused before
/// anything is sent — as are a trailing-slash path and a directory.
#[tokio::test]
async fn unwritable_secret_file_targets_are_refused_before_any_request() {
    let dir = scratch("unwritable");
    let (addr, seen) = spawn_stub(200, created_webhook(), None).await;
    let fixed = [format!("{}/x/", dir.display()), dir.display().to_string()];
    // A directory this process cannot create files in. Only used when the
    // denial is real: a privileged run can create there anyway, and the
    // probe file says so.
    #[cfg(unix)]
    let (locked, locked_target) = {
        use std::os::unix::fs::PermissionsExt as _;
        let locked = dir.join("locked");
        std::fs::create_dir_all(&locked).expect("mkdir");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500))
            .expect("chmod 500");
        let probe = locked.join("probe");
        let denied = std::fs::File::create(&probe).is_err();
        let _ = std::fs::remove_file(&probe);
        let target = denied.then(|| locked.join("x.secret").display().to_string());
        (locked, target)
    };
    #[cfg(not(unix))]
    let locked_target: Option<String> = None;
    let targets: Vec<&String> = fixed.iter().chain(locked_target.as_ref()).collect();
    for target in targets {
        let out = run(&addr, &create_webhook_args(Some(target))).await;
        assert!(!out.status.success(), "{target}");
        assert!(!stderr(&out).contains(SECRET));
    }
    assert_eq!(seen.count(), 0, "refused before any request");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An unrecognised list / details shape never goes through the generic
/// flattener: a watch response becomes ONE record (arrays in one cell), and a
/// destination response is projected to the documented fields or refused
/// with its key names only.
#[tokio::test]
async fn unrecognised_shapes_render_one_record_or_key_names() {
    let odd = ok(&json!({
        "first": [{"id": "a"}],
        "second": [{"id": "b"}],
        "Secret": "MARKERSECRET"
    }));
    let (addr, _) = spawn_stub(200, odd, None).await;
    let csv = success(
        &run(
            &addr,
            &["--format", "csv", "watch", "list", "--workspace", WS],
        )
        .await,
        "watch list",
    );
    assert_eq!(csv.lines().count(), 2, "header + one record:\n{csv}");
    assert!(csv.contains("first") && csv.contains("second"), "{csv}");
    assert!(
        !csv.contains("MARKERSECRET"),
        "case-insensitive strip: {csv}"
    );

    let leaky = ok(&json!({
        "a": [{"url": URL}],
        "b": [{"secret": SECRET}],
        "SECRET": SECRET
    }));
    let (addr, _) = spawn_stub(200, leaky, None).await;
    for args in [
        &["destination", "list", "--org-id", ORG][..],
        &["destination", "info", DEST, "--org-id", ORG],
    ] {
        let out = run(&addr, args).await;
        assert!(!out.status.success(), "{args:?}");
        let err = stderr(&out);
        assert!(
            err.contains("unexpected response shape (keys: a, b, SECRET)"),
            "{err}"
        );
        assert!(!err.contains(SECRET) && !err.contains("MARKERURL"), "{err}");
        assert!(!stdout(&out).contains(SECRET) && !stdout(&out).contains("MARKERURL"));
    }
}

/// `destination test` shows exactly the documented result fields, and a
/// result without a usable `delivered` is an unknown outcome (non-zero).
#[tokio::test]
async fn destination_test_projects_its_result_and_fails_closed() {
    let extra = ok(&json!({
        "delivered": true, "status_code": 200, "latency_ms": 12,
        "url": URL, "debug": {"x": 1}
    }));
    let (addr, _) = spawn_stub(200, extra, None).await;
    let text = success(
        &run(
            &addr,
            &[
                "--format",
                "json",
                "destination",
                "test",
                DEST,
                "--org-id",
                ORG,
            ],
        )
        .await,
        "test",
    );
    let v: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(
        v,
        json!({"delivered": true, "status_code": 200, "latency_ms": 12})
    );

    for unusable in [json!({"status_code": 200}), json!({"delivered": "maybe"})] {
        let (addr, _) = spawn_stub(200, ok(&unusable), None).await;
        for global in [&[][..], &["--quiet"]] {
            let mut args: Vec<&str> = global.to_vec();
            args.extend(["destination", "test", DEST, "--org-id", ORG]);
            let out = run(&addr, &args).await;
            assert!(!out.status.success(), "{unusable}: {args:?}");
            assert!(stderr(&out).contains("unknown"), "{}", stderr(&out));
            assert!(stdout(&out).is_empty(), "{}", stdout(&out));
        }
    }
}

/// A `delivered` that is not the result (inside a debug object) is an
/// unknown outcome, and malformed result values never reach any output.
#[tokio::test]
async fn destination_test_reads_only_the_documented_result() {
    let (addr, _) = spawn_stub(200, ok(&json!({"debug": {"delivered": true}})), None).await;
    let out = run(&addr, &["destination", "test", DEST, "--org-id", ORG]).await;
    assert!(!out.status.success());
    assert!(stderr(&out).contains("unknown"), "{}", stderr(&out));

    let hostile = ok(&json!({
        "delivered": false,
        "status_code": {"secret": "MARKERCODE"},
        "latency_ms": ["MARKERLAT"],
        "error": {"url": "MARKERERR"}
    }));
    let (addr, _) = spawn_stub(200, hostile, None).await;
    for format in ALL_FORMATS {
        let out = run(
            &addr,
            &[
                "--format",
                format,
                "destination",
                "test",
                DEST,
                "--org-id",
                ORG,
            ],
        )
        .await;
        assert!(!out.status.success(), "{format}");
        let all = format!("{}{}", stdout(&out), stderr(&out));
        assert!(!all.contains("MARKER"), "{format}: {all}");
        assert!(stderr(&out).contains("test delivery failed"), "{all}");
    }
}
