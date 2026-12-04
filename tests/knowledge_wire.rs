//! Wire-level pins for the Workspace Knowledge Map: the three read routes,
//! paging over `next_cursor` (including the one restart after a cursor
//! refusal), the exit status of the off and stale states, and the
//! `knowledge` switch on the workspace update form.
//!
//! The isolation measures for the binary runs follow
//! `tests/service_account_wire.rs`.

use std::path::PathBuf;
use std::process::Output;
use std::sync::{Arc, Mutex};

use fastio_cli::api::knowledge;
use fastio_cli::client::ApiClient;
use fastio_cli::error::CliError;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const WS: &str = "1000000000000000001";
const SHELF: &str = "ks3f0c9a1b2d4e5f60718a";

/// One canned JSON reply.
#[derive(Clone)]
struct Reply {
    status: u16,
    body: Vec<u8>,
}

fn reply(status: u16, body: &Value) -> Reply {
    Reply {
        status,
        body: body.to_string().into_bytes(),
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
            let header = format!(
                "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                chosen.status,
                chosen.body.len(),
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&chosen.body).await;
            let _ = sock.flush().await;
        }
    });
    (addr, seen)
}

fn client(addr: &str) -> ApiClient {
    ApiClient::new_without_proxy(&format!("http://{addr}"), Some("tok".to_owned()))
        .expect("client builds")
}

fn map_path() -> String {
    format!("/workspace/{WS}/knowledge/")
}

fn nodes_path() -> String {
    format!("/workspace/{WS}/knowledge/shelves/{SHELF}/nodes/")
}

// ─── Fixtures ────────────────────────────────────────────────────────────────

fn section(state: &str, reason: Option<&str>, data: &Value) -> Value {
    json!({"state": state, "reason": reason, "generation": 7, "source_revision": 1832,
        "as_of": "2026-12-01 14:02:11 UTC", "freshness": if state == "stale" { "stale" } else { "fresh" },
        "coverage": null, "data": data})
}

fn map_body(shelves_state: &str) -> Value {
    json!({
        "result": true, "instance_id": WS, "enabled": true, "generation": 7,
        "source_revision": 1832, "as_of": "2026-12-01 14:02:11 UTC",
        "sections": {
            "census": section("available", None, &json!({
                "files": {"count": 5212, "unique_documents": 4980, "logical_bytes": 18_233_412_096_u64},
                "kinds": [{"kind": "document", "files": 4100, "unique_documents": 3950, "logical_bytes": 9_120_331_776_u64}]})),
            "vocabulary": section("blocked", Some("policy"), &Value::Null),
            "shelves": section(shelves_state, if shelves_state == "stale" { Some("read_failed") } else { None },
                &json!({"member_total": 412, "shelves": [{
                    "id": SHELF, "label": "Supplier invoices", "form": "class", "class": "Invoice",
                    "kind": null, "folder": null, "count": 412,
                    "card": {"state": "available", "label_source": "ai", "withheld": false}}]})),
            "overview": section("available", None, &json!({
                "sentences": ["Mostly supplier invoices."],
                "claims": [{"id": "kc.overview.7.1", "type": "count", "text": "5212 files"}]}))
        }
    })
}

fn off_body() -> Value {
    let s = json!({"state": "unavailable", "reason": "knowledge_off", "generation": null,
        "source_revision": null, "as_of": null, "freshness": null, "coverage": null, "data": null});
    json!({"result": true, "instance_id": WS, "enabled": false, "generation": null,
        "source_revision": null, "as_of": null,
        "sections": {"census": s, "vocabulary": s, "shelves": s, "overview": s}})
}

fn node(id: &str) -> Value {
    json!({"id": id, "name": format!("{id}.pdf"), "size": 100, "updated": "2026-11-28 09:14:02 UTC",
        "parent_id": "root", "top_folder_id": null, "mimetype": "application/pdf",
        "changed_since_map": false})
}

fn page(ids: &[&str], next: Option<&str>, changed: bool) -> Value {
    json!({"result": true, "state": "available", "reason": null,
        "map": {"generation": 7, "source_revision": 1832, "as_of": "2026-12-01 14:02:11 UTC", "freshness": "fresh"},
        "shelf": {"id": SHELF, "form": "class", "label": "Invoice", "map_count": 412, "filter": null},
        "changed_since_map": changed,
        "nodes": ids.iter().map(|id| node(id)).collect::<Vec<_>>(),
        "next_cursor": next})
}

fn refusal(code: u32, reason: Option<&str>) -> Value {
    let mut error = json!({"code": code, "text": "refused"});
    if let Some(reason) = reason {
        error["params"] = json!({"reason": reason});
    }
    json!({"result": false, "error": error})
}

// ─── Library: paths and paging ───────────────────────────────────────────────

#[tokio::test]
async fn map_and_shelf_reads_hit_the_documented_paths_without_query() {
    let (addr, seen) = spawn_stub(vec![
        (
            "/workspace/my%20ws/knowledge/shelves/".to_owned(),
            vec![reply(
                200,
                &json!({"result": true, "state": "available", "shelf": null}),
            )],
        ),
        (
            "/workspace/my%20ws/knowledge/".to_owned(),
            vec![reply(200, &map_body("available"))],
        ),
    ])
    .await;
    let c = client(&addr);
    let map = knowledge::get_map(&c, "my ws").await.expect("map");
    assert_eq!(map["generation"], 7);
    knowledge::get_shelf(&c, "my ws", "ks/1")
        .await
        .expect("shelf");
    assert_eq!(
        seen.lines(),
        [
            "GET /workspace/my%20ws/knowledge/".to_owned(),
            "GET /workspace/my%20ws/knowledge/shelves/ks%2F1/".to_owned(),
        ]
    );
}

#[tokio::test]
async fn nodes_page_sends_limit_and_cursor() {
    let (addr, seen) = spawn_stub(vec![(
        nodes_path(),
        vec![reply(200, &page(&["n1"], None, false))],
    )])
    .await;
    knowledge::get_shelf_nodes(&client(&addr), WS, SHELF, Some(2), Some("c+2/="))
        .await
        .expect("page");
    let line = &seen.lines()[0];
    assert!(
        line.starts_with(&format!("GET {}?", nodes_path())),
        "{line}"
    );
    assert!(line.contains("limit=2"), "{line}");
    assert!(line.contains("cursor=c%2B2%2F%3D"), "{line}");
}

#[tokio::test]
async fn out_of_range_limits_are_refused_before_any_request() {
    let (addr, seen) = spawn_stub(vec![(
        nodes_path(),
        vec![reply(200, &page(&[], None, false))],
    )])
    .await;
    for limit in [0, 101] {
        let err = knowledge::get_shelf_nodes(&client(&addr), WS, SHELF, Some(limit), None)
            .await
            .expect_err("limit out of range");
        assert!(matches!(err, CliError::Parse(_)), "{err}");
    }
    assert!(seen.all().is_empty(), "{:?}", seen.lines());
}

#[tokio::test]
async fn all_follows_next_cursor_to_the_end() {
    let (addr, seen) = spawn_stub(vec![(
        nodes_path(),
        vec![
            reply(200, &page(&["n1", "n2"], Some("c2"), false)),
            reply(200, &page(&["n3", "n4"], Some("c3"), true)),
            reply(200, &page(&["n5"], None, false)),
        ],
    )])
    .await;
    let walk =
        knowledge::all_shelf_nodes(&client(&addr), WS, SHELF, Some(2), knowledge::MAX_ALL_PAGES)
            .await
            .expect("walk");
    assert_eq!(walk.pages, 3);
    assert!(!walk.restarted && !walk.truncated);
    let ids: Vec<&str> = walk.merged["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .filter_map(|n| n["id"].as_str())
        .collect();
    assert_eq!(ids, ["n1", "n2", "n3", "n4", "n5"]);
    assert_eq!(walk.merged["next_cursor"], Value::Null);
    assert_eq!(
        walk.merged["changed_since_map"], true,
        "any flagged page flags the walk"
    );
    let lines = seen.lines();
    assert!(!lines[0].contains("cursor="), "{lines:?}");
    assert!(lines[1].contains("cursor=c2"), "{lines:?}");
    assert!(lines[2].contains("cursor=c3"), "{lines:?}");
}

#[tokio::test]
async fn all_restarts_once_after_a_cursor_refusal() {
    let (addr, seen) = spawn_stub(vec![(
        nodes_path(),
        vec![
            reply(200, &page(&["old1"], Some("c2"), false)),
            reply(406, &refusal(knowledge::ERR_CURSOR_OLDER_MAP, None)),
            reply(200, &page(&["n1"], Some("d2"), false)),
            reply(200, &page(&["n2"], None, false)),
        ],
    )])
    .await;
    let walk =
        knowledge::all_shelf_nodes(&client(&addr), WS, SHELF, None, knowledge::MAX_ALL_PAGES)
            .await
            .expect("walk after one restart");
    assert!(walk.restarted);
    assert_eq!(walk.pages, 2);
    let ids: Vec<&str> = walk.merged["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .filter_map(|n| n["id"].as_str())
        .collect();
    assert_eq!(
        ids,
        ["n1", "n2"],
        "nodes from before the restart are dropped"
    );
    let lines = seen.lines();
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert!(
        !lines[2].contains("cursor="),
        "the restart begins at page 1: {lines:?}"
    );
}

#[tokio::test]
async fn a_second_cursor_refusal_is_an_error() {
    let (addr, _seen) = spawn_stub(vec![(
        nodes_path(),
        vec![
            reply(200, &page(&["n1"], Some("c2"), false)),
            reply(406, &refusal(knowledge::ERR_CURSOR_INVALID, None)),
        ],
    )])
    .await;
    let err = knowledge::all_shelf_nodes(&client(&addr), WS, SHELF, None, knowledge::MAX_ALL_PAGES)
        .await
        .expect_err("second refusal");
    assert!(knowledge::is_cursor_refusal(&err), "{err}");
    assert_eq!(err.suggestion(), Some(knowledge::HINT_KNOWLEDGE_CURSOR));
}

#[tokio::test]
async fn all_stops_at_the_page_bound_and_keeps_the_cursor() {
    let (addr, seen) = spawn_stub(vec![(
        nodes_path(),
        vec![
            reply(200, &page(&["n1"], Some("c2"), false)),
            reply(200, &page(&["n2"], Some("c3"), false)),
        ],
    )])
    .await;
    let walk = knowledge::all_shelf_nodes(&client(&addr), WS, SHELF, None, 2)
        .await
        .expect("bounded walk");
    assert!(walk.truncated);
    assert_eq!(walk.merged["next_cursor"], "c3");
    assert_eq!(seen.lines().len(), 2);
}

// ─── Binary: states, exit codes, the switch ──────────────────────────────────

fn blocked_page() -> Value {
    json!({"result": true, "state": "blocked", "reason": "policy",
        "map": {"generation": 7, "source_revision": 1832, "as_of": "2026-12-01 14:02:11 UTC", "freshness": "fresh"},
        "shelf": null, "changed_since_map": false, "nodes": [], "next_cursor": null})
}

#[tokio::test]
async fn all_reports_a_walk_ended_by_a_blocked_page_as_incomplete() {
    let (addr, _seen) = spawn_stub(vec![(
        nodes_path(),
        vec![
            reply(200, &page(&["n1"], Some("c2"), false)),
            reply(200, &blocked_page()),
        ],
    )])
    .await;
    let walk =
        knowledge::all_shelf_nodes(&client(&addr), WS, SHELF, None, knowledge::MAX_ALL_PAGES)
            .await
            .expect("walk");
    assert_eq!(walk.pages, 2);
    assert_eq!(walk.incomplete.as_deref(), Some("blocked (policy)"));
    // A walk that reaches the last page is complete.
    let (done, _s) = spawn_stub(vec![(
        nodes_path(),
        vec![reply(200, &page(&["n1"], None, false))],
    )])
    .await;
    let walk = knowledge::all_shelf_nodes(&client(&done), WS, SHELF, None, 5)
        .await
        .expect("walk");
    assert_eq!(walk.incomplete, None);
}

#[tokio::test]
async fn shelf_all_warns_on_an_incomplete_listing_and_fails_under_the_flag() {
    let replies = vec![
        reply(200, &page(&["n1"], Some("c2"), false)),
        reply(200, &blocked_page()),
    ];
    let (addr, _seen) = spawn_stub(vec![(nodes_path(), replies.clone())]).await;
    let out = run(
        &addr,
        &["--format", "csv"],
        &["knowledge", "shelf", SHELF, "--workspace", WS, "--all"],
    )
    .await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("the listing is incomplete") && stderr.contains("blocked (policy)"),
        "{stderr}"
    );
    let (strict_addr, _s) = spawn_stub(vec![(nodes_path(), replies)]).await;
    let strict = run(
        &strict_addr,
        &["--format", "csv"],
        &[
            "knowledge",
            "shelf",
            SHELF,
            "--workspace",
            WS,
            "--all",
            "--fail-on-stale",
        ],
    )
    .await;
    let stderr = String::from_utf8_lossy(&strict.stderr);
    assert_ne!(strict.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("incomplete"), "{stderr}");
}

#[tokio::test]
async fn knowledge_off_exits_zero_unless_fail_on_stale() {
    let (addr, _seen) = spawn_stub(vec![(map_path(), vec![reply(200, &off_body())])]).await;
    let ok = run(
        &addr,
        &["--format", "table"],
        &["knowledge", "map", "--workspace", WS],
    )
    .await;
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(
        stdout.contains(&format!(
            "Knowledge is off for this workspace. Turn it on with `fastio knowledge enable --workspace {WS}`."
        )),
        "{stdout}"
    );
    let strict = run(
        &addr,
        &["--format", "table"],
        &["knowledge", "map", "--workspace", WS, "--fail-on-stale"],
    )
    .await;
    assert_ne!(strict.status.code(), Some(0));
    // JSON keeps the raw response on stdout and the line on stderr.
    let json_run = run(
        &addr,
        &["--format", "json"],
        &["knowledge", "shelves", "--workspace", WS],
    )
    .await;
    assert_eq!(json_run.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&json_run.stderr).contains("Knowledge is off"));
    let body: Value = serde_json::from_slice(&json_run.stdout).expect("json stdout");
    assert_eq!(body["reason"], "knowledge_off");
}

#[tokio::test]
async fn stale_map_exits_zero_with_a_note_and_non_zero_under_the_flag() {
    let (addr, _seen) = spawn_stub(vec![(map_path(), vec![reply(200, &map_body("stale"))])]).await;
    let ok = run(
        &addr,
        &["--format", "table"],
        &["knowledge", "map", "--workspace", WS],
    )
    .await;
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert_eq!(ok.status.code(), Some(0));
    assert!(
        stdout.contains("Updated 2026-12-01 14:02:11 UTC · generation 7"),
        "{stdout}"
    );
    assert!(stdout.contains("shelves: stale (read_failed)"), "{stdout}");
    assert!(stdout.contains("Mostly supplier invoices."), "{stdout}");
    assert!(stdout.contains("Supplier invoices"), "{stdout}");
    let strict = run(
        &addr,
        &["--format", "table"],
        &["knowledge", "shelves", "--workspace", WS, "--fail-on-stale"],
    )
    .await;
    assert_ne!(strict.status.code(), Some(0));
    // A fresh map passes the same flag.
    let (fresh, _s) =
        spawn_stub(vec![(map_path(), vec![reply(200, &map_body("available"))])]).await;
    let pass = run(
        &fresh,
        &["--format", "csv"],
        &["knowledge", "shelves", "--workspace", WS, "--fail-on-stale"],
    )
    .await;
    assert_eq!(
        pass.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&pass.stderr)
    );
    let csv = String::from_utf8_lossy(&pass.stdout);
    assert!(csv.starts_with("id,label,form,folder,count,card"), "{csv}");
    assert!(csv.contains(SHELF), "{csv}");
}

#[tokio::test]
async fn shelf_all_warns_when_the_workspace_changed_since_the_map() {
    let (addr, seen) = spawn_stub(vec![(
        nodes_path(),
        vec![
            reply(200, &page(&["n1"], Some("c2"), true)),
            reply(200, &page(&["n2"], None, false)),
        ],
    )])
    .await;
    let out = run(
        &addr,
        &["--format", "csv"],
        &["knowledge", "shelf", SHELF, "--workspace", WS, "--all"],
    )
    .await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains(
            "the workspace changed since the map at 2026-12-01 14:02:11 UTC; counts may differ"
        ),
        "{stderr}"
    );
    let csv = String::from_utf8_lossy(&out.stdout);
    assert!(csv.starts_with("id,name,size,modified,mimetype"), "{csv}");
    assert!(csv.contains("n1") && csv.contains("n2"), "{csv}");
    // `--all` asks for the largest page by default.
    assert!(seen.lines()[0].contains("limit=100"), "{:?}", seen.lines());
}

#[tokio::test]
async fn http_refusals_exit_non_zero_with_a_knowledge_hint() {
    let (addr, _seen) = spawn_stub(vec![(
        map_path(),
        vec![reply(402, &refusal(113_677, Some("plan_required")))],
    )])
    .await;
    let out = run(
        &addr,
        &["--format", "json"],
        &["knowledge", "map", "--workspace", WS],
    )
    .await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("paid plan"), "{stderr}");
    assert!(!stderr.contains("auth login"), "{stderr}");
    assert!(out.stdout.is_empty());
}

#[tokio::test]
async fn limit_out_of_range_is_a_usage_error_before_any_request() {
    let (addr, seen) = spawn_stub(vec![(
        nodes_path(),
        vec![reply(200, &page(&[], None, false))],
    )])
    .await;
    for limit in ["0", "101"] {
        let out = run(
            &addr,
            &[],
            &[
                "knowledge",
                "shelf",
                SHELF,
                "--workspace",
                WS,
                "--limit",
                limit,
            ],
        )
        .await;
        assert_ne!(out.status.code(), Some(0));
    }
    assert!(seen.all().is_empty(), "{:?}", seen.lines());
}

#[tokio::test]
async fn workspace_update_and_disable_send_the_same_knowledge_form() {
    let update_path = format!("/workspace/{WS}/update/");
    let ok = json!({"result": "yes", "response": {}});
    let (addr, seen) = spawn_stub(vec![(update_path.clone(), vec![reply(200, &ok)])]).await;

    let upd = run(
        &addr,
        &["--format", "json"],
        &["workspace", "update", WS, "--knowledge", "false"],
    )
    .await;
    assert_eq!(
        upd.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&upd.stderr)
    );

    // Without --yes a non-interactive disable is refused before any request.
    let refused = run(
        &addr,
        &["--format", "json"],
        &["knowledge", "disable", "--workspace", WS],
    )
    .await;
    assert_ne!(refused.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--yes"));

    let dis = run(
        &addr,
        &["--format", "json"],
        &["knowledge", "disable", "--workspace", WS, "--yes"],
    )
    .await;
    assert_eq!(
        dis.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dis.stderr)
    );
    assert!(String::from_utf8_lossy(&dis.stderr).contains("fastio knowledge enable"));

    let requests = seen.all();
    assert_eq!(requests.len(), 2, "{:?}", seen.lines());
    for (line, body) in &requests {
        assert_eq!(line, &format!("POST {update_path}"));
        assert_eq!(body, "knowledge=false");
    }
}

#[tokio::test]
async fn enable_reads_deep_indexing_then_sets_the_switch() {
    let details =
        json!({"result": "yes", "workspace": {"id": WS, "intelligence": true, "knowledge": false}});
    let (addr, seen) = spawn_stub(vec![
        (
            format!("/workspace/{WS}/details/"),
            vec![reply(200, &details)],
        ),
        (
            format!("/workspace/{WS}/update/"),
            vec![reply(200, &json!({"result": "yes", "response": {}}))],
        ),
    ])
    .await;
    let out = run(
        &addr,
        &["--format", "json"],
        &["knowledge", "enable", "--workspace", WS],
    )
    .await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("billed"), "{stderr}");
    let requests = seen.all();
    assert_eq!(
        requests[0].0,
        format!("GET /workspace/{WS}/details/?output=standard")
    );
    assert_eq!(requests[1].0, format!("POST /workspace/{WS}/update/"));
    assert_eq!(requests[1].1, "knowledge=true");
}

#[tokio::test]
async fn status_reads_details_at_the_standard_level() {
    let details = json!({"result": "yes", "workspace": {"id": WS, "intelligence": false,
        "metadata_extraction": true, "capabilities": {"can_use_metadata": true}}});
    let (addr, seen) = spawn_stub(vec![(
        format!("/workspace/{WS}/details/"),
        vec![reply(200, &details)],
    )])
    .await;
    let out = run(
        &addr,
        &["--format", "json"],
        &["knowledge", "status", "--workspace", WS],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(body["knowledge"], true, "absent knowledge means on");
    assert_eq!(body["deep_indexing"], false);
    assert!(
        body["summary"]
            .as_str()
            .unwrap_or_default()
            .contains("AI summaries off: Deep Indexing is off")
    );
    assert_eq!(
        seen.lines()[0],
        format!("GET /workspace/{WS}/details/?output=standard")
    );
}

// ─── Binary runner ────────────────────────────────────────────────────────────

fn isolated_home() -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("fastio-knowledge-wire-home-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create isolated home");
    dir
}

async fn run(addr: &str, global: &[&str], args: &[&str]) -> Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_fastio"))
        .arg("--api-base")
        .arg(format!("http://{addr}"))
        .arg("--token")
        .arg("test-token")
        .arg("--no-color")
        .args(global)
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
        .env("NO_PROXY", "*,127.0.0.1,::1,localhost")
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .expect("run the fastio binary")
}
