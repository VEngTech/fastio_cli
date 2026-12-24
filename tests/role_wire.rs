//! End-to-end locks for `fastio role`.
//!
//! These drive the real `fastio` binary against a loopback stub, because the
//! guarantees live in the wiring:
//!
//! - every verb reaches its route with the documented method, form and query
//!   (a plan token is a form field on a POST, a query parameter on a DELETE);
//! - the scope and `--preview` / `--plan-token` / `--yes` groups are required
//!   and exclusive, and local refusals send nothing;
//! - every write goes out exactly once: no retry after a gateway error, no
//!   redirect followed, no second preview after `stale_plan`;
//! - `--yes` stops before the write when a member limit would be exceeded;
//! - every documented refusal prints its hint and the roles that block it.
//!
//! The harness follows `tests/webhook_wire.rs`, with one scripted answer per
//! request.

use std::collections::BTreeMap;
use std::process::Output;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

const ORG: &str = "1000000000000000001";
const WS: &str = "1000000000000000002";
const SHARE: &str = "1000000000000000003";
const USER: &str = "1000000000000000004";
const USER2: &str = "1000000000000000005";
/// An opaque role id that only a percent-encoded segment carries safely.
const ROLE: &str = "ro/le1";
const ROLE_SEG: &str = "ro%2Fle1";
const TOKEN: &str = "plan-TOKEN_1";
const ALL_FORMATS: [&str; 4] = ["json", "markdown", "table", "csv"];

type Pairs = BTreeMap<String, String>;

/// One request the stub saw.
#[derive(Clone, Debug)]
struct Request {
    /// `METHOD /path`, without the query.
    line: String,
    query: Pairs,
    form: Pairs,
}

/// One scripted answer. Status 0 closes the connection without answering.
#[derive(Clone)]
struct Answer {
    status: u16,
    body: String,
    location: Option<String>,
}

fn answer(status: u16, body: impl Into<String>) -> Answer {
    Answer {
        status,
        body: body.into(),
        location: None,
    }
}

#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<Request>>>);

impl Seen {
    fn all(&self) -> Vec<Request> {
        self.0.lock().expect("lock").clone()
    }

    fn only(&self) -> Request {
        let all = self.all();
        assert_eq!(all.len(), 1, "expected exactly one request: {all:?}");
        all[0].clone()
    }
}

/// Serve `script` in order, one answer per connection; the last repeats.
async fn stub(script: Vec<Answer>) -> (String, Seen) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr").to_string();
    let seen = Seen::default();
    let task_seen = seen.clone();
    tokio::spawn(async move {
        let mut served = 0;
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos + 4);
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
            let length = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while raw.len() < header_end + length {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
            let method = parts.next().unwrap_or_default();
            let target = parts.next().unwrap_or_default();
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            task_seen.0.lock().expect("lock").push(Request {
                line: format!("{method} {path}"),
                query: decode_pairs(query),
                form: decode_pairs(&String::from_utf8_lossy(&raw[header_end..])),
            });
            let answer = script[served.min(script.len() - 1)].clone();
            served += 1;
            if answer.status == 0 {
                continue;
            }
            let location = answer
                .location
                .map(|l| format!("Location: {l}\r\n"))
                .unwrap_or_default();
            let response = format!(
                "HTTP/1.1 {} X\r\nContent-Type: application/json\r\n{location}\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                answer.status,
                answer.body.len(),
                answer.body
            );
            let _ = sock.write_all(response.as_bytes()).await;
            let _ = sock.flush().await;
        }
    });
    (addr, seen)
}

fn decode_pairs(text: &str) -> Pairs {
    url::form_urlencoded::parse(text.as_bytes())
        .into_owned()
        .collect()
}

fn pairs(items: &[(&str, &str)]) -> Pairs {
    items
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// A 200 body: `{"result": true, …fields}`.
fn ok(fields: Value) -> Answer {
    let mut body = fields;
    body["result"] = json!(true);
    answer(200, body.to_string())
}

fn refusal(status: u16, params: &Value) -> Answer {
    answer(
        status,
        json!({"result": false, "error": {"code": 163_273, "text": "Refused.", "params": params}})
            .to_string(),
    )
}

/// `program`, isolated from the developer's environment, with `home` as HOME.
fn isolated(program: &str, home: &std::path::Path) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(program);
    cmd.env("HOME", home)
        .env("NO_PROXY", "*,127.0.0.1,::1,localhost");
    for name in [
        "FASTIO_TOKEN",
        "FASTIO_API_KEY",
        "XDG_CONFIG_HOME",
        "RUST_LOG",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env_remove(name);
    }
    cmd
}

fn home(name: &str) -> std::path::PathBuf {
    let home = std::env::temp_dir().join(format!(
        "fastio-role-wire-home-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&home);
    home
}

/// Run the binary with `args` against the stub.
async fn run(addr: &str, args: &[&str]) -> Output {
    isolated(env!("CARGO_BIN_EXE_fastio"), &home("shared"))
        .args(["--api-base", &format!("http://{addr}")])
        .args(["--token", "test-token", "--no-color"])
        .args(args)
        .output()
        .await
        .expect("run the fastio binary")
}

/// The command a preview printed.
#[cfg(unix)]
fn printed_command(err: &str) -> String {
    err.lines()
        .map(str::trim)
        .find(|line| line.starts_with("fastio "))
        .unwrap_or_else(|| panic!("no command in {err}"))
        .to_owned()
}

/// Run a printed command exactly as it is, through a shell, with only the
/// credential added.
#[cfg(unix)]
async fn run_printed(command: &str, home: &std::path::Path) -> Output {
    isolated("sh", home)
        .arg("-c")
        .arg(format!("fastio() {{ \"$FASTIO_BIN\" \"$@\"; }}; {command}"))
        .env("FASTIO_BIN", env!("CARGO_BIN_EXE_fastio"))
        .env("FASTIO_TOKEN", "test-token")
        .output()
        .await
        .expect("run the printed command")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Collapse the line breaks and column padding a table adds.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn role_row() -> Value {
    json!({
        "id": ROLE, "name": "Design", "description": "Designers", "people_count": 3,
        "workspace_count": 2, "share_count": 1,
        "group": {"id": "g1", "name": "Creative", "state": "active", "last_sync": null},
        "sync_state": "ok", "waiting_count": 0, "blocked_by": [],
        "created": "2026-12-22 16:37:29 UTC", "updated": "2026-12-22 16:37:29 UTC"
    })
}

/// A preview of two rows out of three.
fn preview_body(exceeds: bool) -> Value {
    json!({
        "plan_token": TOKEN,
        "expires": "2026-12-22 17:00:00 UTC",
        "totals": {"new": 1, "raised": 0, "lowered": 0, "lost": 2, "unchanged": 0, "people": 2},
        "seat_delta": 1,
        "exceeds_limit": exceeds,
        "limits": [{"workspace_id": WS, "limit": 20, "current": 7, "after": if exceeds { 21 } else { 8 }}],
        "shares_as_admin": 3,
        "shares_no_longer_admin": 0,
        "people": [
            {"user": {"id": USER, "first_name": "Jane\u{1b}[31m\u{202e}", "last_name": "Smith"},
             "current_level": null, "resulting_level": "member", "outcome": "new",
             "place": {"profile_id": WS, "profile_type": "workspace", "profile_name": "Alpha"}},
            {"user": {"id": USER2, "first_name": "Bo", "last_name": "Li"},
             "current_level": "admin", "resulting_level": null, "outcome": "lost",
             "place": {"profile_id": SHARE, "profile_type": "share", "profile_name": "Beta"}}
        ],
        "pagination": {"total": 3, "limit": 2, "offset": 0, "has_more": true}
    })
}

/// One access change: its argv, the preview it sends, and the write.
struct Change {
    argv: Vec<&'static str>,
    preview: (String, Pairs),
    write: String,
    /// The write's parameters besides the token.
    inputs: Pairs,
    /// The command that shows whether it was saved.
    check: String,
}

fn changes() -> Vec<Change> {
    let org = format!("/org/{ORG}/roles/{ROLE_SEG}/");
    let quoted = ROLE;
    let place = |kind: &str, id: &str| format!("/{kind}/{id}/roles/{ROLE_SEG}/");
    let org_change = |argv, form: &[(&str, &str)], write: String, inputs, check: String| Change {
        argv,
        preview: (format!("POST {org}preview/"), pairs(form)),
        write,
        inputs: pairs(inputs),
        check,
    };
    let members_check = format!("fastio role members list {quoted} --org {ORG}");
    let details_check = format!("fastio role details {quoted} --org {ORG}");
    vec![
        org_change(
            vec![
                "members",
                "add",
                ROLE,
                "--user-ids",
                "1000000000000000004, 1000000000000000005",
                "--org",
                ORG,
            ],
            &[
                ("action", "add_members"),
                ("user_ids", "1000000000000000004,1000000000000000005"),
            ],
            format!("POST {org}members/"),
            &[("user_ids", "1000000000000000004,1000000000000000005")],
            members_check.clone(),
        ),
        org_change(
            vec!["members", "remove", ROLE, USER, "--org", ORG],
            &[("action", "remove_members"), ("user_ids", USER)],
            format!("DELETE {org}members/{USER}/"),
            &[],
            members_check,
        ),
        org_change(
            vec!["link-group", ROLE, "--group-id", "g:1", "--org", ORG],
            &[("action", "link_group"), ("group_id", "g:1")],
            format!("POST {org}group/"),
            &[("group_id", "g:1")],
            details_check.clone(),
        ),
        org_change(
            vec!["unlink-group", ROLE, "--group-id", "g:1", "--org", ORG],
            &[("action", "unlink_group"), ("group_id", "g:1")],
            format!("DELETE {org}group/"),
            &[("group_id", "g:1")],
            details_check,
        ),
        org_change(
            vec!["delete", ROLE, "--org", ORG],
            &[("action", "delete")],
            format!("DELETE {org}"),
            &[],
            format!("fastio role list --org {ORG}"),
        ),
        Change {
            argv: vec!["assign", ROLE, "--level", "guest", "--workspace", WS],
            preview: (
                format!("POST {}preview/", place("workspace", WS)),
                pairs(&[("level", "guest")]),
            ),
            write: format!("POST {}", place("workspace", WS)),
            inputs: pairs(&[("level", "guest")]),
            check: format!("fastio role list --workspace {WS}"),
        },
        Change {
            argv: vec!["unassign", ROLE, "--share", SHARE],
            preview: (
                format!("POST {}preview/", place("share", SHARE)),
                pairs(&[("remove", "true")]),
            ),
            write: format!("DELETE {}", place("share", SHARE)),
            inputs: Pairs::new(),
            check: format!("fastio role list --share {SHARE}"),
        },
    ]
}

/// `role <argv…> <extra…>`.
fn argv<'a>(change: &Change, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["role"];
    args.extend(change.argv.iter().copied());
    args.extend(extra);
    args
}

/// The write must carry the token and inputs in the form of a POST or in the
/// query of a DELETE, and nothing in the other place.
fn assert_write(request: &Request, change: &Change) {
    assert_eq!(request.line, change.write);
    let mut want = change.inputs.clone();
    want.insert("plan_token".to_owned(), TOKEN.to_owned());
    let (full, empty) = if request.line.starts_with("POST ") {
        (&request.form, &request.query)
    } else {
        (&request.query, &request.form)
    };
    assert_eq!(full, &want, "{}", request.line);
    assert!(empty.is_empty(), "{request:?}");
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one flat table of routes
async fn reads_and_edits_reach_their_routes() {
    let base = format!("/org/{ORG}/roles/");
    let none: &[(&str, &str)] = &[];
    #[allow(clippy::type_complexity)]
    let cases: Vec<(Vec<&str>, String, &[(&str, &str)], &[(&str, &str)], Value)> = vec![
        (
            vec![
                "list",
                "--org",
                ORG,
                "--search",
                "de s",
                "--user-id",
                USER,
                "--limit",
                "500",
                "--offset",
                "3",
            ],
            format!("GET {base}list/"),
            &[
                ("search", "de s"),
                ("user_id", USER),
                ("limit", "500"),
                ("offset", "3"),
            ],
            none,
            json!({"roles": [role_row()], "role_count": 1, "role_limit": 20}),
        ),
        (
            vec!["list", "--workspace", WS],
            format!("GET /workspace/{WS}/roles/list/"),
            none,
            none,
            json!({"roles": []}),
        ),
        (
            vec!["list", "--share", SHARE],
            format!("GET /share/{SHARE}/roles/list/"),
            none,
            none,
            json!({"roles": []}),
        ),
        (
            vec!["available", "--share", SHARE, "--search", "x"],
            format!("GET /share/{SHARE}/roles/available/"),
            &[("search", "x")],
            none,
            json!({"roles": []}),
        ),
        (
            vec!["details", ROLE, "--org", ORG],
            format!("GET {base}{ROLE_SEG}/details/"),
            none,
            none,
            json!({"role": role_row()}),
        ),
        (
            vec!["members", "list", ROLE, "--org", ORG],
            format!("GET {base}{ROLE_SEG}/members/list/"),
            none,
            none,
            json!({"users": []}),
        ),
        (
            vec!["members", "list", ROLE, "--workspace", WS],
            format!("GET /workspace/{WS}/roles/{ROLE_SEG}/members/list/"),
            none,
            none,
            json!({"users": []}),
        ),
        (
            vec!["groups", "--org", ORG, "--search", "x"],
            format!("GET {base}groups/list/"),
            &[("search", "x")],
            none,
            json!({"groups": [], "sync_connected": false}),
        ),
        (
            vec!["assignments", ROLE, "--org", ORG],
            format!("GET {base}{ROLE_SEG}/assignments/list/"),
            none,
            none,
            json!({"assignments": []}),
        ),
        (
            vec!["locations", "--org", ORG],
            format!("GET {base}locations/list/"),
            none,
            none,
            json!({"locations": []}),
        ),
        (
            vec![
                "locations",
                "--org",
                ORG,
                "--in-workspace",
                WS,
                "--search",
                "x",
            ],
            format!("GET {base}locations/{WS}/shares/list/"),
            &[("search", "x")],
            none,
            json!({"locations": []}),
        ),
        (
            vec![
                "create",
                "--org",
                ORG,
                "--name",
                "Design",
                "--description",
                "d",
            ],
            format!("POST {base}create/"),
            none,
            &[("name", "Design"), ("description", "d")],
            json!({"role": role_row()}),
        ),
        (
            vec!["update", ROLE, "--org", ORG, "--description", ""],
            format!("POST {base}{ROLE_SEG}/update/"),
            none,
            &[("description", "")],
            json!({"role": role_row()}),
        ),
    ];
    for (args, line, query, form, response) in cases {
        let (addr, seen) = stub(vec![ok(response)]).await;
        let output = run(&addr, &[&["role"], &args[..]].concat()).await;
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        let request = seen.only();
        assert_eq!(request.line, line);
        assert_eq!(request.query, pairs(query), "{args:?}");
        assert_eq!(request.form, pairs(form), "{args:?}");
    }
}

// The printed command goes through `sh`.
#[cfg(unix)]
#[tokio::test]
async fn preview_sends_only_the_preview_and_says_how_to_apply_it() {
    for change in changes() {
        let (addr, seen) = stub(vec![ok(preview_body(false)), ok(json!({}))]).await;
        let args = argv(
            &change,
            &[
                "--preview",
                "--limit",
                "2",
                "--offset",
                "1",
                "--format",
                "json",
            ],
        );
        let output = run(&addr, &args).await;
        let err = stderr(&output);
        assert!(output.status.success(), "{err}");
        let request = seen.only();
        assert_eq!((request.line, request.form), change.preview);
        assert_eq!(request.query, pairs(&[("limit", "2"), ("offset", "1")]));

        // stdout is the structured response alone.
        let parsed: Value = serde_json::from_str(&stdout(&output)).expect("stdout is JSON");
        assert_eq!(parsed["plan_token"], TOKEN);
        assert_eq!(parsed["totals"]["lost"], 2);

        assert!(err.contains("nothing has been changed"), "{err}");
        assert!(err.contains("a credential that can make changes"), "{err}");
        // The token given to this run is not printed, only mentioned.
        assert!(
            err.contains("given with --token, FASTIO_TOKEN or FASTIO_API_KEY and is not shown"),
            "{err}"
        );
        assert!(!err.contains("test-token"), "{err}");
        // The printed command, run as it is, applies the change on the same
        // server.
        let command = printed_command(&err);
        let output = run_printed(&command, &home("shared")).await;
        assert!(output.status.success(), "{command}: {}", stderr(&output));
        let all = seen.all();
        assert_eq!(all.len(), 2, "{command}: {all:?}");
        assert_write(&all[1], &change);
    }
}

#[tokio::test]
async fn preview_renders_in_every_format_with_its_totals() {
    for format in ALL_FORMATS {
        let (addr, _) = stub(vec![ok(preview_body(false))]).await;
        let output = run(
            &addr,
            &[
                "role",
                "delete",
                ROLE,
                "--org",
                ORG,
                "--preview",
                "--format",
                format,
            ],
        )
        .await;
        let (out, err) = (stdout(&output), stderr(&output));
        assert!(output.status.success(), "{format}: {err}");
        for cell in ["Smith", "Alpha", "lost", USER2] {
            assert!(squash(&out).contains(cell), "{format}: {cell}: {out}");
        }
        // Hostile characters in a name never reach the terminal raw.
        assert!(!out.contains('\u{1b}'), "{format}: {out}");
        if format != "json" {
            assert!(!out.contains('\u{202e}'), "{format}: {out}");
        }
        assert!(!out.contains("PREVIEW ONLY"), "{format}: {out}");
        for part in [
            "2 people",
            "1 new, 0 raised, 0 lowered, 2 lost, 0 unchanged",
            "Workspace seats: +1",
            "becomes an Admin: 3",
            "7 members now, 8 after, limit 20",
            "totals cover everyone, but the people rows shown do not",
        ] {
            assert!(err.contains(part), "{format}: {part}: {err}");
        }
    }
    // The last page is as partial as the first.
    let mut last = preview_body(false);
    last["pagination"] = json!({"total": 3, "limit": 2, "offset": 1, "has_more": false});
    let (addr, _) = stub(vec![ok(last)]).await;
    let output = run(&addr, &["role", "delete", ROLE, "--org", ORG, "--preview"]).await;
    let err = stderr(&output);
    assert!(err.contains("2 to 3 of 3"), "{err}");
    assert!(err.contains("start again from offset 0"), "{err}");
    // A page that holds every row claims nothing.
    let mut whole = preview_body(false);
    whole["pagination"] = json!({"total": 2, "limit": 2, "offset": 0, "has_more": false});
    let (addr, _) = stub(vec![ok(whole)]).await;
    let output = run(&addr, &["role", "delete", ROLE, "--org", ORG, "--preview"]).await;
    assert!(!stderr(&output).contains("rows shown do not"));
}

/// A profile is repeated when it is not the configured default, whatever it is
/// called, and an API base when it is not the profile's own.
// Needs `sh`, and a config directory that follows HOME.
#[cfg(unix)]
#[tokio::test]
async fn the_printed_command_keeps_the_profile() {
    let (addr, seen) = stub(vec![ok(preview_body(false)), ok(json!({}))]).await;
    let home = home("profiles");
    let profile = |base: &str| json!({"api_base": base, "auth_method": "api_key"});
    let config = json!({"default_profile": "work", "profiles": {
        "work": profile("http://127.0.0.1:9"),
        "default": profile(&format!("http://{addr}")),
    }})
    .to_string();
    // The config directory differs by platform.
    for dir in [".config", "Library/Application Support"] {
        let dir = home.join(dir).join("fastio-cli");
        std::fs::create_dir_all(&dir).expect("config dir");
        std::fs::write(dir.join("config.json"), &config).expect("config");
    }
    let preview = |extra: Vec<String>| {
        let mut cmd = isolated(env!("CARGO_BIN_EXE_fastio"), &home);
        cmd.args(extra)
            .args(["role", "delete", ROLE, "--org", ORG, "--preview"])
            .env("FASTIO_API_KEY", "test-key-value");
        cmd
    };
    let output = preview(vec!["--profile".to_owned(), "default".to_owned()])
        .output()
        .await
        .expect("run");
    let err = stderr(&output);
    assert!(output.status.success(), "{err}");
    assert!(
        err.contains("given with --token, FASTIO_TOKEN or FASTIO_API_KEY and is not shown"),
        "{err}"
    );
    assert!(!err.contains("test-key-value"), "{err}");
    let command = printed_command(&err);
    assert!(
        command.starts_with("fastio --profile=default role "),
        "{command}"
    );
    let output = run_printed(&command, &home).await;
    assert!(output.status.success(), "{command}: {}", stderr(&output));
    assert_eq!(seen.all().len(), 2);

    // The configured default needs no flag; an overridden base does.
    let (addr, _) = stub(vec![ok(preview_body(false))]).await;
    let base = format!("http://{addr}");
    let output = preview(vec!["--api-base".to_owned(), base.clone()])
        .output()
        .await
        .expect("run");
    let command = printed_command(&stderr(&output));
    assert!(
        command.starts_with(&format!("fastio --api-base={base} role ")),
        "{command}"
    );
}

/// The levels of a share row are not the whole story, and the note says so
/// only where there is a share.
#[tokio::test]
async fn share_levels_are_explained_where_a_share_is_shown() {
    let mut no_share = preview_body(false);
    no_share["people"].as_array_mut().expect("people").pop();
    let mut placeless = preview_body(false);
    for row in placeless["people"].as_array_mut().expect("people") {
        row.as_object_mut().expect("row").remove("place");
    }
    let cases = [
        (
            vec!["delete", ROLE, "--org", ORG],
            preview_body(false),
            true,
        ),
        (vec!["delete", ROLE, "--org", ORG], no_share, false),
        (
            vec!["unassign", ROLE, "--share", SHARE],
            placeless.clone(),
            true,
        ),
        (vec!["unassign", ROLE, "--workspace", WS], placeless, false),
    ];
    for (args, body, explained) in cases {
        let (addr, _) = stub(vec![ok(body)]).await;
        let output = run(&addr, &[&["role"], &args[..], &["--preview"]].concat()).await;
        let err = stderr(&output);
        assert!(output.status.success(), "{err}");
        assert_eq!(
            err.contains("access given on the share itself")
                && err.contains("only while they keep that workspace access"),
            explained,
            "{args:?}: {err}"
        );
    }
}

#[tokio::test]
async fn a_preview_over_the_limit_offers_no_command() {
    let (addr, _) = stub(vec![ok(preview_body(true))]).await;
    let output = run(&addr, &["role", "delete", ROLE, "--org", ORG, "--preview"]).await;
    let err = stderr(&output);
    assert!(output.status.success(), "{err}");
    assert!(err.contains("cannot be applied"), "{err}");
    assert!(!err.contains("--plan-token"), "{err}");
}

#[tokio::test]
async fn plan_token_applies_without_a_preview() {
    for change in changes() {
        let (addr, seen) = stub(vec![ok(json!({}))]).await;
        let output = run(
            &addr,
            &argv(&change, &["--plan-token", TOKEN, "--format", "json"]),
        )
        .await;
        assert!(output.status.success(), "{}", stderr(&output));
        assert_write(&seen.only(), &change);
        let parsed: Value = serde_json::from_str(&stdout(&output)).expect("JSON");
        assert_eq!(parsed["status"], "applied");
        assert_eq!(parsed["role_id"], ROLE);
        // The write reports no totals, and none are made up.
        assert!(parsed.get("totals").is_none(), "{parsed}");
    }
}

#[tokio::test]
async fn yes_previews_then_applies_and_reports_the_preview() {
    for change in changes() {
        let (addr, seen) = stub(vec![ok(preview_body(false)), ok(json!({}))]).await;
        let output = run(&addr, &argv(&change, &["--yes", "--format", "json"])).await;
        assert!(output.status.success(), "{}", stderr(&output));
        let all = seen.all();
        assert_eq!(all.len(), 2, "{all:?}");
        assert_eq!((all[0].line.clone(), all[0].form.clone()), change.preview);
        assert_write(&all[1], &change);
        let parsed: Value = serde_json::from_str(&stdout(&output)).expect("JSON");
        let preview = preview_body(false);
        for key in [
            "totals",
            "seat_delta",
            "shares_as_admin",
            "shares_no_longer_admin",
        ] {
            assert_eq!(parsed[key], preview[key], "{key}");
        }
    }
    let (addr, _) = stub(vec![ok(preview_body(false)), ok(json!({}))]).await;
    let output = run(
        &addr,
        &[
            "role", "delete", ROLE, "--org", ORG, "--yes", "--format", "csv",
        ],
    )
    .await;
    assert!(
        stdout(&output).contains("totals_lost"),
        "{}",
        stdout(&output)
    );
}

#[tokio::test]
async fn yes_stops_before_the_write() {
    // Over a member limit.
    let (addr, seen) = stub(vec![ok(preview_body(true)), ok(json!({}))]).await;
    let args = [
        "role",
        "assign",
        ROLE,
        "--level",
        "member",
        "--workspace",
        WS,
        "--yes",
    ];
    let output = run(&addr, &args).await;
    let err = stderr(&output);
    assert!(!output.status.success());
    assert!(err.contains("21 after, limit 20"), "{err}");
    assert!(err.contains("Nothing was changed"), "{err}");
    assert!(stdout(&output).is_empty());
    assert!(seen.only().line.ends_with("/preview/"));

    // A preview that does not say whether a limit is exceeded, or has no token.
    for key in ["exceeds_limit", "plan_token", "totals"] {
        let mut body = preview_body(false);
        body.as_object_mut().expect("object").remove(key);
        let (addr, seen) = stub(vec![ok(body), ok(json!({}))]).await;
        let output = run(&addr, &args).await;
        assert!(!output.status.success(), "{key}");
        seen.only();
    }
}

#[tokio::test]
async fn stale_plan_is_never_retried() {
    let stale = || refusal(409, &json!({"reason": "stale_plan"}));
    let args = ["role", "delete", ROLE, "--org", ORG];
    let (addr, seen) = stub(vec![ok(preview_body(false)), stale()]).await;
    let output = run(&addr, &[&args[..], &["--yes"]].concat()).await;
    assert!(!output.status.success());
    assert_eq!(seen.all().len(), 2, "one preview, one write");
    assert!(stderr(&output).contains(fastio_cli::api::role::HINT_STALE_PLAN));

    let (addr, seen) = stub(vec![stale()]).await;
    let output = run(&addr, &[&args[..], &["--plan-token", TOKEN]].concat()).await;
    assert!(!output.status.success());
    seen.only();
}

#[tokio::test]
async fn writes_go_out_once_and_an_unknown_outcome_says_how_to_check() {
    let mut cases: Vec<(Vec<&str>, String)> = changes()
        .iter()
        .map(|c| (argv(c, &["--plan-token", TOKEN]), c.check.clone()))
        .collect();
    cases.push((
        vec!["role", "create", "--org", ORG, "--name", "Design"],
        format!("fastio role list --org {ORG}"),
    ));
    cases.push((
        vec!["role", "update", ROLE, "--org", ORG, "--name", "D"],
        format!("fastio role details {ROLE} --org {ORG}"),
    ));
    for (args, check) in cases {
        let redirect = Answer {
            location: Some("/elsewhere/".to_owned()),
            ..answer(307, "")
        };
        for failure in [
            answer(0, ""),
            answer(502, "<html>"),
            answer(504, json!({"result": false}).to_string()),
            redirect,
        ] {
            let status = failure.status;
            let (addr, seen) = stub(vec![failure, ok(json!({"role": role_row()}))]).await;
            let output = run(&addr, &args).await;
            let err = stderr(&output);
            assert!(!output.status.success(), "{args:?} {status}");
            seen.only();
            assert!(
                err.contains("outcome is unknown"),
                "{args:?} {status}: {err}"
            );
            let here = check.replacen("fastio", &format!("fastio --api-base=http://{addr}"), 1);
            assert!(err.contains(&here), "{args:?}: want {here}: {err}");
            assert!(
                err.contains("given with --token, FASTIO_TOKEN or FASTIO_API_KEY and is not shown"),
                "{err}"
            );
            assert!(!err.contains("test-token"), "{err}");
            // The token is not echoed by the failure.
            assert!(!err.contains(TOKEN), "{err}");
        }
    }
}

#[tokio::test]
async fn previews_are_retried_after_a_gateway_error() {
    let (addr, seen) = stub(vec![answer(502, "<html>"), ok(preview_body(false))]).await;
    let output = run(&addr, &["role", "delete", ROLE, "--org", ORG, "--preview"]).await;
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(seen.all().len(), 2);
}

#[tokio::test]
async fn an_edit_without_the_role_in_its_answer_is_not_a_success() {
    let (addr, _) = stub(vec![ok(json!({}))]).await;
    let output = run(&addr, &["role", "create", "--org", ORG, "--name", "D"]).await;
    assert!(!output.status.success());
    assert!(stderr(&output).contains("could not be confirmed"));
}

#[tokio::test]
async fn local_refusals_send_nothing() {
    let delete = ["delete", ROLE, "--org", ORG];
    let assign = ["assign", ROLE, "--level", "member"];
    let with = |base: &[&'static str], extra: &[&'static str]| [base, extra].concat();
    let long: &'static str = Box::leak("x".repeat(101).into_boxed_str());
    let many: &'static str = Box::leak(vec![USER; 1001].join(",").into_boxed_str());
    let add = |ids: &'static str| {
        vec![
            "members",
            "add",
            ROLE,
            "--org",
            ORG,
            "--preview",
            "--user-ids",
            ids,
        ]
    };
    let cases: Vec<Vec<&str>> = vec![
        // Exactly one way to carry a change out.
        delete.to_vec(),
        with(&delete, &["--preview", "--yes"]),
        with(&delete, &["--preview", "--plan-token", "t"]),
        with(&delete, &["--yes", "--plan-token", "t"]),
        with(&delete, &["--plan-token", ""]),
        // Paging belongs to a preview.
        with(&delete, &["--yes", "--limit", "5"]),
        with(&delete, &["--plan-token", "t", "--offset", "5"]),
        with(&delete, &["--preview", "--limit", "501"]),
        with(&delete, &["--preview", "--limit", "0"]),
        // Exactly one scope, of a kind the verb accepts.
        vec!["list"],
        vec!["list", "--org", ORG, "--workspace", WS],
        vec!["list", "--workspace", WS, "--search", "x"],
        vec!["list", "--share", SHARE, "--user-id", USER],
        vec!["available", "--org", ORG],
        vec!["available"],
        with(&assign, &["--yes"]),
        with(&assign, &["--workspace", WS, "--share", SHARE, "--yes"]),
        with(&assign, &["--org", ORG, "--yes"]),
        vec!["delete", ROLE, "--workspace", WS, "--yes"],
        // Ids and values.
        vec!["delete", "", "--org", ORG, "--yes"],
        vec!["delete", ".", "--org", ORG, "--yes"],
        vec!["delete", "..", "--org", ORG, "--yes"],
        vec!["delete", ROLE, "--org", "12", "--yes"],
        vec!["members", "remove", ROLE, "..", "--org", ORG, "--yes"],
        vec!["link-group", ROLE, "--group-id", "", "--org", ORG, "--yes"],
        vec![
            "assign",
            ROLE,
            "--level",
            "owner",
            "--workspace",
            WS,
            "--yes",
        ],
        add(""),
        add("1000000000000000004,,1000000000000000005"),
        add(many),
        vec!["create", "--org", ORG, "--name", " "],
        vec!["create", "--org", ORG, "--name", long],
        vec!["update", ROLE, "--org", ORG],
        vec!["list", "--org", ORG, "--search", " "],
    ];
    let (addr, seen) = stub(vec![ok(preview_body(false))]).await;
    for args in cases {
        let output = run(&addr, &[&["role"], &args[..]].concat()).await;
        assert!(!output.status.success(), "{args:?} was accepted");
        assert!(seen.all().is_empty(), "{args:?} sent {:?}", seen.all());
        assert!(
            !stderr(&output).contains("outcome is unknown"),
            "{args:?}: a local refusal must not read as a lost response"
        );
    }
}

#[tokio::test]
async fn every_refusal_gets_its_hint() {
    use fastio_cli::api::role as r;
    let cases = [
        (409, "stale_plan", r::HINT_STALE_PLAN),
        (409, "role_name_taken", r::HINT_ROLE_NAME_TAKEN),
        (413, "role_limit_reached", r::HINT_ROLE_LIMIT_REACHED),
        (413, "member_limit_exceeded", r::HINT_MEMBER_LIMIT_EXCEEDED),
        (406, "change_too_large", r::HINT_CHANGE_TOO_LARGE),
        (406, "not_org_member", r::HINT_NOT_ORG_MEMBER),
        (403, "level_not_allowed", r::HINT_LEVEL_NOT_ALLOWED),
        (406, "profile_not_supported", r::HINT_PROFILE_NOT_SUPPORTED),
        (
            403,
            "role_access_only",
            fastio_cli::error::HINT_ROLE_ACCESS_ONLY,
        ),
        (
            403,
            "directory_managed_member",
            r::HINT_DIRECTORY_MANAGED_MEMBER,
        ),
    ];
    for (status, reason, hint) in cases {
        for extra in ["--preview", "--plan-token=t"] {
            let (addr, seen) = stub(vec![refusal(status, &json!({"reason": reason}))]).await;
            let output = run(&addr, &["role", "delete", ROLE, "--org", ORG, extra]).await;
            let err = stderr(&output);
            assert!(!output.status.success());
            seen.only();
            assert!(err.contains(&format!("hint: {hint}")), "{reason}: {err}");
        }
    }
    // Without a reason, a 409 means another change is in progress.
    let (addr, _) = stub(vec![refusal(409, &json!({}))]).await;
    let output = run(&addr, &["role", "delete", ROLE, "--org", ORG, "--yes"]).await;
    assert!(stderr(&output).contains(r::HINT_CHANGE_IN_PROGRESS));
}

/// The shared member commands get the role hint and the blocking roles too.
#[tokio::test]
async fn member_removal_names_the_roles_that_block_it() {
    let blocked = refusal(
        403,
        &json!({
            "reason": "role_access_only",
            "blocking_roles": [{"id": "r1", "name": "Design\u{202e}"}, {"id": "r2", "name": "Ops"}]
        }),
    );
    for args in [
        vec!["member", "remove", "--workspace", WS, USER],
        vec!["share", "members", "remove", SHARE, USER],
        vec!["role", "members", "list", ROLE, "--org", ORG],
    ] {
        let (addr, seen) = stub(vec![blocked.clone()]).await;
        let output = run(&addr, &args).await;
        let err = stderr(&output);
        assert!(!seen.all().is_empty(), "{args:?} sent nothing: {err}");
        assert!(
            err.contains("\"Design\" (r1), \"Ops\" (r2)"),
            "{args:?}: {err}"
        );
        assert!(
            err.contains(fastio_cli::error::HINT_ROLE_ACCESS_ONLY),
            "{args:?}: {err}"
        );
    }
}

/// Tables and CSV show the nested parts of a row as readable cells.
#[tokio::test]
async fn lists_show_curated_columns() {
    let place = json!({"locations": [{
        "profile_id": WS, "profile_type": "workspace", "profile_name": "Alpha", "share_count": 4,
        "can_open": true, "match": null,
        "roles": [{"id": "r1", "name": "Design", "level": "member"},
                  {"id": "r2", "name": "Ops", "level": "view"}]
    }], "pagination": {"total": 9, "limit": 1, "offset": 0, "has_more": true}});
    let (addr, _) = stub(vec![ok(place)]).await;
    let output = run(
        &addr,
        &["role", "locations", "--org", ORG, "--format", "csv"],
    )
    .await;
    assert!(
        stdout(&output).contains(r#""""Design"" (r1, member), ""Ops"" (r2, view)""#),
        "{}",
        stdout(&output)
    );
    assert!(stderr(&output).contains("total: 9, has_more: true"));

    let (addr, _) = stub(vec![ok(
        json!({"roles": [role_row()], "role_count": 3, "role_limit": 20}),
    )])
    .await;
    let output = run(&addr, &["role", "list", "--org", ORG, "--format", "csv"]).await;
    let out = stdout(&output);
    assert!(out.contains("Creative"), "{out}");
    assert!(stderr(&output).contains("3 of 20"));
}

/// Metadata beside the rows can be asked for by name in a table or CSV.
#[tokio::test]
async fn csv_fields_reach_the_metadata_beside_the_rows() {
    let list = json!({"roles": [role_row()], "role_count": 3, "role_limit": 20});
    let groups = json!({
        "groups": [{"id": "g1", "name": "Creative", "linked_roles": [{"id": "r1", "name": "Design"}]}],
        "sync_connected": true, "last_sync": "2026-12-22 16:37:29 UTC"
    });
    let (addr, _) = stub(vec![ok(groups.clone())]).await;
    let output = run(&addr, &["role", "groups", "--org", ORG, "--format", "csv"]).await;
    let out = stdout(&output);
    assert!(out.contains(r#""""Design"" (r1)""#), "{out}");

    let delete = ["role", "delete", ROLE, "--org", ORG, "--preview"];
    let cases: [(&[&str], Value, &str, &str); 3] = [
        (
            &["role", "list", "--org", ORG],
            list,
            "role_count,role_limit",
            "3,20",
        ),
        (
            &["role", "groups", "--org", ORG],
            groups,
            "sync_connected,last_sync",
            "true,2026-12-22 16:37:29 UTC",
        ),
        (&delete, preview_body(false), "limits", "workspace_id"),
    ];
    for (args, body, fields, want) in cases {
        let (addr, _) = stub(vec![ok(body)]).await;
        let output = run(
            &addr,
            &[args, &["--format", "csv", "--fields", fields]].concat(),
        )
        .await;
        let out = stdout(&output);
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(out.starts_with(fields), "{fields}: {out}");
        assert!(out.contains(want), "{fields}: {out}");
    }
}

/// Who assigned a role: the ID and the name are separate columns.
#[tokio::test]
async fn assigned_by_is_an_id_and_the_name_has_its_own_column() {
    let body = json!({"assignments": [{
        "profile_id": WS, "profile_type": "workspace", "profile_name": "Alpha",
        "parent_workspace": null, "level": "member", "assigned_by": USER,
        "assigned_by_name": "Jane Smith", "assigned_at": "2026-12-22 16:37:29 UTC",
        "can_open": true
    }]});
    let (addr, _) = stub(vec![ok(body)]).await;
    let args = ["role", "assignments", ROLE, "--org", ORG, "--format", "csv"];
    let out = stdout(&run(&addr, &args).await);
    assert!(out.contains("assigned_by,assigned_by_name,"), "{out}");
    assert!(out.contains(&format!("{USER},Jane Smith,")), "{out}");
}

/// Setting a direct level below a role's level changes nothing for the person,
/// and both member commands say so.
#[tokio::test]
async fn a_member_update_a_role_overrides_says_so() {
    let body = json!({
        "permissions": "member", "direct_permission": "view",
        "via_roles": [{"id": "r1", "name": "Editors", "permissions": "member"}]
    });
    for base in [
        vec!["member", "update", USER, "--workspace", WS],
        vec!["share", "members", "update", SHARE, USER],
    ] {
        for (role, noted) in [("view", true), ("member", false)] {
            let (addr, _) = stub(vec![ok(body.clone())]).await;
            let args = [&base[..], &["--role", role, "--format", "json"]].concat();
            let output = run(&addr, &args).await;
            let err = stderr(&output);
            assert!(output.status.success(), "{args:?}: {err}");
            assert_eq!(
                err.contains("still has `member` access here through the role"),
                noted,
                "{args:?}: {err}"
            );
            let quiet = run(&addr, &[&args[..], &["--quiet"]].concat()).await;
            assert_eq!(stderr(&quiet), "", "{args:?}");
        }
    }
}

/// A password in the API base stays out of every printed command, and the
/// note says that the original address is needed.
#[tokio::test]
async fn an_api_base_password_is_never_printed() {
    let delete = ["role", "delete", ROLE, "--org", ORG];
    for (extra, answer) in [
        (["--preview"], ok(preview_body(false))),
        (["--plan-token=t"], answer(502, "<html>")),
    ] {
        let (addr, seen) = stub(vec![answer]).await;
        let output = isolated(env!("CARGO_BIN_EXE_fastio"), &home("shared"))
            .arg(format!("--api-base=http://user:hunter2@{addr}"))
            .args(["--token", "test-token"])
            .args(delete)
            .args(extra)
            .output()
            .await
            .expect("run the fastio binary");
        let err = stderr(&output);
        seen.only();
        assert!(!err.contains("hunter2"), "{err}");
        assert!(!stdout(&output).contains("hunter2"));
        let shown = format!("fastio --api-base=http://{addr} role ");
        assert!(err.contains(&shown), "{err}");
        assert!(err.contains("use the original one"), "{err}");
    }
}

/// A saved change is a success, also when nobody reads the note about it.
#[tokio::test]
async fn a_closed_stderr_does_not_fail_a_saved_change() {
    let body = json!({
        "permissions": "member", "direct_permission": "view",
        "via_roles": [{"id": "r1", "name": "Editors", "permissions": "member"}]
    });
    for args in [
        vec![
            "member",
            "update",
            USER,
            "--workspace",
            WS,
            "--role",
            "view",
        ],
        vec!["share", "members", "update", SHARE, USER, "--role", "view"],
        vec!["member", "remove", USER, "--workspace", WS],
        vec!["share", "members", "leave", SHARE],
    ] {
        let (addr, seen) = stub(vec![ok(body.clone())]).await;
        let mut child = isolated(env!("CARGO_BIN_EXE_fastio"), &home("shared"))
            .args(["--api-base", &format!("http://{addr}")])
            .args(["--token", "test-token"])
            .args(&args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("run the fastio binary");
        drop(child.stderr.take());
        let status = child.wait().await.expect("wait");
        assert!(status.success(), "{args:?}: {status}");
        seen.only();
    }
}
