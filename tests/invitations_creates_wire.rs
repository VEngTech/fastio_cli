//! End-to-end checks of invitations, bulk comment deletes, imports, creates
//! and list paging: which requests are sent, how often, and what the command
//! reports.
//!
//! Drives the real binary against a loopback server that answers every request
//! with one prepared reply and records what it received.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

const ID: &str = "1234567890123456789";
const INVITATION: &str = "api46-f4643-thena-adkx6-zdldv-ouuf";

type Seen = Arc<Mutex<Vec<String>>>;

/// Answer every request with `status` and `body`; record the request lines.
fn server(status: u16, body: &str) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr").to_string();
    let seen = Seen::default();
    let log = Arc::clone(&seen);
    let body = body.to_owned();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let mut length = 0;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                    break;
                }
                if let Some(v) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
            }
            let _ = reader.read_exact(&mut vec![0; length]);
            let request = line.trim().trim_end_matches(" HTTP/1.1").to_owned();
            log.lock().expect("log").push(request);
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (addr, seen)
}

struct Ran {
    ok: bool,
    stdout: String,
    stderr: String,
    requests: Vec<String>,
}

/// Run the binary with `args` against a server answering `status` and `body`.
fn run(status: u16, body: &str, args: &[&str]) -> Ran {
    let (addr, seen) = server(status, body);
    let home = std::env::temp_dir().join(format!("fastio-invite-wire-{}", std::process::id()));
    std::fs::create_dir_all(&home).expect("create isolated home");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fastio"));
    command
        .args(["--api-base", &format!("http://{addr}")])
        .args(["--token", "test-token", "--no-color"])
        .args(args)
        .env("HOME", home)
        .env("FASTIO_ENABLE_CLOUD_IMPORT", "1")
        .env("NO_PROXY", "*,127.0.0.1,::1,localhost");
    for name in [
        "FASTIO_TOKEN",
        "FASTIO_API_KEY",
        "XDG_CONFIG_HOME",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env_remove(name);
    }
    let Output {
        status,
        stdout,
        stderr,
    } = command.output().expect("run the fastio binary");
    let requests = seen.lock().expect("log").clone();
    Ran {
        ok: status.success(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" "),
        requests,
    }
}

#[test]
fn one_invitation_is_answered_on_the_invitee_route() {
    let body = r#"{"result":"yes","invitation":{"id":"i","state":"accepted"}}"#;
    let entity = ["--entity-type", "workspace", "--entity-id", ID];
    for action in ["accept", "decline"] {
        for flags in [&[][..], &entity[..]] {
            let ran = run(
                200,
                body,
                &[&["invitation", action, INVITATION], flags].concat(),
            );
            assert!(ran.ok, "{}", ran.stderr);
            assert_eq!(
                ran.requests,
                [format!("POST /user/invitation/{INVITATION}/{action}/")]
            );
        }
    }
}

const PARTIAL: &str = r#"{"result":"yes","success":false,"deleted_count":1,"failed_count":1,
    "total_count":2,"results":{"good":{"id":"good","success":true,"error":null},
    "bad":{"id":"bad","success":false,"error":"Permission denied"}},"skipped":["reply1"]}"#;

#[test]
fn a_partly_failed_bulk_delete_fails_and_names_the_ids() {
    for format in ["json", "table", "csv", "markdown"] {
        let ran = run(
            200,
            PARTIAL,
            &[
                "--format",
                format,
                "comment",
                "bulk-delete",
                "--comment-ids",
                "good,bad",
            ],
        );
        assert!(!ran.ok, "{format}: {}", ran.stdout);
        assert!(
            ran.stderr
                .contains("1 of 2 comments were not deleted: bad (Permission denied)"),
            "{format}: {}",
            ran.stderr
        );
        assert!(ran.stderr.contains("not deleted: reply1"), "{}", ran.stderr);
        for id in ["good", "bad", "Permission denied"] {
            assert!(ran.stdout.contains(id), "{format} {id}: {}", ran.stdout);
        }
    }
    let ran = run(
        200,
        r#"{"result":"yes","success":true,"failed_count":0,"total_count":1,
            "results":{"a":{"id":"a","success":true,"error":null}},"skipped":[]}"#,
        &["comment", "bulk-delete", "--comment-ids", "a"],
    );
    assert!(ran.ok && ran.stderr.is_empty(), "{}", ran.stderr);
}

#[test]
fn a_comment_delete_shows_the_replies_it_left() {
    let body = r#"{"result":"yes","comment":{"id":"c1"},"skipped":["reply1"]}"#;
    let ran = run(200, body, &["--format", "json", "comment", "delete", "c1"]);
    assert!(ran.ok, "{}", ran.stderr);
    assert!(ran.stdout.contains("reply1"), "{}", ran.stdout);
    let ran = run(200, body, &["--format", "csv", "comment", "delete", "c1"]);
    assert!(ran.stdout.contains("c1"), "{}", ran.stdout);
    assert!(ran.stderr.contains("not deleted: reply1"), "{}", ran.stderr);
}

/// A gateway error hides whether the request was applied.
#[test]
fn creates_and_bulk_deletes_are_sent_once() {
    for args in [
        &["org", "create", "--domain", "acme", "Acme"][..],
        &["org", "create-workspace", ID, "Docs"],
        &["workspace", "create", "--org", ID, "Docs"],
        &[
            "metadata",
            "filters",
            "create",
            "--workspace",
            ID,
            "--name",
            "F",
            "--predicate",
            "[]",
        ],
        &[
            "import",
            "create-source",
            "--workspace",
            ID,
            "--identity-id",
            "i1",
            "--remote-path",
            "/Docs",
        ],
        &[
            "import",
            "provision-identity",
            "--workspace",
            ID,
            "--provider",
            "dropbox",
        ],
        &["comment", "bulk-delete", "--comment-ids", "a,b"],
    ] {
        let ran = run(502, "", args);
        assert!(!ran.ok, "{args:?}");
        assert_eq!(ran.requests.len(), 1, "{args:?}: {:?}", ran.requests);
        assert!(
            ran.stderr.contains("the outcome is unknown")
                && ran.stderr.contains("before you retry"),
            "{args:?}: {}",
            ran.stderr
        );
    }
}

#[test]
fn a_write_back_that_was_not_queued_fails() {
    let failed = r#"{"result":"yes","writeback":{"id":"w1","status":"failed",
        "error_message":"Could not queue the job"}}"#;
    let commands = [
        &["import", "push-writeback", "s1", "--node-id", "n1"][..],
        &["import", "retry-writeback", "s1", "--writeback-id", "w1"],
        &[
            "import",
            "resolve-conflict",
            "s1",
            "--writeback-id",
            "w1",
            "--resolution",
            "keep_local",
        ],
    ];
    for args in commands {
        let ran = run(200, failed, args);
        assert!(!ran.ok, "{args:?}");
        assert!(
            ran.stderr.contains("not queued: Could not queue the job"),
            "{args:?}: {}",
            ran.stderr
        );
        let ran = run(
            200,
            r#"{"result":"yes","writeback":{"id":"w1","status":"pending"}}"#,
            args,
        );
        assert!(ran.ok, "{args:?}: {}", ran.stderr);
    }
}

#[test]
fn a_pending_sign_in_without_a_link_is_explained() {
    let args = [
        "import",
        "provision-identity",
        "--workspace",
        ID,
        "--provider",
        "dropbox",
    ];
    let pending = r#""identity":{"id":"i1","status":"provisioning",
        "properties":{"oauth_pending":true}}"#;
    let ran = run(200, &format!(r#"{{"result":"yes",{pending}}}"#), &args);
    assert!(ran.ok, "{}", ran.stderr);
    assert!(ran.stderr.contains("revoke-identity"), "{}", ran.stderr);
    let ran = run(
        200,
        &format!(r#"{{"result":"yes",{pending},"authorize_url":"https://example.com/a"}}"#),
        &args,
    );
    assert!(ran.stderr.is_empty(), "{}", ran.stderr);
}

#[test]
fn lists_say_when_more_may_follow() {
    let page = |key: &str, limit: u32| {
        format!(
            r#"{{"result":"yes","{key}":[{{"id":"a"}},{{"id":"b"}}],
                "pagination":{{"limit":{limit},"offset":4,"total":2}}}}"#
        )
    };
    for (command, key) in [("list-jobs", "jobs"), ("list-writebacks", "writebacks")] {
        let args = ["import", command, "s1"];
        let ran = run(200, &page(key, 2), &args);
        assert!(
            ran.stderr.contains("the next page starts at offset 6"),
            "{command}: {}",
            ran.stderr
        );
        let ran = run(200, &page(key, 3), &args);
        assert!(ran.stderr.is_empty(), "{command}: {}", ran.stderr);
    }

    let web = r#"{"result":"yes","web_uploads":[{"id":"a"}],"total":80,"limit":50,"offset":0}"#;
    let ran = run(200, web, &["--format", "csv", "upload", "web-list"]);
    assert!(
        ran.stderr.contains("next page: --offset 50"),
        "{}",
        ran.stderr
    );

    let intents = r#"{"result":"yes","intents":{"count":1,"items":[{"id":"a"}],"cursor":"43"}}"#;
    let list = ["--format", "csv", "intents", "list", "--workspace", ID];
    let ran = run(200, intents, &list);
    assert!(ran.stderr.contains("--cursor 43"), "{}", ran.stderr);
}

#[test]
fn a_limited_comment_list_says_when_more_follow() {
    let body = r#"{"result":"yes","comments":[{"id":"a"},{"id":"b"}],"count":2,
        "total":5,"limit":2,"offset":0}"#;
    let args = [
        "--format",
        "csv",
        "comment",
        "list-all",
        "--entity-type",
        "workspace",
        "--entity-id",
        ID,
        "--limit",
        "2",
    ];
    let ran = run(200, body, &args);
    assert!(ran.ok, "{}", ran.stderr);
    assert!(
        ran.requests[0].contains("include_total=true"),
        "{:?}",
        ran.requests
    );
    assert!(
        ran.stderr.contains("next page: --offset 2"),
        "{}",
        ran.stderr
    );
}

#[test]
fn turning_downloads_on_with_a_restricting_level_is_refused() {
    let update = ["share", "update", ID, "--download-enabled", "true"];
    for level in ["medium", "high"] {
        let args = [&update[..], &["--download-security", level]].concat();
        let ran = run(200, r#"{"result":"yes"}"#, &args);
        assert!(!ran.ok && ran.requests.is_empty(), "{level}");
        assert!(ran.stderr.contains("contradicts"), "{}", ran.stderr);
    }
    for args in [
        &update[..],
        &["share", "update", ID, "--download-security", "medium"],
    ] {
        let ran = run(200, r#"{"result":"yes"}"#, args);
        assert!(ran.ok, "{args:?}: {}", ran.stderr);
        assert_eq!(ran.requests.len(), 1, "{args:?}");
    }
}
