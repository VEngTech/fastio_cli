//! End-to-end checks of commands that guard access, ownership of a copy, or
//! money: what they send, and how they end when the server's answer is not
//! what was asked for.
//!
//! Drives the real binary against a loopback server that answers every request
//! with the next prepared reply and records what it received. Isolation follows
//! `tests/sign_gate.rs`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

const ID: &str = "1234567890123456789";
const PUBLIC: &str = "Anyone with the link";

type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Answer each connection with the next `(status, body)`; the last repeats.
fn server(replies: Vec<(u16, String)>) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr").to_string();
    let seen = Seen::default();
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for (n, stream) in listener.incoming().enumerate() {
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
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            log.lock().expect("log").push((
                line.trim().to_owned(),
                String::from_utf8_lossy(&body).into_owned(),
            ));
            let (status, reply) = &replies[n.min(replies.len() - 1)];
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    (addr, seen)
}

fn run(addr: &str, env: &[(&str, &str)], args: &[&str]) -> Output {
    let home = std::env::temp_dir().join(format!("fastio-contract-guards-{}", std::process::id()));
    std::fs::create_dir_all(&home).expect("create isolated home");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fastio"));
    command
        .args(["--api-base", &format!("http://{addr}")])
        .args(["--token", "test-token", "--no-color"])
        .args(args)
        .env("HOME", home)
        .env("NO_PROXY", "*,127.0.0.1,::1,localhost");
    for name in [
        "FASTIO_TOKEN",
        "FASTIO_API_KEY",
        "FASTIO_SHARE_PASSWORD",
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
    command.envs(env.iter().copied());
    command.output().expect("run the fastio binary")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn ok() -> (u16, String) {
    (200, r#"{"result":"yes"}"#.to_owned())
}

fn share(access: &str) -> (u16, String) {
    (
        200,
        format!(r#"{{"result":"yes","share":{{"id":"{ID}","access_options":"{access}"}}}}"#),
    )
}

fn lines(seen: &Seen) -> Vec<(String, String)> {
    seen.lock().expect("log").clone()
}

#[test]
fn share_update_fails_when_the_access_is_not_the_one_asked_for() {
    let args = ["share", "update", ID, "--access-options", PUBLIC];
    let env = [("FASTIO_SHARE_PASSWORD", "hunter22")];

    let (addr, seen) = server(vec![ok(), share("Anyone with a registered account")]);
    let output = run(&addr, &env, &args);
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("exists, but its access is now \"Anyone with a registered account\""),
        "{text}"
    );
    assert!(text.contains("The password may not be set"), "{text}");
    assert!(!text.contains("hunter22"), "{text}");
    let sent = lines(&seen);
    assert_eq!(sent.len(), 2, "write, then read: {sent:?}");
    assert!(sent[0].1.contains("password=hunter22"), "{sent:?}");

    let (addr, _) = server(vec![ok(), share(PUBLIC)]);
    let output = run(&addr, &env, &args);
    assert!(output.status.success(), "{}", stderr(&output));

    let (addr, _) = server(vec![ok(), (404, r#"{"result":"no"}"#.to_owned())]);
    let output = run(&addr, &env, &args);
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("could not be verified"), "{text}");
}

#[test]
fn share_password_with_comments_is_refused_before_any_request() {
    let (addr, seen) = server(vec![ok()]);
    let args = [
        "share",
        "update",
        ID,
        "--access-options",
        PUBLIC,
        "--comments-enabled",
        "true",
    ];
    let output = run(&addr, &[("FASTIO_SHARE_PASSWORD", "hunter22")], &args);
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("Nothing was sent"), "{text}");
    assert!(lines(&seen).is_empty());
}

#[test]
fn share_password_variable_reaches_only_the_calls_it_is_meant_for() {
    let env = [("FASTIO_SHARE_PASSWORD", "hunter22")];
    let (addr, seen) = server(vec![ok()]);
    let output = run(&addr, &env, &["share", "password-auth", ID]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(lines(&seen)[0].1.contains("hunter22"), "{:?}", lines(&seen));

    let (addr, seen) = server(vec![ok()]);
    let output = run(&addr, &env, &["share", "update", ID, "--name", "X"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let sent = lines(&seen);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].1, "title=X");

    let (addr, seen) = server(vec![ok()]);
    let output = run(&addr, &[], &["share", "password-auth", ID]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("FASTIO_SHARE_PASSWORD"));
    assert!(lines(&seen).is_empty());
}

#[test]
fn transfer_is_sent_once_and_an_unknown_outcome_says_to_check_first() {
    let (addr, seen) = server(vec![(502, String::new())]);
    let args = [
        "files",
        "transfer",
        "--workspace",
        ID,
        "2abcd-efghi",
        "--to-workspace",
        "9876543210987654321",
        "--parent",
        "2zzzz-yyyyy",
    ];
    let output = run(&addr, &[], &args);
    let text = stderr(&output);
    assert!(!output.status.success(), "{text}");
    assert!(
        text.contains("Check the destination folder before you retry"),
        "{text}"
    );
    let sent = lines(&seen);
    assert_eq!(sent.len(), 1, "must not be repeated: {sent:?}");
    assert!(
        sent[0].1.contains("instance=9876543210987654321"),
        "{sent:?}"
    );
    assert!(sent[0].1.contains("parent=2zzzz-yyyyy"), "{sent:?}");
}

#[test]
fn subscribe_prints_no_payment_secret_and_says_payment_is_due() {
    let reply = r#"{"result":"yes","billing_status":{"active":false,
        "setup_intent":{"id":"seti_1","client_secret":"SECRET","status":"requires_payment_method"},
        "payment_intent":[],"payment_recovery":[],"public_key":"PUBKEY"}}"#;
    let (addr, _) = server(vec![(201, reply.to_owned())]);
    let args = [
        "--format",
        "json",
        "org",
        "billing",
        "subscribe",
        ID,
        "--plan",
        "solo_monthly",
        "--yes",
    ];
    let output = run(&addr, &[], &args);
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    let all = format!("{text}{}", String::from_utf8_lossy(&output.stdout));
    assert!(!all.contains("SECRET") && !all.contains("PUBKEY"), "{all}");
    assert!(text.contains("https://go.fast.io/onboarding"), "{text}");
}

/// Run a plan change against a `202` answer declaring `length` body bytes.
fn change_plan(length: usize, body: &str) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr").to_string();
    let body = body.to_owned();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.read(&mut [0; 4096]);
        let _ = write!(
            stream,
            "HTTP/1.1 202 Accepted\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
        );
    });
    let args = [
        "org",
        "billing",
        "subscribe",
        ID,
        "--plan",
        "solo_monthly",
        "--yes",
    ];
    run(&addr, &[], &args)
}

#[test]
fn a_plan_change_is_reported_as_done_only_for_an_empty_202() {
    let output = change_plan(0, "");
    assert!(output.status.success(), "{}", stderr(&output));

    let due = r#"{"result":true,"billing_status":{"payment_recovery":{"status":"active",
        "payment_intent":{"client_secret":"SECRET","status":"requires_action"}}}}"#;
    let output = change_plan(due.len(), due);
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("plan has not changed yet"), "{text}");

    // Cut off, cut off before the first byte, and not JSON.
    for (length, body) in [(due.len(), &due[..40]), (due.len(), ""), (4, "oops")] {
        let output = change_plan(length, body);
        let text = stderr(&output);
        assert!(!output.status.success(), "{body:?}: {text}");
        assert!(text.contains("outcome is unknown"), "{body:?}: {text}");
        assert!(text.contains("before you retry"), "{body:?}: {text}");
    }
}

fn refused(status: u16, code: u32) -> (u16, String) {
    let body = format!(r#"{{"result":"no","error":{{"code":{code},"text":"refused"}}}}"#);
    (status, body)
}

#[test]
fn a_subscription_update_failure_leaves_the_outcome_open() {
    let args = [
        "org",
        "billing",
        "subscribe",
        ID,
        "--plan",
        "solo_monthly",
        "--yes",
    ];
    for (code, open) in [(10183, true), (10184, false)] {
        let (addr, seen) = server(vec![refused(406, code)]);
        let output = run(&addr, &[], &args);
        let text = stderr(&output);
        assert!(!output.status.success(), "{text}");
        assert_eq!(text.contains("outcome is unknown"), open, "{code}: {text}");
        assert_eq!(
            text.contains("fastio org billing usage"),
            open,
            "{code}: {text}"
        );
        assert_eq!(lines(&seen).len(), 1);
    }
}

#[test]
fn a_documented_copy_refusal_is_not_an_unknown_outcome() {
    let copy = ["files", "copy", "--workspace", ID, "n1", "--to", "root"];
    let transfer = [
        "files",
        "transfer",
        "--workspace",
        ID,
        "n1",
        "--to-workspace",
        "9876543210987654321",
    ];
    for (args, status, code, open) in [
        (&copy[..], 503, 141_012, false),
        (&copy, 503, 157_653, false),
        (&copy, 503, 170_786, false),
        (&copy, 503, 161_226, true),
        (&copy, 500, 141_012, true),
        (&transfer, 503, 143_681, false),
        (&transfer, 503, 161_226, false),
        (&transfer, 500, 185_831, false),
        (&transfer, 503, 170_786, true),
    ] {
        let (addr, seen) = server(vec![refused(status, code)]);
        let output = run(&addr, &[], args);
        let text = stderr(&output);
        assert!(!output.status.success(), "{text}");
        assert_eq!(text.contains("outcome is unknown"), open, "{code}: {text}");
        assert_eq!(lines(&seen).len(), 1, "{code}: {text}");
    }
}

#[test]
fn share_update_reads_the_full_details_whatever_the_detail_level() {
    let (addr, seen) = server(vec![ok(), share(PUBLIC)]);
    let args = [
        "--detail",
        "terse",
        "share",
        "update",
        ID,
        "--access-options",
        PUBLIC,
    ];
    let output = run(&addr, &[], &args);
    assert!(output.status.success(), "{}", stderr(&output));
    let sent = lines(&seen);
    assert!(sent[1].0.contains("/details/?output=full "), "{sent:?}");
}

#[test]
fn contradictory_download_settings_are_refused_before_any_request() {
    let (addr, seen) = server(vec![ok()]);
    let args = [
        "share",
        "update",
        ID,
        "--download-enabled",
        "false",
        "--download-security",
        "off",
    ];
    let output = run(&addr, &[], &args);
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("contradicts"), "{text}");
    assert!(lines(&seen).is_empty());
}

#[test]
fn a_comment_refused_locally_is_not_reported_as_possibly_posted() {
    let (addr, seen) = server(vec![ok()]);
    let client =
        fastio_cli::client::ApiClient::new(&format!("http://{addr}"), None).expect("client builds");
    let params = fastio_cli::api::comment::AddCommentParams {
        entity_type: "workspace",
        entity_id: "..",
        node_id: "2abcd-efghi",
        body: "hello",
        parent_id: None,
        reference: None,
        properties: None,
        target_id: None,
        target_ids: None,
        reopen: false,
    };
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let err = runtime
        .block_on(fastio_cli::api::comment::add_comment(&client, &params))
        .expect_err("refused");
    assert!(
        matches!(err, fastio_cli::error::CliError::Parse(_)),
        "{err:?}"
    );
    assert!(lines(&seen).is_empty());
}

#[test]
fn org_invite_needs_a_role_and_workspace_limits_is_gone() {
    let (addr, seen) = server(vec![ok()]);
    for args in [
        &["org", "members", "invite", ID, "a@example.com"][..],
        &["workspace", "limits", ID],
        &["share", "update", ID, "--name", "X", "--title", "Y"],
    ] {
        let output = run(&addr, &[], args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
    }
    assert!(lines(&seen).is_empty());
}

#[test]
fn past_due_cancel_is_described_before_confirming() {
    let (addr, seen) = server(vec![ok()]);
    let output = run(&addr, &[], &["org", "billing", "cancel", ID]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("past-due"), "{}", stderr(&output));
    assert!(lines(&seen).is_empty());
}

/// Deleting the node `trash` would permanently empty the whole trash, so it is
/// refused before anything is sent.
#[test]
fn deleting_the_trash_itself_is_refused() {
    let (addr, seen) = server(vec![(200, r#"{"result":true}"#.to_owned())]);
    for node in ["trash", "TRASH"] {
        let out = run(&addr, &[], &["files", "delete", "--workspace", ID, node]);
        assert!(!out.status.success(), "{node}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("empty the whole trash"), "{err}");
    }
    assert!(seen.lock().expect("log").is_empty(), "nothing is sent");
}

fn chats(collection: &str, count: usize) -> (u16, String) {
    let items = vec!["{}"; count].join(",");
    (
        200,
        format!(r#"{{"result":"yes","{collection}":{{"count":{count},"items":[{items}]}}}}"#),
    )
}

/// The idempotency key in a form body.
fn key_in(body: &str) -> &str {
    body.split('&')
        .find_map(|pair| pair.strip_prefix("idempotency_key="))
        .unwrap_or_default()
}

#[test]
fn an_unanswered_question_gives_the_key_to_retry_with() {
    let sends: [&[&str]; 4] = [
        &["ripley", "ask", "--workspace", ID, "q"],
        &["ripley", "ask", "--share", ID, "q"],
        &["ripley", "chat", "--workspace", ID, "q"],
        &["ripley", "chat", "--workspace", ID, "--chat-id", "c1", "q"],
    ];
    for args in sends {
        let (addr, seen) = server(vec![(500, String::new())]);
        let output = run(&addr, &[], args);
        let text = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{text}");
        let sent = lines(&seen);
        let key = key_in(&sent[0].1);
        assert!(!key.is_empty(), "{sent:?}");
        let flag = format!("--idempotency-key={key}");
        assert!(text.contains(&flag), "{text}");

        // The flag is accepted as printed, and sends the same key.
        let (addr, seen) = server(vec![(406, String::new())]);
        let mut retry = args.to_vec();
        retry.push(&flag);
        let output = run(&addr, &[], &retry);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert_eq!(key_in(&lines(&seen)[0].1), key);
        assert!(stderr(&output).contains(&flag), "{}", stderr(&output));
    }
}

#[test]
fn a_question_is_not_asked_without_a_file_it_names() {
    for command in ["ask", "chat"] {
        for flag in ["--files-scope", "--folders-scope", "--files-attach"] {
            for value in ["", ":v1", "n1,"] {
                let (addr, seen) = server(vec![ok()]);
                let args = ["ripley", command, "--workspace", ID, flag, value, "q"];
                let output = run(&addr, &[], &args);
                assert_eq!(output.status.code(), Some(1), "{args:?}");
                assert!(lines(&seen).is_empty(), "{args:?}: nothing sent");
            }
        }
    }
}

/// The first attempt may have been accepted although the retry was refused.
#[test]
fn a_question_refused_on_its_retry_gives_the_key() {
    let (addr, seen) = server(vec![(504, String::new()), refused(401, 105_291)]);
    let output = run(&addr, &[], &["ripley", "ask", "--workspace", ID, "q"]);
    let sent = lines(&seen);
    assert_eq!(sent.len(), 2, "{sent:?}");
    let text = stderr(&output);
    let flag = format!("--idempotency-key={}", key_in(&sent[0].1));
    assert!(text.contains(&flag), "{text}");
}

#[test]
fn an_accepted_question_without_ids_gives_the_key() {
    let (addr, _) = server(vec![ok()]);
    let args = [
        "ripley",
        "ask",
        "--workspace",
        ID,
        "q",
        "--idempotency-key=-k1",
    ];
    let text = stderr(&run(&addr, &[], &args));
    assert!(text.contains("no chat_id in response"), "{text}");
    assert!(text.contains("--idempotency-key=-k1"), "{text}");
}

/// A repeated key returns the original turn, which `--no-wait` reports as it is.
/// The key is sent as given.
#[test]
fn ask_without_waiting_reports_a_turn_that_already_ended() {
    for (status, state, code) in [
        ("pending", "processing", 0),
        ("complete", "complete", 0),
        ("needs_input", "needs_input", 0),
        ("failed", "failed", 1),
        ("cancelled", "cancelled", 1),
    ] {
        let reply = serde_json::json!({
            "result": true,
            "thread": {"thread_id": "th1", "status": "ready"},
            "turn": {"turn_id": "tu1", "status": status, "error": null},
        });
        let (addr, seen) = server(vec![(200, reply.to_string())]);
        let args = [
            "--format",
            "json",
            "ripley",
            "ask",
            "--workspace",
            ID,
            "--no-wait",
            "--idempotency-key= batch-17",
            "q",
        ];
        let output = run(&addr, &[], &args);
        let text = stderr(&output);
        assert_eq!(output.status.code(), Some(code), "{status}: {text}");
        let shown = stdout_json(&output);
        assert_eq!(shown["state"], state, "{shown}");
        assert_eq!(shown["chat_id"], "th1", "{shown}");
        assert_eq!(shown["message_id"], "tu1", "{shown}");
        assert_eq!(shown["message"].is_string(), state != "processing");
        let sent = lines(&seen);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(key_in(&sent[0].1), "+batch-17", "{sent:?}");
    }
}

#[test]
fn autotitle_is_sent_once() {
    let (addr, seen) = server(vec![(502, String::new())]);
    let output = run(&addr, &[], &["ripley", "autotitle", "--share", ID]);
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        text.contains("title and description before you retry"),
        "{text}"
    );
    assert_eq!(lines(&seen).len(), 1, "must not be repeated");
}

#[test]
fn chat_and_message_lists_page_by_path_and_say_when_more_may_exist() {
    let cases: [(&[&str], &str, String); 5] = [
        (
            &["ripley", "list", "--workspace", ID],
            "chats",
            format!("/workspace/{ID}/ai/agent/list/150"),
        ),
        (
            &["ripley", "list", "--share", ID],
            "chats",
            format!("/share/{ID}/ai/agent/list/150"),
        ),
        (
            &["ripley", "history", "--workspace", ID],
            "chats",
            format!("/workspace/{ID}/ai/agent/list/150"),
        ),
        (
            &["ripley", "history", "--workspace", ID, "--chat-id", "c1"],
            "messages",
            format!("/workspace/{ID}/ai/agent/c1/messages/list/150"),
        ),
        (
            &["ripley", "messages", "--share", ID, "c1"],
            "messages",
            format!("/share/{ID}/ai/agent/c1/messages/list/150"),
        ),
    ];
    for (command, collection, path) in cases {
        let (addr, seen) = server(vec![chats(collection, 150)]);
        let mut args = command.to_vec();
        args.extend(["--offset", "150", "--format", "json"]);
        let output = run(&addr, &[], &args);
        let text = stderr(&output);
        assert!(output.status.success(), "{text}");
        assert!(text.contains("next page: --offset 300"), "{text}");
        let sent = lines(&seen);
        assert_eq!(sent[0].0, format!("GET {path} HTTP/1.1"));

        args.extend(["--limit", "5"]);
        let output = run(&addr, &[], &args);
        assert!(stderr(&output).contains("next page: --offset 155"));
        let body: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
        assert_eq!(body[collection]["count"], 5);
        assert_eq!(body[collection]["items"].as_array().map(Vec::len), Some(5));

        let (addr, _) = server(vec![chats(collection, 149)]);
        let output = run(&addr, &[], &args[..args.len() - 2]);
        assert!(!stderr(&output).contains("next page"));
    }
}

#[test]
fn deleted_chats_cannot_be_paged() {
    let (addr, seen) = server(vec![chats("chats", 150)]);
    let args = ["ripley", "list", "--workspace", ID, "--deleted"];
    let output = run(&addr, &[], &[&args[..], &["--offset", "150"]].concat());
    assert_eq!(output.status.code(), Some(2));
    assert!(lines(&seen).is_empty());

    let output = run(&addr, &[], &args);
    assert!(output.status.success());
    let text = stderr(&output);
    assert!(text.contains("cannot be paged"), "{text}");
    assert!(lines(&seen)[0].0.contains("/ai/agent/list/deleted "));
}

fn stdout_json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).expect("JSON on stdout")
}

#[test]
fn a_key_is_never_created_or_changed_with_empty_scopes_or_expiry() {
    let create = ["auth", "api-key", "create"];
    let update = ["auth", "api-key", "update", "k"];
    let narrow = ["auth", "oauth", "narrow", "s"];
    let mut cases: Vec<Vec<&str>> = Vec::new();
    for value in ["", "  ", "null", "[]", "[\"\"]", "[null]", "\"\""] {
        for command in [&create[..], &update[..], &narrow[..]] {
            cases.push([command, &["--scopes", value]].concat());
        }
    }
    for value in ["", " "] {
        cases.push([&create[..], &["--expires", value]].concat());
        cases.push([&update[..], &["--expires", value]].concat());
        cases.push([&create[..], &["--workspace", value]].concat());
        cases.push([&update[..], &["--org", value]].concat());
    }
    for args in cases {
        let (addr, seen) = server(vec![ok()]);
        let output = run(&addr, &[], &args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(lines(&seen).is_empty(), "{args:?}: nothing sent");
    }

    let (addr, seen) = server(vec![ok()]);
    let output = run(&addr, &[], &[&update[..], &["--expires", "null"]].concat());
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(lines(&seen)[0].1, "expires=null");

    let key = || (200, r#"{"result":"yes","api_key":"k"}"#.to_owned());
    let (addr, seen) = server(vec![key()]);
    let output = run(&addr, &[], &[&create[..], &["--expires", "null"]].concat());
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(lines(&seen)[0].1, "expires=null");

    // An update that may have been made is not sent again: a relative
    // expiration would move.
    let (addr, seen) = server(vec![(504, String::new()), ok()]);
    let output = run(
        &addr,
        &[],
        &[&update[..], &["--expires", "+1 hour"]].concat(),
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("before you retry"),
        "{}",
        stderr(&output)
    );
    assert_eq!(lines(&seen).len(), 1);

    // Leaving both out keeps the documented default.
    let (addr, seen) = server(vec![(200, r#"{"result":"yes","api_key":"k"}"#.to_owned())]);
    let output = run(&addr, &[], &create);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(lines(&seen)[0].1, "");
}

#[test]
fn revoke_all_keeps_only_a_session_that_exists() {
    let sessions = || {
        (
            200,
            r#"{"result":"yes","sessions":[{"session_id":"mine"}]}"#.to_owned(),
        )
    };
    for value in ["", "typo"] {
        let (addr, seen) = server(vec![sessions()]);
        let args = ["auth", "oauth", "revoke-all", "--exclude-current", value];
        let output = run(&addr, &[], &args);
        let text = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{text}");
        assert!(text.contains("No session was revoked"), "{text}");
        assert!(
            lines(&seen)
                .iter()
                .all(|(line, _)| line.starts_with("GET "))
        );
    }
    let (addr, seen) = server(vec![sessions(), ok()]);
    let args = ["auth", "oauth", "revoke-all", "--exclude-current", "mine"];
    let output = run(&addr, &[], &args);
    assert!(output.status.success(), "{}", stderr(&output));
    let last = lines(&seen)[1].0.clone();
    assert!(
        last.starts_with("DELETE ") && last.contains("current_session_id=mine"),
        "{last}"
    );
}

#[test]
fn org_shares_are_those_of_the_organization() {
    let page = |rows: &str, has_more: bool| {
        (
            200,
            format!(
                r#"{{"result":"yes","shares":[{rows}],"pagination":{{"has_more":{has_more}}}}}"#
            ),
        )
    };
    let row = |id: &str, org: &str| format!(r#"{{"id":"{id}","parent_org":"{org}"}}"#);
    let first = [
        row("a", ID),
        row("other", "9876543210987654321"),
        r#"{"id":"guest","source_org":{"name":"X"}}"#.to_owned(),
        r#"{"id":"personal","source_org":null}"#.to_owned(),
    ]
    .join(",");
    let replies = || vec![page(&first, true), page(&row("b", ID), false)];
    let ids = |output: &Output| -> Vec<String> {
        stdout_json(output)["shares"]
            .as_array()
            .expect("shares")
            .iter()
            .map(|s| s["id"].as_str().expect("id").to_owned())
            .collect()
    };

    let (addr, seen) = server(replies());
    let args = ["--format", "json", "--detail", "terse", "org", "shares", ID];
    let output = run(&addr, &[], &args);
    let text = stderr(&output);
    assert_eq!(ids(&output), ["a", "b"], "{text}");
    assert!(text.contains("1 more share(s)"), "{text}");
    let lines = lines(&seen);
    assert!(lines[1].0.contains("offset=4"), "{lines:?}");
    // The terse row does not name the organization.
    assert!(lines[0].0.contains("output=standard"), "{lines:?}");

    let (addr, _) = server(replies());
    let args = ["--format", "json", "org", "shares", ID, "--limit", "1"];
    let output = run(&addr, &[], &args);
    assert_eq!(ids(&output), ["a"]);
    let paging = &stdout_json(&output)["pagination"];
    assert_eq!(
        (&paging["total"], &paging["has_more"]),
        (&2.into(), &true.into())
    );

    // Past the end there is no row, although a share was left out.
    let (addr, _) = server(replies());
    let args = ["--format", "csv", "org", "shares", ID, "--offset", "2"];
    let output = run(&addr, &[], &args);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "");

    let (addr, seen) = server(replies());
    let output = run(&addr, &[], &["org", "shares", "acme"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(crate::lines(&seen).is_empty(), "nothing sent");
}

#[test]
fn unpaged_lists_apply_limit_and_offset_here() {
    let commands: [(&[&str], &str); 4] = [
        (&["invitation", "list"], "invitations"),
        (&["org", "discover"], "orgs"),
        (&["org", "discover-available"], "orgs"),
        (&["org", "invitations", "list", ID], "invitations"),
    ];
    for (command, key) in commands {
        let reply = || {
            (
                200,
                format!(r#"{{"result":"yes","{key}":[{{"id":"a"}},{{"id":"b"}},{{"id":"c"}}]}}"#),
            )
        };
        for (offset, expected, more) in [("1", &["b"][..], true), ("100", &[][..], false)] {
            let (addr, _) = server(vec![reply()]);
            let flags = ["--limit", "1", "--offset", offset, "--format", "json"];
            let output = run(&addr, &[], &[command, &flags].concat());
            let body = stdout_json(&output);
            let ids: Vec<&str> = body[key]
                .as_array()
                .expect("rows")
                .iter()
                .filter_map(|r| r["id"].as_str())
                .collect();
            assert_eq!(ids, expected, "{command:?}");
            assert_eq!(body["pagination"]["has_more"], more, "{command:?}");
        }
        let (addr, _) = server(vec![reply()]);
        let output = run(
            &addr,
            &[],
            &[command, &["--limit", "1", "--format", "csv"]].concat(),
        );
        assert!(
            stderr(&output).contains("--offset 1"),
            "{}",
            stderr(&output)
        );
    }
}

#[test]
fn dashboard_no_refresh_is_a_passive_read() {
    for (flags, sent) in [(&["--no-refresh"][..], true), (&[][..], false)] {
        let (addr, seen) = server(vec![ok()]);
        let output = run(
            &addr,
            &[],
            &[&["dashboard", "get", "--workspace", ID], flags].concat(),
        );
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(lines(&seen)[0].0.contains("refresh=false"), sent);
    }
}

#[test]
fn files_info_asks_a_share_for_each_node_on_its_own() {
    const A: &str = "2aaaa-aaaaa-aaaaa-aaaaa-aaaaa-aaaa";
    const B: &str = "2bbbb-bbbbb-bbbbb-bbbbb-bbbbb-bbbb";
    let args = ["--format", "json", "files", "info", "--share", ID, A, B, A];
    let node = |id: &str| {
        (
            200,
            format!(r#"{{"result":"yes","node":{{"id":"{id}","name":"n"}}}}"#),
        )
    };
    let refused = |status: u16, code: u32| {
        (
            status,
            format!(r#"{{"result":"no","error":{{"code":{code},"text":"refused"}}}}"#),
        )
    };
    let parsed = |output: &Output| -> serde_json::Value {
        serde_json::from_slice(&output.stdout).expect("JSON on stdout")
    };

    let (addr, seen) = server(vec![node(A), node(B)]);
    let output = run(&addr, &[], &args);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(parsed(&output)["count_succeeded"], 2);
    let sent: Vec<String> = lines(&seen).into_iter().map(|(line, _)| line).collect();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert!(sent[0].contains(&format!("/share/{ID}/storage/{A}/details/")));
    assert!(sent[1].contains(&format!("/share/{ID}/storage/{B}/details/")));

    // One unknown id is reported next to the node that was found.
    let (addr, _) = server(vec![refused(404, 105_005), node(B)]);
    let output = run(&addr, &[], &args);
    assert!(output.status.success(), "{}", stderr(&output));
    let body = parsed(&output);
    assert_eq!(body["count_succeeded"], 1);
    assert_eq!(body["errors"][0]["node_id"], A);
    assert_eq!(body["errors"][0]["code"], 105_005);

    // So is one the server does not accept as an id.
    let (addr, seen) = server(vec![refused(406, 262_889), node(B)]);
    let output = run(&addr, &[], &args);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(parsed(&output)["count_errored"], 1);
    assert_eq!(lines(&seen).len(), 2);

    // Nothing found: both ids are reported and the command fails.
    let (addr, _) = server(vec![refused(404, 193_820)]);
    let output = run(&addr, &[], &args);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(parsed(&output)["count_errored"], 2);

    // A missing share, an unknown route or a refused permission ends the run.
    for reply in [
        refused(404, 191_190),
        refused(404, 9_992),
        refused(401, 144_499),
    ] {
        let (addr, seen) = server(vec![reply]);
        let output = run(&addr, &[], &args);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert_eq!(lines(&seen).len(), 1);
    }
}

#[test]
fn what_cannot_be_undone_is_not_sent_without_yes() {
    for args in [
        &["org", "billing", "subscribe", ID, "--plan", "solo_monthly"][..],
        &["org", "transfer", ID, "9876543210987654321"],
        &["share", "members", "transfer", ID, "9876543210987654321"],
        &["files", "purge", "--workspace", ID, "n1"],
    ] {
        let (addr, seen) = server(vec![ok()]);
        let output = run(&addr, &[], args);
        let text = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {text}");
        assert!(text.contains("Re-run with --yes"), "{args:?}: {text}");
        assert!(lines(&seen).is_empty(), "{args:?}");

        let mut confirmed = args.to_vec();
        confirmed.push("--yes");
        let _ = run(&addr, &[], &confirmed);
        assert_eq!(lines(&seen).len(), 1, "{args:?}");
    }
}

#[test]
fn restore_shows_the_name_the_item_has_now() {
    let args = [
        "--format",
        "json",
        "files",
        "restore",
        "--workspace",
        ID,
        "n1",
    ];
    for (reply, name) in [
        (
            r#"{"result":"yes","node":{"id":"n1","name":"report (2).txt"},"job":null}"#,
            Some("report (2).txt"),
        ),
        (r#"{"result":"yes","node":null,"job":null}"#, None),
        (r#"{"result":"yes","job":null}"#, None),
    ] {
        let (addr, _) = server(vec![(200, reply.to_owned())]);
        let output = run(&addr, &[], &args);
        assert!(output.status.success(), "{}", stderr(&output));
        let body: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("JSON on stdout");
        assert_eq!(body["status"], "restored");
        assert_eq!(body.get("name").and_then(|n| n.as_str()), name);
    }
}

#[test]
fn adding_a_current_member_says_the_role_was_kept() {
    let args = [
        "org",
        "members",
        "invite",
        ID,
        "a@example.com",
        "--role",
        "admin",
    ];
    let said = "a@example.com is already a member. Their role was not changed.";
    for (kept, reply) in [
        (true, r#"{"result":"yes","already_member":true}"#),
        (false, r#"{"result":"yes","already_member":false}"#),
        (false, r#"{"result":"yes"}"#),
    ] {
        let (addr, _) = server(vec![(200, reply.to_owned())]);
        let output = run(&addr, &[], &args);
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(stderr(&output).contains(said), kept, "{reply}");
    }
}
