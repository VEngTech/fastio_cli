//! End-to-end checks that the MCP server asks the person, and not the model,
//! before it gives access, makes something public or deletes an organization.
//!
//! Drives `fastio mcp` over stdio against a loopback server that records every
//! request.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

const ORG: &str = "1234567890123456789";

type Seen = Arc<Mutex<Vec<String>>>;

/// Answer every request; organization details carry a name.
fn server() -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr").to_string();
    let seen = Seen::default();
    let log = Arc::clone(&seen);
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
            log.lock().expect("log").push(line.trim().to_owned());
            // Only a workspace whose ID starts with 2 exists.
            let workspace = if line.starts_with("GET /workspace/2") && line.contains("/details/") {
                r#","workspace":{"name":"Plans"}"#
            } else {
                ""
            };
            let reply = format!(
                r#"{{"result":"yes","already_member":true,"org":{{"id":"1","name":"Acme"}},
                "share":{{"title":"Deck","access_options":"Anyone with the link"}},
                "fileshare":{{"title":"Any title","file":{{"name":"salaries.xlsx"}}}},
                "invitations":[{{"id":"abc123","invitee_email":"b@example.com"}}]{workspace}}}"#
            );
            let _ = write!(
                stream,
                "HTTP/1.1 200 X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    (addr, seen)
}

/// A running `fastio mcp` and the client talking to it.
struct Session {
    child: Child,
    stdin: ChildStdin,
    messages: Receiver<Value>,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Session {
    fn start(addr: &str, protocol: &str, capabilities: &Value) -> (Self, Value) {
        let home = std::env::temp_dir().join(format!("fastio-mcp-person-{}", std::process::id()));
        std::fs::create_dir_all(&home).expect("create isolated home");
        let mut command = Command::new(env!("CARGO_BIN_EXE_fastio"));
        command
            .args([
                "--api-base",
                &format!("http://{addr}"),
                "--token",
                "t",
                "mcp",
            ])
            .env("HOME", home)
            .env("NO_PROXY", "*,127.0.0.1,::1,localhost")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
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
        let mut child = command.spawn().expect("start the MCP server");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let (send, messages) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(message) = serde_json::from_str(&line)
                    && send.send(message).is_err()
                {
                    return;
                }
            }
        });
        let mut session = Self {
            child,
            stdin,
            messages,
        };
        session.send(&json!({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {
                "protocolVersion": protocol, "capabilities": capabilities,
                "clientInfo": {"name": "test", "version": "1"}
            }
        }));
        let hello = session.next();
        session.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        (session, hello)
    }

    fn send(&mut self, message: &Value) {
        writeln!(self.stdin, "{message}").expect("write to the server");
        self.stdin.flush().expect("flush");
    }

    fn next(&self) -> Value {
        self.messages
            .recv_timeout(Duration::from_secs(30))
            .expect("a message from the server")
    }

    fn call(&mut self, tool: &str, arguments: &Value) {
        self.send(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}
        }));
    }
}

fn text(message: &Value) -> String {
    assert_eq!(message["id"], 1, "{message}");
    message["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// The requests that change something.
fn writes(seen: &Seen) -> Vec<String> {
    let all = seen.lock().expect("log").clone();
    all.into_iter().filter(|l| !l.starts_with("GET ")).collect()
}

fn invite() -> Value {
    json!({"action": "members-invite", "org_id": ORG, "email": "a@example.com", "role": "admin"})
}

#[test]
fn an_invite_is_sent_only_after_the_person_says_yes() {
    for (answer, sent) in [
        (json!({"action": "accept", "content": {"confirm": true}}), 1),
        (
            json!({"action": "accept", "content": {"confirm": false}}),
            0,
        ),
        (json!({"action": "accept"}), 0),
        (json!({"action": "decline"}), 0),
        (json!({"action": "cancel"}), 0),
    ] {
        let (addr, seen) = server();
        let (mut session, _) = Session::start(&addr, "2025-06-18", &json!({"elicitation": {}}));
        session.call("org", &invite());
        let asked = session.next();
        assert_eq!(asked["method"], "elicitation/create", "{asked}");
        let question = asked["params"]["message"].as_str().expect("a message");
        for part in [&format!("\"Acme\" ({ORG})"), "a@example.com", "Role: admin"] {
            assert!(question.contains(part), "{part}: {question}");
        }
        assert!(writes(&seen).is_empty(), "sent before the answer");

        session.send(&json!({"jsonrpc": "2.0", "id": asked["id"], "result": answer}));
        let done = session.next();
        let result = text(&done);
        assert_eq!(writes(&seen).len(), sent, "{answer}: {result}");
        if sent == 0 {
            assert_eq!(done["result"]["isError"], true, "{done}");
            assert!(result.contains("Nothing was sent"), "{result}");
        } else {
            assert!(result.contains("Their role was not changed"), "{result}");
        }
    }
}

#[test]
fn a_client_that_cannot_ask_is_refused_and_told_the_command() {
    let (addr, seen) = server();
    let (mut session, _) = Session::start(&addr, "2024-11-05", &json!({}));
    for (tool, call, command) in [
        ("org", invite(), "fastio org members invite"),
        (
            "org",
            json!({"action": "delete", "org_id": ORG, "confirm": "acme"}),
            "fastio org delete",
        ),
        (
            "share",
            json!({"action": "update", "share_id": ORG, "access_options": "Anyone with the link"}),
            "fastio share update",
        ),
    ] {
        session.call(tool, &call);
        let done = session.next();
        let result = text(&done);
        assert_eq!(done["result"]["isError"], true, "{done}");
        assert!(result.contains(command), "{result}");
        assert!(result.contains("Nothing was sent"), "{result}");
    }
    assert!(seen.lock().expect("log").is_empty());

    // Other calls work as before.
    session.call("org", &json!({"action": "info", "org_id": ORG}));
    assert!(text(&session.next()).contains("Acme"));
}

#[test]
fn a_cancelled_call_is_not_made_by_a_late_yes() {
    let (addr, seen) = server();
    let (mut session, _) = Session::start(&addr, "2025-06-18", &json!({"elicitation": {}}));
    session.call("org", &invite());
    let asked = session.next();
    session.send(&json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}
    }));
    session.send(&json!({
        "jsonrpc": "2.0", "id": asked["id"],
        "result": {"action": "accept", "content": {"confirm": true}}
    }));
    // A later call is answered, so the late yes has been read by then.
    session.send(&json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "org", "arguments": {"action": "info", "org_id": ORG}}
    }));
    while session.next()["id"] != 2 {}
    assert!(writes(&seen).is_empty(), "{:?}", writes(&seen));
}

#[test]
fn each_known_protocol_version_is_kept_and_a_newer_one_gets_the_newest() {
    for (asked, answered) in [
        ("2024-11-05", "2024-11-05"),
        ("2025-03-26", "2024-11-05"),
        ("2025-06-18", "2025-06-18"),
        ("2025-11-25", "2025-06-18"),
    ] {
        let (_session, hello) = Session::start("127.0.0.1:9", asked, &json!({}));
        assert_eq!(hello["result"]["protocolVersion"], answered, "{hello}");
    }
}

#[test]
fn a_question_names_what_the_ids_stand_for() {
    let (addr, _seen) = server();
    let (mut session, _) = Session::start(&addr, "2025-06-18", &json!({"elicitation": {}}));
    for (tool, call, parts) in [
        (
            "share",
            json!({"action": "unarchive", "share_id": ORG}),
            ["\"Deck\"", "\"Anyone with the link\" (unchanged)"],
        ),
        (
            "fileshare",
            json!({"action": "update", "fileshare_id": ORG, "access_option": "anyone_with_link"}),
            ["\"salaries.xlsx\"", "anyone_with_link"],
        ),
        (
            "invitation",
            json!({"action": "update", "entity_type": "share", "entity_id": ORG,
                   "invitation_id": "abc-123", "role": "admin"}),
            ["\"b@example.com\" (abc-123)", "Role: admin"],
        ),
        (
            "files",
            json!({"action": "transfer", "workspace_id": ORG, "node_id": "n",
                   "to_workspace": "2234567890123456789"}),
            ["To workspace: \"Plans\"", "2234567890123456789"],
        ),
    ] {
        session.call(tool, &call);
        let asked = session.next();
        assert_eq!(asked["method"], "elicitation/create", "{asked}");
        let question = asked["params"]["message"].as_str().expect("a message");
        for part in parts {
            assert!(question.contains(part), "{part}: {question}");
        }
        session.send(&json!({
            "jsonrpc": "2.0", "id": asked["id"], "result": {"action": "decline"}
        }));
        assert!(text(&session.next()).contains("Nothing was sent"));
    }
}

#[test]
fn a_copy_to_something_that_is_no_workspace_is_refused() {
    let (addr, seen) = server();
    let (mut session, _) = Session::start(&addr, "2025-06-18", &json!({"elicitation": {}}));
    session.call(
        "files",
        &json!({"action": "transfer", "workspace_id": "2234567890123456789", "node_id": "n",
                "to_workspace": ORG}),
    );
    let result = text(&session.next());
    assert!(result.contains("a share is not a workspace"), "{result}");
    assert!(writes(&seen).is_empty());
}

#[test]
fn a_yes_counts_only_for_the_account_it_was_asked_for() {
    let (addr, seen) = server();
    let (mut session, _) = Session::start(&addr, "2025-06-18", &json!({"elicitation": {}}));
    session.call("org", &invite());
    let asked = session.next();
    session.send(&json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "auth", "arguments": {"action": "signout"}}
    }));
    assert_eq!(session.next()["id"], 2);
    session.send(&json!({
        "jsonrpc": "2.0", "id": asked["id"],
        "result": {"action": "accept", "content": {"confirm": true}}
    }));
    let result = text(&session.next());
    assert!(result.contains("signed-in account changed"), "{result}");
    assert!(!writes(&seen).iter().any(|l| l.contains("/members/")));
}
