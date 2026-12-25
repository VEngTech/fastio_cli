//! Account passwords, the email-change token and lock tokens reach the server
//! from the environment or a file, without being on the command line.
//!
//! Drives the real binary against a loopback server that records what it
//! received.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

const ID: &str = "1234567890123456789";
const NODE: &str = "2abcd-efghi-jklmn-opqrs-tuvwx-yz23";

/// The bearer and the body of each request.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

fn server() -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr").to_string();
    let seen = Seen::default();
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut target = String::new();
            let _ = reader.read_line(&mut target);
            let (mut length, mut bearer) = (0, String::new());
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                    break;
                }
                let Some((name, value)) = header.split_once(':') else {
                    continue;
                };
                match name.to_ascii_lowercase().as_str() {
                    "content-length" => length = value.trim().parse().unwrap_or(0),
                    "authorization" => value.trim().clone_into(&mut bearer),
                    _ => {}
                }
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            // A lock token may travel in the query.
            let sent = format!("{} {}", target.trim(), String::from_utf8_lossy(&body));
            log.lock().expect("log").push((bearer, sent));
            let reply = r#"{"result":true}"#;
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

/// Run the binary, signed in through `FASTIO_TOKEN`, with only `env` set of the
/// variables under test.
fn run(env: &[(&str, &str)], args: &[&str]) -> (Output, Vec<(String, String)>) {
    let (addr, seen) = server();
    let home = std::env::temp_dir().join(format!("fastio-secret-env-{}", std::process::id()));
    std::fs::create_dir_all(&home).expect("create isolated home");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fastio"));
    command
        .args(["--api-base", &format!("http://{addr}")])
        .args(args)
        .env("HOME", home)
        .env("NO_PROXY", "*,127.0.0.1,::1,localhost");
    for name in [
        "FASTIO_API_KEY",
        "FASTIO_NEW_PASSWORD",
        "FASTIO_CURRENT_PASSWORD",
        "FASTIO_EMAIL_CHANGE_TOKEN",
        "FASTIO_LOCK_TOKEN",
        "XDG_CONFIG_HOME",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env_remove(name);
    }
    command.env("FASTIO_TOKEN", "sign-in");
    let output = command
        .envs(env.iter().copied())
        .output()
        .expect("run fastio");
    let seen = seen.lock().expect("log").clone();
    (output, seen)
}

/// The one request a successful command sent.
fn sent(env: &[(&str, &str)], args: &[&str]) -> (String, String) {
    let (output, mut seen) = run(env, args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{args:?}: {stderr}");
    assert_eq!(seen.len(), 1, "{args:?}: {seen:?}");
    seen.remove(0)
}

/// The command fails before it sends anything, and names `variable`.
fn refused(env: &[(&str, &str)], args: &[&str], variable: &str) {
    let (output, seen) = run(env, args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{args:?}");
    assert!(seen.is_empty(), "{args:?}: {seen:?}");
    assert!(stderr.contains(variable), "{args:?}: {stderr}");
}

const NEW: (&str, &str) = ("FASTIO_NEW_PASSWORD", "new-secret");
const CURRENT: (&str, &str) = ("FASTIO_CURRENT_PASSWORD", "current-secret");

#[test]
fn a_password_reset_takes_the_password_from_the_environment() {
    let (_, body) = sent(&[NEW], &["auth", "password-reset", "code-1"]);
    assert_eq!(body.matches("new-secret").count(), 2, "{body}");
    let (output, seen) = run(
        &[("FASTIO_NEW_PASSWORD", "")],
        &["auth", "password-reset", "code-1"],
    );
    assert!(!output.status.success() && seen.is_empty(), "{seen:?}");
}

#[test]
fn help_never_shows_the_password() {
    let (output, _) = run(&[NEW], &["auth", "password-reset", "--help"]);
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("FASTIO_NEW_PASSWORD"), "{help}");
    assert!(!help.contains("new-secret"), "{help}");
}

#[test]
fn a_password_change_takes_both_passwords_from_the_environment() {
    let (_, body) = sent(&[NEW, CURRENT], &["user", "update"]);
    assert!(body.contains("new-secret"), "{body}");
    assert!(body.contains("current-secret"), "{body}");

    let (_, body) = sent(&[NEW, CURRENT], &["user", "update", "--password", "flag"]);
    assert!(body.contains("password=flag"), "{body}");
    assert!(body.contains("current-secret"), "{body}");

    // A variable left behind does not change the password too.
    let (_, body) = sent(&[NEW, CURRENT], &["user", "update", "--first-name", "Ada"]);
    assert!(!body.contains("secret"), "{body}");

    refused(&[], &["user", "update"], "FASTIO_NEW_PASSWORD");
}

#[test]
fn an_email_change_takes_its_secrets_from_the_environment() {
    let request = ["user", "email-change", "request", "--new-email", "a@b.test"];
    let (_, body) = sent(&[CURRENT], &request);
    assert!(body.contains("current-secret"), "{body}");

    let confirm = ["user", "email-change", "confirm"];
    let variable = ("FASTIO_EMAIL_CHANGE_TOKEN", "from-env");
    let (bearer, body) = sent(&[variable], &confirm);
    assert_eq!(bearer, "Bearer sign-in");
    assert!(body.contains("token=from-env"), "{body}");

    // The flag wins, and is not taken for the sign-in token.
    let with_flag = [&confirm[..], &["--token", "from-flag"]].concat();
    let (bearer, body) = sent(&[variable], &with_flag);
    assert_eq!(bearer, "Bearer sign-in");
    assert!(body.contains("token=from-flag"), "{body}");

    refused(&[], &confirm, "FASTIO_EMAIL_CHANGE_TOKEN");
}

#[test]
fn a_lock_token_comes_from_a_file_or_the_environment() {
    let path = std::env::temp_dir().join(format!("fastio-lock-token-{}", std::process::id()));
    std::fs::write(&path, "from-file\n").expect("write token");
    let file = path.to_str().expect("utf-8 path");
    let variable = ("FASTIO_LOCK_TOKEN", "from-env");
    for command in [
        &["lock", "release", "--context-id", ID, NODE][..],
        &["lock", "heartbeat", "--context-id", ID, NODE],
        &["files", "lock", "release", "--workspace", ID, NODE],
    ] {
        let (_, request) = sent(&[variable], command);
        assert!(request.contains("from-env"), "{request}");
        let with_file = [command, &["--lock-token-file", file]].concat();
        let (_, request) = sent(&[variable], &with_file);
        assert!(request.contains("from-file"), "{request}");
        assert!(!request.contains("%0A"), "no line end: {request}");
        let with_flag = [command, &["--lock-token", "from-flag"]].concat();
        let (_, request) = sent(&[variable], &with_flag);
        assert!(request.contains("from-flag"), "{request}");
        refused(&[], command, "FASTIO_LOCK_TOKEN");
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_2fa_code_is_not_taken_for_the_sign_in_token() {
    for action in ["disable", "verify-setup"] {
        let (bearer, _) = sent(&[], &["auth", "2fa", action, "--token", "123456"]);
        assert_eq!(bearer, "Bearer sign-in", "{action}");
    }
}
