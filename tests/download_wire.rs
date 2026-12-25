//! End-to-end checks of `download` and `fileshare download` against a loopback
//! server: which local files are written, what is kept, and the exit status.
//!
//! The isolation measures for the binary runs follow
//! `tests/service_account_wire.rs`.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// `(path prefix, HTTP status, body)`; the first matching prefix answers.
type Route = (&'static str, u16, Vec<u8>);

/// Serve `routes`, recording each request path.
async fn spawn_stub(routes: Vec<Route>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr").to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            let head = String::from_utf8_lossy(&raw).to_string();
            let path = head
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let (status, body) = routes
                .iter()
                .find(|(prefix, _, _)| path.starts_with(prefix))
                .map_or((404, b"{}".to_vec()), |(_, status, body)| {
                    (*status, body.clone())
                });
            if let Ok(mut log) = log.lock() {
                log.push(path);
            }
            let header = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&body).await;
            let _ = sock.flush().await;
        }
    });
    (addr, seen)
}

/// The details, token and content routes of workspace node `$id`.
macro_rules! node {
    ($id:literal, $name:expr, $status:expr, $body:expr) => {
        [
            (
                concat!("/workspace/1/storage/", $id, "/details/"),
                200,
                format!(r#"{{"result":true,"node":{{"name":"{}"}}}}"#, $name).into_bytes(),
            ),
            (
                concat!("/workspace/1/storage/", $id, "/requestread/"),
                200,
                br#"{"result":true,"token":"t"}"#.to_vec(),
            ),
            (
                concat!("/workspace/1/storage/", $id, "/read/"),
                $status,
                $body.to_vec(),
            ),
            (
                concat!("/workspace/1/storage/", $id, "/zip/"),
                $status,
                $body.to_vec(),
            ),
        ]
    };
}

/// A minimal archive holding `names` as empty files.
fn zip(names: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for name in names {
        let start = u32::try_from(out.len()).expect("small");
        let mut local = [0u8; 30];
        local[..4].copy_from_slice(b"PK\x03\x04");
        local[26] = u8::try_from(name.len()).expect("short name");
        out.extend_from_slice(&local);
        out.extend_from_slice(name.as_bytes());

        let mut entry = [0u8; 46];
        entry[..4].copy_from_slice(b"PK\x01\x02");
        entry[28] = u8::try_from(name.len()).expect("short name");
        entry[42..].copy_from_slice(&start.to_le_bytes());
        directory.extend_from_slice(&entry);
        directory.extend_from_slice(name.as_bytes());
    }
    let size = u32::try_from(directory.len()).expect("small");
    let start = u32::try_from(out.len()).expect("small");
    out.extend_from_slice(&directory);
    let count = u16::try_from(names.len()).expect("few").to_le_bytes();
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&[count, count].concat());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&[0u8; 2]);
    out
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fastio-download-wire-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("home")).expect("create home");
    std::fs::create_dir_all(dir.join("work")).expect("create work");
    dir
}

/// Every file in the working directory of `dir`, with its content.
fn files(dir: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = std::fs::read_dir(dir.join("work"))
        .expect("read work dir")
        .filter_map(Result::ok)
        .map(|e| {
            let body = std::fs::read(e.path()).unwrap_or_default();
            (
                e.file_name().to_string_lossy().to_string(),
                String::from_utf8_lossy(&body).to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

fn pair(name: &str, body: &str) -> (String, String) {
    (name.to_owned(), body.to_owned())
}

/// Run the binary in the working directory of `dir`.
async fn run(addr: &str, dir: &Path, args: &[&str]) -> Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_fastio"))
        .args(["--api-base", &format!("http://{addr}")])
        .args(["--token", "test-token", "--no-color", "--format", "json"])
        .args(args)
        .current_dir(dir.join("work"))
        .stdin(std::process::Stdio::null())
        .env("HOME", dir.join("home"))
        .env_remove("FASTIO_TOKEN")
        .env_remove("FASTIO_API_KEY")
        .env_remove("FASTIO_FILESHARE_PASSWORD")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env("NO_PROXY", "*,127.0.0.1,::1,localhost")
        .output()
        .await
        .expect("run the fastio binary")
}

fn stdout_json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"))
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

#[tokio::test]
async fn default_name_never_replaces_a_file_but_output_does() {
    let dir = scratch("file");
    std::fs::write(dir.join("work/Makefile"), "mine").expect("seed");
    let (addr, seen) = spawn_stub(node!("n1", "Makefile", 200, b"theirs").to_vec()).await;

    let args = ["download", "file", "--workspace", "1", "n1"];
    let out = run(&addr, &dir, &args).await;
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--output"), "{}", stderr(&out));
    assert_eq!(files(&dir), [pair("Makefile", "mine")]);
    let paths = seen.lock().expect("lock").clone();
    assert!(
        paths.iter().all(|p| !p.contains("requestread")),
        "no token is requested: {paths:?}"
    );

    let args = [&args[..], &["--output", "Makefile"]].concat();
    let out = run(&addr, &dir, &args).await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(files(&dir), [pair("Makefile", "theirs")]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn batch_keeps_every_file_when_names_collide() {
    let dir = scratch("batch");
    std::fs::write(dir.join("work/c.txt"), "mine").expect("seed");
    let mut routes = node!("n1", "a.txt", 200, b"one").to_vec();
    routes.extend(node!("n2", "a.txt", 200, b"two"));
    routes.extend(node!("n3", "c.txt", 200, b"three"));
    let (addr, _) = spawn_stub(routes).await;
    let args = ["download", "batch", "--workspace", "1", "n1", "n2", "n3"];
    let out = run(&addr, &dir, &args).await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        files(&dir),
        [
            pair("a-n2.txt", "two"),
            pair("a.txt", "one"),
            pair("c-n3.txt", "three"),
            pair("c.txt", "mine"),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn batch_reports_results_and_fails_when_an_item_fails() {
    let dir = scratch("batch-fail");
    let mut routes = node!("n1", "a.txt", 200, b"one").to_vec();
    routes.extend(node!("n2", "b.txt", 404, b"{}"));
    let (addr, _) = spawn_stub(routes).await;
    let args = ["download", "batch", "--workspace", "1", "n1", "n2"];
    let out = run(&addr, &dir, &args).await;
    assert!(!out.status.success());
    let rows = stdout_json(&out);
    assert_eq!(rows["downloads"][0]["status"], "downloaded");
    assert_eq!(rows["downloads"][1]["status"], "failed");
    assert_eq!(files(&dir), [pair("a.txt", "one")]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A file written to standard output is all that is written there.
#[cfg(unix)]
#[tokio::test]
async fn a_file_sent_to_standard_output_stands_alone() {
    let dir = scratch("stdout");
    let mut routes = node!("n1", "a.txt", 200, b"theirs").to_vec();
    routes.push(("/fileshare/fs1/storage/", 200, b"theirs".to_vec()));
    let (addr, _) = spawn_stub(routes).await;
    let commands: [&[&str]; 3] = [
        &["download", "file", "--workspace", "1", "n1"],
        &["fileshare", "download", "fs1"],
        &["fileshare", "preview", "fs1", "--type", "thumbnail"],
    ];
    for command in commands {
        for output in ["/dev/stdout", "/dev/fd/1"] {
            let out = run(&addr, &dir, &[command, &["--output", output]].concat()).await;
            assert!(out.status.success(), "{command:?}: {}", stderr(&out));
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "theirs",
                "{command:?} {output}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_failed_batch_item_prints_no_control_characters() {
    let dir = scratch("batch-control");
    let refusal = br#"{"result":false,"error":{"code":1,"text":"no\u001b[2Jentry"}}"#;
    let routes = vec![("/workspace/1/storage/n1/", 403, refusal.to_vec())];
    let (addr, _) = spawn_stub(routes).await;
    let args = ["download", "batch", "--workspace", "1", "n1"];
    let out = run(&addr, &dir, &args).await;
    assert!(!out.status.success());
    assert!(stderr(&out).contains("no[2Jentry"), "{}", stderr(&out));
    assert!(!stderr(&out).contains('\u{1b}'), "{}", stderr(&out));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn folder_archive_gets_a_zip_name() {
    let dir = scratch("folder");
    let body = zip(&["a.txt", "sub/_INCOMPLETE_DOWNLOAD.txt"]);
    let (addr, _) = spawn_stub(node!("f1", "Photos", 200, body).to_vec()).await;
    let args = ["download", "folder", "--workspace", "1", "f1"];
    let out = run(&addr, &dir, &args).await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout_json(&out)["status"], "downloaded");
    assert_eq!(files(&dir).len(), 1);
    assert_eq!(files(&dir)[0].0, "Photos.zip");

    // A second run finds the name taken.
    let out = run(&addr, &dir, &args).await;
    assert!(!out.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn folder_archive_without_its_ending_is_not_saved() {
    let dir = scratch("folder-cut");
    let (addr, _) = spawn_stub(node!("f1", "Photos", 200, b"PK\x03\x04 cut").to_vec()).await;
    let args = ["download", "folder", "--workspace", "1", "f1"];
    let out = run(&addr, &dir, &args).await;
    assert!(!out.status.success());
    assert!(files(&dir).is_empty(), "{:?}", files(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn folder_archive_marked_incomplete_is_saved_and_fails() {
    let dir = scratch("folder-marked");
    let body = zip(&["a.txt", "_INCOMPLETE_DOWNLOAD.txt"]);
    let (addr, _) = spawn_stub(node!("f1", "Photos", 200, body).to_vec()).await;
    let args = ["download", "folder", "--workspace", "1", "f1"];
    let out = run(&addr, &dir, &args).await;
    assert!(!out.status.success());
    let value = stdout_json(&out);
    assert_eq!(value["status"], "incomplete");
    assert!(
        value["message"]
            .as_str()
            .is_some_and(|m| m.contains("_INCOMPLETE_DOWNLOAD.txt")),
        "{value}"
    );
    assert!(stderr(&out).contains("warning:"), "{}", stderr(&out));
    assert_eq!(files(&dir)[0].0, "Photos.zip");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fileshare_default_name_never_replaces_a_file() {
    let dir = scratch("fileshare");
    std::fs::write(dir.join("work/download"), "mine").expect("seed");
    // No details route: the default name is `download`.
    let (addr, seen) = spawn_stub(vec![]).await;
    let out = run(&addr, &dir, &["fileshare", "download", "fs1"]).await;
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--output"), "{}", stderr(&out));
    assert_eq!(files(&dir), [pair("download", "mine")]);
    let paths = seen.lock().expect("lock").clone();
    assert!(paths.iter().all(|p| !p.contains("/read/")), "{paths:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fileshare_preview_default_name_never_replaces_a_file() {
    let dir = scratch("preview");
    let route = ("/fileshare/fs1/storage/preview/", 200, b"theirs".to_vec());
    let (addr, seen) = spawn_stub(vec![route]).await;
    let args = ["fileshare", "preview", "fs1", "--type", "thumbnail"];
    let out = run(&addr, &dir, &args).await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(files(&dir), [pair("fs1.thumbnail", "theirs")]);

    std::fs::write(dir.join("work/fs1.thumbnail"), "mine").expect("seed");
    let requests = seen.lock().expect("lock").len();
    let out = run(&addr, &dir, &args).await;
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--output"), "{}", stderr(&out));
    assert_eq!(files(&dir), [pair("fs1.thumbnail", "mine")]);
    assert_eq!(seen.lock().expect("lock").len(), requests, "no request");

    let args = [&args[..], &["--output", "fs1.thumbnail"]].concat();
    let out = run(&addr, &dir, &args).await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(files(&dir), [pair("fs1.thumbnail", "theirs")]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn output_naming_a_directory_is_refused_before_any_request() {
    let dir = scratch("directory");
    std::fs::create_dir(dir.join("work/existing")).expect("create dir");
    let (addr, seen) = spawn_stub(node!("n1", "a.txt", 200, b"x").to_vec()).await;
    let commands: [&[&str]; 4] = [
        &["download", "file", "--workspace", "1", "n1"],
        &["download", "folder", "--workspace", "1", "n1"],
        &["fileshare", "download", "fs1"],
        &["fileshare", "preview", "fs1", "--type", "thumbnail"],
    ];
    for command in commands {
        for output in ["existing", "existing/", "./downloads/"] {
            let out = run(&addr, &dir, &[command, &["--output", output]].concat()).await;
            assert!(!out.status.success(), "{command:?} {output}");
            assert!(
                stderr(&out).contains("must be a file path"),
                "{command:?} {output}: {}",
                stderr(&out)
            );
        }
    }
    assert!(seen.lock().expect("lock").is_empty(), "no request is sent");
    let _ = std::fs::remove_dir_all(&dir);
}
