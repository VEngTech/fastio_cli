//! Saved-filter reports: report-mode query encoding and validation, the
//! update read, rows/groups flattening, and the export download — trailer
//! verification and removal, content-type checks, and waits on busy/preparing
//! answers.
//!
//! The export's sharpest guarantees are negative: a download without a valid
//! completion trailer never reaches the target path, a wrong content type
//! writes nothing, and a file already at the target survives a failed export.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fastio_cli::api::metadata::{
    self as md, FilterParams, ReportExportFormat, ReportParams, ReportSort,
};
use fastio_cli::client::ApiClient;
use fastio_cli::output::OutputDetail;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const WS: &str = "1000000000000000001";
const FID: &str = "f1";

// ─── Stub server ──────────────────────────────────────────────────────────────

#[derive(Clone)]
struct Reply {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    extra_headers: Vec<(&'static str, String)>,
}

fn json_reply(status: u16, body: &Value) -> Reply {
    Reply {
        status,
        content_type: "application/json",
        body: body.to_string().into_bytes(),
        extra_headers: Vec::new(),
    }
}

fn file_reply(content_type: &'static str, body: &str) -> Reply {
    Reply {
        status: 200,
        content_type,
        body: body.as_bytes().to_vec(),
        extra_headers: Vec::new(),
    }
}

/// Request lines (`GET /path?query`) the stub received, in order.
#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<String>>>);

impl Seen {
    fn lines(&self) -> Vec<String> {
        self.0.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

/// Serve every connection with the next reply in `replies` (the last
/// repeats).
async fn spawn_stub(replies: Vec<Reply>) -> (ApiClient, Seen) {
    spawn_stub_with(replies, None).await
}

async fn spawn_stub_with(replies: Vec<Reply>, detail: Option<OutputDetail>) -> (ApiClient, Seen) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr").to_string();
    let seen = Seen::default();
    let task_seen = seen.clone();
    tokio::spawn(async move {
        let mut next = 0usize;
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let head = String::from_utf8_lossy(&raw).to_string();
            let line = head.lines().next().unwrap_or_default();
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap_or_default();
            let target = parts.next().unwrap_or_default();
            if let Ok(mut v) = task_seen.0.lock() {
                v.push(format!("{method} {target}"));
            }
            let reply = replies[next.min(replies.len() - 1)].clone();
            next += 1;
            let mut header = format!(
                "HTTP/1.1 {} X\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                reply.status,
                reply.content_type,
                reply.body.len()
            );
            for (k, v) in &reply.extra_headers {
                header.push_str(k);
                header.push_str(": ");
                header.push_str(v);
                header.push_str("\r\n");
            }
            header.push_str("\r\n");
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&reply.body).await;
            let _ = sock.flush().await;
        }
    });
    let base = format!("http://{addr}");
    let client =
        ApiClient::with_detail(&base, Some("tok".to_owned()), detail).expect("client builds");
    (client, seen)
}

fn scratch(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("fastio-reports-wire-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read scratch dir")
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().to_string()))
        .collect();
    names.sort();
    names
}

fn query_of(line: &str) -> Vec<String> {
    let mut q: Vec<String> = line
        .split_once('?')
        .map(|(_, q)| q.split_whitespace().next().unwrap_or_default())
        .unwrap_or_default()
        .split('&')
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    q.sort();
    q
}

// ─── Report query: encoding and validation ────────────────────────────────────

fn q(p: &ReportParams) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = md::report_query(p)
        .expect("valid params")
        .into_iter()
        .collect();
    v.sort();
    v
}

fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    v.sort();
    v
}

/// Report mode is selected only by `page_size`, `cursor` or `group_by` — so
/// with none given, the query must still carry `page_size`, or the route answers in
/// its legacy shape.
#[test]
fn report_query_always_selects_report_mode() {
    assert_eq!(q(&ReportParams::new()), kv(&[("page_size", "100")]));
    assert_eq!(
        q(&ReportParams::new().page_size(Some(0))),
        kv(&[("page_size", "0")])
    );
    assert_eq!(
        q(&ReportParams::new().cursor(Some("abc".to_owned()))),
        kv(&[("cursor", "abc")]),
        "a continuation sends only the cursor (the server defaults page_size)"
    );
    assert_eq!(
        q(&ReportParams::new()
            .group_by(Some("outcome".to_owned()))
            .metric(Some("cost".to_owned()))),
        kv(&[("group_by", "outcome"), ("metric", "cost")]),
        "groups mode sends no page_size"
    );
}

#[test]
fn report_query_encodes_the_sort() {
    let sort = ReportSort::new()
        .sort_field(Some("Updated".to_owned()))
        .sort_dir(Some("ASC".to_owned()));
    assert_eq!(
        q(&ReportParams::new().page_size(Some(25)).sort(sort)),
        kv(&[
            ("page_size", "25"),
            ("sort_dir", "asc"),
            ("sort_field", "updated")
        ])
    );
    let fact = ReportSort::new().sort_metadata_field(Some("project_code".to_owned()));
    assert_eq!(
        q(&ReportParams::new().sort(fact)),
        kv(&[
            ("page_size", "100"),
            ("sort_metadata_field", "project_code")
        ])
    );
}

#[test]
fn report_query_refuses_combinations_the_server_refuses() {
    let refused = |p: ReportParams, why: &str| {
        assert!(md::report_query(&p).is_err(), "{why} must be refused");
    };
    let g = || Some("outcome".to_owned());
    refused(
        ReportParams::new().page_size(Some(501)),
        "page_size over 500",
    );
    refused(
        ReportParams::new()
            .group_by(g())
            .cursor(Some("c".to_owned())),
        "group_by + cursor",
    );
    refused(
        ReportParams::new().group_by(g()).page_size(Some(10)),
        "group_by + page_size",
    );
    refused(
        ReportParams::new().group_by(Some("  ".to_owned())),
        "blank group_by",
    );
    refused(
        ReportParams::new().metric(Some("cost".to_owned())),
        "metric without group_by",
    );
    refused(
        ReportParams::new()
            .cursor(Some("c".to_owned()))
            .page_size(Some(0)),
        "cursor + page_size 0",
    );
    refused(
        ReportParams::new().cursor(Some("c".repeat(md::REPORT_CURSOR_MAX_CHARS + 1))),
        "cursor over 2048 chars",
    );
    refused(
        ReportParams::new().cursor(Some(String::new())),
        "blank cursor",
    );
    refused(
        ReportParams::new().sort(
            ReportSort::new()
                .sort_field(Some("name".to_owned()))
                .sort_metadata_field(Some("x".to_owned())),
        ),
        "both sort axes",
    );
    refused(
        ReportParams::new().sort(ReportSort::new().sort_field(Some("created".to_owned()))),
        "unknown built-in sort",
    );
    refused(
        ReportParams::new().sort(ReportSort::new().sort_dir(Some("up".to_owned()))),
        "bad sort_dir",
    );
    // The boundary values are legal.
    assert!(md::report_query(&ReportParams::new().page_size(Some(500))).is_ok());
    assert!(
        md::report_query(
            &ReportParams::new().cursor(Some("c".repeat(md::REPORT_CURSOR_MAX_CHARS)))
        )
        .is_ok()
    );
}

// ─── Run: wire ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn run_sends_report_params_and_legacy_execute_sends_none() {
    let body = json!({"result": true, "mode": "rows", "items": [], "count": 0, "total": 0,
                      "cap": 1000, "capped": false, "cursor": null, "has_more": false});
    let (client, seen) = spawn_stub(vec![json_reply(200, &body)]).await;
    let value = md::run_filter_report(&client, WS, FID, &ReportParams::new())
        .await
        .expect("report");
    assert_eq!(value["mode"], json!("rows"));
    md::execute_filter(&client, WS, FID, None, None, None)
        .await
        .expect("legacy");
    let lines = seen.lines();
    assert!(
        lines[0].starts_with(&format!(
            "GET /workspace/{WS}/metadata/filters/{FID}/nodes/?"
        )),
        "{lines:?}"
    );
    assert_eq!(query_of(&lines[0]), ["page_size=100"]);
    assert_eq!(
        lines[1],
        format!("GET /workspace/{WS}/metadata/filters/{FID}/nodes/"),
        "the legacy delegator must not send a report parameter"
    );
}

/// The update read pins `output=full`: a `--detail terse` read would omit the
/// predicate and the projection the update must send back.
#[tokio::test]
async fn update_read_pins_output_full_against_a_detail_downgrade() {
    let body = json!({"result": true, "filter": {"id": FID, "name": "n", "predicate": []}});
    let (client, seen) =
        spawn_stub_with(vec![json_reply(200, &body)], Some(OutputDetail::Terse)).await;
    md::get_filter_full(&client, WS, FID).await.expect("read");
    let line = &seen.lines()[0];
    assert!(line.contains("output=full"), "{line}");
    assert!(!line.contains("output=terse"), "{line}");
}

/// Updating from a terse read (no `predicate` key) is refused before any PUT.
#[test]
fn update_refuses_a_definition_without_a_predicate() {
    let terse = json!({"id": FID, "name": "Contracts", "description": "d"});
    assert!(md::filter_params_from_existing(&terse).is_err());
    let full = json!({"id": FID, "name": "Contracts", "predicate": [],
                      "projection": {"columns": [], "widths": {"a": 1}}});
    let p: FilterParams = md::filter_params_from_existing(&full).expect("full read");
    assert_eq!(p.predicate, json!([]));
    assert_eq!(p.projection, Some(full["projection"].clone()));
}

// ─── Flattening ───────────────────────────────────────────────────────────────

fn rows_response() -> Value {
    json!({
        "result": true, "mode": "rows",
        "columns": [
            {"key": "name", "source": "builtin", "label": "Name", "type": "string"},
            {"key": "project_code", "source": "fact", "field": "project_code",
             "label": "Project", "type": "string"},
            {"key": "signers", "source": "fact", "field": "signers", "label": "", "type": "json"},
            {"key": "size_fact", "source": "fact", "field": "size_fact", "label": "size",
             "type": "int"},
            {"key": "meta", "source": "fact", "field": "meta", "label": "Meta", "type": "json"}
        ],
        "items": [
            {"id": "n1", "name": "a.pdf", "size": 12, "updated": "2026-10-28 12:00:00 UTC",
             "mimetype": "application/pdf", "type": "file", "parent_id": "root",
             "facts": {"project_code": "P-1", "signers": ["Signer A", "Signer B"],
                       "size_fact": "9007199254740993", "meta": {"k": 1}}},
            {"id": "n2", "name": "b note", "size": null, "updated": "2026-10-29 12:00:00 UTC",
             "mimetype": "text/plain", "type": "note", "parent_id": "root",
             "facts": {"project_code": null, "signers": [], "size_fact": 3, "meta": null}}
        ],
        "count": 2, "total": 2, "total_relation": "eq", "cap": 25000, "capped": false,
        "cursor": null, "has_more": false, "evaluated_at": "2026-12-01 14:02:11 UTC",
        "columns_skipped": ["old_field"],
        "scope": {"match_count": 2}
    })
}

#[test]
fn rows_flatten_facts_into_columns_in_display_order() {
    let rows = md::flatten_report_rows(&rows_response());
    let first = rows[0].as_object().expect("row object");
    let headers: Vec<&str> = first.keys().map(String::as_str).collect();
    assert_eq!(
        headers,
        [
            "id",
            "name",
            "size",
            "updated",
            "mimetype",
            "Project",
            "signers",
            "size (fact)",
            "Meta"
        ],
        "built-ins first, then facts in columns[] order; a blank label falls back to the \
         field and a label equal to an earlier header gets a (fact) suffix"
    );
    assert_eq!(first["Project"], json!("P-1"));
    assert_eq!(first["signers"], json!("Signer A; Signer B"));
    assert_eq!(
        first["size (fact)"],
        json!("9007199254740993"),
        "an integer beyond 2^53 stays the string it arrived as"
    );
    assert_eq!(first["Meta"], json!(r#"{"k":1}"#));
    assert_eq!(first["size"], json!(12));
    let second = &rows[1];
    assert_eq!(second["Project"], Value::Null);
    assert_eq!(second["signers"], json!(""));
    assert_eq!(second["size (fact)"], json!(3));
}

#[test]
fn human_view_keeps_paging_status_and_drops_columns_and_scope() {
    let view = md::report_human_view(&rows_response());
    for key in [
        "mode",
        "count",
        "total",
        "cap",
        "capped",
        "has_more",
        "cursor",
        "evaluated_at",
    ] {
        assert!(view.get(key).is_some(), "{key} must stay visible");
    }
    assert_eq!(view["columns_skipped"], json!("old_field"));
    assert!(view.get("columns").is_none());
    assert!(view.get("scope").is_none());
    assert_eq!(view["items"].as_array().map(Vec::len), Some(2));
}

#[test]
fn groups_flatten_to_value_count_sum_min_max() {
    let resp = json!({
        "result": true, "mode": "groups", "group": {"field": "outcome", "type": "string"},
        "metric": {"field": "cost", "type": "float"},
        "items": [{"count": 120, "value": "Passed", "sum": 5400.5, "min": 10, "max": 99},
                  {"value": ["a", "b"], "count": 7, "sum": null, "min": null, "max": null}],
        "total": 127, "evaluated_at": "2026-12-01 14:02:11 UTC"
    });
    let rows = md::flatten_report_groups(&resp);
    let keys: Vec<&str> = rows[0]
        .as_object()
        .expect("row")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["value", "count", "sum", "min", "max"]);
    assert_eq!(rows[1]["value"], json!("a; b"));
    let view = md::report_human_view(&resp);
    assert_eq!(view["group_by"], json!("outcome"));
    assert_eq!(view["metric"], json!("cost"));
    assert_eq!(view["total"], json!(127));
}

// ─── Export: trailer verification ─────────────────────────────────────────────

const CSV_OK: &str = "id,name,size,updated,mimetype,notes\n\
n1,a.pdf,1,2026-10-28 12:00:00 UTC,application/pdf,\"line one\nline two, with comma\"\n\
n2,b.pdf,2,2026-10-28 12:00:00 UTC,application/pdf,plain\n\
# complete; rows=2; total=3; capped=true\n";

const CSV_BODY: &str = "id,name,size,updated,mimetype,notes\n\
n1,a.pdf,1,2026-10-28 12:00:00 UTC,application/pdf,\"line one\nline two, with comma\"\n\
n2,b.pdf,2,2026-10-28 12:00:00 UTC,application/pdf,plain\n";

#[test]
fn csv_trailer_is_verified_and_stripped_counting_a_multiline_cell_once() {
    let dir = scratch("verify-csv");
    let path = dir.join("r.csv");
    std::fs::write(&path, CSV_OK).expect("write");
    let summary =
        md::verify_and_strip_report_trailer(&path, ReportExportFormat::Csv).expect("verified");
    assert_eq!((summary.rows, summary.total, summary.capped), (2, 3, true));
    assert_eq!(std::fs::read_to_string(&path).expect("read"), CSV_BODY);
    assert_eq!(summary.bytes, CSV_BODY.len() as u64);
}

#[test]
fn tsv_and_crlf_trailers_verify() {
    let dir = scratch("verify-tsv");
    let path = dir.join("r.tsv");
    let body = "id\tname\tsize\tupdated\tmimetype\r\nn1\t\"a\tb\"\t1\tu\tm\r\n";
    std::fs::write(
        &path,
        format!("{body}# complete; rows=1; total=1; capped=false\r\n"),
    )
    .expect("write");
    let summary =
        md::verify_and_strip_report_trailer(&path, ReportExportFormat::Tsv).expect("verified");
    assert_eq!((summary.rows, summary.capped), (1, false));
    assert_eq!(std::fs::read_to_string(&path).expect("read"), body);
}

#[test]
fn jsonl_trailer_verifies_and_strips() {
    let dir = scratch("verify-jsonl");
    let path = dir.join("r.jsonl");
    let body = "{\"id\":\"n1\",\"facts\":{\"big\":\"9007199254740993\"}}\n{\"id\":\"n2\"}\n";
    std::fs::write(
        &path,
        format!("{body}{{\"_complete\":true,\"rows\":2,\"total\":2,\"capped\":false}}\n"),
    )
    .expect("write");
    let summary =
        md::verify_and_strip_report_trailer(&path, ReportExportFormat::Jsonl).expect("verified");
    assert_eq!((summary.rows, summary.total), (2, 2));
    assert_eq!(std::fs::read_to_string(&path).expect("read"), body);
}

#[test]
fn missing_or_mismatched_trailers_are_incomplete_and_leave_the_file_alone() {
    let dir = scratch("verify-bad");
    let cases: [(&str, ReportExportFormat, &str); 6] = [
        ("no-trailer.csv", ReportExportFormat::Csv, CSV_BODY),
        (
            "wrong-rows.csv",
            ReportExportFormat::Csv,
            "id,name\nn1,a\n# complete; rows=2; total=2; capped=false\n",
        ),
        (
            "truncated-trailer.csv",
            ReportExportFormat::Csv,
            "id,name\nn1,a\n# complete; rows=1; total=1\n",
        ),
        (
            "header-only-claims-rows.tsv",
            ReportExportFormat::Tsv,
            "id\tname\n# complete; rows=1; total=1; capped=false\n",
        ),
        (
            "no-trailer.jsonl",
            ReportExportFormat::Jsonl,
            "{\"id\":\"n1\"}\n",
        ),
        (
            "not-complete.jsonl",
            ReportExportFormat::Jsonl,
            "{\"id\":\"n1\"}\n{\"_complete\":false,\"rows\":1,\"total\":1,\"capped\":false}\n",
        ),
    ];
    for (name, format, content) in cases {
        let path = dir.join(name);
        std::fs::write(&path, content).expect("write");
        let err = md::verify_and_strip_report_trailer(&path, format)
            .expect_err("must be refused as incomplete");
        assert!(
            matches!(err, md::ReportExportError::Incomplete(_)),
            "{name}: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            content,
            "{name}: a refused file is not edited"
        );
    }
}

/// A download cut off inside a quoted cell: the csv reader accepts EOF inside
/// quotes, so the cell swallows a trailer-shaped line. Its row count matches
/// what a line-based check would count, yet the trailer is not a record of its
/// own and the file must be refused.
#[test]
fn trailer_inside_an_unterminated_quoted_cell_is_refused() {
    let dir = scratch("verify-open-quote");
    let cases: [(&str, ReportExportFormat, &str); 4] = [
        (
            "open-quote.csv",
            ReportExportFormat::Csv,
            "id,notes\nn1,a\nn2,\"partial\n# complete; rows=2; total=2; capped=false\n",
        ),
        (
            "open-quote.tsv",
            ReportExportFormat::Tsv,
            "id\tnotes\r\nn1\ta\r\nn2\t\"partial\r\n# complete; rows=2; total=2; capped=false\r\n",
        ),
        (
            "open-quote-single-column.csv",
            ReportExportFormat::Csv,
            "id\nn1\n\"\n# complete; rows=1; total=1; capped=false\n",
        ),
        (
            "quote-opens-on-the-trailer-line.csv",
            ReportExportFormat::Csv,
            "id\nn1\n\"# complete; rows=1; total=1; capped=false\n",
        ),
    ];
    for (name, format, content) in cases {
        let path = dir.join(name);
        std::fs::write(&path, content).expect("write");
        let err = md::verify_and_strip_report_trailer(&path, format)
            .expect_err("a trailer inside a quoted cell must be refused");
        assert!(
            matches!(err, md::ReportExportError::Incomplete(_)),
            "{name}: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            content,
            "{name}: a refused file is not edited"
        );
    }
}

#[test]
fn csv_trailer_without_a_final_newline_verifies() {
    let dir = scratch("verify-no-final-newline");
    let path = dir.join("r.csv");
    let body = "id,name\r\nn1,a\r\n";
    std::fs::write(
        &path,
        format!("{body}# complete; rows=1; total=1; capped=false"),
    )
    .expect("write");
    let summary =
        md::verify_and_strip_report_trailer(&path, ReportExportFormat::Csv).expect("verified");
    assert_eq!((summary.rows, summary.bytes), (1, body.len() as u64));
    assert_eq!(std::fs::read_to_string(&path).expect("read"), body);
}

// ─── Export: wire ─────────────────────────────────────────────────────────────

fn export_path_prefix() -> String {
    format!("GET /workspace/{WS}/metadata/filters/{FID}/export/?")
}

#[tokio::test]
async fn export_writes_the_verified_file_without_the_trailer() {
    let reply = file_reply("text/csv; charset=UTF-8", CSV_OK);
    let (client, seen) = spawn_stub_with(vec![reply], Some(OutputDetail::Terse)).await;
    let dir = scratch("export-ok");
    let out = dir.join("report.csv");
    let sort = ReportSort::new()
        .sort_metadata_field(Some("project_code".to_owned()))
        .sort_dir(Some("desc".to_owned()));
    let summary = md::export_filter_report(
        &client,
        WS,
        FID,
        ReportExportFormat::Csv,
        &sort,
        &out,
        |_| {},
    )
    .await
    .expect("export");
    assert_eq!((summary.rows, summary.total, summary.capped), (2, 3, true));
    assert_eq!(std::fs::read_to_string(&out).expect("read"), CSV_BODY);
    assert_eq!(listing(&dir), ["report.csv"], "no temp file left behind");
    let lines = seen.lines();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with(&export_path_prefix()), "{lines:?}");
    assert_eq!(
        query_of(&lines[0]),
        [
            "format=csv",
            "sort_dir=desc",
            "sort_metadata_field=project_code"
        ],
        "no output= detail token may reach the export route"
    );
}

#[tokio::test]
async fn export_jsonl_and_tsv_use_their_own_content_types() {
    let jsonl = "{\"id\":\"n1\"}\n{\"_complete\":true,\"rows\":1,\"total\":1,\"capped\":false}\n";
    let (client, seen) = spawn_stub(vec![file_reply("application/x-ndjson", jsonl)]).await;
    let dir = scratch("export-jsonl");
    let out = dir.join("r.jsonl");
    md::export_filter_report(
        &client,
        WS,
        FID,
        ReportExportFormat::Jsonl,
        &ReportSort::new(),
        &out,
        |_| {},
    )
    .await
    .expect("jsonl export");
    assert_eq!(
        std::fs::read_to_string(&out).expect("read"),
        "{\"id\":\"n1\"}\n"
    );
    assert_eq!(query_of(&seen.lines()[0]), ["format=jsonl"]);

    // A CSV content type for a TSV request is refused, and nothing is written.
    let tsv = "id\tname\nn1\ta\n# complete; rows=1; total=1; capped=false\n";
    let (client, _) = spawn_stub(vec![file_reply("text/csv", tsv)]).await;
    let out = dir.join("r.tsv");
    let err = md::export_filter_report(
        &client,
        WS,
        FID,
        ReportExportFormat::Tsv,
        &ReportSort::new(),
        &out,
        |_| {},
    )
    .await
    .expect_err("wrong content type");
    assert!(err.to_string().contains("text/csv"), "{err}");
    assert_eq!(
        listing(&dir),
        ["r.jsonl"],
        "nothing written for the refusal"
    );
}

#[tokio::test]
async fn export_refuses_an_unexpected_content_type() {
    let (client, _) = spawn_stub(vec![file_reply("text/html", "<html></html>")]).await;
    let dir = scratch("export-html");
    let out = dir.join("r.csv");
    let err = md::export_filter_report(
        &client,
        WS,
        FID,
        ReportExportFormat::Csv,
        &ReportSort::new(),
        &out,
        |_| {},
    )
    .await
    .expect_err("html is not a report");
    assert!(err.to_string().contains("nothing was written"), "{err}");
    assert!(listing(&dir).is_empty());
}

/// A download without its trailer is incomplete: the whole export is retried
/// once, then refused — and neither attempt touches the file already at the
/// target.
#[tokio::test]
async fn export_without_a_trailer_retries_once_then_keeps_the_existing_file() {
    let (client, seen) = spawn_stub(vec![file_reply("text/csv", CSV_BODY)]).await;
    let dir = scratch("export-incomplete");
    let out = dir.join("report.csv");
    std::fs::write(&out, "previous export").expect("seed");
    let mut notices = Vec::new();
    let err = md::export_filter_report(
        &client,
        WS,
        FID,
        ReportExportFormat::Csv,
        &ReportSort::new(),
        &out,
        |r| notices.push(r.clone()),
    )
    .await
    .expect_err("incomplete");
    assert!(err.to_string().contains("incomplete"), "{err}");
    assert_eq!(seen.lines().len(), 2, "one retry of the whole export");
    assert_eq!(notices.len(), 1);
    assert_eq!(
        std::fs::read_to_string(&out).expect("read"),
        "previous export"
    );
    assert_eq!(listing(&dir), ["report.csv"], "no partial file left");
}

#[tokio::test]
async fn export_without_a_trailer_leaves_no_file_at_the_target() {
    let (client, _) = spawn_stub(vec![file_reply("text/csv", CSV_BODY)]).await;
    let dir = scratch("export-incomplete-new");
    let out = dir.join("report.csv");
    assert!(
        md::export_filter_report(
            &client,
            WS,
            FID,
            ReportExportFormat::Csv,
            &ReportSort::new(),
            &out,
            |_| {},
        )
        .await
        .is_err()
    );
    assert!(listing(&dir).is_empty(), "{:?}", listing(&dir));
}

/// `429 export_in_progress` and `503 report_preparing` are waited out (the
/// server's `retry_after_seconds`, here 0 so the test is fast), then the
/// export goes through.
#[tokio::test]
async fn export_waits_out_busy_and_preparing_answers() {
    let busy = json_reply(
        429,
        &json!({"result": false, "error": {"code": 1, "text": "busy",
                "params": {"reason": "export_in_progress", "retry_after_seconds": 0}}}),
    );
    let mut preparing = json_reply(
        503,
        &json!({"result": false, "error": {"code": 2, "text": "preparing",
                "params": {"reason": "report_preparing"}}}),
    );
    preparing
        .extra_headers
        .push(("Retry-After", "0".to_owned()));
    let ok = file_reply("text/csv", CSV_OK);
    let (client, seen) = spawn_stub(vec![busy, preparing, ok]).await;
    let dir = scratch("export-wait");
    let out = dir.join("report.csv");
    let mut notices = Vec::new();
    let summary = md::export_filter_report(
        &client,
        WS,
        FID,
        ReportExportFormat::Csv,
        &ReportSort::new(),
        &out,
        |r| notices.push((r.reason.clone(), r.wait.as_secs(), r.attempt)),
    )
    .await
    .expect("export after waiting");
    assert_eq!(summary.rows, 2);
    assert_eq!(seen.lines().len(), 3);
    assert_eq!(
        notices,
        [
            ("export_in_progress".to_owned(), 0, 2),
            ("report_preparing".to_owned(), 0, 3)
        ],
        "the Retry-After header stands in when the body names no wait"
    );
}

/// The waits are bounded: after the maximum number of busy answers the
/// server's refusal is returned, reason and all.
#[tokio::test]
async fn export_gives_up_after_the_bounded_number_of_waits() {
    let busy = json_reply(
        429,
        &json!({"result": false, "error": {"code": 1, "text": "busy",
                "params": {"reason": "export_in_progress", "retry_after_seconds": 0}}}),
    );
    let (client, seen) = spawn_stub(vec![busy]).await;
    let dir = scratch("export-busy");
    let err = md::export_filter_report(
        &client,
        WS,
        FID,
        ReportExportFormat::Csv,
        &ReportSort::new(),
        &dir.join("r.csv"),
        |_| {},
    )
    .await
    .expect_err("still busy");
    assert_eq!(seen.lines().len(), 1 + md::REPORT_EXPORT_MAX_WAITS as usize);
    let shown = err.to_string();
    assert!(shown.contains("export_in_progress"), "{shown}");
    assert!(listing(&dir).is_empty());
}
