#![allow(clippy::missing_errors_doc)]

/// Download API endpoints for the Fast.io REST API.
///
/// Handles download token requests and streaming file downloads.
/// Maps to workspace storage read endpoints.
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::Path;
use std::time::Duration;

use reqwest::header::AUTHORIZATION;
use secrecy::SecretString;
use serde_json::Value;

use crate::client::{ApiClient, ExistingFile, STREAM_IDLE_TIMEOUT, ensure_regular_output};
use crate::error::CliError;
use crate::output::is_hidden_char;
use crate::request_path::request_url;

/// Request a download token for a file.
///
/// `GET /workspace/{workspace_id}/storage/{node_id}/requestread/`
///
/// A GET that ACTS: it mints a download token. Routed through
/// [`ApiClient::get_side_effecting`] so a lost response body is never recovered
/// by re-sending — that would mint a second token.
pub async fn get_download_url(
    client: &ApiClient,
    workspace_id: &str,
    node_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/workspace/{}/storage/{}/requestread/",
        urlencoding::encode(workspace_id),
        urlencoding::encode(node_id),
    );
    client.get_side_effecting(&path).await
}

/// Get the ZIP download URL for a folder.
///
/// Returns the URL that should be fetched with an Authorization header.
/// `GET /workspace/{workspace_id}/storage/{folder_id}/zip/`
pub fn get_zip_url(
    api_base: &str,
    workspace_id: &str,
    folder_id: &str,
) -> Result<String, CliError> {
    get_zip_url_ctx(api_base, "workspace", workspace_id, folder_id)
}

/// Build the direct download URL from a download token.
pub fn build_download_url(
    api_base: &str,
    workspace_id: &str,
    node_id: &str,
    download_token: &str,
) -> Result<String, CliError> {
    build_download_url_ctx(
        api_base,
        "workspace",
        workspace_id,
        node_id,
        download_token,
        None,
    )
}

/// Stream-download a file from a URL to a local path, reporting progress via callback.
///
/// The body goes to a sibling temp file that is moved to `output_path` only
/// once complete, so a failed download leaves `output_path` as it was.
/// `existing` says whether a file already there is replaced. A device or pipe
/// (such as `/dev/stdout`) is written to directly, and replacing a symbolic
/// link replaces the file it points to. Only a whole file is accepted: a 204 or
/// a partial 206 is an error.
///
/// Returns the total number of bytes written.
pub async fn download_file<F>(
    url: &str,
    output_path: &Path,
    token: Option<&str>,
    existing: ExistingFile,
    progress_callback: F,
) -> Result<u64, CliError>
where
    F: FnMut(u64, Option<u64>),
{
    let resp = open_download(url, token, STREAM_IDLE_TIMEOUT).await?;
    save_file(resp, output_path, existing, progress_callback).await
}

/// Save an opened download for [`download_file`].
async fn save_file<F>(
    resp: reqwest::Response,
    output_path: &Path,
    existing: ExistingFile,
    progress_callback: F,
) -> Result<u64, CliError>
where
    F: FnMut(u64, Option<u64>),
{
    ApiClient::save_response(resp, output_path, existing, progress_callback)
        .await
        .map_err(without_url)
}

/// Name of the top-level entry that ends a folder archive when items were left
/// out of it.
pub const ZIP_INCOMPLETE_MARKER: &str = "_INCOMPLETE_DOWNLOAD.txt";

/// A folder archive saved by [`download_zip`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipDownload {
    /// Size of the archive in bytes.
    pub bytes: u64,
    /// Whether the archive ends with [`ZIP_INCOMPLETE_MARKER`], so items are
    /// missing from it. `false` does not prove that it holds everything: not
    /// every server adds the marker.
    pub marked_incomplete: bool,
}

/// [`download_file`] for a folder's ZIP archive.
///
/// An archive that stops early or whose directory is malformed is an error and
/// is not saved. One that is well formed but marked incomplete is saved, with
/// [`ZipDownload::marked_incomplete`] set. `output_path` must not be a device
/// or pipe.
pub async fn download_zip<F>(
    url: &str,
    output_path: &Path,
    token: Option<&str>,
    existing: ExistingFile,
    progress_callback: F,
) -> Result<ZipDownload, CliError>
where
    F: FnMut(u64, Option<u64>),
{
    ensure_regular_output(output_path)?;
    let resp = open_download(url, token, STREAM_IDLE_TIMEOUT).await?;
    ApiClient::save_body(resp, output_path, existing, check_zip, progress_callback)
        .await
        .map(|(bytes, marked_incomplete)| ZipDownload {
            bytes,
            marked_incomplete,
        })
        .map_err(without_url)
}

/// Request `url` and return its successful response, body unread.
async fn open_download(
    url: &str,
    token: Option<&str>,
    idle_timeout: Duration,
) -> Result<reqwest::Response, CliError> {
    let mut req = ApiClient::build_streaming_client(false, idle_timeout)?.get(url);
    if let Some(t) = token {
        req = req.header(AUTHORIZATION, format!("Bearer {t}"));
    }
    let resp = req
        .send()
        .await
        .map_err(|e| without_url(CliError::Http(e)))?;
    if resp.status().is_success() {
        Ok(resp)
    } else {
        Err(ApiClient::stream_error(resp).await)
    }
}

/// Remove the URL from a transport error. The URL can carry a read token, and
/// a `reqwest::Error` prints its URL.
fn without_url(err: CliError) -> CliError {
    match err {
        CliError::Http(e) => CliError::Http(crate::error::without_request_url(e)),
        other => other,
    }
}

/// Get file node details to determine filename for download.
///
/// `GET /workspace/{workspace_id}/storage/{node_id}/details/`
pub async fn get_node_details_for_download(
    client: &ApiClient,
    workspace_id: &str,
    node_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/workspace/{}/storage/{}/details/",
        urlencoding::encode(workspace_id),
        urlencoding::encode(node_id),
    );
    client.get(&path).await
}

/// Retrieve the download token from the API response.
pub fn extract_download_token(response: &Value) -> Option<String> {
    response
        .get("token")
        .and_then(Value::as_str)
        .map(String::from)
}

/// Request a download token for a file in a workspace or share context.
///
/// `GET /{context_type}/{context_id}/storage/{node_id}/requestread/`
///
/// `version_id` is sent at MINT time as well as on the `/read/` URL built by
/// [`build_download_url_ctx`]. Today the token and the version are read
/// independently, so the `/read/` parameter is what selects the version and this
/// one is ignored — verified against the API: `requestread?version_id=…` returns
/// `{"result": true}` with no error.
///
/// It is sent anyway because the token is expected to start PINNING a version.
/// When it does, a token minted without one pins CURRENT, and a historical
/// `/read/` request would then ask for a version its own token contradicts.
/// Sending it at both steps is correct against both servers: an old server
/// ignores it here and honours it there; a new one mints the token for the
/// version actually wanted. **The client has to change BEFORE the server does**,
/// which is why this ships ahead of the need.
///
/// A GET that ACTS: it mints a download token. Routed through the
/// side-effecting path so a lost response body is never recovered by re-sending
/// — that would mint a second token.
pub async fn get_download_url_ctx(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    node_id: &str,
    version_id: Option<&str>,
) -> Result<Value, CliError> {
    let path = format!(
        "/{}/{}/storage/{}/requestread/",
        urlencoding::encode(context_type),
        urlencoding::encode(context_id),
        urlencoding::encode(node_id),
    );
    match version_id.map(str::trim).filter(|v| !v.is_empty()) {
        Some(version) => {
            let mut params = std::collections::HashMap::new();
            params.insert("version_id".to_owned(), version.to_owned());
            client.get_with_params_side_effecting(&path, &params).await
        }
        None => client.get_side_effecting(&path).await,
    }
}

/// Build a context-aware download URL from a download token.
///
/// When `version_id` is supplied it is appended as a `version_id` query
/// parameter on the `/read/` URL to download that specific version (the
/// `read` handler reads `token` and `version_id` independently).
pub fn build_download_url_ctx(
    api_base: &str,
    context_type: &str,
    context_id: &str,
    node_id: &str,
    download_token: &str,
    version_id: Option<&str>,
) -> Result<String, CliError> {
    let path = format!(
        "/{}/{}/storage/{}/read/?token={}",
        urlencoding::encode(context_type),
        urlencoding::encode(context_id),
        urlencoding::encode(node_id),
        urlencoding::encode(download_token),
    );
    let mut url = request_url(api_base, &path)?;
    if let Some(v) = version_id {
        url.push_str("&version_id=");
        url.push_str(&urlencoding::encode(v));
    }
    Ok(url)
}

/// Get a context-aware ZIP download URL.
pub fn get_zip_url_ctx(
    api_base: &str,
    context_type: &str,
    context_id: &str,
    folder_id: &str,
) -> Result<String, CliError> {
    let path = format!(
        "/{}/{}/storage/{}/zip/",
        urlencoding::encode(context_type),
        urlencoding::encode(context_id),
        urlencoding::encode(folder_id),
    );
    request_url(api_base, &path)
}

/// Lifetime of a ZIP download token minted by [`request_zip_token`], in seconds.
pub const ZIP_TOKEN_TTL_SECS: u64 = 7200;

/// API error code returned when the server has no handler for the request path.
///
/// Servers that predate ZIP download tokens answer `requestzip` with this code.
pub const ERR_ROUTE_NOT_FOUND: u32 = 9992;

/// Request a ZIP download token for a folder in a workspace or share context.
///
/// `GET /{context_type}/{context_id}/storage/{folder_id}/requestzip/`
///
/// `folder_id` may be a node ID or `root`. The returned token is bound to that
/// folder and replaces the Authorization header on the `/zip/` URL built by
/// [`get_zip_url_with_token`]. It is a bearer capability, so it is returned as
/// a [`SecretString`]: never log it, and expose it only to build that URL.
///
/// A GET that ACTS: it mints a token. Routed through the side-effecting path so
/// a lost response body is never recovered by re-sending.
pub async fn request_zip_token(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    folder_id: &str,
) -> Result<SecretString, CliError> {
    let path = format!(
        "/{}/{}/storage/{}/requestzip/",
        urlencoding::encode(context_type),
        urlencoding::encode(context_id),
        urlencoding::encode(folder_id),
    );
    let resp: Value = client.get_side_effecting(&path).await?;
    extract_download_token(&resp)
        .filter(|t| !t.is_empty())
        .map(SecretString::from)
        .ok_or_else(|| CliError::Parse("ZIP token response did not include a token".to_owned()))
}

/// Build a self-contained ZIP download URL carrying a ZIP download token.
///
/// The URL needs no Authorization header and is secret-bearing.
pub fn get_zip_url_with_token(
    api_base: &str,
    context_type: &str,
    context_id: &str,
    folder_id: &str,
    zip_token: &str,
) -> Result<String, CliError> {
    Ok(format!(
        "{}?token={}",
        get_zip_url_ctx(api_base, context_type, context_id, folder_id)?,
        urlencoding::encode(zip_token),
    ))
}

/// Extract filename from node details response.
pub fn extract_filename(details: &Value) -> Option<String> {
    details
        .get("node")
        .and_then(|n| n.get("name"))
        .and_then(Value::as_str)
        .map(String::from)
        .or_else(|| {
            details
                .get("name")
                .and_then(Value::as_str)
                .map(String::from)
        })
        .map(|name| sanitize_filename(&name))
}

/// A server-supplied name as a single local file name that is safe on every
/// platform, or `None` when nothing usable is left.
///
/// Drops control, bidi, zero-width and other hidden characters, directory
/// components, `..` sequences, leading dots and surrounding spaces, and
/// trailing dots (which Windows ignores). Characters Windows refuses become
/// `_`. A Windows device name is unusable.
#[must_use]
pub fn safe_filename(name: &str) -> Option<String> {
    let visible: String = name.chars().filter(|c| !is_hidden_char(*c)).collect();
    let basename = visible.rsplit(['/', '\\']).next().unwrap_or_default();
    let safe: String = basename
        .replace("..", "")
        .chars()
        .map(|c| {
            if matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let edge = |c: char| c == '.' || c.is_whitespace();
    let safe = safe.trim_matches(edge);
    (!safe.is_empty() && !is_reserved_device_name(safe)).then(|| safe.to_owned())
}

/// [`safe_filename`], falling back to `"download"`.
#[must_use]
pub fn sanitize_filename(name: &str) -> String {
    safe_filename(name).unwrap_or_else(|| "download".to_owned())
}

/// Whether `name` is a Windows reserved device name (`CON`, `PRN`, `AUX`,
/// `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`), with or without an extension,
/// in any letter case.
fn is_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let upper = stem.to_ascii_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => true,
        _ => {
            // COM1-COM9 / LPT1-LPT9, plus the superscript digits ¹ ² ³ that
            // Windows also reserves.
            let rest = upper
                .strip_prefix("COM")
                .or_else(|| upper.strip_prefix("LPT"));
            let mut digits = rest.unwrap_or_default().chars();
            rest.is_some()
                && matches!(digits.next(), Some('1'..='9' | '¹' | '²' | '³'))
                && digits.next().is_none()
        }
    }
}

/// Size of an end-of-central-directory record without its comment.
const ZIP_END_LEN: usize = 22;

/// Size of the zip64 locator that sits right before that record.
const ZIP64_LOCATOR_LEN: usize = 20;

/// Smallest zip64 end-of-central-directory record.
const ZIP64_END_LEN: usize = 56;

/// Longest comment an end-of-central-directory record can carry.
const ZIP_MAX_COMMENT_LEN: usize = 65_535;

/// Size of a central-directory entry without its name, extra field and comment.
const ZIP_ENTRY_LEN: usize = 46;

/// Size of a local file header without its name and extra field.
const ZIP_LOCAL_HEADER_LEN: u64 = 30;

/// A 32-bit size or offset whose real value is in the zip64 extra field.
const ZIP64_ELSEWHERE: u64 = 0xffff_ffff;

/// Check a downloaded archive's directory, and return whether its last entry is
/// [`ZIP_INCOMPLETE_MARKER`].
fn check_zip(path: &Path) -> Result<bool, CliError> {
    let mut file = std::io::BufReader::new(std::fs::File::open(path)?);
    let len = file.get_ref().metadata()?.len();
    let Some(directory) = find_zip_directory(&mut file, len)? else {
        return Err(CliError::Parse(
            "the ZIP archive ended early or is damaged, so it cannot be opened; nothing was saved"
                .to_owned(),
        ));
    };
    ends_with_marker(&mut file, &directory)?.ok_or_else(|| {
        CliError::Parse("the ZIP archive's file list is damaged; nothing was saved".to_owned())
    })
}

/// Where an archive's central directory is, and how many entries the archive
/// says it holds.
struct ZipDirectory {
    range: Range<u64>,
    entries: u64,
}

/// The central directory of a `len`-byte archive, or `None` unless the archive ends with an end-of-central-directory record (plain or
/// zip64) that directly follows that directory.
fn find_zip_directory<R: Read + Seek>(
    archive: &mut R,
    len: u64,
) -> std::io::Result<Option<ZipDirectory>> {
    let window = ZIP_END_LEN + ZIP_MAX_COMMENT_LEN + ZIP64_LOCATOR_LEN;
    let tail_len = usize::try_from(len).map_or(window, |l| l.min(window));
    let tail_start = len - tail_len as u64;
    let mut tail = vec![0u8; tail_len];
    archive.seek(SeekFrom::Start(tail_start))?;
    archive.read_exact(&mut tail)?;

    let Some(last) = tail_len.checked_sub(ZIP_END_LEN) else {
        return Ok(None);
    };
    for at in (0..=last).rev() {
        let end = &tail[at..];
        if !end.starts_with(b"PK\x05\x06")
            || little_endian(&end[20..22]) != (end.len() - ZIP_END_LEN) as u64
        {
            continue;
        }
        let end_pos = tail_start + at as u64;
        let locator = at
            .checked_sub(ZIP64_LOCATOR_LEN)
            .map(|start| &tail[start..at])
            .filter(|l| l.starts_with(b"PK\x06\x07"));
        let directory = match locator {
            Some(locator) => find_zip64_directory(
                archive,
                little_endian(&locator[8..16]),
                end_pos - ZIP64_LOCATOR_LEN as u64,
            )?,
            None => zip_directory(&end[10..12], &end[12..16], &end[16..20], end_pos),
        };
        if directory.is_some() {
            return Ok(directory);
        }
    }
    Ok(None)
}

/// The central directory named by the zip64 record at
/// `record_pos`, or `None` unless that record runs up to its locator at
/// `locator_pos` and directly follows the directory.
fn find_zip64_directory<R: Read + Seek>(
    archive: &mut R,
    record_pos: u64,
    locator_pos: u64,
) -> std::io::Result<Option<ZipDirectory>> {
    if record_pos
        .checked_add(ZIP64_END_LEN as u64)
        .is_none_or(|end| end > locator_pos)
    {
        return Ok(None);
    }
    let mut record = [0u8; ZIP64_END_LEN];
    archive.seek(SeekFrom::Start(record_pos))?;
    archive.read_exact(&mut record)?;
    // The stored size leaves out the signature and the size field itself.
    let record_end = little_endian(&record[4..12])
        .checked_add(12)
        .and_then(|size| size.checked_add(record_pos));
    if !record.starts_with(b"PK\x06\x06") || record_end != Some(locator_pos) {
        return Ok(None);
    }
    Ok(zip_directory(
        &record[32..40],
        &record[40..48],
        &record[48..56],
        record_pos,
    ))
}

/// The directory of `entries` entries and `size` bytes at `offset` (all
/// little-endian), or `None` unless it ends exactly at `end`.
fn zip_directory(entries: &[u8], size: &[u8], offset: &[u8], end: u64) -> Option<ZipDirectory> {
    let start = little_endian(offset);
    (start.checked_add(little_endian(size)) == Some(end)).then(|| ZipDirectory {
        range: start..end,
        entries: little_endian(entries),
    })
}

/// Where the file record of a central-directory `entry` starts, and the
/// earliest position at which it can end. `variable` is the rest of the entry:
/// the name, the extra field and the comment.
fn zip_file_record(entry: &[u8; ZIP_ENTRY_LEN], variable: &[u8]) -> Option<Range<u64>> {
    let name_len = usize::try_from(little_endian(&entry[28..30])).ok()?;
    let extra_len = usize::try_from(little_endian(&entry[30..32])).ok()?;
    let mut fields = variable.get(name_len..name_len.checked_add(extra_len)?)?;
    let mut wide: &[u8] = &[];
    while fields.len() >= 4 {
        let len = usize::try_from(little_endian(&fields[2..4])).ok()?;
        let Some(data) = fields.get(4..4 + len) else {
            break;
        };
        if little_endian(&fields[..2]) == 1 {
            wide = data;
            break;
        }
        fields = &fields[4 + len..];
    }
    // The zip64 field holds only the values that do not fit, in this order. A
    // value without one there stands for itself.
    let mut value = |narrow: &[u8]| {
        let narrow = little_endian(narrow);
        match wide.split_at_checked(8) {
            Some((first, rest)) if narrow == ZIP64_ELSEWHERE => {
                wide = rest;
                little_endian(first)
            }
            _ => narrow,
        }
    };
    let _uncompressed = value(&entry[24..28]);
    let compressed = value(&entry[20..24]);
    let start = value(&entry[42..46]);
    let end = start
        .checked_add(ZIP_LOCAL_HEADER_LEN)?
        .checked_add(compressed)?;
    Some(start..end)
}

/// Whether the last entry of the central directory is
/// [`ZIP_INCOMPLETE_MARKER`], or `None` when the directory's entries do not
/// fill it exactly or are not as many as the archive says, or when a listed
/// file cannot be in front of it. Only the first entry's file record is read,
/// so that a large archive is checked in one pass.
fn ends_with_marker<R: Read + Seek>(
    archive: &mut std::io::BufReader<R>,
    directory: &ZipDirectory,
) -> std::io::Result<Option<bool>> {
    let Range { start, end } = directory.range;
    let mut pos = start;
    let mut entries = 0u64;
    let mut marked = false;
    let mut first_record = None;
    archive.seek(SeekFrom::Start(pos))?;
    while pos < end {
        if end - pos < ZIP_ENTRY_LEN as u64 {
            return Ok(None);
        }
        let mut entry = [0u8; ZIP_ENTRY_LEN];
        archive.read_exact(&mut entry)?;
        // Each length is 16 bits, so one entry is always small.
        let name_len = little_endian(&entry[28..30]);
        let rest = name_len + little_endian(&entry[30..32]) + little_endian(&entry[32..34]);
        pos += ZIP_ENTRY_LEN as u64 + rest;
        if !entry.starts_with(b"PK\x01\x02") || pos > end {
            return Ok(None);
        }
        let mut variable = vec![0u8; usize::try_from(rest).unwrap_or_default()];
        archive.read_exact(&mut variable)?;
        let Some(record) = zip_file_record(&entry, &variable).filter(|r| r.end <= start) else {
            return Ok(None);
        };
        first_record.get_or_insert(record.start);
        entries += 1;
        marked = name_len == ZIP_INCOMPLETE_MARKER.len() as u64
            && variable.starts_with(ZIP_INCOMPLETE_MARKER.as_bytes());
    }
    if let Some(record) = first_record {
        let mut signature = [0u8; 4];
        archive.seek(SeekFrom::Start(record))?;
        archive.read_exact(&mut signature)?;
        if &signature != b"PK\x03\x04" {
            return Ok(None);
        }
    }
    Ok((entries == directory.entries).then_some(marked))
}

/// An unsigned little-endian integer of up to eight bytes.
fn little_endian(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0, |value, byte| (value << 8) | u64::from(*byte))
}

#[cfg(test)]
mod tests {
    /// A transport failure must NOT print the download URL: that URL carries the
    /// scoped read token in `?token=`, so an unscrubbed `reqwest::Error` leaks a
    /// live bearer capability into the user's terminal and any log.
    #[tokio::test]
    async fn download_transport_error_does_not_leak_the_url_token() {
        // Port 9 (discard) refuses fast; no network dependency.
        let url = "http://127.0.0.1:9/read/f/node?token=SUPERSECRETREADTOKEN";
        let dir = std::env::temp_dir().join(format!("fastio-leak-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let out = dir.join("x.bin");
        let err = super::download_file(url, &out, None, ExistingFile::Replace, |_, _| {})
            .await
            .expect_err("connection to port 9 must fail");
        let rendered = err.to_string();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !rendered.contains("SUPERSECRETREADTOKEN"),
            "the read token must NOT appear in a transport error: {rendered}"
        );
    }

    use super::*;

    #[test]
    fn zip_url_with_token_encodes_token_and_path_segments() {
        let url = get_zip_url_with_token(
            "https://api.fast.io/current/",
            "share",
            "a b",
            "fold/er",
            "t/+= k&x",
        )
        .expect("valid ids");
        assert_eq!(
            url,
            "https://api.fast.io/current/share/a%20b/storage/fold%2Fer/zip/?token=t%2F%2B%3D%20k%26x"
        );
    }

    #[test]
    fn zip_url_with_token_supports_root() {
        let url = get_zip_url_with_token(
            "https://api.fast.io/current",
            "workspace",
            "19",
            "root",
            "tok",
        )
        .expect("valid ids");
        assert_eq!(
            url,
            "https://api.fast.io/current/workspace/19/storage/root/zip/?token=tok"
        );
    }

    #[test]
    fn ctx_url_workspace_no_version() {
        // No version → plain token URL, no version_id query param.
        let url = build_download_url_ctx(
            "https://api.fast.io/current",
            "workspace",
            "19",
            "node1",
            "tok",
            None,
        )
        .expect("valid ids");
        assert_eq!(
            url,
            "https://api.fast.io/current/workspace/19/storage/node1/read/?token=tok"
        );
        assert!(!url.contains("version_id"));
    }

    /// The version must be sent at MINT time as well as on the read URL.
    ///
    /// Today the token and the version are read independently, so the read URL
    /// is what selects the version. That changes if tokens begin pinning one:
    /// a token minted WITHOUT a version pins current, and a historical read
    /// would contradict its own token. Sending it at both steps is correct
    /// against an old server (ignores it at mint) and a new one (mints for the
    /// right version) — and the client must change FIRST.
    #[test]
    fn read_url_still_carries_version_after_mint_time_send() {
        let url = build_download_url_ctx(
            "https://api.example.test",
            "workspace",
            "19",
            "n1",
            "tok-abc",
            Some("ver-7"),
        )
        .expect("valid ids");
        assert!(
            url.contains("version_id=ver-7"),
            "read URL must keep the version selector for servers that do not \
             pin at mint time: {url}"
        );
        assert!(
            url.contains("token=tok-abc"),
            "token must ride the URL: {url}"
        );
    }

    #[test]
    fn ctx_url_share_with_version() {
        // Share context + a specific version → version_id is appended as a
        // query param on the /read/ URL (NOT on requestread).
        let url = build_download_url_ctx(
            "https://api.fast.io/current",
            "share",
            "55",
            "node1",
            "tok",
            Some("v9bcd"),
        )
        .expect("valid ids");
        assert_eq!(
            url,
            "https://api.fast.io/current/share/55/storage/node1/read/?token=tok&version_id=v9bcd"
        );
    }

    #[test]
    fn ctx_url_trims_trailing_base_slash() {
        let url = build_download_url_ctx(
            "https://api.fast.io/current/",
            "workspace",
            "19",
            "n",
            "t",
            None,
        )
        .expect("valid ids");
        assert!(url.starts_with("https://api.fast.io/current/workspace/19/"));
    }

    #[test]
    fn sanitize_filename_strips_traversal() {
        // Directory components are stripped (basename only), so a traversal
        // path collapses to its final segment.
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("/a/b/c.txt"), "c.txt");
        assert_eq!(sanitize_filename("..."), "download");
    }

    /// A refused `/read/` returns the JSON error envelope; its `params.reason`
    /// must survive into the error so the service-account hint fires.
    #[tokio::test]
    async fn download_file_keeps_sa_refusal_params() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let body: &'static [u8] = SA_BODY;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let header = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
            }
        });
        let dir = std::env::temp_dir().join(format!("fastio-dl-sa-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let out = dir.join("x.bin");
        let url = format!("http://{addr}/read/");
        let err = super::download_file(&url, &out, None, ExistingFile::Replace, |_, _| {})
            .await
            .expect_err("a 403 must surface as an error");
        let _ = std::fs::remove_dir_all(&dir);
        match &err {
            crate::error::CliError::Api(api) => {
                assert_eq!(api.http_status, 403);
                assert_eq!(api.field_reason(), Some("service_account_not_permitted"));
            }
            other => panic!("expected CliError::Api, got {other:?}"),
        }
        assert_eq!(err.suggestion(), Some(crate::error::HINT_SA_NOT_PERMITTED));
    }

    /// Serve `response` to one request and return its URL. With `stall`, the
    /// connection is then held open instead of closed.
    async fn serve_raw(response: Vec<u8>, stall: bool) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(&response).await;
                let _ = sock.flush().await;
                if stall {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            }
        });
        format!("http://{addr}/read/?token=SECRETTOKEN")
    }

    /// A 200 response declaring `declared` bytes and carrying `body`.
    fn ok_response(declared: usize, body: &[u8]) -> Vec<u8> {
        let mut out =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n")
                .into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fastio-dl-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn listing(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("read dir")
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().to_string()))
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn interrupted_download_keeps_the_existing_file() {
        let dir = scratch("interrupted");
        let out = dir.join("report.pdf");
        std::fs::write(&out, b"old").expect("seed");
        let url = serve_raw(ok_response(100, b"0123456789"), false).await;
        let err = download_file(&url, &out, None, ExistingFile::Replace, |_, _| {})
            .await
            .expect_err("a short body must fail");
        assert!(!err.to_string().contains("SECRETTOKEN"), "{err}");
        assert_eq!(std::fs::read(&out).expect("read"), b"old");
        assert_eq!(listing(&dir), ["report.pdf"], "no temp file left");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn existing_file_is_replaced_or_kept_as_asked() {
        let dir = scratch("existing");
        let out = dir.join("a.txt");
        std::fs::write(&out, b"old").expect("seed");

        let url = serve_raw(ok_response(3, b"new"), false).await;
        let err = download_file(&url, &out, None, ExistingFile::Keep, |_, _| {})
            .await
            .expect_err("kept");
        assert!(
            matches!(&err, CliError::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists),
            "{err:?}"
        );
        assert_eq!(std::fs::read(&out).expect("read"), b"old");

        let url = serve_raw(ok_response(3, b"new"), false).await;
        let mut seen = Vec::new();
        let written = download_file(&url, &out, None, ExistingFile::Replace, |n, total| {
            seen.push((n, total));
        })
        .await
        .expect("replaced");
        assert_eq!(written, 3);
        assert_eq!(seen.last(), Some(&(3, Some(3))));
        assert_eq!(std::fs::read(&out).expect("read"), b"new");
        assert_eq!(listing(&dir), ["a.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn failed_last_write_is_an_error() {
        let url = serve_raw(ok_response(10, b"0123456789"), false).await;
        let res = download_file(
            &url,
            Path::new("/dev/full"),
            None,
            ExistingFile::Replace,
            |_, _| {},
        )
        .await;
        assert!(matches!(res, Err(CliError::Io(_))), "{res:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_device_is_written_to_but_refused_for_an_archive() {
        let url = serve_raw(ok_response(3, b"abc"), false).await;
        let null = Path::new("/dev/null");
        let written = download_file(&url, null, None, ExistingFile::Replace, |_, _| {})
            .await
            .expect("written");
        assert_eq!(written, 3);
        let res = download_zip(&url, null, None, ExistingFile::Replace, |_, _| {}).await;
        assert!(matches!(res, Err(CliError::Io(_))), "{res:?}");
    }

    #[tokio::test]
    async fn stalled_download_times_out() {
        let idle = Duration::from_millis(200);
        // Silent before the headers.
        let url = serve_raw(Vec::new(), true).await;
        let err = open_download(&url, None, idle)
            .await
            .expect_err("no headers");
        assert!(
            matches!(&err, CliError::Http(e) if e.is_timeout()),
            "{err:?}"
        );

        // Silent after the first byte.
        let dir = scratch("stalled");
        let url = serve_raw(ok_response(100, b"x"), true).await;
        let resp = open_download(&url, None, idle).await.expect("headers");
        let res = tokio::time::timeout(
            Duration::from_secs(10),
            save_file(resp, &dir.join("x"), ExistingFile::Replace, |_, _| {}),
        )
        .await
        .expect("must not hang");
        assert!(matches!(res, Err(CliError::Http(_))), "{res:?}");
        assert!(listing(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stored file of a streamed archive: its sizes follow its content.
    fn zip_record(name: &str) -> Vec<u8> {
        let mut out = vec![0u8; 30];
        out[..4].copy_from_slice(b"PK\x03\x04");
        out[6] = 8;
        out[26..28].copy_from_slice(&u16::try_from(name.len()).expect("len").to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"bytesPK\x07\x08");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&[5, 0, 0, 0, 5, 0, 0, 0]);
        out
    }

    /// An archive holding `names`. With `zip64`, its end and the sizes and
    /// offsets of its files are in the zip64 form.
    fn zip_with(names: &[&str], zip64: bool, comment: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut offsets = Vec::new();
        for name in names {
            offsets.push(out.len() as u64);
            out.extend_from_slice(&zip_record(name));
        }
        let start = out.len() as u64;
        for (name, offset) in names.iter().zip(offsets) {
            let mut entry = [0u8; ZIP_ENTRY_LEN];
            entry[..4].copy_from_slice(b"PK\x01\x02");
            entry[28..30].copy_from_slice(&u16::try_from(name.len()).expect("len").to_le_bytes());
            let mut extra = b"UT\x01\0x".to_vec();
            if zip64 {
                entry[20..28].fill(0xff);
                entry[42..46].fill(0xff);
                extra.extend_from_slice(&[1, 0, 24, 0]);
                for value in [5, 5, offset] {
                    extra.extend_from_slice(&value.to_le_bytes());
                }
            } else {
                entry[20] = 5;
                entry[24] = 5;
                let offset = u32::try_from(offset).expect("small");
                entry[42..46].copy_from_slice(&offset.to_le_bytes());
            }
            entry[30] = u8::try_from(extra.len()).expect("short");
            out.extend_from_slice(&entry);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&extra);
        }
        let size = out.len() as u64 - start;
        if zip64 {
            let record_pos = out.len() as u64;
            out.extend_from_slice(b"PK\x06\x06");
            out.extend_from_slice(&44u64.to_le_bytes());
            out.extend_from_slice(&[0u8; 12]);
            out.extend_from_slice(&(names.len() as u64).to_le_bytes());
            out.extend_from_slice(&(names.len() as u64).to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&start.to_le_bytes());
            out.extend_from_slice(b"PK\x06\x07\0\0\0\0");
            out.extend_from_slice(&record_pos.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
        }
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        let count = u16::try_from(names.len()).expect("few").to_le_bytes();
        out.extend_from_slice(&if zip64 {
            [0xff; 4]
        } else {
            [count, count].concat().try_into().expect("four")
        });
        let narrow = |v: u64| u32::try_from(v).expect("small").to_le_bytes();
        out.extend_from_slice(&if zip64 { [0xff; 4] } else { narrow(size) });
        out.extend_from_slice(&if zip64 { [0xff; 4] } else { narrow(start) });
        out.extend_from_slice(&u16::try_from(comment.len()).expect("len").to_le_bytes());
        out.extend_from_slice(comment);
        out
    }

    /// [`check_zip`] on `bytes`.
    fn check(bytes: &[u8]) -> Result<bool, CliError> {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("fastio-zip-{}-{n}", std::process::id()));
        std::fs::write(&path, bytes).expect("write");
        let res = check_zip(&path);
        let _ = std::fs::remove_file(&path);
        res
    }

    #[test]
    fn zip_marker_counts_only_as_the_last_top_level_entry() {
        let nested = format!("sub/{ZIP_INCOMPLETE_MARKER}");
        let longer = format!("{ZIP_INCOMPLETE_MARKER}.bak");
        for zip64 in [false, true] {
            let is_marked =
                |names: &[&str]| check(&zip_with(names, zip64, b"")).expect("well formed");
            assert!(is_marked(&["a.txt", ZIP_INCOMPLETE_MARKER]));
            assert!(is_marked(&[ZIP_INCOMPLETE_MARKER]));
            assert!(!is_marked(&["a.txt", &nested]));
            assert!(!is_marked(&["a.txt", &longer]));
            assert!(!is_marked(&[ZIP_INCOMPLETE_MARKER, "a.txt"]));
            assert!(!is_marked(&["a.txt", "b.txt"]));
            assert!(!is_marked(&[]));
        }
    }

    #[test]
    fn zip_comment_of_any_length_is_accepted() {
        for len in [1, ZIP_MAX_COMMENT_LEN] {
            for zip64 in [false, true] {
                let zip = zip_with(&["a"], zip64, &vec![b'c'; len]);
                assert!(!check(&zip).expect("well formed"));
            }
        }
    }

    #[test]
    fn truncated_zip_is_refused_at_every_length() {
        for zip64 in [false, true] {
            let zip = zip_with(&["a.txt", ZIP_INCOMPLETE_MARKER], zip64, b"");
            for len in 0..zip.len() {
                assert!(check(&zip[..len]).is_err(), "zip64 {zip64}, {len} bytes");
            }
        }
        // A stored archive's own ending does not close the outer one.
        let mut outer = b"PK\x03\x04 outer".to_vec();
        outer.extend_from_slice(&zip_with(&["inner"], false, b""));
        assert!(check(&outer).is_err());
    }

    #[test]
    fn zip_with_bogus_offsets_or_lengths_is_refused() {
        let plain = zip_with(&["a.txt"], false, b"");
        let end = plain.len() - ZIP_END_LEN;
        for bogus in [0u32, 1, u32::MAX] {
            let mut zip = plain.clone();
            zip[end + 16..end + 20].copy_from_slice(&bogus.to_le_bytes());
            assert!(check(&zip).is_err(), "directory offset {bogus}");
        }

        let wide = zip_with(&["a.txt"], true, b"");
        let locator = wide.len() - ZIP_END_LEN - ZIP64_LOCATOR_LEN;
        let record = locator - ZIP64_END_LEN;
        for field in [locator + 8, record + 4, record + 40, record + 48] {
            for bogus in [0u64, 1, u64::MAX] {
                let mut zip = wide.clone();
                zip[field..field + 8].copy_from_slice(&bogus.to_le_bytes());
                assert!(check(&zip).is_err(), "field {field}, value {bogus}");
            }
        }

        // An entry whose name runs past the directory, and a bad signature.
        let first = zip_record("a.txt").len();
        let mut zip = plain.clone();
        zip[first + 28..first + 30].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(check(&zip).is_err());
        let mut zip = plain;
        zip[first] = b'X';
        assert!(check(&zip).is_err());
    }

    #[test]
    fn zip_with_fewer_or_more_entries_than_declared_is_refused() {
        // An ending alone that promises one entry.
        let mut lone = zip_with(&[], false, b"");
        lone.drain(..lone.len() - ZIP_END_LEN);
        lone[8] = 1;
        lone[10] = 1;
        lone[16..20].fill(0);
        assert!(check(&lone).is_err());

        for zip64 in [false, true] {
            let zip = zip_with(&["a", "b"], zip64, b"");
            assert!(check(&zip).is_ok());
            let count = if zip64 {
                zip.len() - ZIP_END_LEN - ZIP64_LOCATOR_LEN - ZIP64_END_LEN + 32
            } else {
                zip.len() - ZIP_END_LEN + 10
            };
            for bogus in [0, 1, 3] {
                let mut zip = zip.clone();
                zip[count] = bogus;
                assert!(check(&zip).is_err(), "zip64 {zip64}, {bogus} entries");
            }
        }
    }

    #[test]
    fn zip_whose_files_are_not_there_is_refused() {
        for zip64 in [false, true] {
            let zip = zip_with(&["a", "b"], zip64, b"");
            assert!(check(&zip).is_ok());

            // The first record is something else.
            let mut other = zip.clone();
            other[0] = b'X';
            assert!(check(&other).is_err(), "zip64 {zip64}");

            // An entry that points at, or reaches into, the directory.
            let records = zip_record("a").len() + zip_record("b").len();
            let field = if zip64 {
                records + ZIP_ENTRY_LEN + 1 + 5 + 4 + 16
            } else {
                records + 42
            };
            for offset in [records, records - 1] {
                let mut moved = zip.clone();
                moved[field] = u8::try_from(offset).expect("small");
                assert!(check(&moved).is_err(), "zip64 {zip64}, offset {offset}");
            }
        }
        // A directory without any file in front of it.
        let zip = zip_with(&["a"], false, b"");
        let mut bare = zip[zip_record("a").len()..].to_vec();
        let end = bare.len() - ZIP_END_LEN;
        bare[end + 16..end + 20].fill(0);
        assert!(check(&bare).is_err());
    }

    #[tokio::test]
    async fn a_partial_or_empty_success_is_not_a_file() {
        let dir = scratch("partial");
        let out = dir.join("a.txt");
        // A 206 of undeclared length that ends before its range does.
        let short = "Transfer-Encoding: chunked\r\nContent-Range: bytes 0-99/100\r\n";
        let cases = [
            ("204 No Content", "", "", false),
            ("206 Partial Content", short, "3\r\nnew\r\n0\r\n\r\n", false),
            (
                "206 Partial Content",
                "Content-Range: bytes 0-99/100\r\n",
                "new",
                false,
            ),
            (
                "206 Partial Content",
                "Content-Range: bytes 0-2/100\r\n",
                "new",
                false,
            ),
            ("206 Partial Content", "", "new", false),
            (
                "206 Partial Content",
                "Content-Range: bytes 0-2/3\r\n",
                "new",
                true,
            ),
        ];
        for (status, range, body, whole) in cases {
            let length = if range.contains("chunked") {
                String::new()
            } else {
                format!("Content-Length: {}\r\n", body.len())
            };
            let response =
                format!("HTTP/1.1 {status}\r\n{range}{length}Connection: close\r\n\r\n{body}")
                    .into_bytes();
            std::fs::write(&out, b"old").expect("seed");
            let url = serve_raw(response.clone(), false).await;
            let res = download_file(&url, &out, None, ExistingFile::Replace, |_, _| {}).await;
            assert_eq!(res.is_ok(), whole, "{status} {range}: {res:?}");
            let want: &[u8] = if whole { b"new" } else { b"old" };
            let saved = std::fs::read(&out).expect("read");
            assert_eq!(saved, want, "{status} {range}");

            #[cfg(unix)]
            {
                let null = Path::new("/dev/null");
                let url = serve_raw(response, false).await;
                let res = download_file(&url, null, None, ExistingFile::Replace, |_, _| {}).await;
                assert_eq!(res.is_ok(), whole, "device, {status} {range}: {res:?}");
            }
        }
        assert_eq!(listing(&dir), ["a.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_cancelled_download_leaves_nothing_behind() {
        let dir = scratch("cancelled");
        let out = dir.join("a.txt");
        std::fs::write(&out, b"old").expect("seed");
        let url = serve_raw(ok_response(100, b"part"), true).await;
        let mut started = false;
        {
            let download = download_file(&url, &out, None, ExistingFile::Replace, |_, _| {
                started = true;
            });
            let cancelled = tokio::time::timeout(Duration::from_secs(2), download).await;
            assert!(cancelled.is_err(), "the body never ends");
        }
        assert!(started, "the temp file existed");
        assert_eq!(listing(&dir), ["a.txt"]);
        assert_eq!(std::fs::read(&out).expect("read"), b"old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn replacing_a_link_writes_its_target_and_keeping_refuses_it() {
        use std::os::unix::fs::symlink;
        let dir = scratch("links");
        std::fs::create_dir(dir.join("real")).expect("dir");
        std::fs::write(dir.join("real/a.txt"), b"old").expect("seed");
        symlink("real/a.txt", dir.join("inner")).expect("link");
        symlink(dir.join("inner"), dir.join("outer")).expect("link");
        symlink("real/new.txt", dir.join("dangling")).expect("link");
        symlink("loop", dir.join("loop")).expect("link");
        for (link, target) in [("outer", "real/a.txt"), ("dangling", "real/new.txt")] {
            let link = dir.join(link);
            let url = serve_raw(ok_response(3, b"new"), false).await;
            let res = download_file(&url, &link, None, ExistingFile::Keep, |_, _| {}).await;
            assert!(
                matches!(&res, Err(CliError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists),
                "{res:?}"
            );
            assert_ne!(std::fs::read(dir.join(target)).unwrap_or_default(), b"new");

            let url = serve_raw(ok_response(3, b"new"), false).await;
            download_file(&url, &link, None, ExistingFile::Replace, |_, _| {})
                .await
                .expect("written through the link");
            assert!(link.is_symlink(), "the link stays");
            assert_eq!(std::fs::read(dir.join(target)).expect("read"), b"new");
        }
        let url = serve_raw(ok_response(3, b"new"), false).await;
        let looped = dir.join("loop");
        let res = download_file(&url, &looped, None, ExistingFile::Replace, |_, _| {}).await;
        assert!(matches!(res, Err(CliError::Io(_))), "{res:?}");
        assert_eq!(
            listing(&dir),
            ["dangling", "inner", "loop", "outer", "real"]
        );
        assert_eq!(listing(&dir.join("real")), ["a.txt", "new.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_filename_is_safe_on_windows_and_terminals() {
        assert_eq!(sanitize_filename("C:evil.exe"), "C_evil.exe");
        assert_eq!(sanitize_filename("notes.txt:x"), "notes.txt_x");
        assert_eq!(sanitize_filename("NUL"), "download");
        assert_eq!(sanitize_filename("report.pdf. . "), "report.pdf");
        assert_eq!(sanitize_filename("a\u{1b}]0;x\u{7}.txt"), "a]0;x.txt");
        assert_eq!(sanitize_filename("a\u{202e}\u{200b}\u{feff}b"), "ab");
        // Hidden characters cannot shield a traversal or a leading dot.
        assert_eq!(sanitize_filename(".\u{200b}./x"), "x");
        assert_eq!(sanitize_filename("\u{200b}.env"), "env");
        assert_eq!(sanitize_filename("a/.\u{200b}."), "download");
        assert_eq!(
            sanitize_filename("r\u{e9}sum\u{e9} (1).pdf"),
            "r\u{e9}sum\u{e9} (1).pdf"
        );
    }

    const SA_BODY: &[u8] = br#"{"result":"no","error":{"code":1680,"text":"Service accounts are not permitted to perform this action.","params":{"reason":"service_account_not_permitted"}}}"#;
}
