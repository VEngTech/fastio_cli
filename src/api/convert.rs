#![allow(clippy::missing_errors_doc)]

//! File conversion endpoints: submit a server-side conversion of one
//! workspace file, read its status, and download a `download` result.
//!
//! A conversion is an asynchronous job. `POST
//! /workspace/{ws}/storage/{node}/convert/` answers `202` with a `queued`
//! conversion (or `200` with a finished one when an idempotent replay matches
//! a conversion that already ran), `GET /conversions/{id}/` reports progress,
//! and `GET /conversions/{id}/download/` streams the file of a succeeded
//! `download` result to its requester.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::export::PollPolicy;
use crate::client::ApiClient;
use crate::error::{ApiError, CliError};

/// Destinations a conversion result can go to.
pub const DESTINATIONS: &[&str] = &["new_file", "new_version", "download"];

/// Output formats for `image.convert`.
pub const IMAGE_FORMATS: &[&str] = &["jpg", "png"];

/// Output formats for `media.clip` and `media.convert`.
pub const MEDIA_FORMATS: &[&str] = &["mp4", "m4a", "wav", "mp3"];

/// Flip axes for `image.flip`.
pub const FLIP_AXES: &[&str] = &["horizontal", "vertical"];

/// Page actions for `pdf.pages`.
pub const PAGE_ACTIONS: &[&str] = &["keep", "remove", "rotate"];

/// Rotation angles for `image.rotate` and `pdf.pages` rotate.
pub const ROTATE_DEGREES: &[u16] = &[90, 180, 270];

/// Longest media clip (`end` minus `start`), in seconds.
pub const MAX_CLIP_SECONDS: f64 = 1800.0;

/// Longest result `name`, in characters.
pub const MAX_NAME_CHARS: usize = 200;

/// Longest `pages` spec, in characters.
pub const MAX_PAGES_SPEC_CHARS: usize = 1024;

/// Longest idempotency key, in characters.
pub const MAX_IDEMPOTENCY_KEY_CHARS: usize = 128;

/// Status-poll pacing for image, document and PDF conversions: 2 s backing
/// off to 5 s.
pub const POLL_POLICY: PollPolicy = PollPolicy {
    initial_delay: Duration::from_secs(2),
    max_delay: Duration::from_secs(5),
    request_timeout: Duration::from_secs(30),
    min_read_window: Duration::from_secs(2),
};

/// Status-poll pacing for media conversions, which take longer: 2 s backing
/// off to 10 s.
pub const MEDIA_POLL_POLICY: PollPolicy = PollPolicy {
    max_delay: Duration::from_secs(10),
    ..POLL_POLICY
};

/// Where a conversion result goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Destination {
    /// A new file next to the source (or in `parent_id`).
    NewFile,
    /// A new version of the source file.
    NewVersion,
    /// A private download for the requester, kept for 24 hours.
    Download,
}

impl Destination {
    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NewFile => "new_file",
            Self::NewVersion => "new_version",
            Self::Download => "download",
        }
    }

    /// Parse a wire value.
    pub fn parse(value: &str) -> Result<Self, CliError> {
        match value {
            "new_file" => Ok(Self::NewFile),
            "new_version" => Ok(Self::NewVersion),
            "download" => Ok(Self::Download),
            other => Err(CliError::Parse(format!(
                "invalid destination '{other}' (valid: {})",
                DESTINATIONS.join(", ")
            ))),
        }
    }
}

/// One conversion operation with its parameters.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum Operation<'a> {
    /// `image.rotate`.
    ImageRotate {
        /// One of [`ROTATE_DEGREES`].
        degrees: u16,
    },
    /// `image.flip`.
    ImageFlip {
        /// One of [`FLIP_AXES`].
        axis: &'a str,
    },
    /// `image.convert`.
    ImageConvert {
        /// One of [`IMAGE_FORMATS`].
        format: &'a str,
    },
    /// `doc.to_pdf` (no parameters).
    DocToPdf,
    /// `pdf.pages`.
    PdfPages {
        /// One of [`PAGE_ACTIONS`].
        action: &'a str,
        /// Page spec such as `1-3,7,10-`.
        pages: &'a str,
        /// Rotation angle; required for `rotate`, refused otherwise.
        degrees: Option<u16>,
    },
    /// `media.clip`.
    MediaClip {
        /// Start, in seconds into the source.
        start: f64,
        /// End, in seconds into the source.
        end: f64,
        /// Optional output format, one of [`MEDIA_FORMATS`].
        format: Option<&'a str>,
    },
    /// `media.convert`.
    MediaConvert {
        /// Output format, one of [`MEDIA_FORMATS`].
        format: &'a str,
    },
}

impl Operation<'_> {
    /// The wire `operation` value.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::ImageRotate { .. } => "image.rotate",
            Self::ImageFlip { .. } => "image.flip",
            Self::ImageConvert { .. } => "image.convert",
            Self::DocToPdf => "doc.to_pdf",
            Self::PdfPages { .. } => "pdf.pages",
            Self::MediaClip { .. } => "media.clip",
            Self::MediaConvert { .. } => "media.convert",
        }
    }

    /// Whether this is a video/audio operation.
    #[must_use]
    pub fn is_media(&self) -> bool {
        matches!(self, Self::MediaClip { .. } | Self::MediaConvert { .. })
    }

    /// The destination the server uses when none is sent.
    #[must_use]
    pub fn default_destination(&self) -> Destination {
        match self {
            Self::ImageRotate { .. } | Self::ImageFlip { .. } => Destination::NewVersion,
            Self::PdfPages { action, .. } if *action == "rotate" => Destination::NewVersion,
            Self::PdfPages { .. } => Destination::Download,
            Self::ImageConvert { .. }
            | Self::DocToPdf
            | Self::MediaClip { .. }
            | Self::MediaConvert { .. } => Destination::NewFile,
        }
    }

    /// Whether the operation can deliver to `destination`.
    #[must_use]
    pub fn allows(&self, destination: Destination) -> bool {
        match self {
            Self::DocToPdf => destination != Destination::NewVersion,
            Self::MediaClip { .. } | Self::MediaConvert { .. } => {
                destination != Destination::Download
            }
            _ => true,
        }
    }

    /// The JSON `params` object, or `None` for an operation without
    /// parameters (the field is then omitted).
    #[must_use]
    pub fn params_json(&self) -> Option<Value> {
        let value = match *self {
            Self::ImageRotate { degrees } => serde_json::json!({ "degrees": degrees }),
            Self::ImageFlip { axis } => serde_json::json!({ "axis": axis }),
            Self::ImageConvert { format } | Self::MediaConvert { format } => {
                serde_json::json!({ "format": format })
            }
            Self::DocToPdf => return None,
            Self::PdfPages {
                action,
                pages,
                degrees,
            } => {
                let mut map = serde_json::Map::new();
                map.insert("action".to_owned(), action.into());
                map.insert("pages".to_owned(), pages.into());
                if let Some(degrees) = degrees {
                    map.insert("degrees".to_owned(), degrees.into());
                }
                Value::Object(map)
            }
            Self::MediaClip { start, end, format } => {
                let mut map = serde_json::Map::new();
                map.insert("start".to_owned(), seconds_json(start));
                map.insert("end".to_owned(), seconds_json(end));
                if let Some(format) = format {
                    map.insert("format".to_owned(), format.into());
                }
                Value::Object(map)
            }
        };
        Some(value)
    }

    /// Check the parameters the client can judge on its own.
    pub fn validate(&self) -> Result<(), CliError> {
        match *self {
            Self::ImageRotate { degrees } => check_degrees(degrees),
            Self::ImageFlip { axis } => check_one_of("axis", axis, FLIP_AXES),
            Self::ImageConvert { format } => check_one_of("format", format, IMAGE_FORMATS),
            Self::DocToPdf => Ok(()),
            Self::PdfPages {
                action,
                pages,
                degrees,
            } => {
                check_one_of("page action", action, PAGE_ACTIONS)?;
                let pages = pages.trim();
                if pages.is_empty() {
                    return Err(parse_err("--pages needs a page spec such as 1-3,7,10-"));
                }
                if pages.chars().count() > MAX_PAGES_SPEC_CHARS {
                    return Err(parse_err(format!(
                        "--pages is at most {MAX_PAGES_SPEC_CHARS} characters"
                    )));
                }
                match (action, degrees) {
                    ("rotate", Some(d)) => check_degrees(d),
                    ("rotate", None) => Err(parse_err("--action rotate needs --degrees")),
                    (_, Some(_)) => Err(parse_err("--degrees applies only to --action rotate")),
                    (_, None) => Ok(()),
                }
            }
            Self::MediaClip { start, end, format } => {
                if let Some(format) = format {
                    check_one_of("format", format, MEDIA_FORMATS)?;
                }
                check_clip_range(start, end)
            }
            Self::MediaConvert { format } => check_one_of("format", format, MEDIA_FORMATS),
        }
    }
}

/// A seconds value as JSON: a whole number as an integer, otherwise as a
/// decimal.
fn seconds_json(seconds: f64) -> Value {
    if seconds.fract() == 0.0 && seconds.abs() < 9.0e15 {
        // Exact: a whole number below 2^53 converts without loss.
        #[allow(clippy::cast_possible_truncation)]
        let whole = seconds as i64;
        Value::from(whole)
    } else {
        serde_json::Number::from_f64(seconds).map_or(Value::Null, Value::Number)
    }
}

/// Check a clip's `start`/`end`: finite, not negative, `end` after `start`,
/// and at most [`MAX_CLIP_SECONDS`] long.
pub fn check_clip_range(start: f64, end: f64) -> Result<(), CliError> {
    if !start.is_finite() || !end.is_finite() {
        return Err(parse_err("--start and --end must be numbers of seconds"));
    }
    if start < 0.0 {
        return Err(parse_err("--start cannot be negative"));
    }
    if end <= start {
        return Err(parse_err("--end must be after --start"));
    }
    // Allow one millisecond of slack over the limit: the server is the
    // authority on the exact boundary (and float rounding of a decimal pair
    // exactly 1800 s apart must not be refused), so the local check only
    // refuses what is clearly over.
    if end - start > MAX_CLIP_SECONDS + 0.001 {
        return Err(parse_err(format!(
            "a clip is at most {MAX_CLIP_SECONDS} seconds long (--end minus --start)"
        )));
    }
    Ok(())
}

fn check_degrees(degrees: u16) -> Result<(), CliError> {
    if ROTATE_DEGREES.contains(&degrees) {
        Ok(())
    } else {
        Err(parse_err(format!(
            "invalid degrees '{degrees}' (valid: 90, 180, 270)"
        )))
    }
}

fn check_one_of(name: &str, value: &str, allowed: &[&str]) -> Result<(), CliError> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(parse_err(format!(
            "invalid {name} '{value}' (valid: {})",
            allowed.join(", ")
        )))
    }
}

fn parse_err(message: impl Into<String>) -> CliError {
    CliError::Parse(message.into())
}

/// Check an idempotency key: 1-128 characters of `[A-Za-z0-9._:-]`.
pub fn validate_idempotency_key(key: &str) -> Result<(), CliError> {
    let len = key.chars().count();
    if len == 0 || len > MAX_IDEMPOTENCY_KEY_CHARS {
        return Err(parse_err(format!(
            "--idempotency-key must be 1-{MAX_IDEMPOTENCY_KEY_CHARS} characters"
        )));
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
    {
        return Err(parse_err(
            "--idempotency-key may only use letters, digits and . _ : -",
        ));
    }
    Ok(())
}

/// Mint a per-invocation idempotency key (a random UUID).
pub fn new_idempotency_key() -> Result<String, CliError> {
    super::export::new_idempotency_key()
}

/// Parameters for [`submit`].
#[derive(Debug, Clone, Copy)]
pub struct SubmitParams<'a> {
    /// Workspace id.
    pub workspace_id: &'a str,
    /// Source file node id.
    pub node_id: &'a str,
    /// The operation and its parameters.
    pub operation: Operation<'a>,
    /// Explicit destination; `None` leaves the operation's default.
    pub destination: Option<Destination>,
    /// Destination folder for a `new_file` result (or `root`).
    pub parent_id: Option<&'a str>,
    /// Result name without the extension.
    pub name: Option<&'a str>,
    /// One key per invocation, reused on every transport replay.
    pub idempotency_key: &'a str,
}

impl SubmitParams<'_> {
    /// The destination the result goes to: the explicit one, else the
    /// operation's default.
    #[must_use]
    pub fn effective_destination(&self) -> Destination {
        self.destination
            .unwrap_or_else(|| self.operation.default_destination())
    }
}

/// Check everything the client can judge before submitting: the operation's
/// parameters, the destination rules, `parent_id`, `name` and the key.
pub fn validate_submit(params: &SubmitParams<'_>) -> Result<(), CliError> {
    params.operation.validate()?;
    if let Some(destination) = params.destination
        && !params.operation.allows(destination)
    {
        return Err(parse_err(format!(
            "{} cannot deliver to {}",
            params.operation.name(),
            destination.as_str()
        )));
    }
    // A default `new_version` for an image rotate/flip can become a
    // `new_file` on the server (when the output format differs from the
    // source's), so `--parent` is left for the server to judge there.
    let server_may_pick_new_file = params.destination.is_none()
        && matches!(
            params.operation,
            Operation::ImageRotate { .. } | Operation::ImageFlip { .. }
        );
    if params.parent_id.is_some() && !server_may_pick_new_file {
        let effective = params.effective_destination();
        if effective != Destination::NewFile {
            return Err(parse_err(format!(
                "--parent applies only to --destination new_file (this conversion goes to {})",
                effective.as_str()
            )));
        }
    }
    if let Some(name) = params.name {
        let len = name.trim().chars().count();
        if len == 0 || len > MAX_NAME_CHARS {
            return Err(parse_err(format!(
                "--name must be 1-{MAX_NAME_CHARS} characters"
            )));
        }
    }
    validate_idempotency_key(params.idempotency_key)
}

/// The form body of the submit request.
#[must_use]
pub fn submit_form(params: &SubmitParams<'_>) -> HashMap<String, String> {
    let mut form = HashMap::new();
    form.insert("operation".to_owned(), params.operation.name().to_owned());
    if let Some(p) = params.operation.params_json() {
        form.insert("params".to_owned(), p.to_string());
    }
    if let Some(destination) = params.destination {
        form.insert("destination".to_owned(), destination.as_str().to_owned());
    }
    if let Some(parent_id) = params.parent_id {
        form.insert("parent_id".to_owned(), parent_id.trim().to_owned());
    }
    if let Some(name) = params.name {
        form.insert("name".to_owned(), name.to_owned());
    }
    form.insert(
        "idempotency_key".to_owned(),
        params.idempotency_key.to_owned(),
    );
    form
}

/// `/conversions/{id}/` plus `suffix`. The id is opaque and passed through
/// unchanged apart from trimming and encoding.
fn conversion_path(conversion_id: &str, suffix: &str) -> String {
    format!(
        "/conversions/{}/{suffix}",
        urlencoding::encode(conversion_id.trim())
    )
}

/// Submit a conversion.
///
/// `POST /workspace/{ws}/storage/{node}/convert/` with a form body. Sent with
/// the ordinary transport replay: the idempotency key makes a replayed submit
/// return the same conversion rather than a second one. Returns the payload;
/// read the job with [`conversion_record`].
pub async fn submit(client: &ApiClient, params: &SubmitParams<'_>) -> Result<Value, CliError> {
    validate_submit(params)?;
    let path = format!(
        "/workspace/{}/storage/{}/convert/",
        urlencoding::encode(params.workspace_id.trim()),
        urlencoding::encode(&crate::opaque_id::canonicalize(params.node_id)),
    );
    client
        .post(&path, &submit_form(params))
        .await
        .map_err(map_submit_error)
}

/// Headline for a server that has no convert route.
pub const CONVERSION_UNAVAILABLE: &str = "file conversion is not available on this server";

/// Hint for a server that has no convert route.
pub const HINT_CONVERSION_UNAVAILABLE: &str = "The server answered the convert request with an \
     unknown-route error (9992): it does not offer file conversion. Nothing was converted or \
     charged.";

/// Re-hint the unknown-route answer of a server that predates conversion.
/// The server error is kept verbatim; [`is_conversion_unavailable`] then
/// recognises it so the caller can lead with [`CONVERSION_UNAVAILABLE`].
/// Every other error passes through unchanged, so its reason code (for
/// example `credits_exhausted` or `rate_limited`) is still shown.
fn map_submit_error(err: CliError) -> CliError {
    match err {
        CliError::Api(api) if api.code == super::download::ERR_ROUTE_NOT_FOUND => {
            CliError::MappedApi {
                api,
                hint: Some(HINT_CONVERSION_UNAVAILABLE),
            }
        }
        other => other,
    }
}

/// Whether a [`submit`] error means the server has no convert route.
#[must_use]
pub fn is_conversion_unavailable(err: &CliError) -> bool {
    matches!(
        err,
        CliError::MappedApi { api, hint: Some(h) }
            if api.code == super::download::ERR_ROUTE_NOT_FOUND
                && *h == HINT_CONVERSION_UNAVAILABLE
    )
}

/// Read a conversion. `GET /conversions/{id}/`.
pub async fn status(client: &ApiClient, conversion_id: &str) -> Result<Value, CliError> {
    client.get(&conversion_path(conversion_id, "")).await
}

/// Download a succeeded `download` result to `output_path`.
///
/// Uses [`Conversion::download_path`], with the bearer token, on a client
/// that never follows a redirect and refuses a JSON body in place of the
/// file. A failed download leaves no partial file, and an existing file at
/// `output_path` is never replaced.
pub async fn download(
    client: &ApiClient,
    conversion: &Conversion,
    output_path: &std::path::Path,
) -> Result<u64, CliError> {
    client
        .download_file_stream_strict_no_clobber(&conversion.download_path(), output_path)
        .await
}

/// The conversion record inside a payload: `conversion`, or
/// `response.conversion` when the envelope carried a `response` wrapper.
#[must_use]
pub fn conversion_record(payload: &Value) -> Option<&Value> {
    payload
        .get("conversion")
        .or_else(|| payload.get("response").and_then(|r| r.get("conversion")))
        .filter(|v| v.is_object())
}

/// Whether a raw conversion record has finished.
#[must_use]
pub fn record_is_terminal(record: &Value) -> bool {
    ConversionStatus::from_wire(record.get("status").and_then(Value::as_str)).is_terminal()
}

/// The lifecycle state of a conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConversionStatus {
    /// Waiting (including when held back for capacity).
    Queued,
    /// Converting.
    Running,
    /// Finished with a result.
    Succeeded,
    /// Finished without a result; `error` says why.
    Failed,
    /// A state this client does not know. Treated as not finished.
    Unknown,
}

impl ConversionStatus {
    /// Map a wire `status` value.
    #[must_use]
    pub fn from_wire(status: Option<&str>) -> Self {
        match status {
            Some("queued") => Self::Queued,
            Some("running") => Self::Running,
            Some("succeeded") => Self::Succeeded,
            Some("failed") => Self::Failed,
            _ => Self::Unknown,
        }
    }

    /// Whether the conversion has finished, successfully or not.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed)
    }
}

/// A failed conversion's error.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConversionError {
    /// Machine-readable reason.
    pub reason: Option<String>,
    /// Whether submitting again may help.
    pub retryable: Option<bool>,
    /// The source's current version, for `conflict_version_mismatch`.
    pub current_version_id: Option<String>,
    /// Any further keys.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

/// What a succeeded conversion consumed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConversionBilling {
    /// Credit meter name.
    pub meter: Option<String>,
    /// Units consumed on that meter.
    pub units: Option<serde_json::Number>,
}

/// A conversion record, as returned by every conversion endpoint.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Conversion {
    /// Conversion id.
    pub id: Option<String>,
    /// `queued`, `running`, `succeeded` or `failed`.
    pub status: Option<String>,
    /// The operation.
    pub operation: Option<String>,
    /// The operation's parameters, as submitted.
    pub params: Option<Value>,
    /// The resolved destination.
    pub destination: Option<String>,
    /// Source file node id.
    pub node_id: Option<String>,
    /// Source version that was converted.
    pub version_id: Option<String>,
    /// The result's name.
    pub name: Option<String>,
    /// Submit time (`YYYY-MM-DD HH:MM:SS UTC`).
    pub created: Option<String>,
    /// Finish time, once terminal.
    pub finished: Option<String>,
    /// When a download result's window closes.
    pub expires: Option<String>,
    /// Path of the download route, for a succeeded unexpired download.
    pub download_url: Option<String>,
    /// Saved file, for a succeeded `new_file`/`new_version`.
    pub result_node_id: Option<String>,
    /// Saved version, for a succeeded `new_file`/`new_version`.
    pub result_version_id: Option<String>,
    /// Folder a `new_file` result landed in.
    pub parent_id: Option<String>,
    /// Why it failed, once `failed`.
    pub error: Option<ConversionError>,
    /// What it consumed, once confirmed.
    pub billing: Option<ConversionBilling>,
}

impl Conversion {
    /// The `id` of a raw record, read without deserializing the rest, so it
    /// can be shown even when the record does not parse.
    #[must_use]
    pub fn raw_id(record: &Value) -> Option<String> {
        match record.get("id")? {
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        }
    }

    /// Deserialize a raw conversion record.
    pub fn from_record(record: &Value) -> Result<Self, CliError> {
        serde_json::from_value(record.clone())
            .map_err(|e| CliError::Parse(format!("failed to read the conversion: {e}")))
    }

    /// The lifecycle state.
    #[must_use]
    pub fn state(&self) -> ConversionStatus {
        ConversionStatus::from_wire(self.status.as_deref())
    }

    /// Whether the conversion has finished.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.state().is_terminal()
    }

    /// The trimmed, non-empty id.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref().map(str::trim).filter(|s| !s.is_empty())
    }

    /// Whether the result is a download (by its resolved destination, or by
    /// the presence of a download URL).
    #[must_use]
    pub fn is_download(&self) -> bool {
        self.destination.as_deref() == Some("download") || self.download_url.is_some()
    }

    /// The API path to download the result from.
    ///
    /// The server's `download_url` is used when it is a plain API path
    /// (`/current/conversions/<id>/download/` or `/conversions/<id>/download/`)
    /// naming this conversion (its id without hyphens); anything else,
    /// including an absolute URL, is ignored so the bearer token is never sent
    /// elsewhere, and the path is built from the id.
    #[must_use]
    pub fn download_path(&self) -> String {
        let compact: String = self.id().unwrap_or_default().replace('-', "");
        if let Some(url) = self.download_url.as_deref()
            && let Some(path) = safe_download_path(url.trim(), &compact)
        {
            return path.to_owned();
        }
        conversion_path(self.id().unwrap_or_default(), "download/")
    }

    /// `meter: units`, when billing is present.
    #[must_use]
    pub fn billing_summary(&self) -> Option<String> {
        let billing = self.billing.as_ref()?;
        let meter = billing.meter.as_deref()?;
        let units = billing
            .units
            .as_ref()
            .map_or_else(|| "?".to_owned(), ToString::to_string);
        Some(format!("{meter}: {units}"))
    }

    /// A default local file name for a download: the conversion's `name`,
    /// sanitized, else `conversion-<id>`.
    #[must_use]
    pub fn default_file_name(&self) -> String {
        let fallback = || {
            let id: String = self
                .id()
                .unwrap_or("result")
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            format!("conversion-{id}")
        };
        let Some(name) = self.name.as_deref() else {
            return fallback();
        };
        let cleaned: String = name.chars().filter(|c| !c.is_control()).collect();
        let cleaned = cleaned.trim();
        if cleaned.is_empty() {
            return fallback();
        }
        let safe = super::download::sanitize_filename(cleaned);
        if safe == "download" && cleaned != "download" {
            return fallback();
        }
        // Characters Windows refuses in a file name become `_`; trailing dots
        // and spaces (which Windows drops) are removed.
        let safe: String = safe
            .chars()
            .map(|c| {
                if matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*') {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let safe = safe.trim_end_matches(['.', ' ']);
        if safe.is_empty() || is_reserved_device_name(safe) {
            return fallback();
        }
        safe.to_owned()
    }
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

/// `url` as a client path when it is exactly `/conversions/<id>/download/`
/// (optionally prefixed with `/current`), with an id of ASCII letters and
/// digits only that equals `expected_id` (ignoring letter case).
fn safe_download_path<'a>(url: &'a str, expected_id: &str) -> Option<&'a str> {
    let path = url.strip_prefix("/current").unwrap_or(url);
    let id = path
        .strip_prefix("/conversions/")?
        .strip_suffix("/download/")?;
    (!id.is_empty()
        && id.chars().all(|c| c.is_ascii_alphanumeric())
        && id.eq_ignore_ascii_case(expected_id))
    .then_some(path)
}

/// A failed conversion's error as an [`ApiError`] (the error object becomes
/// its `params`), so it prints like an API error and the exit-code mapping
/// sees its `reason`. `None` unless the conversion is `failed`.
#[must_use]
pub fn failure_error(conversion: &Conversion) -> Option<ApiError> {
    if conversion.state() != ConversionStatus::Failed {
        return None;
    }
    let error = conversion.error.clone().unwrap_or_default();
    let reason = error
        .reason
        .clone()
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    let mut params = serde_json::to_value(&error)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    params.retain(|_, v| !v.is_null());
    params.insert("reason".to_owned(), Value::from(reason.clone()));
    let message = format!(
        "the conversion failed: {reason}{}",
        match error.retryable {
            Some(true) => " (retryable)",
            Some(false) => " (not retryable)",
            None => "",
        }
    );
    Some(
        ApiError::new(0, None, message, 200)
            .with_details(serde_json::json!({ "params": Value::Object(params) })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn submit_params(operation: Operation<'_>) -> SubmitParams<'_> {
        SubmitParams {
            workspace_id: "1000000000000000001",
            node_id: "nabcd-efghi-jklmn-opqrs-tuvwx-yz12",
            operation,
            destination: None,
            parent_id: None,
            name: None,
            idempotency_key: "k-1",
        }
    }

    fn sample() -> Value {
        serde_json::json!({
            "id": "a4mcl-xhjys-3q7r3-5stxf-y5oat-gyjt",
            "status": "queued",
            "operation": "pdf.pages",
            "params": {"action": "keep", "pages": "1-3,7,10-"},
            "destination": "download",
            "node_id": "2ik5q-a43cm-uixi2-van5r-3eolo-7mue",
            "version_id": "3u6cr-vxmyl-4y2pr-5jboz-afoke-k4s5",
            "name": "report (pages 1-3,7,10-).pdf",
            "created": "2026-12-05 12:00:00 UTC",
            "finished": null,
            "expires": null,
            "download_url": null,
            "result_node_id": null,
            "result_version_id": null,
            "parent_id": null,
            "error": null,
            "billing": null
        })
    }

    #[test]
    fn params_json_per_operation() {
        let cases: Vec<(Operation<'_>, Option<Value>)> = vec![
            (
                Operation::ImageRotate { degrees: 90 },
                Some(serde_json::json!({"degrees": 90})),
            ),
            (
                Operation::ImageFlip { axis: "vertical" },
                Some(serde_json::json!({"axis": "vertical"})),
            ),
            (
                Operation::ImageConvert { format: "png" },
                Some(serde_json::json!({"format": "png"})),
            ),
            (Operation::DocToPdf, None),
            (
                Operation::PdfPages {
                    action: "keep",
                    pages: "1-3,7,10-",
                    degrees: None,
                },
                Some(serde_json::json!({"action": "keep", "pages": "1-3,7,10-"})),
            ),
            (
                Operation::PdfPages {
                    action: "rotate",
                    pages: "2",
                    degrees: Some(270),
                },
                Some(serde_json::json!({"action": "rotate", "pages": "2", "degrees": 270})),
            ),
            (
                Operation::MediaClip {
                    start: 12.0,
                    end: 30.5,
                    format: Some("mp3"),
                },
                Some(serde_json::json!({"start": 12, "end": 30.5, "format": "mp3"})),
            ),
            (
                Operation::MediaClip {
                    start: 0.25,
                    end: 60.0,
                    format: None,
                },
                Some(serde_json::json!({"start": 0.25, "end": 60})),
            ),
            (
                Operation::MediaConvert { format: "m4a" },
                Some(serde_json::json!({"format": "m4a"})),
            ),
        ];
        for (op, expected) in cases {
            assert_eq!(op.params_json(), expected, "{}", op.name());
        }
        // Degrees and seconds are JSON numbers, not strings.
        let rotate = Operation::ImageRotate { degrees: 180 }
            .params_json()
            .expect("params");
        assert!(rotate["degrees"].is_u64());
    }

    #[test]
    fn submit_form_encodes_params_as_a_json_string_and_omits_unset_fields() {
        let mut p = submit_params(Operation::PdfPages {
            action: "keep",
            pages: "1-3",
            degrees: None,
        });
        let form = submit_form(&p);
        assert_eq!(form["operation"], "pdf.pages");
        let params: Value = serde_json::from_str(&form["params"]).expect("json");
        assert_eq!(
            params,
            serde_json::json!({"action": "keep", "pages": "1-3"})
        );
        assert_eq!(form["idempotency_key"], "k-1");
        assert!(!form.contains_key("destination"));
        assert!(!form.contains_key("parent_id"));
        assert!(!form.contains_key("name"));

        p.operation = Operation::DocToPdf;
        p.destination = Some(Destination::NewFile);
        p.parent_id = Some(" root ");
        p.name = Some("Quarterly");
        let form = submit_form(&p);
        assert!(!form.contains_key("params"));
        assert_eq!(form["destination"], "new_file");
        assert_eq!(form["parent_id"], "root");
        assert_eq!(form["name"], "Quarterly");
    }

    #[test]
    fn destination_rules() {
        let media = [
            Operation::MediaClip {
                start: 0.0,
                end: 1.0,
                format: None,
            },
            Operation::MediaConvert { format: "mp3" },
        ];
        for op in media {
            let mut p = submit_params(op);
            p.destination = Some(Destination::Download);
            assert!(validate_submit(&p).is_err(), "{}", op.name());
            p.destination = Some(Destination::NewVersion);
            assert!(validate_submit(&p).is_ok(), "{}", op.name());
        }
        let mut p = submit_params(Operation::DocToPdf);
        p.destination = Some(Destination::NewVersion);
        assert!(validate_submit(&p).is_err());
        p.destination = Some(Destination::Download);
        assert!(validate_submit(&p).is_ok());
        let mut p = submit_params(Operation::ImageRotate { degrees: 90 });
        for d in [
            Destination::NewFile,
            Destination::NewVersion,
            Destination::Download,
        ] {
            p.destination = Some(d);
            assert!(validate_submit(&p).is_ok());
        }
    }

    #[test]
    fn default_destinations_follow_the_operation_matrix() {
        let pages = |action| Operation::PdfPages {
            action,
            pages: "1",
            degrees: None,
        };
        assert_eq!(
            Operation::ImageRotate { degrees: 90 }.default_destination(),
            Destination::NewVersion
        );
        assert_eq!(
            Operation::ImageConvert { format: "png" }.default_destination(),
            Destination::NewFile
        );
        assert_eq!(pages("keep").default_destination(), Destination::Download);
        assert_eq!(pages("remove").default_destination(), Destination::Download);
        assert_eq!(
            pages("rotate").default_destination(),
            Destination::NewVersion
        );
        assert_eq!(
            Operation::DocToPdf.default_destination(),
            Destination::NewFile
        );
    }

    #[test]
    fn parent_needs_a_new_file_destination() {
        // Explicit new_file.
        let mut p = submit_params(Operation::ImageRotate { degrees: 90 });
        p.parent_id = Some("folder1");
        p.destination = Some(Destination::NewFile);
        assert!(validate_submit(&p).is_ok());
        // Explicit other destinations.
        p.destination = Some(Destination::Download);
        assert!(validate_submit(&p).is_err());
        p.destination = Some(Destination::NewVersion);
        assert!(validate_submit(&p).is_err());
        // Omitted for rotate/flip: the server may resolve its default to
        // new_file, so it decides.
        p.destination = None;
        assert!(validate_submit(&p).is_ok(), "rotate: left to the server");
        let mut p = submit_params(Operation::ImageFlip { axis: "vertical" });
        p.parent_id = Some("folder1");
        assert!(validate_submit(&p).is_ok(), "flip: left to the server");
        // Omitted elsewhere: judged against the operation's default.
        let mut p = submit_params(Operation::DocToPdf);
        p.parent_id = Some("folder1");
        assert!(validate_submit(&p).is_ok(), "to_pdf defaults to new_file");
        let mut p = submit_params(Operation::PdfPages {
            action: "keep",
            pages: "1",
            degrees: None,
        });
        p.parent_id = Some("folder1");
        assert!(
            validate_submit(&p).is_err(),
            "pages keep defaults to download"
        );
        let mut p = submit_params(Operation::PdfPages {
            action: "rotate",
            pages: "1",
            degrees: Some(90),
        });
        p.parent_id = Some("folder1");
        assert!(
            validate_submit(&p).is_err(),
            "pages rotate defaults to new_version"
        );
    }

    #[test]
    fn clip_range_is_checked_locally() {
        assert!(check_clip_range(0.0, 0.5).is_ok());
        assert!(check_clip_range(10.0, 1810.0).is_ok());
        assert!(check_clip_range(10.0, 1810.5).is_err());
        // Exactly 1800 s apart in decimals, which float subtraction overshoots.
        assert!(check_clip_range(248.01, 2048.01).is_ok());
        assert!(check_clip_range(0.5055, 1800.5055).is_ok());
        // One millisecond of slack, no more.
        assert!(check_clip_range(0.0, 1800.001).is_ok());
        assert!(check_clip_range(248.01, 2048.012).is_err());
        assert!(check_clip_range(0.00051, 1800.00249).is_err());
        assert!(check_clip_range(5.0, 5.0).is_err());
        assert!(check_clip_range(6.0, 5.0).is_err());
        assert!(check_clip_range(-1.0, 5.0).is_err());
        assert!(check_clip_range(f64::NAN, 5.0).is_err());
        assert!(check_clip_range(0.0, f64::INFINITY).is_err());
        let op = Operation::MediaClip {
            start: 0.0,
            end: 10.0,
            format: Some("ogg"),
        };
        assert!(op.validate().is_err());
    }

    #[test]
    fn pages_degrees_only_with_rotate() {
        let op = |action, degrees| Operation::PdfPages {
            action,
            pages: "1-2",
            degrees,
        };
        assert!(op("rotate", Some(90)).validate().is_ok());
        assert!(op("rotate", None).validate().is_err());
        assert!(op("rotate", Some(45)).validate().is_err());
        assert!(op("keep", Some(90)).validate().is_err());
        assert!(op("remove", Some(180)).validate().is_err());
        assert!(op("keep", None).validate().is_ok());
        assert!(op("crop", None).validate().is_err());
        let blank = Operation::PdfPages {
            action: "keep",
            pages: "  ",
            degrees: None,
        };
        assert!(blank.validate().is_err());
        let long = "1,".repeat(600);
        let too_long = Operation::PdfPages {
            action: "keep",
            pages: &long,
            degrees: None,
        };
        assert!(too_long.validate().is_err());
    }

    #[test]
    fn idempotency_key_charset_and_length() {
        assert!(validate_idempotency_key("a").is_ok());
        assert!(validate_idempotency_key("job-1.retry_2:x").is_ok());
        assert!(validate_idempotency_key(&"k".repeat(128)).is_ok());
        assert!(validate_idempotency_key(&"k".repeat(129)).is_err());
        assert!(validate_idempotency_key("").is_err());
        for bad in ["has space", "slash/", "plus+", "ünïcode", "semi;colon"] {
            assert!(validate_idempotency_key(bad).is_err(), "{bad}");
        }
        let generated = new_idempotency_key().expect("key");
        assert!(validate_idempotency_key(&generated).is_ok());
    }

    #[test]
    fn name_length_is_checked() {
        let mut p = submit_params(Operation::DocToPdf);
        let ok = "n".repeat(200);
        p.name = Some(&ok);
        assert!(validate_submit(&p).is_ok());
        let long = "n".repeat(201);
        p.name = Some(&long);
        assert!(validate_submit(&p).is_err());
        p.name = Some(" ");
        assert!(validate_submit(&p).is_err());
    }

    #[test]
    fn backoff_schedule() {
        let schedule = |policy: PollPolicy| {
            let mut d = policy.initial_delay;
            let mut out = vec![d];
            for _ in 0..4 {
                d = policy.next_delay(d);
                out.push(d);
            }
            out.iter().map(Duration::as_secs).collect::<Vec<_>>()
        };
        assert_eq!(schedule(POLL_POLICY), [2, 4, 5, 5, 5]);
        assert_eq!(schedule(MEDIA_POLL_POLICY), [2, 4, 8, 10, 10]);
    }

    #[test]
    fn default_file_name_is_sanitized() {
        let conv = |name: Option<&str>| Conversion {
            id: Some("a4mcl-xhjys".to_owned()),
            name: name.map(str::to_owned),
            ..Conversion::default()
        };
        assert_eq!(
            conv(Some("report (pages 1-3).pdf")).default_file_name(),
            "report (pages 1-3).pdf"
        );
        assert_eq!(conv(Some("../../etc/passwd")).default_file_name(), "passwd");
        assert_eq!(conv(Some("dir\\x.png")).default_file_name(), "x.png");
        assert_eq!(conv(Some(".hidden.jpg")).default_file_name(), "hidden.jpg");
        assert_eq!(
            conv(Some("a\u{1b}[31mb.pdf")).default_file_name(),
            "a[31mb.pdf"
        );
        assert_eq!(
            conv(Some("..")).default_file_name(),
            "conversion-a4mcl-xhjys"
        );
        assert_eq!(
            conv(Some("  ")).default_file_name(),
            "conversion-a4mcl-xhjys"
        );
        assert_eq!(conv(None).default_file_name(), "conversion-a4mcl-xhjys");
    }

    #[test]
    fn default_file_name_is_safe_on_windows() {
        let conv = |name: &str| Conversion {
            id: Some("a4mcl-xhjys".to_owned()),
            name: Some(name.to_owned()),
            ..Conversion::default()
        };
        assert_eq!(
            conv("a:b<c>d\"e|f?g*.png").default_file_name(),
            "a_b_c_d_e_f_g_.png"
        );
        assert_eq!(conv("report.pdf. . ").default_file_name(), "report.pdf");
        for reserved in [
            "CON",
            "con.pdf",
            "Prn.txt",
            "aux",
            "NUL.png",
            "com1",
            "COM9.mp4",
            "lpt1.jpg",
            "LPT9",
            "nul .pdf",
            "COM¹",
            "com².txt",
            "LPT³.png",
            "lpt¹",
        ] {
            assert_eq!(
                conv(reserved).default_file_name(),
                "conversion-a4mcl-xhjys",
                "{reserved}"
            );
        }
        for fine in [
            "console.pdf",
            "com10.pdf",
            "lpt0.png",
            "com.png",
            "auxiliary.txt",
            "com⁴.png",
            "com¹¹.png",
        ] {
            assert_eq!(conv(fine).default_file_name(), fine, "{fine}");
        }
        assert_eq!(conv("...").default_file_name(), "conversion-a4mcl-xhjys");
    }

    #[test]
    fn conversion_deserializes_from_the_sample() {
        let payload = serde_json::json!({"result": true, "conversion": sample()});
        let record = conversion_record(&payload).expect("record");
        let c = Conversion::from_record(record).expect("conversion");
        assert_eq!(c.id(), Some("a4mcl-xhjys-3q7r3-5stxf-y5oat-gyjt"));
        assert_eq!(c.state(), ConversionStatus::Queued);
        assert!(!c.is_terminal());
        assert!(!record_is_terminal(record));
        assert!(c.is_download());
        assert_eq!(
            c.params,
            Some(serde_json::json!({"action": "keep", "pages": "1-3,7,10-"}))
        );
        assert!(c.error.is_none() && c.billing.is_none());
        assert!(failure_error(&c).is_none());
        // Also found under a `response` wrapper.
        let nested = serde_json::json!({"response": {"conversion": sample()}});
        assert!(conversion_record(&nested).is_some());
        assert!(conversion_record(&serde_json::json!({"result": true})).is_none());
    }

    #[test]
    fn terminal_states_billing_and_error() {
        let mut ok = sample();
        ok["status"] = "succeeded".into();
        ok["destination"] = "new_file".into();
        ok["result_node_id"] = "n2".into();
        ok["billing"] = serde_json::json!({"meter": "conversions", "units": 1});
        let c = Conversion::from_record(&ok).expect("conversion");
        assert!(c.is_terminal());
        assert!(record_is_terminal(&ok));
        assert!(!c.is_download());
        assert_eq!(c.billing_summary().as_deref(), Some("conversions: 1"));

        let mut failed = sample();
        failed["status"] = "failed".into();
        failed["error"] = serde_json::json!({
            "reason": "conflict_version_mismatch",
            "retryable": false,
            "current_version_id": "v9"
        });
        let c = Conversion::from_record(&failed).expect("conversion");
        assert_eq!(c.state(), ConversionStatus::Failed);
        let e = c.error.as_ref().expect("error");
        assert_eq!(e.reason.as_deref(), Some("conflict_version_mismatch"));
        assert_eq!(e.retryable, Some(false));
        assert_eq!(e.current_version_id.as_deref(), Some("v9"));
        let api = failure_error(&c).expect("api error");
        assert_eq!(api.field_reason(), Some("conflict_version_mismatch"));
        assert!(api.message.contains("not retryable"), "{}", api.message);

        let mut retry = sample();
        retry["status"] = "failed".into();
        retry["error"] = serde_json::json!({"reason": "timeout", "retryable": true});
        let api = failure_error(&Conversion::from_record(&retry).expect("c")).expect("api");
        assert!(
            api.message.contains("timeout (retryable)"),
            "{}",
            api.message
        );

        let mut unstated = sample();
        unstated["status"] = "failed".into();
        unstated["error"] = serde_json::json!({"reason": "corrupt"});
        let api = failure_error(&Conversion::from_record(&unstated).expect("c")).expect("api");
        assert!(api.message.ends_with("failed: corrupt"), "{}", api.message);

        let mut odd = sample();
        odd["status"] = "paused".into();
        assert!(!record_is_terminal(&odd));
    }

    #[test]
    fn unknown_route_on_submit_means_conversion_unavailable() {
        let api = ApiError::new(9992, None, "Resource not found.".to_owned(), 404);
        let mapped = map_submit_error(CliError::Api(api));
        assert!(is_conversion_unavailable(&mapped));
        match mapped {
            CliError::MappedApi { api, hint } => {
                assert_eq!(api.message, "Resource not found.");
                assert_eq!(hint, Some(HINT_CONVERSION_UNAVAILABLE));
            }
            other => panic!("{other:?}"),
        }
        // Any other error, including a credit refusal, is untouched.
        let credits = ApiError::new(0, None, "Payment required".to_owned(), 402)
            .with_details(serde_json::json!({"params": {"reason": "credits_exhausted"}}));
        let passed = map_submit_error(CliError::Api(credits));
        assert!(!is_conversion_unavailable(&passed));
        match passed {
            CliError::Api(api) => assert_eq!(api.field_reason(), Some("credits_exhausted")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn download_path_prefers_a_safe_server_path() {
        let mut c = Conversion {
            id: Some("a4mcl-xhjys".to_owned()),
            ..Conversion::default()
        };
        assert_eq!(c.download_path(), "/conversions/a4mcl-xhjys/download/");
        c.download_url = Some("/current/conversions/a4mclxhjys/download/".to_owned());
        assert_eq!(c.download_path(), "/conversions/a4mclxhjys/download/");
        c.download_url = Some("/conversions/A4MCLXHJYS/download/".to_owned());
        assert_eq!(c.download_path(), "/conversions/A4MCLXHJYS/download/");
        // A path naming another conversion is not used.
        c.download_url = Some("/current/conversions/zzzzz99999/download/".to_owned());
        assert_eq!(c.download_path(), "/conversions/a4mcl-xhjys/download/");
        for unsafe_url in [
            "https://elsewhere.example/conversions/x/download/",
            "//elsewhere.example/conversions/x/download/",
            "/current/conversions/../user/download/",
            "/current/other/x/download/",
            "/current/conversions/x/download/?a=b",
            "/current/conversions/a%2Fb/download/",
            "/current/conversions/a-b/download/",
            "/current/conversions//download/",
            "/current/conversions/a/b/download/",
            "current/conversions/a/download/",
        ] {
            c.download_url = Some(unsafe_url.to_owned());
            assert_eq!(
                c.download_path(),
                "/conversions/a4mcl-xhjys/download/",
                "{unsafe_url}"
            );
        }
        assert_eq!(
            conversion_path(" a/b ", "download/"),
            "/conversions/a%2Fb/download/"
        );
    }
}
