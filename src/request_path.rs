//! Validation of request paths before they become a URL.
//!
//! An identifier placed in a path is percent-encoded, but `.` and `..` are not
//! changed by encoding, and a URL parser or server may resolve them. Every
//! request URL is built through [`request_url`], which refuses a path whose
//! segments could resolve to a different route.

use crate::error::CliError;

/// How many times a segment is percent-decoded before it is refused as
/// over-encoded.
const MAX_DECODE_ROUNDS: usize = 5;

/// Longest part of a refused segment repeated in the error message.
const MAX_SHOWN_CHARS: usize = 80;

/// Join `base` and `path` (which may carry a query) after checking `path`.
///
/// # Errors
///
/// Returns [`CliError::Parse`] when [`check_request_path`] refuses `path`.
pub fn request_url(base: &str, path: &str) -> Result<String, CliError> {
    check_request_path(path)?;
    Ok(format!("{}{path}", base.trim_end_matches('/')))
}

/// Check that every segment of `path` stays where the caller put it.
///
/// Only the part before the query is inspected. An encoded slash inside a
/// segment is allowed unless it creates a `.` or `..` component or the segment
/// is nothing but slashes.
///
/// # Errors
///
/// Returns [`CliError::Parse`] when a segment is, or decodes to something
/// containing, a `.` or `..` component; when a segment in the middle of the
/// path is empty; or when the path contains a raw control character.
pub fn check_request_path(path: &str) -> Result<(), CliError> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let path = path.strip_prefix('/').unwrap_or(path);
    // One trailing slash is the normal form of a route.
    let path = path.strip_suffix('/').unwrap_or(path);
    if path.is_empty() {
        return Ok(());
    }
    for segment in path.split('/') {
        if segment.is_empty() {
            return Err(CliError::Parse(
                "invalid identifier: an ID in this request is empty".to_owned(),
            ));
        }
        if !segment_is_safe(segment) {
            let shown: String = segment.chars().take(MAX_SHOWN_CHARS).collect();
            return Err(CliError::Parse(format!(
                "invalid identifier {shown:?}: an ID or name cannot be, or contain, \
                 a \".\" or \"..\" path component"
            )));
        }
    }
    Ok(())
}

/// Whether `segment` has no dot component at any decoding depth.
fn segment_is_safe(segment: &str) -> bool {
    // A raw control character is never part of a valid path.
    if segment.chars().any(char::is_control) {
        return false;
    }
    let mut current = segment.as_bytes().to_vec();
    for _ in 0..MAX_DECODE_ROUNDS {
        if has_dot_component(&current) {
            return false;
        }
        let decoded = urlencoding::decode_binary(&current).into_owned();
        if decoded == current {
            return true;
        }
        current = decoded;
    }
    false
}

/// Whether splitting `bytes` on `/` and `\` leaves a `.` or `..` component, or
/// nothing at all.
fn has_dot_component(bytes: &[u8]) -> bool {
    let mut only_separators = true;
    for part in bytes.split(|b| matches!(b, b'/' | b'\\')) {
        if part == b"." || part == b".." {
            return true;
        }
        only_separators &= part.is_empty();
    }
    only_separators
}

#[cfg(test)]
mod tests {
    use super::{check_request_path, request_url};

    #[test]
    fn ordinary_paths_pass() {
        for path in [
            "/user/me/",
            "/org/123/members/456/",
            "/upload/",
            "/",
            "",
            "/org/123/details",
            "/a/v1.2/file..name/",
            "/a/.hidden/",
            "/a/100%25/",
            "/a/x%2Fy/",
            "/search/?q=../..//x",
            "/user/email/jane.doe%40example.com/",
        ] {
            assert!(check_request_path(path).is_ok(), "{path:?} must pass");
        }
    }

    #[test]
    fn dot_components_are_refused_at_any_encoding_depth() {
        for id in [
            ".",
            "..",
            "%2e",
            "%2E%2e",
            "%252e%252e",
            "%25252e.",
            "..%2Fbilling",
            "x%2F..",
            "x%2F.%2Fy",
            "x%5C..%5Cy",
            "..%255cbilling",
            "x\\..\\y",
            ".\t.",
            "%2F",
            "%5C%2F",
        ] {
            let path = format!("/org/123/members/{id}/");
            assert!(check_request_path(&path).is_err(), "{path:?} must fail");
            let last = format!("/org/123/members/{id}");
            assert!(check_request_path(&last).is_err(), "{last:?} must fail");
        }
    }

    #[test]
    fn over_encoded_segment_is_refused() {
        let id = format!("%{}2e", "25".repeat(10));
        assert!(check_request_path(&format!("/a/{id}/")).is_err());
    }

    #[test]
    fn empty_middle_segment_is_refused() {
        for path in ["//a/", "/a//b/", "/a/b//", "/a//?x=1"] {
            assert!(check_request_path(path).is_err(), "{path:?} must fail");
        }
    }

    #[test]
    fn request_url_joins_and_names_the_bad_identifier() {
        assert_eq!(
            request_url("https://api.example.test/v1/", "/a/b/?q=1").expect("valid path"),
            "https://api.example.test/v1/a/b/?q=1"
        );
        let err = request_url("https://api.example.test", "/a/../b/")
            .expect_err("dot segment")
            .to_string();
        assert!(err.contains("invalid identifier \"..\""), "{err}");
    }
}
