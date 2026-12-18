//! Standard Webhooks signature verification for `fastio watch listen`.
//!
//! A delivery carries three headers, each of which must appear exactly once:
//!
//! - `webhook-id` — the delivery id, the same across retries (for a Fastio
//!   data delivery it equals the body's `eventId`; no prefix is assumed);
//! - `webhook-timestamp` — integer unix seconds, fresh on every attempt;
//! - `webhook-signature` — a space-separated list of `v1,<base64>` entries.
//!
//! The signed content is `{id}.{timestamp}.{body}` over the EXACT received
//! body bytes, signed with HMAC-SHA256 keyed by the base64-decoded secret (the
//! part after `whsec_`). Any `v1` entry may match any configured secret (two
//! secrets overlap during a rotation). Entries with another version, and
//! entries that do not decode, are skipped. The comparison is constant time.
//!
//! The verifier accepts keys of any length, so the published reference
//! vectors (which use their own key) verify unchanged; the 32-byte rule for
//! Fastio secrets is enforced where the secret files are read.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit as _, Mac as _};
use hyper::HeaderMap;
use secrecy::zeroize::Zeroizing;
use sha2::Sha256;

/// How far a `webhook-timestamp` may be from the local clock, either way.
pub(crate) const TOLERANCE_SECS: u64 = 300;

/// The longest `webhook-id` accepted (it becomes a dedupe key).
pub(crate) const MAX_ID_LEN: usize = 256;

/// The prefix of a signing secret's text form.
pub(crate) const SECRET_PREFIX: &str = "whsec_";

/// Header names, as sent.
pub(crate) const HEADER_ID: &str = "webhook-id";
/// The signing timestamp header.
pub(crate) const HEADER_TIMESTAMP: &str = "webhook-timestamp";
/// The signature list header.
pub(crate) const HEADER_SIGNATURE: &str = "webhook-signature";

/// HMAC key bytes. Wiped when dropped; `Debug` never shows them.
pub(crate) struct SigningKey(Zeroizing<Vec<u8>>);

impl SigningKey {
    /// A key from raw bytes.
    #[cfg(test)]
    pub(crate) fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// A key from its `whsec_<base64>` text form (standard base64). Any
    /// decoded length is accepted here; `None` when the text is not of that
    /// shape.
    pub(crate) fn from_whsec(text: &str) -> Option<Self> {
        let encoded = text.strip_prefix(SECRET_PREFIX)?;
        // Decoding never grows past the encoded length, so reserving that up
        // front means no reallocation leaves an unwiped copy behind.
        let mut decoded = Zeroizing::new(Vec::with_capacity(encoded.len()));
        STANDARD.decode_vec(encoded, &mut decoded).ok()?;
        Some(Self(decoded))
    }

    /// The key length in bytes.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// The MAC state for this key with `id.timestamp.body` already absorbed.
    fn mac(&self, id: &str, timestamp: &str, body: &[u8]) -> Option<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).ok()?;
        mac.update(id.as_bytes());
        mac.update(b".");
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(body);
        Some(mac)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey(<redacted>)")
    }
}

/// Why a delivery was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rejection {
    /// A required header is absent.
    Missing(&'static str),
    /// A required header appears more than once.
    Duplicate(&'static str),
    /// A required header is not in its documented form.
    Malformed(&'static str),
    /// The timestamp is outside the tolerance (or too large to represent).
    Stale,
    /// No `v1` entry matched any secret.
    NoMatch,
}

impl Rejection {
    /// Whether this is an authentication failure (401) rather than a
    /// malformed request (400).
    pub(crate) fn is_auth_failure(self) -> bool {
        matches!(self, Self::Stale | Self::NoMatch)
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(name) => write!(f, "the {name} header is missing"),
            Self::Duplicate(name) => write!(f, "the {name} header appears more than once"),
            Self::Malformed(name) => write!(f, "the {name} header is malformed"),
            Self::Stale => write!(
                f,
                "the webhook-timestamp is more than {TOLERANCE_SECS} seconds from this machine's \
                 clock"
            ),
            Self::NoMatch => f.write_str("no v1 signature matches a configured secret"),
        }
    }
}

/// Verify a delivery. `now` is the local unix time in seconds. Returns the
/// `webhook-id` on success.
pub(crate) fn verify(
    headers: &HeaderMap,
    body: &[u8],
    keys: &[SigningKey],
    now: i64,
) -> Result<String, Rejection> {
    let id = single(headers, HEADER_ID)?;
    let timestamp = single(headers, HEADER_TIMESTAMP)?;
    let signature = single(headers, HEADER_SIGNATURE)?;

    if id.is_empty() || id.len() > MAX_ID_LEN || id.contains(char::is_whitespace) {
        return Err(Rejection::Malformed(HEADER_ID));
    }
    check_timestamp(timestamp, now)?;
    let candidates = signature_candidates(signature)?;

    for key in keys {
        let Some(mac) = key.mac(id, timestamp, body) else {
            continue;
        };
        if candidates
            .iter()
            .any(|tag| mac.clone().verify_slice(tag).is_ok())
        {
            return Ok(id.to_owned());
        }
    }
    Err(Rejection::NoMatch)
}

/// The one value of header `name`, as text.
fn single<'h>(headers: &'h HeaderMap, name: &'static str) -> Result<&'h str, Rejection> {
    let mut values = headers.get_all(name).iter();
    let first = values.next().ok_or(Rejection::Missing(name))?;
    if values.next().is_some() {
        return Err(Rejection::Duplicate(name));
    }
    first.to_str().map_err(|_| Rejection::Malformed(name))
}

/// An integer (ASCII digits only) within [`TOLERANCE_SECS`] of `now`. A value
/// too large to represent is outside the tolerance, never a panic.
fn check_timestamp(timestamp: &str, now: i64) -> Result<(), Rejection> {
    if timestamp.is_empty() || !timestamp.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Rejection::Malformed(HEADER_TIMESTAMP));
    }
    let sent: i64 = timestamp.parse().map_err(|_| Rejection::Stale)?;
    if now.abs_diff(sent) > TOLERANCE_SECS {
        return Err(Rejection::Stale);
    }
    Ok(())
}

/// The decoded `v1` signatures. Entries of another version, and `v1` entries
/// that do not decode, are skipped; a header with no `version,value` entry at
/// all is malformed.
fn signature_candidates(header: &str) -> Result<Vec<Vec<u8>>, Rejection> {
    let mut any_entry = false;
    let mut candidates = Vec::new();
    for entry in header.split(' ').filter(|e| !e.is_empty()) {
        let Some((version, value)) = entry.split_once(',') else {
            continue;
        };
        any_entry = true;
        if version != "v1" {
            continue;
        }
        if let Ok(tag) = STANDARD.decode(value) {
            candidates.push(tag);
        }
    }
    if any_entry {
        Ok(candidates)
    } else {
        Err(Rejection::Malformed(HEADER_SIGNATURE))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    /// The Standard Webhooks reference vector.
    const REF_SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    const REF_ID: &str = "msg_p5jXN8AQM9LWM0D4loKWxJek";
    const REF_TS: i64 = 1_614_265_330;
    const REF_BODY: &[u8] = br#"{"test": 2432232314}"#;
    const REF_SIGNATURE: &str = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";

    fn key(text: &str) -> SigningKey {
        SigningKey::from_whsec(text).expect("a whsec_ key")
    }

    /// `v1,<base64>` for `body` signed with `key`.
    fn sign(key: &SigningKey, id: &str, ts: &str, body: &[u8]) -> String {
        let tag = key.mac(id, ts, body).expect("mac").finalize().into_bytes();
        format!("v1,{}", STANDARD.encode(tag))
    }

    fn headers(id: &str, ts: &str, signature: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(HEADER_ID, HeaderValue::from_str(id).unwrap());
        map.insert(HEADER_TIMESTAMP, HeaderValue::from_str(ts).unwrap());
        map.insert(HEADER_SIGNATURE, HeaderValue::from_str(signature).unwrap());
        map
    }

    fn reference_headers() -> HeaderMap {
        headers(REF_ID, &REF_TS.to_string(), REF_SIGNATURE)
    }

    #[test]
    fn reference_vector_signs_and_verifies() {
        let k = key(REF_SECRET);
        assert_eq!(k.len(), 24, "the reference key is not 32 bytes");
        assert_eq!(
            sign(&k, REF_ID, &REF_TS.to_string(), REF_BODY),
            REF_SIGNATURE
        );
        assert_eq!(
            verify(&reference_headers(), REF_BODY, &[k], REF_TS),
            Ok(REF_ID.to_owned())
        );
    }

    #[test]
    fn tampered_body_is_refused() {
        let body = br#"{"test": 2432232315}"#;
        assert_eq!(
            verify(&reference_headers(), body, &[key(REF_SECRET)], REF_TS),
            Err(Rejection::NoMatch)
        );
        // A trailing byte is tampering too: the exact bytes are signed.
        let mut longer = REF_BODY.to_vec();
        longer.push(b'\n');
        assert_eq!(
            verify(&reference_headers(), &longer, &[key(REF_SECRET)], REF_TS),
            Err(Rejection::NoMatch)
        );
    }

    #[test]
    fn wrong_secret_is_refused() {
        let other = key("whsec_TUFSS0VSLXNpZ25pbmctc2VjcmV0LTMyLWJ5dGVzISE=");
        assert_eq!(
            verify(&reference_headers(), REF_BODY, &[other], REF_TS),
            Err(Rejection::NoMatch)
        );
        assert_eq!(
            verify(&reference_headers(), REF_BODY, &[], REF_TS),
            Err(Rejection::NoMatch)
        );
    }

    #[test]
    fn timestamp_tolerance_is_300_seconds_either_way() {
        let keys = [key(REF_SECRET)];
        for now in [REF_TS - 300, REF_TS + 300, REF_TS] {
            assert!(
                verify(&reference_headers(), REF_BODY, &keys, now).is_ok(),
                "{now}"
            );
        }
        for now in [REF_TS - 301, REF_TS + 301, 0, i64::MAX, i64::MIN] {
            assert_eq!(
                verify(&reference_headers(), REF_BODY, &keys, now),
                Err(Rejection::Stale),
                "{now}"
            );
        }
    }

    #[test]
    fn overflowing_or_malformed_timestamps_never_panic() {
        let k = key(REF_SECRET);
        for ts in [
            i64::MAX.to_string(),
            "99999999999999999999".to_owned(),
            "18446744073709551616".to_owned(),
        ] {
            let sig = sign(&k, REF_ID, &ts, REF_BODY);
            assert_eq!(
                verify(
                    &headers(REF_ID, &ts, &sig),
                    REF_BODY,
                    &[key(REF_SECRET)],
                    REF_TS
                ),
                Err(Rejection::Stale),
                "{ts}"
            );
        }
        for ts in [
            "",
            "-1614265330",
            "+1614265330",
            "1614265330.0",
            "abc",
            "0x10",
        ] {
            let sig = sign(&k, REF_ID, ts, REF_BODY);
            let mut map = reference_headers();
            map.insert(HEADER_TIMESTAMP, HeaderValue::from_str(ts).unwrap());
            map.insert(HEADER_SIGNATURE, HeaderValue::from_str(&sig).unwrap());
            assert_eq!(
                verify(&map, REF_BODY, &[key(REF_SECRET)], REF_TS),
                Err(Rejection::Malformed(HEADER_TIMESTAMP)),
                "{ts:?}"
            );
        }
    }

    #[test]
    fn each_header_must_appear_exactly_once() {
        let keys = [key(REF_SECRET)];
        for name in [HEADER_ID, HEADER_TIMESTAMP, HEADER_SIGNATURE] {
            let mut missing = reference_headers();
            missing.remove(name);
            assert_eq!(
                verify(&missing, REF_BODY, &keys, REF_TS),
                Err(Rejection::Missing(name))
            );
            // A second copy is refused even when it repeats the same value.
            let mut doubled = reference_headers();
            let value = doubled.get(name).unwrap().clone();
            doubled.append(name, value);
            assert_eq!(
                verify(&doubled, REF_BODY, &keys, REF_TS),
                Err(Rejection::Duplicate(name))
            );
        }
    }

    #[test]
    fn malformed_ids_are_refused() {
        let keys = [key(REF_SECRET)];
        let long = "m".repeat(MAX_ID_LEN + 1);
        for id in ["", "msg a", long.as_str()] {
            let mut map = reference_headers();
            map.insert(HEADER_ID, HeaderValue::from_str(id).unwrap());
            assert_eq!(
                verify(&map, REF_BODY, &keys, REF_TS),
                Err(Rejection::Malformed(HEADER_ID)),
                "{id:?}"
            );
        }
        let mut binary = reference_headers();
        binary.insert(HEADER_ID, HeaderValue::from_bytes(b"msg_\xff").unwrap());
        assert_eq!(
            verify(&binary, REF_BODY, &keys, REF_TS),
            Err(Rejection::Malformed(HEADER_ID))
        );
    }

    #[test]
    fn malformed_signature_entries_are_skipped() {
        let keys = [key(REF_SECRET)];
        let ts = REF_TS.to_string();
        // Junk before the good entry does not stop it matching.
        for list in [
            format!("garbage v1,!!!notbase64 v1, {REF_SIGNATURE}"),
            format!("  {REF_SIGNATURE}  "),
            format!("v1,{} {REF_SIGNATURE}", "A".repeat(43)),
        ] {
            assert!(
                verify(&headers(REF_ID, &ts, &list), REF_BODY, &keys, REF_TS).is_ok(),
                "{list}"
            );
        }
        // Nothing but junk: no entry at all is malformed; entries that do not
        // decode (or are truncated) simply match nothing.
        for (list, want) in [
            ("garbage", Rejection::Malformed(HEADER_SIGNATURE)),
            ("", Rejection::Malformed(HEADER_SIGNATURE)),
            ("v1,!!!", Rejection::NoMatch),
            ("v1,", Rejection::NoMatch),
            ("v1,g0hM9SsE+OTPJTGt", Rejection::NoMatch),
        ] {
            assert_eq!(
                verify(&headers(REF_ID, &ts, list), REF_BODY, &keys, REF_TS),
                Err(want),
                "{list:?}"
            );
        }
    }

    #[test]
    fn any_listed_signature_may_match() {
        let other = key("whsec_TUFSS0VSLXNpZ25pbmctc2VjcmV0LTMyLWJ5dGVzISE=");
        let ts = REF_TS.to_string();
        let first = sign(&other, REF_ID, &ts, REF_BODY);
        let list = format!("{first} {REF_SIGNATURE}");
        assert_eq!(
            verify(
                &headers(REF_ID, &ts, &list),
                REF_BODY,
                &[key(REF_SECRET)],
                REF_TS
            ),
            Ok(REF_ID.to_owned())
        );
    }

    #[test]
    fn any_configured_secret_may_match() {
        let other = key("whsec_TUFSS0VSLXNpZ25pbmctc2VjcmV0LTMyLWJ5dGVzISE=");
        assert_eq!(
            verify(
                &reference_headers(),
                REF_BODY,
                &[other, key(REF_SECRET)],
                REF_TS
            ),
            Ok(REF_ID.to_owned())
        );
    }

    #[test]
    fn other_signature_versions_are_ignored() {
        let keys = [key(REF_SECRET)];
        let ts = REF_TS.to_string();
        let value = REF_SIGNATURE.trim_start_matches("v1,");
        for version in ["v2", "V1", "v1a", "v1a,", "v0"] {
            let list = format!("{version},{value}");
            assert_eq!(
                verify(&headers(REF_ID, &ts, &list), REF_BODY, &keys, REF_TS),
                Err(Rejection::NoMatch),
                "{list}"
            );
        }
    }

    #[test]
    fn rejections_split_into_bad_requests_and_auth_failures() {
        assert!(Rejection::Stale.is_auth_failure());
        assert!(Rejection::NoMatch.is_auth_failure());
        for r in [
            Rejection::Missing(HEADER_ID),
            Rejection::Duplicate(HEADER_ID),
            Rejection::Malformed(HEADER_ID),
        ] {
            assert!(!r.is_auth_failure());
        }
    }

    #[test]
    fn key_debug_is_redacted() {
        let k = key(REF_SECRET);
        assert_eq!(format!("{k:?}"), "SigningKey(<redacted>)");
        assert!(SigningKey::from_whsec("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").is_none());
        assert!(SigningKey::from_whsec("whsec_not base64!").is_none());
        assert_eq!(SigningKey::new(Zeroizing::new(vec![7; 32])).len(), 32);
    }
}
