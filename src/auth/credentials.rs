#![allow(clippy::missing_errors_doc)]

/// Credential storage for the Fast.io CLI.
///
/// Stores and retrieves per-profile credentials from
/// `credentials.json` within the config directory. Sensitive fields (tokens)
/// are wrapped in `secrecy::SecretString` to prevent accidental
/// exposure in logs or debug output. The credentials file is
/// written with restrictive permissions (0600 on Unix).
use std::collections::HashMap;
use std::fmt;
use std::fs::{File, TryLockError};
use std::path::Path;
use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::CliError;

/// Serialize an `Option<SecretString>` by exposing its inner value.
// serde `serialize_with` passes `&Option<T>`, so `ref_option` is unavoidable here.
#[allow(clippy::ref_option)]
fn serialize_secret_opt<S: Serializer>(
    val: &Option<SecretString>,
    ser: S,
) -> Result<S::Ok, S::Error> {
    match val {
        Some(s) => ser.serialize_some(s.expose_secret()),
        None => ser.serialize_none(),
    }
}

/// Deserialize an `Option<SecretString>` from a plain string.
fn deserialize_secret_opt<'de, D: Deserializer<'de>>(
    de: D,
) -> Result<Option<SecretString>, D::Error> {
    let opt: Option<String> = Option::deserialize(de)?;
    Ok(opt.map(SecretString::from))
}

/// Credentials stored for a single profile.
///
/// Sensitive fields use `SecretString` to prevent accidental
/// exposure via `Debug` or logging. Use the `expose_*` methods
/// to access the underlying values when needed.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct StoredCredentials {
    /// JWT access token.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_secret_opt",
        deserialize_with = "deserialize_secret_opt"
    )]
    pub token: Option<SecretString>,
    /// OAuth refresh token.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_secret_opt",
        deserialize_with = "deserialize_secret_opt"
    )]
    pub refresh_token: Option<SecretString>,
    /// API key (alternative to JWT).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_secret_opt",
        deserialize_with = "deserialize_secret_opt"
    )]
    pub api_key: Option<SecretString>,
    /// Token expiration as a UTC Unix timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// User ID associated with the credentials.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Email address associated with the credentials.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Authentication method used (`basic`, `pkce`, `api_key`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    /// The credential's granted entity scopes, stored as the verbatim
    /// JSON-encoded string the server returned — e.g.
    /// `"[\"org:123:rwa\",\"userdetails:*:rw\"]"`.
    ///
    /// NOT a secret: it describes what the credential may do, never how to
    /// authenticate, so it is shown unredacted in `Debug`. Absent for a
    /// credential the server reported no entity scopes for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<String>,
}

impl fmt::Debug for StoredCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCredentials")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("expires_at", &self.expires_at)
            .field("user_id", &self.user_id)
            .field("email", &self.email)
            .field("auth_method", &self.auth_method)
            // Not a secret — it describes authority, not how to authenticate.
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl StoredCredentials {
    /// Expose the JWT access token value.
    pub fn expose_token(&self) -> Option<&str> {
        self.token.as_ref().map(ExposeSecret::expose_secret)
    }

    /// Expose the refresh token value.
    pub fn expose_refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_ref().map(ExposeSecret::expose_secret)
    }

    /// Expose the API key value.
    pub fn expose_api_key(&self) -> Option<&str> {
        self.api_key.as_ref().map(ExposeSecret::expose_secret)
    }

    /// Whether both came from the same sign-in. Renewing an access token keeps
    /// the refresh token, so that identifies a login when there is one.
    #[must_use]
    pub fn same_login(&self, other: &Self) -> bool {
        self.expose_api_key() == other.expose_api_key()
            && self.expose_refresh_token() == other.expose_refresh_token()
            && (self.refresh_token.is_some() || self.expose_token() == other.expose_token())
    }
}

/// On-disk credentials file mapping profile names to credentials.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CredentialsFile {
    /// Profile name to credentials mapping.
    pub profiles: HashMap<String, StoredCredentials>,
}

impl CredentialsFile {
    /// Path to the credentials file within the given config directory.
    #[must_use]
    pub fn path(dir: &Path) -> std::path::PathBuf {
        dir.join("credentials.json")
    }

    /// Load credentials from disk, returning an empty set if missing.
    pub fn load(dir: &Path) -> Result<Self, CliError> {
        let path = Self::path(dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let data = std::fs::read_to_string(&path)?;
        serde_json::from_str(&data).map_err(|e| CliError::Parse(e.to_string()))
    }

    /// Persist credentials to disk with restricted file permissions.
    ///
    /// Uses atomic write (temp file + rename) to prevent corruption on
    /// crash. On Unix the file is written with mode 0600 so only the
    /// owner can read or write stored tokens.
    pub fn save(&self, dir: &Path) -> Result<(), CliError> {
        crate::config::ensure_config_dir(dir)?;
        let path = Self::path(dir);
        let data =
            serde_json::to_string_pretty(self).map_err(|e| CliError::Parse(e.to_string()))?;
        crate::config::write_secure_file(&path, &data)?;
        Ok(())
    }

    /// Get credentials for a profile.
    #[must_use]
    pub fn get(&self, profile: &str) -> Option<&StoredCredentials> {
        self.profiles.get(profile)
    }

    /// Store credentials for a profile and persist to disk. Only this profile
    /// changes: the others are taken from the file as it is now, and `self` is
    /// updated to match.
    pub fn set(
        &mut self,
        profile: &str,
        creds: StoredCredentials,
        dir: &Path,
    ) -> Result<(), CliError> {
        *self = Self::update(dir, |file| {
            file.profiles.insert(profile.to_owned(), creds);
            Some(file.clone())
        })?
        .unwrap_or_default();
        Ok(())
    }

    /// Remove credentials for a profile and persist. Other profiles are kept
    /// as described for [`Self::set`].
    pub fn remove(&mut self, profile: &str, dir: &Path) -> Result<(), CliError> {
        *self = Self::update(dir, |file| {
            file.profiles.remove(profile);
            Some(file.clone())
        })?
        .unwrap_or_default();
        Ok(())
    }

    /// Remove the credentials of a profile only if they still belong to the
    /// same login as `expected` ([`StoredCredentials::same_login`]). Returns
    /// whether they were removed.
    pub fn remove_login(
        dir: &Path,
        profile: &str,
        expected: &StoredCredentials,
    ) -> Result<bool, CliError> {
        let removed = Self::update(dir, |file| {
            file.get(profile)
                .is_some_and(|stored| stored.same_login(expected))
                .then(|| file.profiles.remove(profile))
        })?;
        Ok(removed.is_some())
    }

    /// Change the credentials on disk while no other process can: load, apply
    /// `change`, and save when it returns a value. Never call this while
    /// waiting on the network.
    pub fn update<T>(
        dir: &Path,
        change: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Result<Option<T>, CliError> {
        crate::config::ensure_config_dir(dir)?;
        let _lock = lock_exclusive(&dir.join("credentials.lock"))?;
        let mut file = Self::load(dir)?;
        let result = change(&mut file);
        if result.is_some() {
            file.save(dir)?;
        }
        Ok(result)
    }
}

/// Longest wait for another process to finish changing the credentials.
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Lock `path`, creating it if needed. The lock ends when the file is dropped.
/// Where the file system cannot lock, the file is used unlocked: a sign-in that
/// cannot be stored would be worse than the small chance of a lost change.
fn lock_exclusive(path: &Path) -> Result<File, CliError> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)?;
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(CliError::Config(format!(
                    "another process is changing the stored credentials ({} is locked); try again",
                    path.display()
                )));
            }
            Err(TryLockError::Error(e)) => {
                tracing::debug!(error = %e, "the credentials file cannot be locked");
                return Ok(file);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CredentialsFile, StoredCredentials};
    use secrecy::SecretString;

    fn login(token: &str, refresh: Option<&str>) -> StoredCredentials {
        StoredCredentials {
            token: Some(SecretString::from(token)),
            refresh_token: refresh.map(SecretString::from),
            ..Default::default()
        }
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fastio-creds-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Writing one profile from an outdated copy neither restores nor drops
    /// another.
    #[test]
    fn a_write_keeps_what_others_changed_meanwhile() {
        let dir = scratch("stale");
        let mut first = CredentialsFile::default();
        first.set("a", login("a1", None), &dir).expect("set a");
        first.set("b", login("b1", None), &dir).expect("set b");

        let mut other = CredentialsFile::load(&dir).expect("load");
        other.remove("b", &dir).expect("remove b");
        other.set("c", login("c1", None), &dir).expect("set c");
        first
            .set("a", login("a2", None), &dir)
            .expect("set a again");

        let file = CredentialsFile::load(&dir).expect("reload");
        assert_eq!(file.get("a").and_then(|c| c.expose_token()), Some("a2"));
        assert!(file.get("b").is_none(), "a removed profile stays removed");
        assert!(file.get("c").is_some(), "a new profile is kept");
        assert!(first.get("c").is_some(), "the copy follows the file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_writers_lose_nothing() {
        let dir = scratch("parallel");
        std::thread::scope(|scope| {
            for n in 0..16 {
                let dir = &dir;
                scope.spawn(move || {
                    CredentialsFile::default()
                        .set(&format!("p{n}"), login("t", None), dir)
                        .expect("set");
                });
            }
        });
        let file = CredentialsFile::load(&dir).expect("load");
        assert_eq!(file.profiles.len(), 16);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_the_same_login_is_removed() {
        let dir = scratch("same-login");
        let old = login("t1", Some("r1"));
        let mut file = CredentialsFile::default();
        file.set("work", login("t2", Some("r2")), &dir)
            .expect("set");
        assert!(!CredentialsFile::remove_login(&dir, "work", &old).expect("other login"));
        assert!(!CredentialsFile::remove_login(&dir, "none", &old).expect("no profile"));

        file.set("work", login("renewed", Some("r1")), &dir)
            .expect("set");
        assert!(CredentialsFile::remove_login(&dir, "work", &old).expect("same login"));
        let file = CredentialsFile::load(&dir).expect("load");
        assert!(file.get("work").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A credentials file written before `scopes` existed must still load.
    #[test]
    fn legacy_record_without_scopes_deserialises() {
        let json = r#"{"token":"t","expires_at":123,"auth_method":"pkce"}"#;
        let creds: StoredCredentials = serde_json::from_str(json).expect("legacy record loads");
        assert_eq!(creds.scopes, None);
        assert_eq!(creds.expose_token(), Some("t"));
    }

    /// An explicit null is the same as absent, not a parse failure.
    #[test]
    fn explicit_null_scopes_deserialises() {
        let json = r#"{"token":"t","scopes":null}"#;
        let creds: StoredCredentials = serde_json::from_str(json).expect("null scopes loads");
        assert_eq!(creds.scopes, None);
    }

    /// The value is the server's own JSON string and must survive a
    /// load/save/load cycle byte-for-byte.
    #[test]
    fn scopes_round_trip_byte_for_byte() {
        let raw = "[\"org:123:rwa\",\"userdetails:*:rw\"]";
        let json = format!(
            "{{\"token\":\"t\",\"scopes\":{}}}",
            serde_json::Value::String(raw.to_owned())
        );
        let creds: StoredCredentials = serde_json::from_str(&json).expect("scopes loads");
        assert_eq!(creds.scopes.as_deref(), Some(raw));

        let out = serde_json::to_string(&creds).expect("serialises");
        let back: StoredCredentials = serde_json::from_str(&out).expect("reloads");
        assert_eq!(back.scopes.as_deref(), Some(raw));
    }

    /// `None` must not write a `"scopes": null` key into the file.
    #[test]
    fn absent_scopes_is_omitted_on_serialise() {
        let creds = StoredCredentials {
            token: Some(SecretString::from("t")),
            ..Default::default()
        };
        let out = serde_json::to_string(&creds).expect("serialises");
        assert!(
            !out.contains("scopes"),
            "an absent grant must be omitted, got: {out}"
        );
    }

    /// `scopes` describes authority, not a secret, so `Debug` shows it — while
    /// every token field stays redacted.
    #[test]
    fn debug_shows_scopes_and_still_redacts_tokens() {
        let creds = StoredCredentials {
            token: Some(SecretString::from("secret-token")),
            refresh_token: Some(SecretString::from("secret-refresh")),
            api_key: Some(SecretString::from("secret-key")),
            scopes: Some("[\"org:123:rwa\"]".to_owned()),
            ..Default::default()
        };
        let rendered = format!("{creds:?}");
        assert!(
            rendered.contains("org:123:rwa"),
            "scopes must be visible, got: {rendered}"
        );
        for secret in ["secret-token", "secret-refresh", "secret-key"] {
            assert!(
                !rendered.contains(secret),
                "{secret} must stay redacted, got: {rendered}"
            );
        }
    }
}
