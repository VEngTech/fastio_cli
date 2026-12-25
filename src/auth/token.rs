#![allow(clippy::missing_errors_doc)]

/// Token resolution for the Fast.io CLI.
///
/// Implements the authentication precedence chain:
/// 1. `--token` flag
/// 2. `FASTIO_TOKEN` env var
/// 3. `FASTIO_API_KEY` env var
/// 4. Stored credentials of the active profile (`--profile`, else the
///    configured default). No other profile is ever consulted.
use std::path::Path;

use secrecy::{ExposeSecret as _, SecretString};

use crate::auth::credentials::{CredentialsFile, StoredCredentials};
use crate::error::CliError;

/// The command that signs in to `profile`.
#[must_use]
pub fn login_command(profile: &str) -> String {
    format!("fastio --profile {profile} auth login")
}

/// The error text for a command that needs a credential when `profile` holds
/// none.
#[must_use]
pub fn missing_credentials(profile: &str) -> String {
    format!(
        "authentication required: profile \"{profile}\" has no stored credentials. Run: {}",
        login_command(profile)
    )
}

/// Resolve the active bearer token using the precedence chain.
///
/// Returns `Ok(None)` if no credentials are available (not an error,
/// since some commands like `auth login` do not require auth).
///
/// When stored credentials are expired, a `CliError::Auth` is returned
/// so the caller can prompt the user to re-authenticate rather than
/// silently proceeding without auth.
pub fn resolve_token(
    flag_token: Option<&str>,
    profile_name: &str,
    config_dir: &Path,
) -> Result<Option<String>, CliError> {
    let env_token = std::env::var("FASTIO_TOKEN").ok();
    let env_api_key = std::env::var("FASTIO_API_KEY").ok();
    resolve_token_with_env(
        flag_token,
        env_token.as_deref(),
        env_api_key.as_deref(),
        profile_name,
        config_dir,
    )
}

/// [`resolve_token`] with the two environment credentials passed in rather than
/// read from the process environment.
///
/// Mirrors [`refresh_if_needed_with_env`]: the environment lookup is ambient
/// input that decides which credential wins, so a test that reads it is really
/// testing whatever the test runner inherited. The public wrapper reads the
/// environment; this takes the values.
///
/// # Errors
/// Same as [`resolve_token`] — an expired stored token is a [`CliError::Auth`].
pub fn resolve_token_with_env(
    flag_token: Option<&str>,
    env_token: Option<&str>,
    env_api_key: Option<&str>,
    profile_name: &str,
    config_dir: &Path,
) -> Result<Option<String>, CliError> {
    // 1. Explicit --token flag (filter empty strings like env var checks)
    if let Some(t) = flag_token
        && !t.is_empty()
    {
        return Ok(Some(t.to_owned()));
    }

    // 2. FASTIO_TOKEN env var
    if let Some(t) = env_token
        && !t.is_empty()
    {
        return Ok(Some(t.to_owned()));
    }

    // 3. FASTIO_API_KEY env var
    if let Some(k) = env_api_key
        && !k.is_empty()
    {
        return Ok(Some(k.to_owned()));
    }

    // 4. Stored credentials of this profile only
    resolve_from_profile(&CredentialsFile::load(config_dir)?, profile_name)
}

/// The usable bearer that `profile` holds in an already loaded credentials file.
///
/// Use this when the credential's other fields are needed too: one loaded file
/// always describes one login, two reads may not.
///
/// Returns an error if the token is expired so the caller can
/// direct the user to re-login instead of silently proceeding
/// without authentication.
pub fn resolve_from_profile(
    creds_file: &CredentialsFile,
    profile: &str,
) -> Result<Option<String>, CliError> {
    let Some(creds) = creds_file.get(profile) else {
        return Ok(None);
    };

    // Prefer API key if present (API keys don't expire client-side)
    if let Some(key) = creds.expose_api_key() {
        return Ok(Some(key.to_owned()));
    }

    if let Some(token) = creds.expose_token() {
        // Check expiry — return an error instead of silently dropping
        if is_expired(creds.expires_at) {
            return Err(CliError::Auth(format!(
                "token for profile \"{profile}\" has expired — please run `{}` to refresh",
                login_command(profile)
            )));
        }

        // Warn if token expires within 5 minutes
        if is_expiring_soon(creds.expires_at) {
            eprintln!("warning: token for profile \"{profile}\" expires within 5 minutes");
        }

        return Ok(Some(token.to_owned()));
    }

    Ok(None)
}

/// Check whether stored credentials are expired.
#[must_use]
pub fn is_expired(expires_at: Option<i64>) -> bool {
    let Some(exp) = expires_at else {
        return false;
    };
    chrono::Utc::now().timestamp() >= exp
}

/// Check whether stored credentials will expire within 5 minutes.
fn is_expiring_soon(expires_at: Option<i64>) -> bool {
    let Some(exp) = expires_at else {
        return false;
    };
    let now = chrono::Utc::now().timestamp();
    let five_minutes: i64 = 300;
    now < exp && (exp - now) <= five_minutes
}

// ─── Refresh ─────────────────────────────────────────────────────────────────

/// Whether an access token with this expiry should be renewed before use: it
/// has expired, or will within 5 minutes.
#[must_use]
pub fn needs_renewal(expires_at: Option<i64>) -> bool {
    is_expired(expires_at) || is_expiring_soon(expires_at)
}

/// Outcome of an attempted proactive token refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefreshOutcome {
    /// Nothing to do — no stored PKCE credential needed refreshing.
    NotNeeded,
    /// The access token was refreshed and re-persisted.
    Refreshed,
    /// A refresh was attempted and failed; stored credentials are untouched.
    Failed,
}

/// Refresh a stored PKCE access token that has expired (or is about to), using
/// the long-lived refresh token already on disk.
///
/// **This exists because the CLI previously never refreshed at all.** It stored
/// `refresh_token` at login and then, on expiry, told the user to run
/// `fastio auth login` again — while the server's refresh tokens are valid for
/// ~10 years. A once-per-invocation refresh turns an hourly re-login into a
/// credential that lasts until it is revoked.
///
/// Deliberately **best-effort and non-fatal**: on any failure the stored
/// credentials are left untouched and [`RefreshOutcome::Failed`] is returned, so
/// the caller proceeds exactly as it did before and the existing "expired —
/// please run `fastio auth login`" error still surfaces from [`resolve_token`].
/// A refresh that cannot happen must never be worse than not trying.
///
/// Skips entirely when a higher-precedence credential is in play (`--token`,
/// `FASTIO_TOKEN`, `FASTIO_API_KEY`) or when the profile holds an API key —
/// those never expire client-side, so there is nothing to refresh and no reason
/// to spend a network round-trip. Only `profile_name` itself is ever refreshed.
///
/// # Errors
/// Never returns `Err` for a refresh failure — that is reported as
/// [`RefreshOutcome::Failed`]. Only a credentials-file read error propagates.
pub async fn refresh_if_needed(
    api_base: &str,
    profile_name: &str,
    config_dir: &Path,
    flag_token: Option<&str>,
) -> Result<RefreshOutcome, CliError> {
    let env_token = std::env::var("FASTIO_TOKEN").ok();
    let env_api_key = std::env::var("FASTIO_API_KEY").ok();
    refresh_if_needed_with_env(
        api_base,
        profile_name,
        config_dir,
        flag_token,
        env_token.as_deref(),
        env_api_key.as_deref(),
    )
    .await
}

/// [`refresh_if_needed`] with the two environment credentials passed in rather
/// than read from the process environment.
///
/// The environment lookup is the only ambient input this path has, and it
/// decides whether a refresh happens at all — so reading it inside made the
/// behaviour untestable except by whatever the test runner happened to inherit.
/// The public wrapper reads the environment; everything else takes the values.
async fn refresh_if_needed_with_env(
    api_base: &str,
    profile_name: &str,
    config_dir: &Path,
    flag_token: Option<&str>,
    env_token: Option<&str>,
    env_api_key: Option<&str>,
) -> Result<RefreshOutcome, CliError> {
    // Higher-precedence credentials win in `resolve_token`, so refreshing the
    // profile would be wasted work that the caller would not even use.
    if flag_token.is_some_and(|t| !t.is_empty())
        || env_token.is_some_and(|v| !v.is_empty())
        || env_api_key.is_some_and(|v| !v.is_empty())
    {
        return Ok(RefreshOutcome::NotNeeded);
    }

    let creds_file = CredentialsFile::load(config_dir)?;

    if !profile_needs_refresh(&creds_file, profile_name) {
        return Ok(RefreshOutcome::NotNeeded);
    }
    let Some(login) = creds_file.get(profile_name) else {
        return Ok(RefreshOutcome::NotNeeded);
    };
    Ok(refresh_login(api_base, profile_name, config_dir, login).await)
}

/// Renew the access token of `login`, as read from `profile_name`, and store it
/// there while the profile still holds that login with that access token.
async fn refresh_login(
    api_base: &str,
    profile_name: &str,
    config_dir: &Path,
    login: &StoredCredentials,
) -> RefreshOutcome {
    // `login` only identifies what is renewed; every other field written below
    // comes from the file as it is after the round-trip, so a concurrent write
    // is not reverted by stale values.
    let Some(refresh) = login.expose_refresh_token() else {
        return RefreshOutcome::NotNeeded;
    };

    // Unauthenticated client: the refresh grant carries its own credential.
    let Ok(client) = crate::client::ApiClient::new(api_base, None) else {
        return RefreshOutcome::Failed;
    };
    let resp =
        match crate::api::auth::pkce_refresh(&client, refresh, crate::auth::pkce::PKCE_CLIENT_ID)
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                // The reason is worth a trace line — "revoked" and "offline" need
                // different user action. Safe to render: an OAuth failure body is
                // `{"error":"invalid_grant",…}` and carries no token material.
                tracing::debug!(error = %e, profile = %profile_name, "token refresh failed");
                return RefreshOutcome::Failed;
            }
        };

    let expires_at = chrono::Utc::now().timestamp().checked_add(resp.expires_in);
    let Some(expires_at) = expires_at else {
        tracing::debug!(profile = %profile_name, "token refresh returned an unusable expiry");
        return RefreshOutcome::Failed;
    };

    // The record is rebuilt from the file as it is now, and only while the
    // profile still holds the login that was refreshed: a sign-out or another
    // sign-in during the request must not be undone. A changed access token
    // means another process renewed the same login meanwhile. The refresh token
    // is the same then, so nothing says which reply is newer: the stored one
    // stays.
    let saved = CredentialsFile::update(config_dir, |file| {
        let current = file
            .get(profile_name)
            .filter(|c| c.same_login(login) && c.expose_token() == login.expose_token())?
            .clone();
        let renewed = StoredCredentials {
            token: Some(SecretString::from(resp.access_token)),
            // A response may leave the refresh token out: it stays valid.
            refresh_token: resp
                .refresh_token
                .map(SecretString::from)
                .or_else(|| current.refresh_token.clone()),
            expires_at: Some(expires_at),
            auth_method: Some("pkce".to_owned()),
            // A response without scopes says nothing about the grant.
            scopes: resp.scopes.or_else(|| current.scopes.clone()),
            ..current
        };
        file.profiles.insert(profile_name.to_owned(), renewed);
        Some(())
    });
    match saved {
        Ok(Some(())) => RefreshOutcome::Refreshed,
        Ok(None) => RefreshOutcome::NotNeeded,
        // Renewed on the server but not stored: the caller has to be told.
        Err(_) => RefreshOutcome::Failed,
    }
}

/// What [`renew_login`] found.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum LoginRenewal {
    /// The profile still holds the login. This is its access token now, renewed
    /// if it was due, by this process or another one.
    Current {
        /// The access token.
        token: SecretString,
        /// When it expires, as a UTC Unix timestamp.
        expires_at: Option<i64>,
        /// The refresh token to pass next time.
        refresh_token: SecretString,
    },
    /// The profile was signed out, or holds another login. Its credentials must
    /// not be used to continue work started under the old one.
    Replaced,
    /// The login is due for renewal and could not be renewed now.
    Failed,
}

/// Renew the access token of one login: the one that `profile_name` held when
/// `refresh_token` was read from it.
///
/// Use this, rather than reading the profile again, whenever work continues
/// under credentials resolved earlier: someone may have signed in to the same
/// profile with another account since.
///
/// # Errors
/// Only when the credentials file cannot be read.
pub async fn renew_login(
    api_base: &str,
    profile_name: &str,
    config_dir: &Path,
    refresh_token: &SecretString,
) -> Result<LoginRenewal, CliError> {
    let stored = || -> Result<Option<StoredCredentials>, CliError> {
        Ok(CredentialsFile::load(config_dir)?
            .get(profile_name)
            .filter(|c| {
                c.expose_api_key().is_none()
                    && c.expose_refresh_token() == Some(refresh_token.expose_secret())
            })
            .cloned())
    };
    let Some(mut login) = stored()? else {
        return Ok(LoginRenewal::Replaced);
    };
    if needs_renewal(login.expires_at) {
        let outcome = refresh_login(api_base, profile_name, config_dir, &login).await;
        let Some(latest) = stored()? else {
            return Ok(LoginRenewal::Replaced);
        };
        if outcome == RefreshOutcome::Failed && needs_renewal(latest.expires_at) {
            return Ok(LoginRenewal::Failed);
        }
        login = latest;
    }
    Ok(match (login.token, login.refresh_token) {
        (Some(token), Some(refresh_token)) => LoginRenewal::Current {
            token,
            expires_at: login.expires_at,
            refresh_token,
        },
        _ => LoginRenewal::Replaced,
    })
}

/// Whether a profile holds a PKCE credential that is expired or expiring soon
/// and carries a refresh token to renew it with.
fn profile_needs_refresh(creds_file: &CredentialsFile, profile: &str) -> bool {
    let Some(creds) = creds_file.get(profile) else {
        return false;
    };
    // An API key takes precedence in `resolve_token` and never expires.
    if creds.expose_api_key().is_some() {
        return false;
    }
    if creds.expose_token().is_none() || creds.expose_refresh_token().is_none() {
        return false;
    }
    needs_renewal(creds.expires_at)
}

#[cfg(test)]
mod refresh_tests {
    use super::{
        RefreshOutcome, profile_needs_refresh, refresh_if_needed_with_env, resolve_token_with_env,
    };
    use crate::auth::credentials::{CredentialsFile, StoredCredentials};
    use secrecy::SecretString;

    const DEFAULT_PROFILE: &str = "default";

    fn creds(
        token: Option<&str>,
        refresh: Option<&str>,
        api_key: Option<&str>,
        expires_at: Option<i64>,
    ) -> StoredCredentials {
        StoredCredentials {
            token: token.map(SecretString::from),
            refresh_token: refresh.map(SecretString::from),
            api_key: api_key.map(SecretString::from),
            expires_at,
            user_id: None,
            email: None,
            auth_method: Some("pkce".to_owned()),
            scopes: None,
        }
    }

    fn file_with(profile: &str, c: StoredCredentials) -> CredentialsFile {
        let mut f = CredentialsFile::default();
        f.profiles.insert(profile.to_owned(), c);
        f
    }

    fn past() -> i64 {
        chrono::Utc::now().timestamp() - 60
    }
    fn future() -> i64 {
        chrono::Utc::now().timestamp() + 3600
    }
    fn soon() -> i64 {
        chrono::Utc::now().timestamp() + 60
    }
    fn far() -> i64 {
        chrono::Utc::now().timestamp() + 86_400
    }

    #[test]
    fn refreshes_an_expired_pkce_credential() {
        let f = file_with(
            DEFAULT_PROFILE,
            creds(Some("t"), Some("r"), None, Some(past())),
        );
        assert!(profile_needs_refresh(&f, DEFAULT_PROFILE));
    }

    #[test]
    fn refreshes_proactively_inside_the_expiry_window() {
        // Renewing BEFORE expiry is what removes the mid-command failure: a
        // token valid when the command starts can die during a long upload.
        let f = file_with(
            DEFAULT_PROFILE,
            creds(Some("t"), Some("r"), None, Some(soon())),
        );
        assert!(profile_needs_refresh(&f, DEFAULT_PROFILE));
    }

    #[test]
    fn leaves_a_healthy_token_alone() {
        let f = file_with(
            DEFAULT_PROFILE,
            creds(Some("t"), Some("r"), None, Some(far())),
        );
        assert!(!profile_needs_refresh(&f, DEFAULT_PROFILE));
    }

    #[test]
    fn never_refreshes_when_an_api_key_is_stored() {
        // An API key wins in `resolve_token` and never expires client-side, so
        // a refresh here would be a pointless round-trip on every invocation —
        // even alongside a long-expired token.
        let f = file_with(
            DEFAULT_PROFILE,
            creds(Some("t"), Some("r"), Some("k"), Some(past())),
        );
        assert!(!profile_needs_refresh(&f, DEFAULT_PROFILE));
    }

    #[test]
    fn cannot_refresh_without_a_refresh_token() {
        // The basic-auth login path stores no refresh token; there is nothing
        // to renew with, and the user must log in again as before.
        let f = file_with(DEFAULT_PROFILE, creds(Some("t"), None, None, Some(past())));
        assert!(!profile_needs_refresh(&f, DEFAULT_PROFILE));
    }

    #[test]
    fn no_expiry_recorded_means_nothing_to_do() {
        let f = file_with(DEFAULT_PROFILE, creds(Some("t"), Some("r"), None, None));
        assert!(!profile_needs_refresh(&f, DEFAULT_PROFILE));
    }

    #[test]
    fn unknown_profile_is_not_a_refresh_candidate() {
        let f = file_with(
            DEFAULT_PROFILE,
            creds(Some("t"), Some("r"), None, Some(past())),
        );
        assert!(!profile_needs_refresh(&f, "no-such-profile"));
    }

    // ─── A named profile never borrows another profile's credential ──────────

    /// A credentials file holding only `default`, with an expired token.
    fn dir_with_expired_default(tag: &str) -> std::path::PathBuf {
        let dir = unique_dir(tag);
        CredentialsFile::default()
            .set(
                DEFAULT_PROFILE,
                creds(Some("default-token"), Some("r"), None, Some(past())),
                &dir,
            )
            .expect("seed credentials");
        dir
    }

    #[test]
    fn a_profile_without_credentials_resolves_to_nothing() {
        let dir = unique_dir("no-fallback");
        let mut file = CredentialsFile::default();
        file.set(
            DEFAULT_PROFILE,
            creds(Some("default-token"), Some("r"), None, Some(far())),
            &dir,
        )
        .expect("seed credentials");

        let resolve = |flag, token, key, profile| {
            resolve_token_with_env(flag, token, key, profile, &dir).expect("resolution succeeds")
        };
        assert_eq!(resolve(None, None, None, "work"), None);
        assert_eq!(
            resolve(None, None, None, DEFAULT_PROFILE).as_deref(),
            Some("default-token")
        );
        // Given credentials keep their precedence over any profile.
        assert_eq!(
            resolve(Some("flag"), Some("env"), Some("key"), "work").as_deref(),
            Some("flag")
        );
        assert_eq!(
            resolve(None, Some("env"), Some("key"), "work").as_deref(),
            Some("env")
        );
        assert_eq!(
            resolve(None, None, Some("key"), "work").as_deref(),
            Some("key")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn another_profiles_expiry_is_not_reported() {
        let dir = dir_with_expired_default("other-expiry");
        assert_eq!(
            resolve_token_with_env(None, None, None, "work", &dir).expect("not an error"),
            None
        );
        let err = resolve_token_with_env(None, None, None, DEFAULT_PROFILE, &dir)
            .expect_err("the profile's own expiry is an error");
        assert!(
            err.to_string()
                .contains("fastio --profile default auth login"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// No refresh token may leave for a profile that was not asked for.
    #[tokio::test]
    async fn refresh_never_targets_another_profile() {
        let dir = dir_with_expired_default("other-refresh");
        let addr =
            spawn_token_server(r#"{"access_token":"new","token_type":"Bearer","expires_in":3600}"#)
                .await;
        let outcome =
            refresh_if_needed_with_env(&format!("http://{addr}"), "work", &dir, None, None, None)
                .await
                .expect("refresh runs");
        assert_eq!(outcome, RefreshOutcome::NotNeeded);
        let file = CredentialsFile::load(&dir).expect("reload");
        assert_eq!(
            file.get(DEFAULT_PROFILE).and_then(|c| c.expose_token()),
            Some("default-token")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn renew(addr: &str, dir: &std::path::Path, refresh: &str) -> super::LoginRenewal {
        super::renew_login(
            &format!("http://{addr}"),
            "work",
            dir,
            &SecretString::from(refresh),
        )
        .await
        .expect("credentials file is readable")
    }

    /// Work started under one login never continues under another one, and a
    /// renewal is never stored over it.
    #[tokio::test]
    async fn a_renewal_follows_its_login_and_no_other() {
        use super::LoginRenewal;
        use secrecy::ExposeSecret as _;

        let dir = unique_dir("login");
        let store = |c| {
            CredentialsFile::default()
                .set("work", c, &dir)
                .expect("store");
        };
        let reply = r#"{"access_token":"new","token_type":"Bearer","expires_in":3600}"#;

        store(creds(Some("old"), Some("r1"), None, Some(past())));
        let addr = spawn_token_server(reply).await;
        let LoginRenewal::Current {
            token,
            refresh_token,
            ..
        } = renew(&addr, &dir, "r1").await
        else {
            panic!("the login is still there");
        };
        assert_eq!(token.expose_secret(), "new");
        assert_eq!(refresh_token.expose_secret(), "r1");

        // Renewed already: no request is needed.
        assert!(matches!(
            renew("127.0.0.1:1", &dir, "r1").await,
            LoginRenewal::Current { .. }
        ));

        // Another account signed in to the profile, healthy or expired.
        for expiry in [future(), past()] {
            store(creds(Some("other"), Some("r2"), None, Some(expiry)));
            assert!(matches!(
                renew("127.0.0.1:1", &dir, "r1").await,
                LoginRenewal::Replaced
            ));
        }
        store(creds(None, None, Some("key"), None));
        assert!(matches!(
            renew("127.0.0.1:1", &dir, "r1").await,
            LoginRenewal::Replaced
        ));

        store(creds(Some("old"), Some("r1"), None, Some(past())));
        assert!(matches!(
            renew("127.0.0.1:1", &dir, "r1").await,
            LoginRenewal::Failed
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// When another process renews the same login during the request, its token
    /// stays and is used.
    #[tokio::test]
    async fn a_token_renewed_meanwhile_is_kept() {
        use secrecy::ExposeSecret as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = unique_dir("late-reply");
        let store = |dir: &std::path::Path, token, expiry| {
            CredentialsFile::default()
                .set(
                    "work",
                    creds(Some(token), Some("r"), None, Some(expiry)),
                    dir,
                )
                .expect("store");
        };
        store(&dir, "old", past());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr").to_string();
        let other = dir.clone();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let _ = sock.read(&mut [0u8; 4096]).await;
            store(&other, "newer", far());
            let body = r#"{"access_token":"late","token_type":"Bearer","expires_in":3600}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
        });
        let super::LoginRenewal::Current { token, .. } = renew(&addr, &dir, "r").await else {
            panic!("the login is still there");
        };
        assert_eq!(token.expose_secret(), "newer");
        let file = CredentialsFile::load(&dir).expect("reload");
        assert_eq!(
            file.get("work").and_then(|c| c.expose_token()),
            Some("newer")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only the login that was asked for is sent for renewal, even when the
    /// profile holds another one by then.
    #[tokio::test]
    async fn a_renewal_sends_only_the_login_it_was_given() {
        use tokio::io::AsyncReadExt as _;

        let dir = unique_dir("given-login");
        CredentialsFile::default()
            .set(
                "work",
                creds(Some("b"), Some("refresh-b"), None, Some(past())),
                &dir,
            )
            .expect("store");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let base = format!("http://{}", listener.local_addr().expect("local addr"));
        let request = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut seen = String::new();
            let mut buf = [0u8; 4096];
            while !seen.contains("refresh-") {
                match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => seen.push_str(&String::from_utf8_lossy(&buf[..n])),
                    _ => break,
                }
            }
            seen
        });
        let given = creds(Some("a"), Some("refresh-a"), None, Some(past()));
        let outcome = super::refresh_login(&base, "work", &dir, &given).await;
        assert_eq!(outcome, RefreshOutcome::Failed);
        let request = request.await.expect("request");
        assert!(request.contains("refresh-a"), "{request}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An expiry that cannot be represented fails the refresh and changes
    /// nothing.
    #[tokio::test]
    async fn an_unusable_expiry_is_not_stored() {
        let dir = unique_dir("expiry");
        CredentialsFile::default()
            .set(
                "work",
                creds(Some("old"), Some("r"), None, Some(past())),
                &dir,
            )
            .expect("store");
        let addr = spawn_token_server(
            r#"{"access_token":"new","token_type":"Bearer","expires_in":9223372036854775807}"#,
        )
        .await;
        let outcome =
            refresh_if_needed_with_env(&format!("http://{addr}"), "work", &dir, None, None, None)
                .await
                .expect("refresh runs");
        assert_eq!(outcome, RefreshOutcome::Failed);
        let file = CredentialsFile::load(&dir).expect("reload");
        assert_eq!(file.get("work").and_then(|c| c.expose_token()), Some("old"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_missing_credentials_error_names_the_profile_and_the_command() {
        let message = super::missing_credentials("work");
        assert!(message.contains("profile \"work\""), "{message}");
        assert!(
            message.contains("fastio --profile work auth login"),
            "{message}"
        );
    }

    // ─── Scope carry-forward across a refresh ────────────────────────────────
    //
    // The bug these pin: a refresh response that says nothing about the grant
    // silently erasing (or a stale pre-network copy silently restoring) the
    // stored scopes. The whole record written back is rebuilt from the
    // RE-LOADED profile, and `scopes` is replaced only when the response
    // actually carries one.

    /// Serve one canned `/oauth/token/` body and close.
    async fn spawn_token_server(body: &'static str) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr").to_string();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(body.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });
        addr
    }

    fn unique_dir(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("fastio-refresh-{tag}-{}-{n}", std::process::id()))
    }

    /// Store a profile whose token is expired, run one refresh against a server
    /// returning `body`, and hand back the grant that ended up on disk.
    async fn refresh_and_read_scopes(
        tag: &str,
        stored_scopes: Option<&str>,
        body: &'static str,
    ) -> Option<String> {
        // The env credentials are passed in rather than inherited, so the run
        // is identical whether or not FASTIO_TOKEN / FASTIO_API_KEY happen to
        // be set in the shell that invoked the test binary. `set_var` is not an
        // option here — it is unsafe in this edition and races the harness.
        let dir = unique_dir(tag);
        let mut on_disk = CredentialsFile::default();
        let mut record = creds(Some("old-token"), Some("r"), None, Some(past()));
        record.scopes = stored_scopes.map(ToOwned::to_owned);
        on_disk
            .set(DEFAULT_PROFILE, record, &dir)
            .expect("seed credentials");

        let addr = spawn_token_server(body).await;
        let outcome = refresh_if_needed_with_env(
            &format!("http://{addr}"),
            DEFAULT_PROFILE,
            &dir,
            None,
            None,
            None,
        )
        .await
        .expect("refresh runs");
        assert_eq!(
            outcome,
            RefreshOutcome::Refreshed,
            "the canned response must produce a persisted refresh"
        );

        let reloaded = CredentialsFile::load(&dir).expect("reload credentials");
        let scopes = reloaded.get(DEFAULT_PROFILE).and_then(|c| c.scopes.clone());
        let _ = std::fs::remove_dir_all(&dir);
        scopes
    }

    /// POSITIVE CONTROL for the injection: an env credential still wins, it is
    /// just supplied rather than inherited. No server is spawned, so reaching
    /// the network at all would hang or fail rather than pass.
    #[tokio::test]
    async fn an_injected_env_credential_skips_the_refresh() {
        for (token, key) in [(Some("t"), None), (None, Some("k"))] {
            let dir = unique_dir("skip");
            let mut on_disk = CredentialsFile::default();
            on_disk
                .set(
                    DEFAULT_PROFILE,
                    creds(Some("old-token"), Some("r"), None, Some(past())),
                    &dir,
                )
                .expect("seed credentials");

            let outcome = refresh_if_needed_with_env(
                "http://127.0.0.1:1",
                DEFAULT_PROFILE,
                &dir,
                None,
                token,
                key,
            )
            .await
            .expect("refresh runs");
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(outcome, RefreshOutcome::NotNeeded);
        }
    }

    /// A response that says nothing about the grant must not erase it.
    #[tokio::test]
    async fn refresh_without_scopes_keeps_the_stored_grant() {
        let body = r#"{"access_token":"new","token_type":"Bearer","expires_in":3600}"#;
        let scopes = refresh_and_read_scopes("keep", Some("[\"org:1:rwa\"]"), body).await;
        assert_eq!(scopes.as_deref(), Some("[\"org:1:rwa\"]"));
    }

    /// A response that DOES carry a grant replaces the stored one — a narrowed
    /// credential must not keep advertising its old, wider scopes.
    #[tokio::test]
    async fn refresh_with_scopes_overwrites_the_stored_grant() {
        let body = r#"{"access_token":"new","token_type":"Bearer","expires_in":3600,"scopes":"[\"org:2:r\"]"}"#;
        let scopes = refresh_and_read_scopes("overwrite", Some("[\"org:1:rwa\"]"), body).await;
        assert_eq!(scopes.as_deref(), Some("[\"org:2:r\"]"));
    }

    /// The legacy `scope` WORD is not the grant. A response carrying only
    /// `scope: "user"` must persist nothing — writing `"user"` into `scopes`
    /// would make later reads believe the credential holds an entity scope.
    #[tokio::test]
    async fn legacy_scope_word_is_never_persisted_as_the_grant() {
        let body =
            r#"{"access_token":"new","token_type":"Bearer","expires_in":3600,"scope":"user"}"#;
        let scopes = refresh_and_read_scopes("legacy", None, body).await;
        assert_eq!(scopes, None, "the legacy scope word is not an entity grant");
    }
}
