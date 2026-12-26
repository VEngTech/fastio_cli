//! MCP (Model Context Protocol) server mode for the Fast.io CLI.
//!
//! Exposes the CLI's existing API layer as MCP tools over stdio transport,
//! allowing AI agents to interact with Fast.io as a local MCP server.

/// Which local files tools may read and write.
mod local_files;
/// Questions only the person can answer.
mod person;
/// Built-in MCP prompt definitions.
pub mod prompts;
/// MCP resource listings and readers.
pub mod resources;
/// MCP tool definitions and dispatch router.
pub mod tools;

use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, GetPromptRequestParams,
    GetPromptResponse, Implementation, InitializeRequestParams, InitializeResult,
    ListPromptsResult, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
    ProtocolVersion, ReadResourceRequestParams, ReadResourceResponse, ServerCapabilities,
};
use rmcp::service::RequestContext;
use rmcp::transport::stdio;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, ServiceExt};
use secrecy::{ExposeSecret as _, SecretString};
use tokio::sync::RwLock;

use fastio_cli::auth::credentials::{CredentialsFile, StoredCredentials};
use fastio_cli::auth::loopback;
use fastio_cli::auth::token::{self, LoginRenewal, RefreshOutcome};
use fastio_cli::client::ApiClient;
use fastio_cli::config::{Config, DEFAULT_API_BASE};
use fastio_cli::error::CliError;

use self::tools::ToolRouter;

/// The terminal result of a browser login started by the `login-start` action.
///
/// Returned by the login task. Carries no token or code: the token goes
/// straight into the session and the credentials file.
#[derive(Debug)]
pub enum LoginResult {
    /// The browser sign-in completed and this session is authenticated.
    Authenticated {
        /// Lifetime of the new access token, in seconds.
        expires_in: i64,
        /// Set when the credential could not be saved to the profile.
        warning: Option<String>,
    },
    /// The user declined the sign-in.
    Denied,
    /// The sign-in was not completed before the listener's deadline.
    Expired,
    /// The sign-in failed; the message says why.
    Failed(String),
}

/// The one browser login this server may have in flight.
///
/// The task listens for the browser redirect, exchanges the code, installs the
/// token, and saves it. Dropping a `JoinHandle` does NOT cancel the task, so
/// every cancellation goes through [`McpState::cancel_pending_login`].
pub struct PendingLogin {
    /// The login task; its output is the terminal result.
    pub task: tokio::task::JoinHandle<LoginResult>,
}

/// Longest a tool call waits for a token renewal before going ahead with the
/// token it has.
const RENEW_TIMEOUT: Duration = Duration::from_secs(30);

/// Pause after a failed attempt before the next one.
const RENEW_RETRY_AFTER: Duration = Duration::from_secs(60);

/// Longest a renewal waits for running tool calls to release the client.
const TOKEN_SWAP_TIMEOUT: Duration = Duration::from_secs(5);

/// The browser sign-in the live token belongs to. Its refresh token stays the
/// same when the access token is renewed, so it identifies the login.
#[derive(Clone)]
struct SessionLogin {
    /// The refresh token.
    refresh_token: SecretString,
    /// When the live access token expires, as a UTC Unix timestamp.
    expires_at: Option<i64>,
    /// Whether the profile no longer holds this login, so it is not renewed.
    replaced: bool,
}

impl SessionLogin {
    /// The login in `stored`. `None` for an API key, and for a sign-in that
    /// cannot be renewed.
    fn of(stored: &StoredCredentials) -> Option<Self> {
        if stored.api_key.is_some() {
            return None;
        }
        Some(Self {
            refresh_token: stored.refresh_token.clone()?,
            expires_at: stored.expires_at,
            replaced: false,
        })
    }

    /// Whether `stored` is this login.
    fn is_stored_as(&self, stored: &StoredCredentials) -> bool {
        stored.api_key.is_none()
            && stored.expose_refresh_token() == Some(self.refresh_token.expose_secret())
    }

    /// Whether `other` is the same login.
    fn is(&self, other: &Self) -> bool {
        self.refresh_token.expose_secret() == other.refresh_token.expose_secret()
    }
}

/// The API key, or the access token if it has not expired.
fn usable_bearer(stored: &StoredCredentials) -> Option<&str> {
    stored.expose_api_key().or_else(|| {
        stored
            .expose_token()
            .filter(|_| !token::is_expired(stored.expires_at))
    })
}

/// Lock `mutex`, also after a panic in another holder.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What [`McpState::end_session`] found when it ended the session.
pub struct EndedSession {
    /// The refresh token of the browser sign-in the session used.
    pub refresh_token: Option<SecretString>,
    /// The credential the profile holds.
    pub stored: Result<Option<StoredCredentials>, CliError>,
    /// Whether that credential is the one to sign out: the session used it, or
    /// there was no session.
    pub owns_stored: bool,
    /// Whether the session used a credential given for the process.
    pub used_given: bool,
}

/// Shared state accessible by all MCP tool handlers.
pub struct McpState {
    /// HTTP client for the Fast.io API.
    client: RwLock<ApiClient>,
    /// API base URL.
    api_base: String,
    /// Whether the user is authenticated.
    authenticated: RwLock<bool>,
    /// The profile the server was started with; browser logins save to it.
    profile_name: String,
    /// The config directory the server was started with.
    config_dir: PathBuf,
    /// Whether the credential was given for the process instead of stored in
    /// the profile ([`crate::commands::credential_given`]). A sign-in during
    /// the session does not end that: a command run in the same environment
    /// still prefers the given credential over the profile.
    credential_given: AtomicBool,
    /// Whether the live token, or the last one after a sign-out, is that given
    /// credential. Unlike [`Self::credential_given`], a sign-in during the
    /// session ends this. Changed only while the client is locked for writing.
    token_given: AtomicBool,
    /// The stored browser sign-in the live token came from, if any. Changed
    /// only while the client is locked for writing, together with the token.
    login: Mutex<Option<SessionLogin>>,
    /// The stored credential a sign-out turned down, which
    /// [`Self::use_stored_login`] must not pick up again.
    declined: Mutex<Option<StoredCredentials>>,
    /// The stored credential the last sign-out left alone because the session
    /// did not use it. Signing out again must not remove it either.
    kept: Mutex<Option<StoredCredentials>>,
    /// Whether this session signed out before. From then on, a stored credential
    /// it neither used nor turned down belongs to someone else.
    signed_out: AtomicBool,
    /// How often this session signed in or out; a renewal does not count.
    /// Changed only while the client is locked for writing.
    sign_ins: AtomicU64,
    /// Earliest time to renew again after a failed attempt. The lock allows one
    /// renewal at a time.
    renewal: tokio::sync::Mutex<Option<tokio::time::Instant>>,
    /// The browser login in flight, if any. Locked only to check, reserve,
    /// take, or cancel — never across network I/O.
    pending_login: tokio::sync::Mutex<Option<PendingLogin>>,
    /// How long a browser login waits for the redirect. Always
    /// [`loopback::DEFAULT_DEADLINE`] outside tests.
    login_deadline: Duration,
}

impl McpState {
    /// Check whether the session is currently authenticated.
    pub async fn is_authenticated(&self) -> bool {
        *self.authenticated.read().await
    }

    /// Get a reference to the API client.
    pub fn client(&self) -> &RwLock<ApiClient> {
        &self.client
    }

    /// Get the API base URL.
    pub fn api_base(&self) -> &str {
        &self.api_base
    }

    /// Use `token` for this session. `login` is the browser sign-in it belongs
    /// to, when it can be renewed; `given` says that the token was given for the
    /// process.
    async fn install(&self, token: String, login: Option<SessionLogin>, given: bool) {
        // All change under the client lock, so no caller sees only some.
        let mut client = self.client.write().await;
        let mut authenticated = self.authenticated.write().await;
        client.set_token(token);
        self.sign_ins.fetch_add(1, Ordering::Relaxed);
        self.token_given.store(given, Ordering::Relaxed);
        *lock(&self.login) = login;
        *authenticated = true;
    }

    /// Continue this session with a finished browser sign-in.
    pub async fn sign_in(&self, token: String, creds: &StoredCredentials) {
        self.install(token, SessionLogin::of(creds), false).await;
    }

    /// Use a token given for the process, for unit tests.
    #[cfg(test)]
    pub async fn set_token(&self, token: String) {
        self.install(token, None, true).await;
    }

    /// The credential the profile holds, unless a sign-out turned it down.
    fn stored_credentials(&self) -> Option<StoredCredentials> {
        let file = CredentialsFile::load(&self.config_dir).ok()?;
        let stored = file.get(&self.profile_name)?;
        let declined = lock(&self.declined)
            .as_ref()
            .is_some_and(|declined| declined.same_login(stored));
        (!declined).then(|| stored.clone())
    }

    /// Sign in with the profile's stored credential when there is no session,
    /// so a `fastio auth login` in a terminal takes effect without a restart.
    /// Returns whether the session is authenticated.
    pub async fn use_stored_login(&self) -> bool {
        if self.is_authenticated().await {
            return true;
        }
        let usable = |stored: &StoredCredentials| usable_bearer(stored).is_some();
        if !self.stored_credentials().as_ref().is_some_and(usable) {
            return false;
        }
        let mut client = self.client.write().await;
        let mut authenticated = self.authenticated.write().await;
        if !*authenticated {
            // Read again under the locks: another call may have signed out.
            let Some(stored) = self.stored_credentials() else {
                return false;
            };
            let Some(bearer) = usable_bearer(&stored) else {
                return false;
            };
            client.set_token(bearer.to_owned());
            self.sign_ins.fetch_add(1, Ordering::Relaxed);
            self.token_given.store(false, Ordering::Relaxed);
            *lock(&self.login) = SessionLogin::of(&stored);
            *authenticated = true;
        }
        true
    }

    /// The session's browser sign-in, when its access token has expired.
    fn expired_login(&self) -> Option<SessionLogin> {
        lock(&self.login)
            .clone()
            .filter(|login| token::is_expired(login.expires_at))
    }

    /// Whether there is a session whose token has not expired. Neither signs in
    /// nor renews.
    pub async fn is_usable(&self) -> bool {
        self.is_authenticated().await && self.expired_login().is_none()
    }

    /// Why a call that needs a session cannot run, or `None` when there is one.
    /// Signs in with the stored credential first, as [`Self::use_stored_login`].
    /// Call it after [`Self::renew_stored_session`]: an access token that is
    /// still expired then could not be renewed.
    pub async fn auth_problem(&self) -> Option<String> {
        let profile = &self.profile_name;
        let not_renewed = || {
            format!(
                "Not authenticated: the login in profile \"{profile}\" has expired and could not \
                 be renewed. A later call tries again. If it keeps failing, the login may have \
                 been revoked: use the auth tool with action=\"login-start\" to sign in again \
                 (then action=\"login-status\")."
            )
        };
        if !self.use_stored_login().await {
            let stored = self.stored_credentials();
            if stored.as_ref().and_then(SessionLogin::of).is_some() {
                return Some(not_renewed());
            }
            return Some(format!(
                "Not authenticated: profile \"{profile}\" has no usable credentials. Use the auth \
                 tool with action=\"login-start\" to sign in through the browser (then \
                 action=\"login-status\"), or run `{}` in a terminal; no restart is needed. To \
                 use an API key, start this server with the FASTIO_API_KEY environment variable \
                 set.",
                token::login_command(profile),
            ));
        }
        let login = self.expired_login()?;
        let stored = CredentialsFile::load(&self.config_dir)
            .map(|file| file.get(profile).map(|stored| login.is_stored_as(stored)));
        Some(match stored {
            Ok(Some(false)) => format!(
                "This session has expired, and profile \"{profile}\" now holds another login. To \
                 switch to that login, call the auth tool with action=\"signout\" or restart this \
                 server."
            ),
            Ok(None) => format!(
                "This session has expired, and profile \"{profile}\" no longer holds its login. \
                 Use the auth tool with action=\"login-start\" to sign in again (then \
                 action=\"login-status\")."
            ),
            Ok(Some(true)) | Err(_) => not_renewed(),
        })
    }

    /// Renew the session's token when it came from the stored profile and is
    /// expired or about to expire. Without a session, renew the stored login if
    /// it has expired and sign in with it. Call this before a request, never
    /// after a refused one: repeating a request could apply its effect twice.
    ///
    /// Best effort. On failure the current token stays, and once it has expired
    /// [`Self::auth_problem`] says so. A login that the profile no longer holds
    /// is not renewed, and the login that took its place is not used.
    async fn renew_stored_session(&self) {
        let mut retry_at = self.renewal.lock().await;
        let (live, current) = {
            let client = self.client.read().await;
            (client.get_token().is_some(), lock(&self.login).clone())
        };
        let candidate = if live {
            current.filter(|login| !login.replaced)
        } else {
            self.stored_credentials()
                .as_ref()
                .and_then(SessionLogin::of)
        };
        let Some(login) = candidate.filter(|login| token::needs_renewal(login.expires_at)) else {
            return;
        };
        if retry_at.is_some_and(|at| tokio::time::Instant::now() < at) {
            return;
        }

        // Another process may have renewed the login; then this only reads it.
        let outcome = tokio::time::timeout(
            RENEW_TIMEOUT,
            token::renew_login(
                &self.api_base,
                &self.profile_name,
                &self.config_dir,
                &login.refresh_token,
            ),
        )
        .await;
        let done = match outcome {
            Ok(Ok(LoginRenewal::Current {
                token,
                expires_at,
                refresh_token,
            })) => {
                let renewed = SessionLogin {
                    refresh_token,
                    expires_at,
                    replaced: false,
                };
                self.adopt_renewed(live.then_some(&login), &token, renewed)
                    .await
                    && !token::needs_renewal(expires_at)
            }
            Ok(Ok(LoginRenewal::Replaced)) => {
                if live {
                    self.mark_replaced(&login);
                }
                true
            }
            _ => {
                eprintln!(
                    "warning: could not renew the stored session; run `{}` if tool calls fail to \
                     authenticate",
                    token::login_command(&self.profile_name)
                );
                false
            }
        };
        *retry_at = (!done).then(|| tokio::time::Instant::now() + RENEW_RETRY_AFTER);
    }

    /// Continue with a renewed token, unless a sign-in or sign-out changed the
    /// session meanwhile, or running calls hold the client too long. `old` is
    /// the login of the session, `None` when there was no session. Returns
    /// whether the token is in use.
    async fn adopt_renewed(
        &self,
        old: Option<&SessionLogin>,
        token: &SecretString,
        renewed: SessionLogin,
    ) -> bool {
        let Ok(mut client) = tokio::time::timeout(TOKEN_SWAP_TIMEOUT, self.client.write()).await
        else {
            return false;
        };
        let mut authenticated = self.authenticated.write().await;
        let mut login = lock(&self.login);
        let unchanged = match old {
            Some(old) => login.as_ref().is_some_and(|login| login.is(old)),
            None => !*authenticated,
        };
        if unchanged {
            client.set_token(token.expose_secret().to_owned());
            if old.is_none() {
                self.sign_ins.fetch_add(1, Ordering::Relaxed);
            }
            self.token_given.store(false, Ordering::Relaxed);
            *login = Some(renewed);
            *authenticated = true;
        }
        unchanged
    }

    /// Stop renewing `old`: the profile was signed out or holds another login.
    fn mark_replaced(&self, old: &SessionLogin) {
        if let Some(login) = lock(&self.login).as_mut().filter(|login| login.is(old)) {
            login.replaced = true;
            eprintln!(
                "warning: profile \"{}\" no longer holds this session's login; the session ends \
                 when its access token expires",
                self.profile_name
            );
        }
    }

    /// A number that changes with every sign-in and sign-out of this session.
    pub fn sign_in_count(&self) -> u64 {
        self.sign_ins.load(Ordering::Relaxed)
    }

    /// The profile name the server was started with.
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// The config directory the server was started with.
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Whether the credential was given for the process (`--token` or the
    /// environment) instead of stored in the profile.
    pub fn credential_given(&self) -> bool {
        self.credential_given.load(Ordering::Relaxed)
    }

    /// The pending browser-login slot.
    pub fn pending_login(&self) -> &tokio::sync::Mutex<Option<PendingLogin>> {
        &self.pending_login
    }

    /// How long a browser login waits for the redirect.
    pub fn login_deadline(&self) -> Duration {
        self.login_deadline
    }

    /// Cancel the pending browser login, if any, and wait for its task to stop.
    ///
    /// Waiting matters: `abort` only takes effect at the task's next await
    /// point, so without the wait a login could still install its token after
    /// the caller's own auth change. Once this returns, the task can no longer
    /// touch auth state. The task never takes the slot lock, so holding it here
    /// cannot deadlock.
    pub async fn cancel_pending_login(&self) {
        let mut slot = self.pending_login.lock().await;
        if let Some(pending) = slot.take() {
            pending.task.abort();
            let _ = pending.task.await;
        }
    }

    /// End this session: drop its token and turn down the stored credential, so
    /// that only a login stored later signs the session in again. A login that
    /// took the place of this session's own in the profile is not turned down,
    /// nor is one that took the place of a login turned down before.
    ///
    /// Revokes nothing and leaves the credentials file as it is.
    pub async fn end_session(&self) -> EndedSession {
        let mut client = self.client.write().await;
        let mut authenticated = self.authenticated.write().await;
        let login = lock(&self.login).take();
        let stored = CredentialsFile::load(&self.config_dir)
            .map(|file| file.get(&self.profile_name).cloned());
        let used_given = self.token_given.load(Ordering::Relaxed);
        let signed_out_before = self.signed_out.load(Ordering::Relaxed);
        // After a failed read, the next sign-out has to try again.
        if stored.is_ok() {
            self.signed_out.store(true, Ordering::Relaxed);
        }
        let owns_stored = match (&stored, client.get_token()) {
            (Ok(Some(stored)), None) => {
                !used_given
                    && !lock(&self.kept)
                        .as_ref()
                        .is_some_and(|kept| kept.same_login(stored))
                    && lock(&self.declined)
                        .as_ref()
                        .map_or(!signed_out_before, |declined| declined.same_login(stored))
            }
            (Ok(Some(stored)), Some(bearer)) => match &login {
                Some(login) => login.is_stored_as(stored),
                // An equal value proves nothing for a given credential.
                None => {
                    !used_given
                        && (stored.expose_token() == Some(bearer)
                            || stored.expose_api_key() == Some(bearer))
                }
            },
            _ => false,
        };
        *lock(&self.declined) = match &stored {
            Ok(stored) if owns_stored || used_given => stored.clone(),
            _ => None,
        };
        *lock(&self.kept) = match &stored {
            Ok(stored) if !owns_stored => stored.clone(),
            _ => None,
        };
        client.clear_token();
        self.sign_ins.fetch_add(1, Ordering::Relaxed);
        *authenticated = false;
        EndedSession {
            refresh_token: login.map(|login| login.refresh_token),
            stored,
            owns_stored,
            used_given,
        }
    }

    /// Accept the turned-down credential again. Call it once the credential is
    /// no longer stored: storing it again is a new sign-in.
    pub async fn accept_stored_logins(&self) {
        // The lock keeps a sign-in that read the old file from finishing.
        let _client = self.client.write().await;
        *lock(&self.declined) = None;
    }

    /// Construct an unauthenticated state for unit tests.
    ///
    /// Used by tool-router tests to exercise dispatch (e.g. the hidden `ai`
    /// alias routing to the ripley handler) without a live session — calls
    /// short-circuit at `require_auth`, which is enough to prove the alias
    /// reached the correct handler rather than the unknown-tool arm.
    ///
    /// The client is built proxy-free ([`ApiClient::new_without_proxy`]): the
    /// arms that DO reach the network here are pointed at a loopback stub or a
    /// dead loopback port, and a developer's `HTTP_PROXY` would otherwise
    /// intercept both (hyper-util has no implicit loopback bypass). An
    /// in-process test cannot scrub its own environment under Rust 2024.
    #[cfg(test)]
    pub fn new_unauthenticated_for_test(api_base: &str) -> Self {
        let client =
            ApiClient::new_without_proxy(api_base, None).expect("test client should construct");
        McpState {
            client: RwLock::new(client),
            api_base: api_base.to_owned(),
            authenticated: RwLock::new(false),
            profile_name: "default".to_owned(),
            // Never the real config dir: a test that saves credentials picks
            // its own directory with `with_login_config`.
            config_dir: std::env::temp_dir().join("fastio-mcp-test-unused-config"),
            credential_given: AtomicBool::new(false),
            token_given: AtomicBool::new(false),
            login: Mutex::default(),
            declined: Mutex::default(),
            kept: Mutex::default(),
            signed_out: AtomicBool::new(false),
            sign_ins: AtomicU64::new(0),
            renewal: tokio::sync::Mutex::default(),
            pending_login: tokio::sync::Mutex::new(None),
            login_deadline: loopback::DEFAULT_DEADLINE,
        }
    }

    /// Mark the credential as given for the process, for unit tests.
    #[cfg(test)]
    pub fn mark_credential_given(&self) {
        self.credential_given.store(true, Ordering::Relaxed);
    }

    /// Override the profile, config dir, and login deadline, for unit tests.
    #[cfg(test)]
    pub fn with_login_config(
        mut self,
        profile_name: &str,
        config_dir: &Path,
        login_deadline: Duration,
    ) -> Self {
        profile_name.clone_into(&mut self.profile_name);
        config_dir.clone_into(&mut self.config_dir);
        self.login_deadline = login_deadline;
        self
    }
}

/// The bearer a server starts with, and the stored browser sign-in it belongs
/// to. `None` when there is no credential.
///
/// # Errors
/// When the stored credentials cannot be read, or the stored login has expired.
fn startup_credential(
    token_override: Option<&str>,
    profile_name: &str,
    config_dir: &Path,
) -> Result<Option<(String, Option<SessionLogin>)>, CliError> {
    if crate::commands::credential_given(token_override) {
        let given = token::resolve_token(token_override, profile_name, config_dir)?;
        return Ok(given.map(|token| (token, None)));
    }
    let file = CredentialsFile::load(config_dir)?;
    let Some(stored) = file.get(profile_name) else {
        return Ok(None);
    };
    if let Some(bearer) = usable_bearer(stored) {
        return Ok(Some((bearer.to_owned(), SessionLogin::of(stored))));
    }
    if stored.token.is_none() {
        return Ok(None);
    }
    Err(CliError::Auth(format!(
        "the login stored in profile \"{profile_name}\" has expired; if a tool call cannot renew \
         it, run `{}`",
        token::login_command(profile_name)
    )))
}

/// The newest protocol revision this server implements: the first in which the
/// server can ask the person a question (`elicitation/create`).
const NEWEST_PROTOCOL: ProtocolVersion = ProtocolVersion::V_2025_06_18;

/// The MCP server handler that routes tool calls, resources, and prompts.
#[derive(Clone)]
pub struct FastioMcpServer {
    /// Shared application state.
    state: Arc<McpState>,
    /// Tool router for dispatching tool calls.
    tool_router: ToolRouter,
}

impl FastioMcpServer {
    /// Create a new MCP server, resolving credentials from the standard chain.
    ///
    /// `tools_filter` is the validated `--tools` allow-list (`None` = all tools),
    /// threaded into the [`ToolRouter`] so `list_tools` / `call_tool` expose only
    /// the allowed set.
    fn new(
        api_base: &str,
        token_override: Option<&str>,
        profile_name: &str,
        config_dir: &Path,
        tools_filter: Option<std::collections::HashSet<String>>,
    ) -> Result<Self> {
        let resolved = startup_credential(token_override, profile_name, config_dir);
        match &resolved {
            Ok(Some(_)) => {}
            Ok(None) => eprintln!("warning: {}", token::missing_credentials(profile_name)),
            Err(e) => eprintln!("warning: {e}"),
        }
        let (token, login) = resolved.ok().flatten().unzip();
        let authenticated = token.is_some();
        let credential_given = crate::commands::credential_given(token_override);
        let client = ApiClient::new(api_base, token).context("failed to create API client")?;

        let state = Arc::new(McpState {
            client: RwLock::new(client),
            api_base: api_base.to_owned(),
            authenticated: RwLock::new(authenticated),
            profile_name: profile_name.to_owned(),
            config_dir: config_dir.to_owned(),
            credential_given: AtomicBool::new(credential_given),
            token_given: AtomicBool::new(credential_given),
            login: Mutex::new(login.flatten()),
            declined: Mutex::default(),
            kept: Mutex::default(),
            signed_out: AtomicBool::new(false),
            sign_ins: AtomicU64::new(0),
            renewal: tokio::sync::Mutex::default(),
            pending_login: tokio::sync::Mutex::new(None),
            login_deadline: loopback::DEFAULT_DEADLINE,
        });

        Ok(Self {
            state: Arc::clone(&state),
            tool_router: ToolRouter::new(state, tools_filter),
        })
    }

    /// Run one tool call, renewing the stored session first when it is due.
    async fn dispatch(
        &self,
        name: &str,
        args: serde_json::Map<String, serde_json::Value>,
        ctx: Option<&RequestContext<RoleServer>>,
    ) -> Result<CallToolResult, McpError> {
        let auth_action = args
            .get("action")
            .and_then(serde_json::Value::as_str)
            .filter(|_| name == "auth");
        // A renewal still running must not restore what a sign-out removes.
        let _no_renewal = match auth_action {
            Some("signout") => Some(self.state.renewal.lock().await),
            Some("login-start" | "login-status") => None,
            _ => {
                self.state.renew_stored_session().await;
                None
            }
        };
        // A tool this server does not offer is refused by the router; do not
        // ask the person about it first.
        let tool = tools::canonical_tool_name(name);
        if self.tool_router.filter_admits(tool) {
            let action = args
                .get("action")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if let Err(refused) = person::ask(&self.state, ctx, tool, action, &args).await {
                return Ok(refused);
            }
        }
        self.tool_router.call_tool(name, args).await
    }

    /// Whether any tool is visible after applying BOTH the cloud-import rule
    /// and the `--tools` allow-list. Delegates to the router; used by `serve` to
    /// refuse a server that would start with an empty effective tool surface.
    fn has_visible_tools(&self) -> bool {
        self.tool_router.has_visible_tools()
    }

    /// Build the server intro `instructions` text.
    ///
    /// When a `--tools` allow-list is active the intro enumerates ONLY the
    /// visible tools instead of pitching the full default surface, so a client
    /// that trusts `instructions` never sees a tool it cannot call
    /// (advertised-vs-callable drift). The Ripley-offload nudge and the `sign`
    /// blurb are included only when those tools are actually visible.
    fn instructions_text(&self) -> String {
        // Compute the visible surface ONCE — router state is immutable after
        // construction, so a single snapshot drives the intro pitch, the Ripley
        // nudge, and the `sign` blurb consistently.
        let visible = self.tool_router.visible_tool_names();
        let mut text = if self.tool_router.has_tools_filter() {
            // Filtered server: honestly list only what is callable.
            format!(
                "Fast.io MCP server (via the Fast.io REST API), started with a \
                 restricted tool set. Available tools: {}. ",
                visible.join(", ")
            )
        } else {
            String::from(
                "Fast.io MCP server -- files, workspaces, shares, uploads, downloads, \
                 and AI agent (Ripley) via the Fast.io REST API. ",
            )
        };
        // The Ripley-offload nudge only makes sense when `ripley` is visible.
        if visible.contains(&"ripley") {
            text.push_str(
                "OFFLOAD multi-step work: prefer asking the `ripley` tool \
                 (Fast.io's delegated AI agent, acting on your behalf) to do a \
                 task over hand-driving many primitives. ",
            );
            // Steer "find something" at `search` only when `search` is actually
            // callable. A `--tools` allow-list carrying `ripley` but not
            // `search` would otherwise be told to use a tool this server does
            // not advertise — the same advertised-vs-callable defect the `sign`
            // blurb below is gated against.
            if visible.contains(&"search") {
                text.push_str(
                    "To FIND something, use the `search` tool -- one query \
                     across files, metadata and comments -- not `ripley`. ",
                );
            }
        }
        // The `sign` blurb is carried only when `sign` is actually visible.
        if visible.contains(&"sign") {
            text.push_str(
                "The `sign` tool exposes READ + DRAFT-DRIVE actions only -- \
                 destructive / terminal mutations (`send`/`void` -- envelopes are \
                 voided, not deleted) are CLI-binary-only. ",
            );
        }
        text.push_str(
            "Giving someone access, changing roles, opening a share or file to people outside the \
             organization, letting an email domain join, copying to another workspace, and deleting an organization need the \
             person's own yes: the server asks them through this client, and refuses the call when \
             it cannot. ",
        );
        let _ = write!(
            text,
            "Tool results are rendered as GitHub-flavored Markdown (shape-compatible \
             with the server-side `?output=markdown` contract) for compact, \
             high-signal consumption. Run `{}` in a terminal first \
             to authenticate.",
            token::login_command(self.state.profile_name()),
        );
        text
    }
}

impl ServerHandler for FastioMcpServer {
    fn get_info(&self) -> InitializeResult {
        // Constructor + `with_*` chain rather than a struct literal: these
        // types are `#[non_exhaustive]`, so struct-expression syntax is
        // rejected outside the defining crate, and `..Default::default()` does
        // not rescue it.
        InitializeResult::new(
            ServerCapabilities::builder()
                .enable_prompts()
                .enable_resources()
                .enable_tools()
                .build(),
        )
        .with_protocol_version(NEWEST_PROTOCOL)
        .with_server_info(Implementation::new("fastio-cli", env!("CARGO_PKG_VERSION")))
        .with_instructions(self.instructions_text())
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(resources::list_resources(&self.state).await)
    }

    /// Restrict protocol negotiation to the revisions this server implements.
    ///
    /// The default advertises every revision the MCP SDK knows about, which
    /// would let a newer client negotiate a version whose result fields this
    /// server does not populate. 2025-03-26 is left out because it requires
    /// JSON-RPC batches, which only that revision has.
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[ProtocolVersion::V_2024_11_05, NEWEST_PROTOCOL])
    }

    /// Answer the handshake with the newest revision this server implements
    /// that the client can know: a client older than [`NEWEST_PROTOCOL`] would
    /// not recognize it and disconnect.
    fn negotiate_initialize(
        &self,
        request: &InitializeRequestParams,
    ) -> Result<InitializeResult, McpError> {
        let version = if request.protocol_version.as_str() < NEWEST_PROTOCOL.as_str() {
            ProtocolVersion::V_2024_11_05
        } else {
            NEWEST_PROTOCOL
        };
        Ok(self.get_info().with_protocol_version(version))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        resources::read_resource(&self.state, &request.uri)
            .await
            .map(Into::into)
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        Ok(prompts::list_prompts())
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        prompts::get_prompt(&request.name, request.arguments).map(Into::into)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(self.tool_router.list_tools())
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let args = request.arguments.unwrap_or_default();
        self.dispatch(&request.name, args, Some(&ctx))
            .await
            .map(Into::into)
    }
}

/// Outcome of normalizing a raw `--tools` allow-list against the known tool set.
///
/// `known` is the deduped set of requested names that match a registered tool
/// (the allow-list threaded into the router); `unknown` is the requested names
/// that match nothing (warned about at startup, in first-seen order).
struct NormalizedToolsFilter {
    known: std::collections::HashSet<String>,
    unknown: Vec<String>,
}

/// Normalize a raw `--tools` list into a validated allow-list.
///
/// Trims each entry, drops empties, maps hidden aliases to their canonical name
/// (`ai` → `ripley`, `how-to` → `howto`, via [`tools::canonical_tool_name`]) so
/// either spelling is accepted, dedupes on the canonical name (case-sensitive
/// exact match against the registered tool names), and partitions the requested
/// names into those that match a known tool and those that do not. Pure and
/// env-free so the validation is unit-testable; the caller (`serve`) decides what
/// to do with the two buckets (warn on `unknown`, fail fast if `known` is empty).
/// `unknown` carries the name as the user typed it, so the warning echoes their
/// input.
fn normalize_tools_filter(raw: &[String]) -> NormalizedToolsFilter {
    let known_names: std::collections::HashSet<&'static str> = tools::known_tool_names().collect();
    let mut known = std::collections::HashSet::new();
    let mut unknown = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let canonical = tools::canonical_tool_name(trimmed);
        // Dedupe on the CANONICAL name so `ai` and `ripley` (or a repeat) collapse.
        if !seen.insert(canonical.to_owned()) {
            continue;
        }
        if known_names.contains(canonical) {
            known.insert(canonical.to_owned());
        } else {
            // Echo the name the user typed (not the canonical) in the warning.
            unknown.push(trimmed.to_owned());
        }
    }
    NormalizedToolsFilter { known, unknown }
}

/// Startup refusal when `--tools` leaves no tool visible (every admitted tool
/// is hidden by a kill-switch). Shared by both startup checks in `serve`.
const NO_VISIBLE_TOOLS_MSG: &str = "--tools left no tools visible on this server. `sign` \
     (e-signatures) is no longer available; `import` requires \
     FASTIO_ENABLE_CLOUD_IMPORT=1. Include at least one other tool.";

/// Whether any tool in a validated `--tools` allow-list (`known`, canonical
/// names) survives the per-tool kill-switches ([`tools::tool_gates_allow`]).
/// Pure and env-free so `serve` can reject an all-gated filter (e.g.
/// `--tools sign`) before loading config, refreshing a token, or touching the
/// network.
fn filter_has_ungated_tool(
    known: &std::collections::HashSet<String>,
    cloud_import_enabled: bool,
    sign_enabled: bool,
) -> bool {
    known
        .iter()
        .any(|name| tools::tool_gates_allow(name, cloud_import_enabled, sign_enabled))
}

/// Start the MCP server over stdio transport.
///
/// This is the main entry point called from `main.rs` when `fastio mcp` runs.
///
/// `tools_filter` is the raw `--tools` value (comma-split by the caller). When
/// present it is normalized into an allow-list: unknown names are warned about
/// on STDERR (stdout stays clean for JSON-RPC), and if NO requested name matches
/// a registered tool the server fails fast rather than starting with an empty
/// surface.
pub async fn serve(
    tools_filter: Option<Vec<String>>,
    api_base_override: Option<&str>,
    token_override: Option<&str>,
    profile_override: Option<&str>,
) -> Result<()> {
    // Validate the `--tools` allow-list BEFORE stdio starts. Warnings go to
    // STDERR (stdout is the JSON-RPC channel); an all-unknown filter is a
    // fail-fast error so the operator learns immediately instead of getting an
    // empty tool surface.
    let allow_list = match &tools_filter {
        None => None,
        Some(raw) => {
            let normalized = normalize_tools_filter(raw);
            for name in &normalized.unknown {
                eprintln!("warning: --tools: '{name}' is not a known tool; ignoring it.");
            }
            if normalized.known.is_empty() {
                let mut known: Vec<&str> = tools::known_tool_names().collect();
                known.sort_unstable();
                anyhow::bail!(
                    "--tools matched no known tools; known: {}",
                    known.join(", ")
                );
            }
            // Every admitted tool hidden by a kill-switch (e.g. `--tools sign`):
            // refuse here, before Config::load, token refresh, or any network.
            if !filter_has_ungated_tool(
                &normalized.known,
                crate::commands::import::cloud_import_enabled(),
                tools::SIGN_ENABLED,
            ) {
                anyhow::bail!(NO_VISIBLE_TOOLS_MSG);
            }
            Some(normalized.known)
        }
    };

    let config = Config::load().unwrap_or_default();
    // Honor the global --profile / --api-base / --token overrides, mirroring the
    // non-MCP path in main.rs. Without this, `fastio mcp` resolves its backend
    // and token from stored config only and silently ignores those flags.
    let profile_name = profile_override.unwrap_or(&config.default_profile);
    let api_base = config.api_base(api_base_override, Some(profile_name));
    // Substitute the production default ONLY when nothing was explicitly
    // requested and the resolved base is somehow empty. An explicit
    // `--api-base ""` (e.g. an unset env var in a wrapper) must NOT silently
    // fall back to production — pass it through so the client fails loudly,
    // matching the non-MCP path.
    let api_base_str = if api_base.is_empty() && api_base_override.is_none() {
        DEFAULT_API_BASE.to_owned()
    } else {
        api_base
    };

    // Renew an expired/expiring PKCE token BEFORE resolving it into the client.
    //
    // `main.rs` performs this for ordinary commands, but the `mcp` branch returns
    // before reaching it — so without this, the one long-running mode would be
    // the only one that never refreshes, which is exactly where an hourly expiry
    // hurts most. Warnings go to STDERR: stdout is the JSON-RPC channel.
    //
    // Later renewals happen before a tool call (`renew_stored_session`).
    if let Ok(RefreshOutcome::Failed) = token::refresh_if_needed(
        &api_base_str,
        profile_name,
        &config.config_dir,
        token_override,
    )
    .await
    {
        eprintln!(
            "warning: could not renew the stored session — it may have been revoked; \
             run `{}` if MCP calls fail to authenticate",
            token::login_command(profile_name)
        );
    }

    let server = FastioMcpServer::new(
        &api_base_str,
        token_override,
        profile_name,
        &config.config_dir,
        allow_list,
    )?;

    // Backstop for the pre-config check above, against the router actually
    // built: refuse to start with an empty EFFECTIVE tool surface — BEFORE
    // stdio — rather than run a live server that advertises nothing.
    if tools_filter.is_some() && !server.has_visible_tools() {
        anyhow::bail!(NO_VISIBLE_TOOLS_MSG);
    }

    let service = server
        .serve(stdio())
        .await
        .context("failed to start MCP server on stdio")?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// A `--token` override authenticates the MCP server with no credentials
    /// file, and the `api_base` passed through reaches the state — i.e. the
    /// global overrides are honored. Regression guard for the bug where
    /// `fastio mcp` ignored --api-base / --token / --profile (it resolved the
    /// backend and token from stored config only).
    #[tokio::test]
    async fn new_honors_token_override_and_api_base() {
        let server = FastioMcpServer::new(
            "http://example.test/api/current",
            Some("override-token"),
            "default",
            Path::new("/nonexistent-config-dir-for-test"),
            None,
        )
        .expect("server constructs with a token override");
        assert_eq!(server.state.api_base(), "http://example.test/api/current");
        // Assert the RESOLVED token is the override itself — not merely that the
        // server is authenticated. This proves the `--token` precedence path and
        // is NOT satisfied by an ambient FASTIO_TOKEN (which would pass a bare
        // `authenticated == true` check even on the pre-fix env-first code).
        assert_eq!(
            server.state.client().read().await.get_token(),
            Some("override-token")
        );
        assert!(*server.state.authenticated.read().await);
        // A sign-in does not end that: the environment still holds the old one.
        assert!(server.state.credential_given());
        server.state.set_token("signed-in".to_owned()).await;
        assert!(server.state.credential_given());
    }

    /// A loopback API that answers a token refresh with `new-token` (or a
    /// refusal) after a short delay, and everything else with success. Returns
    /// its base URL and the log of requests as `path bearer`.
    async fn spawn_api(refresh_ok: bool) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let base = format!("http://{}", listener.local_addr().expect("local addr"));
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&log);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = request.split(' ').nth(1).unwrap_or("").to_owned();
                    let bearer = request
                        .lines()
                        .filter_map(|line| line.split_once(": "))
                        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                        .map_or("", |(_, value)| value.trim());
                    seen.lock().expect("log").push(format!("{path} {bearer}"));
                    let (status, body) = if !path.starts_with("/oauth/token") {
                        ("200 OK", r#"{"result":"yes","response":{}}"#)
                    } else if refresh_ok {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        (
                            "200 OK",
                            r#"{"access_token":"new-token","token_type":"Bearer","expires_in":3600}"#,
                        )
                    } else {
                        ("400 Bad Request", r#"{"error":"invalid_grant"}"#)
                    };
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (base, log)
    }

    /// A server whose profile stores `old-token`, one minute from expiry, with
    /// a refresh token. The session uses that login, or the token `live`.
    async fn expiring_server(
        slug: &str,
        base: &str,
        live: Option<&str>,
    ) -> (FastioMcpServer, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("fastio-mcp-renew-{slug}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create config dir");
        CredentialsFile::load(&dir)
            .expect("load")
            .set(
                "work",
                StoredCredentials {
                    token: Some(SecretString::from("old-token")),
                    refresh_token: Some(SecretString::from("refresh")),
                    expires_at: Some(chrono::Utc::now().timestamp() + 60),
                    auth_method: Some("pkce".to_owned()),
                    ..Default::default()
                },
                &dir,
            )
            .expect("seed");
        let state = Arc::new(
            McpState::new_unauthenticated_for_test(base).with_login_config(
                "work",
                &dir,
                Duration::from_secs(1),
            ),
        );
        if let Some(live) = live {
            state.set_token(live.to_owned()).await;
        } else {
            assert!(state.use_stored_login().await);
        }
        let server = FastioMcpServer {
            state: Arc::clone(&state),
            tool_router: tools::ToolRouter::new_with_filter(state, true, None),
        };
        (server, dir)
    }

    async fn call_status(server: &FastioMcpServer) {
        let args = serde_json::json!({"action": "status"});
        let args = args.as_object().cloned().unwrap_or_default();
        server
            .dispatch("auth", args, None)
            .await
            .expect("dispatches");
    }

    fn refreshes(log: &std::sync::Mutex<Vec<String>>) -> usize {
        let log = log.lock().expect("log");
        log.iter()
            .filter(|line| line.starts_with("/oauth/token"))
            .count()
    }

    /// Concurrent calls near expiry share one renewal, and every tool request
    /// carries the new token.
    #[tokio::test]
    async fn concurrent_calls_renew_an_expiring_stored_token_once() {
        let (base, log) = spawn_api(true).await;
        let (server, dir) = expiring_server("once", &base, None).await;
        tokio::join!(
            call_status(&server),
            call_status(&server),
            call_status(&server)
        );
        assert_eq!(refreshes(&log), 1);
        let log = log.lock().expect("log");
        assert_eq!(log.len(), 4, "{log:?}");
        assert!(
            log.iter()
                .filter(|line| !line.starts_with("/oauth/token"))
                .all(|line| line.ends_with("Bearer new-token")),
            "{log:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A token that did not come from the profile is neither renewed nor
    /// replaced, even when the profile stores the same one.
    #[tokio::test]
    async fn a_token_the_profile_did_not_supply_is_never_renewed() {
        for (slug, live) in [("given", "old-token"), ("foreign", "session-token")] {
            let (base, log) = spawn_api(true).await;
            let (server, dir) = expiring_server(slug, &base, Some(live)).await;
            call_status(&server).await;
            assert_eq!(refreshes(&log), 0, "{slug}");
            assert_eq!(
                server.state.client().read().await.get_token(),
                Some(live),
                "{slug}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Store a login in profile `work` that expires in `secs` seconds.
    fn store(dir: &Path, token: &str, refresh: &str, secs: i64) {
        CredentialsFile::load(dir)
            .expect("load")
            .set(
                "work",
                StoredCredentials {
                    token: Some(SecretString::from(token)),
                    refresh_token: Some(SecretString::from(refresh)),
                    expires_at: Some(chrono::Utc::now().timestamp() + secs),
                    ..Default::default()
                },
                dir,
            )
            .expect("store");
    }

    async fn bearer(server: &FastioMcpServer) -> Option<String> {
        let client = server.state.client().read().await;
        client.get_token().map(str::to_owned)
    }

    async fn call_auth(server: &FastioMcpServer, action: &str) -> String {
        let args = serde_json::json!({"action": action});
        let args = args.as_object().cloned().unwrap_or_default();
        let result = server
            .dispatch("auth", args, None)
            .await
            .expect("dispatches");
        serde_json::to_string(&result).expect("serializes")
    }

    /// A server started on a stored login uses the token another process
    /// renewed, also when that happens before the first tool call.
    #[tokio::test]
    async fn a_token_renewed_by_another_process_is_adopted() {
        let (base, log) = spawn_api(true).await;
        let (seeded, dir) = expiring_server("elsewhere", &base, None).await;
        drop(seeded);
        let server = FastioMcpServer::new(&base, None, "work", &dir, None).expect("starts");
        if server.state.credential_given() {
            return; // The environment supplies a credential.
        }
        assert_eq!(bearer(&server).await.as_deref(), Some("old-token"));
        store(&dir, "renewed-elsewhere", "refresh", 3600);
        call_status(&server).await;
        assert_eq!(bearer(&server).await.as_deref(), Some("renewed-elsewhere"));
        assert_eq!(refreshes(&log), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Another account signed in to the profile is not used until the session
    /// is signed out, and that keeps the other login.
    #[tokio::test]
    async fn another_login_in_the_profile_is_not_adopted_silently() {
        let (base, log) = spawn_api(true).await;
        let (server, dir) = expiring_server("replaced", &base, None).await;
        store(&dir, "other-account", "other-refresh", 3600);
        call_status(&server).await;
        assert_eq!(bearer(&server).await.as_deref(), Some("old-token"));
        assert!(server.state.auth_problem().await.is_none(), "still valid");

        if let Some(login) = lock(&server.state.login).as_mut() {
            assert!(login.replaced);
            login.expires_at = Some(chrono::Utc::now().timestamp() - 1);
        }
        let text = call_auth(&server, "api-key-list").await;
        assert!(text.contains("now holds another login"), "{text}");
        assert!(text.contains("signout"), "{text}");
        assert_eq!(bearer(&server).await.as_deref(), Some("old-token"));
        assert_eq!(refreshes(&log), 0);

        for _ in 0..2 {
            let text = call_auth(&server, "signout").await;
            assert!(text.contains("kept"), "{text}");
        }
        assert!(
            log.lock()
                .expect("log")
                .iter()
                .any(|line| line.starts_with("/oauth/revoke")),
            "the session's own login is revoked"
        );
        call_status(&server).await;
        assert_eq!(bearer(&server).await.as_deref(), Some("other-account"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stored login that expired before the server started is renewed by a
    /// later call, with a pause after a failure.
    #[tokio::test]
    async fn an_expired_stored_login_is_renewed_later() {
        for (slug, ok) in [("late-ok", true), ("late-fail", false)] {
            let (base, log) = spawn_api(ok).await;
            let (server, dir) = expiring_server(slug, &base, None).await;
            server.state.end_session().await;
            server.state.accept_stored_logins().await;
            store(&dir, "expired", "refresh", -60);
            call_status(&server).await;
            call_status(&server).await;
            assert_eq!(refreshes(&log), 1, "{slug}");
            let expected = ok.then_some("new-token");
            assert_eq!(bearer(&server).await.as_deref(), expected, "{slug}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A signed-out session is not signed in again by its own login, even when
    /// another process renews that login; a new login is used.
    #[tokio::test]
    async fn a_signed_out_session_waits_for_a_new_login() {
        let (base, log) = spawn_api(true).await;
        let (server, dir) = expiring_server("out", &base, None).await;
        server.state.end_session().await;
        store(&dir, "expired", "refresh", -60);
        call_status(&server).await;
        store(&dir, "renewed-elsewhere", "refresh", 3600);
        call_status(&server).await;
        assert_eq!(bearer(&server).await, None);
        assert_eq!(refreshes(&log), 0);
        store(&dir, "new-login", "new-refresh", 3600);
        call_status(&server).await;
        assert_eq!(bearer(&server).await.as_deref(), Some("new-login"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A token set while a renewal is on the network stays in place.
    #[tokio::test]
    async fn a_renewal_does_not_replace_a_token_set_meanwhile() {
        let (base, log) = spawn_api(true).await;
        let (server, dir) = expiring_server("race", &base, None).await;
        tokio::join!(server.state.renew_stored_session(), async {
            while refreshes(&log) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            server.state.set_token("chosen-key".to_owned()).await;
        });
        assert_eq!(
            server.state.client().read().await.get_token(),
            Some("chosen-key")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A refused renewal leaves the call to run with the current token and is
    /// not repeated on the next call.
    #[tokio::test]
    async fn a_failed_renewal_backs_off() {
        let (base, log) = spawn_api(false).await;
        let (server, dir) = expiring_server("fail", &base, None).await;
        call_status(&server).await;
        call_status(&server).await;
        assert_eq!(refreshes(&log), 1);
        assert_eq!(
            server.state.client().read().await.get_token(),
            Some("old-token")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A login whose expired token cannot be renewed is reported as such, and is
    /// renewed once that works again.
    #[tokio::test]
    async fn an_expired_session_that_cannot_be_renewed_is_not_authenticated() {
        let (base, log) = spawn_api(false).await;
        let (server, dir) = expiring_server("ended", &base, None).await;
        let expire = || {
            if let Some(login) = lock(&server.state.login).as_mut() {
                login.expires_at = Some(chrono::Utc::now().timestamp() - 1);
            }
        };
        store(&dir, "old-token", "refresh", -60);
        expire();
        let read = || resources::read_resource(&server.state, "session://status");
        let status = serde_json::to_string(&read().await.expect("readable")).expect("serializes");
        assert!(status.contains("could not be renewed"), "{status}");
        assert!(!status.contains("Session is active"), "{status}");
        let text = call_auth(&server, "api-key-list").await;
        assert!(text.contains("could not be renewed"), "{text}");
        assert!(!text.contains("another login"), "{text}");
        let listed = resources::list_resources(&server.state).await;
        let listed = serde_json::to_string(&listed).expect("serializes");
        assert!(listed.contains("(not authenticated)"), "{listed}");
        assert_eq!(refreshes(&log), 1, "only the renewal was sent");
        assert_eq!(log.lock().expect("log").len(), 1);

        // The next attempt is due, and another process renewed the login.
        *server.state.renewal.lock().await = None;
        store(&dir, "renewed-elsewhere", "refresh", 3600);
        call_status(&server).await;
        assert_eq!(bearer(&server).await.as_deref(), Some("renewed-elsewhere"));
        assert!(server.state.auth_problem().await.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Without a session, an expired stored login is not called missing.
    #[tokio::test]
    async fn an_expired_stored_login_without_a_session_is_named() {
        let (base, _log) = spawn_api(false).await;
        let (server, dir) = expiring_server("ended-late", &base, None).await;
        server.state.end_session().await;
        server.state.accept_stored_logins().await;
        store(&dir, "expired", "refresh", -60);
        let text = call_auth(&server, "api-key-list").await;
        assert!(text.contains("could not be renewed"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `end_session` drops the in-memory bearer token and flips `authenticated`
    /// to false.
    #[tokio::test]
    async fn end_session_deauthenticates() {
        let state = McpState::new_unauthenticated_for_test("http://example.test/api/current");
        state.set_token("live-token".to_owned()).await;
        assert!(state.is_authenticated().await);
        assert_eq!(state.client().read().await.get_token(), Some("live-token"));

        state.end_session().await;
        assert!(
            !state.is_authenticated().await,
            "session must be de-authenticated after end_session"
        );
        assert_eq!(
            state.client().read().await.get_token(),
            None,
            "in-memory token must be dropped after end_session"
        );
    }

    /// `normalize_tools_filter` trims, drops empties, dedupes, and partitions
    /// requested names into known (registered) vs unknown (warned + ignored).
    #[test]
    fn normalize_tools_filter_partitions_known_and_unknown() {
        let raw = vec![
            "  files  ".to_owned(),  // trimmed → known
            "org".to_owned(),        // known
            "files".to_owned(),      // dup of the trimmed entry → dropped
            String::new(),           // empty → dropped
            "  ".to_owned(),         // whitespace-only → dropped
            "nosuchtool".to_owned(), // unknown
        ];
        let out = super::normalize_tools_filter(&raw);
        assert!(out.known.contains("files"), "trimmed known name kept");
        assert!(out.known.contains("org"), "known name kept");
        assert_eq!(
            out.known.len(),
            2,
            "dedup + empties dropped: {:?}",
            out.known
        );
        assert_eq!(
            out.unknown,
            vec!["nosuchtool".to_owned()],
            "unknown name surfaced for a startup warning"
        );
    }

    /// A filter of only unknown names yields an empty known set — the signal
    /// `serve` uses to fail fast rather than start with no tools.
    #[test]
    fn normalize_tools_filter_all_unknown_is_empty() {
        let out = super::normalize_tools_filter(&["nope".to_owned(), "zzz".to_owned()]);
        assert!(
            out.known.is_empty(),
            "no known tools when every name is unknown"
        );
        assert_eq!(out.unknown.len(), 2, "both unknown names surfaced");
    }

    /// `sign` is a registered tool name, so `--tools sign` must not be warned
    /// about as unknown.
    #[test]
    fn normalize_tools_filter_sign_is_known() {
        let out = super::normalize_tools_filter(&["sign".to_owned()]);
        assert!(out.known.contains("sign"), "sign is a registered tool name");
        assert!(out.unknown.is_empty(), "sign must not be flagged unknown");
    }

    /// The pre-config startup check rejects a `--tools` filter whose every tool
    /// is gated off under the production sign gate — `sign` alone, and
    /// `sign,import` with cloud import disabled — and admits a filter with any
    /// ungated tool. Pure, so no config or network is involved.
    #[test]
    fn filter_has_ungated_tool_rejects_all_gated_filters() {
        let set = |names: &[&str]| -> std::collections::HashSet<String> {
            names.iter().map(|s| (*s).to_owned()).collect()
        };
        let sign = tools::SIGN_ENABLED;
        assert!(!super::filter_has_ungated_tool(&set(&["sign"]), true, sign));
        assert!(!super::filter_has_ungated_tool(
            &set(&["sign"]),
            false,
            sign
        ));
        assert!(!super::filter_has_ungated_tool(
            &set(&["sign", "import"]),
            false,
            sign
        ));
        assert!(super::filter_has_ungated_tool(
            &set(&["sign", "import"]),
            true,
            sign
        ));
        assert!(super::filter_has_ungated_tool(
            &set(&["sign", "org"]),
            false,
            sign
        ));
    }

    /// Hidden aliases in the raw `--tools` list are canonicalized: `ai` →
    /// `ripley`, `how-to` → `howto`, and an alias + its canonical name collapse
    /// to one known entry (deduped on the canonical name).
    #[test]
    fn normalize_tools_filter_canonicalizes_aliases() {
        let out = super::normalize_tools_filter(&[
            "ai".to_owned(),     // → ripley
            "how-to".to_owned(), // → howto
            "ripley".to_owned(), // dup of the `ai` alias → dropped
        ]);
        assert!(out.known.contains("ripley"), "ai canonicalized to ripley");
        assert!(out.known.contains("howto"), "how-to canonicalized to howto");
        assert_eq!(
            out.known.len(),
            2,
            "alias + canonical collapse to one entry: {:?}",
            out.known
        );
        assert!(
            out.unknown.is_empty(),
            "known aliases are not flagged unknown"
        );
    }

    /// The server intro `instructions` enumerate ONLY the visible tools when a
    /// `--tools` filter is active, so a client trusting the intro never sees a
    /// tool it cannot call.
    #[test]
    fn instructions_text_reflects_tools_filter() {
        let state = Arc::new(McpState::new_unauthenticated_for_test(
            "http://example.test/api/current",
        ));
        let filter: std::collections::HashSet<String> =
            ["org", "id"].iter().map(|s| (*s).to_owned()).collect();
        let server = FastioMcpServer {
            state: Arc::clone(&state),
            tool_router: tools::ToolRouter::new_with_filter(state, true, Some(filter)),
        };
        let text = server.instructions_text();
        assert!(
            text.contains("restricted tool set"),
            "filtered intro must state it is restricted: {text}"
        );
        assert!(
            text.contains("org") && text.contains("id"),
            "filtered intro must enumerate the allowed tools: {text}"
        );
        // A tool NOT in the filter must not be pitched — `ripley` is excluded, so
        // the Ripley-offload nudge is absent.
        assert!(
            !text.contains("OFFLOAD multi-step work"),
            "filtered intro must not pitch an excluded tool (ripley): {text}"
        );
    }

    /// The find-nudge names the `search` tool, so it is gated on `search` being
    /// visible — not on `ripley` being visible.
    ///
    /// `--tools ripley` is the case this locks: the Ripley pitch belongs, but
    /// telling the caller to "use the `search` tool" would name a tool this
    /// server does not advertise and cannot dispatch.
    #[test]
    fn find_nudge_requires_search_to_be_visible() {
        let intro_for = |tools: &[&str]| {
            let state = Arc::new(McpState::new_unauthenticated_for_test(
                "http://example.test/api/current",
            ));
            let filter: std::collections::HashSet<String> =
                tools.iter().map(|s| (*s).to_owned()).collect();
            let server = FastioMcpServer {
                state: Arc::clone(&state),
                tool_router: tools::ToolRouter::new_with_filter(state, true, Some(filter)),
            };
            server.instructions_text()
        };

        let ripley_only = intro_for(&["ripley"]);
        assert!(
            ripley_only.contains("OFFLOAD multi-step work"),
            "ripley is visible, so its pitch belongs: {ripley_only}"
        );
        assert!(
            !ripley_only.contains("`search` tool"),
            "must not steer to `search` when `search` is not advertised: {ripley_only}"
        );

        let both = intro_for(&["ripley", "search"]);
        assert!(
            both.contains("OFFLOAD multi-step work") && both.contains("`search` tool"),
            "with both visible the intro carries the pitch AND the find-nudge: {both}"
        );
    }

    /// The unfiltered intro keeps the full default pitch (Ripley nudge present).
    #[test]
    fn instructions_text_unfiltered_is_full_pitch() {
        let state = Arc::new(McpState::new_unauthenticated_for_test(
            "http://example.test/api/current",
        ));
        let server = FastioMcpServer {
            state: Arc::clone(&state),
            tool_router: tools::ToolRouter::new_with_filter(state, true, None),
        };
        let text = server.instructions_text();
        assert!(
            !text.contains("restricted tool set"),
            "unfiltered intro must not claim restriction: {text}"
        );
        assert!(
            text.contains("OFFLOAD multi-step work"),
            "unfiltered intro pitches the Ripley offload: {text}"
        );
    }
}
