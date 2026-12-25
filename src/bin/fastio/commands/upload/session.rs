//! Shared plumbing for uploads that outlive a single request: a client whose
//! access token is renewed as it nears expiry, the wait for a terminal status,
//! and what to do with a session whose send failed.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::Value;
use tokio::time::Instant;

use super::super::{CommandContext, credential_given};
use fastio_cli::api::upload as upload_api;
use fastio_cli::api::upload_integrity::ChunkIntegrity;
use fastio_cli::auth::credentials::CredentialsFile;
use fastio_cli::auth::token::{self, LoginRenewal};
use fastio_cli::client::{ApiClient, unparseable_response_status};
use fastio_cli::error::CliError;

/// Pause before trying again after the access token could not be renewed.
const RENEW_RETRY_DELAY: Duration = Duration::from_secs(60);

/// Extra time a status request may take past the wait deadline.
const STATUS_REQUEST_GRACE: Duration = Duration::from_secs(30);

/// Which requests a session is driven with.
#[derive(Clone, Copy)]
pub(crate) enum SessionKind<'a> {
    /// An upload into a workspace, share or organization.
    Storage,
    /// A File Share write-back, with the optional link password.
    WriteBack(Option<&'a SecretString>),
}

/// How long, and how often, to ask for the status of a sent upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WaitPolicy {
    /// Give up after this long.
    pub(crate) deadline: Duration,
    /// Shortest time between two status requests.
    pub(crate) interval: Duration,
    /// How long the server may hold each status request open.
    pub(crate) long_poll: Duration,
}

impl WaitPolicy {
    /// The wait for `size` uploaded bytes: two minutes plus one second per
    /// 8 MiB, at most one hour.
    pub(crate) fn for_size(size: u64) -> Self {
        const BASE_SECS: u64 = 120;
        const MAX_SECS: u64 = 3600;
        const BYTES_PER_SEC: u64 = 8 * 1024 * 1024;
        Self {
            deadline: Duration::from_secs((BASE_SECS + size / BYTES_PER_SEC).min(MAX_SECS)),
            interval: Duration::from_secs(2),
            long_poll: Duration::from_secs(60),
        }
    }
}

/// Why [`UploadClient::wait_terminal`] returned without a terminal status.
#[derive(Debug)]
pub(crate) enum WaitError {
    /// The status could not be read.
    Read(CliError),
    /// The wait ended while the upload was still being processed.
    Unfinished(Unfinished),
}

/// An upload that was sent, and whose outcome is still open.
#[derive(Debug)]
pub(crate) struct Unfinished {
    /// The last status seen, or `unknown`.
    status: String,
    /// Why it is not waited for any longer.
    why: String,
}

/// A chunk loop that stopped before the whole file was sent.
#[derive(Debug)]
pub(crate) struct SendFailure {
    /// What went wrong.
    pub(crate) error: anyhow::Error,
    /// The failing request was the one that completes the file, so the server
    /// may have accepted it.
    pub(crate) may_have_finished: bool,
}

impl From<anyhow::Error> for SendFailure {
    fn from(error: anyhow::Error) -> Self {
        Self {
            error,
            may_have_finished: false,
        }
    }
}

/// Where the bearer of an [`UploadClient`] comes from.
enum BearerSource {
    /// A credential that is never renewed: given for this process, an API key,
    /// or a sign-in without a refresh token.
    Fixed,
    /// The stored sign-in with this refresh token.
    Login(SecretString),
    /// A stored sign-in that its profile no longer holds.
    ReplacedLogin,
}

/// An API client for one upload run. When its bearer came from a stored sign-in,
/// the bearer is renewed as it nears expiry, for as long as the profile holds
/// that sign-in; a credential given for this process or a stored API key is used
/// unchanged.
pub(crate) struct UploadClient<'a> {
    client: ApiClient,
    api_base: &'a str,
    profile_name: &'a str,
    config_dir: &'a Path,
    source: BearerSource,
    renew_paused_until: Option<Instant>,
    /// When the server allows the next status request, after a rate limit.
    status_paused_until: Option<Instant>,
    wait_policy: fn(u64) -> WaitPolicy,
}

impl<'a> UploadClient<'a> {
    /// Resolve the credential, renewing a stored one that is about to expire,
    /// and build the client.
    pub(crate) async fn connect(ctx: &CommandContext<'a>) -> Result<Self> {
        // A failed renewal is not an error here: resolving the token reports
        // an expired sign-in.
        let _ = token::refresh_if_needed(
            ctx.api_base,
            ctx.profile_name,
            ctx.config_dir,
            ctx.flag_token,
        )
        .await;
        let bearer = super::resolve_auth(ctx.profile_name, ctx.flag_token, ctx.config_dir)?;
        let client =
            ApiClient::new(ctx.api_base, Some(bearer)).context("failed to create API client")?;
        Ok(Self::from_client(ctx, client))
    }

    /// Wrap an authenticated client.
    pub(crate) fn from_client(ctx: &CommandContext<'a>, client: ApiClient) -> Self {
        let login = (!credential_given(ctx.flag_token))
            .then(|| stored_login(ctx.config_dir, ctx.profile_name, client.get_token()))
            .flatten();
        let source = login.map_or(BearerSource::Fixed, BearerSource::Login);
        Self {
            client,
            api_base: ctx.api_base,
            profile_name: ctx.profile_name,
            config_dir: ctx.config_dir,
            source,
            renew_paused_until: None,
            status_paused_until: None,
            wait_policy: WaitPolicy::for_size,
        }
    }

    /// Replace the wait schedule.
    #[cfg(test)]
    pub(crate) fn with_wait_policy(mut self, wait_policy: fn(u64) -> WaitPolicy) -> Self {
        self.wait_policy = wait_policy;
        self
    }

    /// The API client, holding the current bearer.
    pub(crate) fn api(&self) -> &ApiClient {
        &self.client
    }

    /// Give up the wrapper for its API client, holding the current bearer.
    pub(crate) fn into_api(self) -> ApiClient {
        self.client
    }

    /// The current bearer, for requests that do not go through [`ApiClient`].
    pub(crate) fn bearer(&self) -> &str {
        self.client.get_token().unwrap_or_default()
    }

    /// The API base URL.
    pub(crate) fn api_base(&self) -> &'a str {
        self.api_base
    }

    /// The wait schedule for `size` uploaded bytes.
    pub(crate) fn wait_policy(&self, size: u64) -> WaitPolicy {
        (self.wait_policy)(size)
    }

    /// Renew the bearer if the stored sign-in is close to expiry. Returns
    /// whether the bearer changed.
    pub(crate) async fn renew(&mut self) -> bool {
        let paused = self
            .renew_paused_until
            .is_some_and(|until| Instant::now() < until);
        !paused && self.renew_login().await
    }

    /// Renew the bearer after the server refused it with a 401. Returns whether
    /// the bearer changed, i.e. whether sending again can help.
    pub(crate) async fn renew_after_refusal(&mut self) -> bool {
        self.renew_login().await
    }

    /// Take over the current access token of the sign-in this client started
    /// with, renewed if it was due, whether by this process or another one.
    async fn renew_login(&mut self) -> bool {
        let BearerSource::Login(refresh_token) = &self.source else {
            return false;
        };
        let renewal = token::renew_login(
            self.api_base,
            self.profile_name,
            self.config_dir,
            refresh_token,
        )
        .await;
        self.renew_paused_until = None;
        match renewal {
            Ok(LoginRenewal::Current {
                token,
                refresh_token,
                ..
            }) => {
                self.source = BearerSource::Login(refresh_token);
                let changed = self.client.get_token() != Some(token.expose_secret());
                if changed {
                    self.client.set_token(token.expose_secret().to_owned());
                }
                changed
            }
            Ok(LoginRenewal::Replaced) => {
                self.source = BearerSource::ReplacedLogin;
                false
            }
            Ok(_) | Err(_) => {
                self.renew_paused_until = Some(Instant::now() + RENEW_RETRY_DELAY);
                false
            }
        }
    }

    /// Add to a refused credential why it was not renewed, when that is because
    /// the profile no longer holds the sign-in. Other errors are unchanged.
    pub(crate) fn explain_refusal(&self, mut err: CliError) -> CliError {
        let last = match &mut err {
            CliError::OutcomeUnknown { cause, .. } => &mut **cause,
            other => other,
        };
        if let CliError::Api(api) = last
            && api.http_status == 401
            && matches!(self.source, BearerSource::ReplacedLogin)
        {
            let _ = write!(
                api.message,
                " (profile \"{}\" was signed out or now holds another login, so the login this \
                 command started with could not be renewed)",
                self.profile_name
            );
        }
        err
    }

    /// Send one chunk, once more with a renewed bearer if the first is refused.
    pub(crate) async fn send_chunk(
        &mut self,
        kind: SessionKind<'_>,
        upload_id: &str,
        order: u32,
        data: impl Into<Bytes>,
        integrity: &ChunkIntegrity,
    ) -> Result<Value, CliError> {
        let data: Bytes = data.into();
        self.renew().await;
        match self
            .send_chunk_once(kind, upload_id, order, data.clone(), integrity)
            .await
        {
            Err(e) if is_unauthorized(&e) && self.renew_after_refusal().await => {
                let may_have_arrived = upload_api::send_outcome_is_unknown(&e);
                self.send_chunk_once(kind, upload_id, order, data, integrity)
                    .await
                    .map_err(|e| upload_api::settle_attempts(e, may_have_arrived))
            }
            other => other,
        }
        .map_err(|e| self.explain_refusal(e))
    }

    async fn send_chunk_once(
        &self,
        kind: SessionKind<'_>,
        upload_id: &str,
        order: u32,
        data: Bytes,
        integrity: &ChunkIntegrity,
    ) -> Result<Value, CliError> {
        let (bearer, base) = (self.bearer(), self.api_base);
        match kind {
            SessionKind::Storage => {
                upload_api::upload_chunk(bearer, base, upload_id, order, data, integrity).await
            }
            SessionKind::WriteBack(password) => {
                upload_api::upload_chunk_with_password(
                    bearer, base, upload_id, order, data, integrity, password,
                )
                .await
            }
        }
    }

    /// Ask the server to assemble a fully sent session. When the request fails
    /// but the session is being assembled or has ended, for better or worse,
    /// its details are returned for [`Self::wait_terminal`].
    pub(crate) async fn complete(
        &mut self,
        kind: SessionKind<'_>,
        upload_id: &str,
    ) -> Result<Option<Value>, CliError> {
        self.renew().await;
        let mut result = self.complete_once(kind, upload_id).await;
        if let Err(e) = &result
            && is_unauthorized(e)
            && self.renew_after_refusal().await
        {
            result = self.complete_once(kind, upload_id).await;
        }
        let Err(e) = result else {
            return Ok(None);
        };
        match self.read_status(kind, upload_id, 0).await {
            Ok(details) if is_past_sending(session_status(&details)) => Ok(Some(details)),
            _ => Err(self.explain_refusal(e)),
        }
    }

    async fn complete_once(&self, kind: SessionKind<'_>, upload_id: &str) -> Result<(), CliError> {
        match kind {
            SessionKind::Storage => upload_api::complete_upload(&self.client, upload_id).await,
            SessionKind::WriteBack(password) => {
                upload_api::complete_upload_with_password(&self.client, upload_id, password).await
            }
        }
        .map(|_| ())
    }

    /// Read the status of a session. While a rate limit on status requests
    /// lasts, whichever session met it, this fails without sending one.
    async fn read_status(
        &mut self,
        kind: SessionKind<'_>,
        upload_id: &str,
        wait_secs: u64,
    ) -> Result<Value, CliError> {
        if let Some(until) = self.status_paused_until {
            let left = until.saturating_duration_since(Instant::now());
            if !left.is_zero() {
                return Err(CliError::RateLimit {
                    retry_after_secs: left.as_secs().max(1),
                });
            }
            self.status_paused_until = None;
        }
        let read = match kind {
            SessionKind::Storage => {
                upload_api::wait_upload_status(&self.client, upload_id, wait_secs).await
            }
            SessionKind::WriteBack(password) => {
                upload_api::wait_upload_status_with_password(
                    &self.client,
                    upload_id,
                    wait_secs,
                    password,
                )
                .await
            }
        };
        if let Err(CliError::RateLimit { retry_after_secs }) = &read {
            self.status_paused_until =
                Some(Instant::now() + Duration::from_secs(*retry_after_secs));
        }
        read
    }

    /// Wait until the session is stored or has failed, returning its details.
    ///
    /// Rate limits and transient errors are waited out for as long as the server
    /// asks; a pause that does not fit before the deadline ends the wait, and a
    /// later wait makes no request either until the rate limit is over. No
    /// request is made after the deadline.
    ///
    /// `seen` are the session details when they were just read; they count as
    /// the first answer.
    pub(crate) async fn wait_terminal(
        &mut self,
        kind: SessionKind<'_>,
        upload_id: &str,
        policy: WaitPolicy,
        seen: Option<Value>,
    ) -> Result<Value, WaitError> {
        let deadline = Instant::now() + policy.deadline;
        let mut last_status = String::new();
        if let Some(details) = seen {
            let status = session_status(&details);
            if is_terminal(status) {
                return Ok(details);
            }
            status.clone_into(&mut last_status);
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(policy.interval.min(remaining)).await;
        }
        loop {
            if let Some(until) = self.status_paused_until {
                if until >= deadline {
                    return Err(rate_limited(last_status, until));
                }
                tokio::time::sleep_until(until).await;
                self.status_paused_until = None;
            }
            self.renew().await;
            let started = Instant::now();
            if started >= deadline {
                return Err(timed_out(last_status, policy));
            }
            let hold = policy
                .long_poll
                .min(deadline.saturating_duration_since(started));
            let read = tokio::time::timeout_at(
                deadline + STATUS_REQUEST_GRACE,
                self.read_status(kind, upload_id, hold.as_secs()),
            )
            .await;
            let pause = match read {
                Ok(Ok(details)) => {
                    let status = session_status(&details);
                    if is_terminal(status) {
                        return Ok(details);
                    }
                    status.clone_into(&mut last_status);
                    policy.interval.saturating_sub(started.elapsed())
                }
                Ok(Err(e)) => {
                    if is_unauthorized(&e) && self.renew_after_refusal().await {
                        continue;
                    }
                    if matches!(e, CliError::RateLimit { .. }) {
                        let soonest = Instant::now() + policy.interval;
                        self.status_paused_until = self.status_paused_until.max(Some(soonest));
                        continue;
                    }
                    if !is_transient(&e) {
                        return Err(WaitError::Read(self.explain_refusal(e)));
                    }
                    policy.interval
                }
                Err(_elapsed) => Duration::ZERO,
            };
            if pause >= deadline.saturating_duration_since(Instant::now()) {
                return Err(timed_out(last_status, policy));
            }
            tokio::time::sleep(pause).await;
        }
    }

    /// Decide what a failed send means for its session.
    ///
    /// The session's details when the server got the whole file after all, for
    /// [`Self::wait_terminal`]. Otherwise the error, naming the session, which
    /// is cancelled unless the server may have accepted the file.
    pub(crate) async fn settle_failed_send(
        &mut self,
        kind: SessionKind<'_>,
        upload_id: &str,
        failure: SendFailure,
    ) -> Result<Value> {
        let SendFailure {
            error,
            may_have_finished,
        } = failure;
        let has_failed = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<CliError>())
            .is_some_and(upload_api::upload_has_failed);
        if has_failed {
            return Err(error.context(format!("upload {upload_id} failed and nothing was stored")));
        }
        if may_have_finished {
            match self.read_status(kind, upload_id, 0).await {
                Ok(details) => {
                    let status = session_status(&details);
                    if is_past_sending(status) {
                        return Ok(details);
                    }
                    if !matches!(status, "ready" | "uploading") {
                        return Err(error
                            .context(format!("upload {upload_id} failed (status: {status:?})")));
                    }
                    let answer_lost = error
                        .chain()
                        .find_map(|cause| cause.downcast_ref::<CliError>())
                        .is_some_and(upload_api::send_outcome_is_unknown);
                    if answer_lost {
                        return Err(error.context(format!(
                            "outcome unknown: the server did not confirm the last data of upload \
                             {upload_id}, so it was not cancelled and may still be stored. {} \
                             Do that before you upload the file again.",
                            status_hint(upload_id)
                        )));
                    }
                }
                Err(_) => {
                    return Err(error.context(format!(
                        "upload {upload_id} may or may not have been stored: its status could \
                         not be read. {}",
                        status_hint(upload_id)
                    )));
                }
            }
        }
        let note = match upload_api::cancel_upload(&self.client, upload_id).await {
            Ok(_) => format!("upload {upload_id} failed and was cancelled"),
            Err(_) => format!(
                "upload {upload_id} failed and could not be cancelled; to free its session run \
                 `fastio upload cancel {upload_id}`"
            ),
        };
        Err(error.context(note))
    }
}

/// The refresh token of the sign-in that `profile` holds, if `bearer` is its
/// access token. `None` for an API key, which does not expire.
fn stored_login(config_dir: &Path, profile: &str, bearer: Option<&str>) -> Option<SecretString> {
    let file = CredentialsFile::load(config_dir).ok()?;
    let login = file
        .get(profile)
        .filter(|c| c.expose_api_key().is_none())
        .filter(|c| bearer.is_some() && c.expose_token() == bearer)?;
    login.refresh_token.clone()
}

/// The error for a wait that reached its deadline.
fn timed_out(last_status: String, policy: WaitPolicy) -> WaitError {
    let why = match policy.deadline.as_secs() {
        // What was left of a wait shared with other uploads.
        0 => "timed out".to_owned(),
        secs => format!("timed out after {secs} seconds"),
    };
    unfinished(last_status, why)
}

/// The error for a wait that a rate limit outlasts.
fn rate_limited(last_status: String, until: Instant) -> WaitError {
    let secs = until.saturating_duration_since(Instant::now()).as_secs();
    let why = format!(
        "not waited for, because the server's rate limit allows no status check for another \
         {secs} seconds"
    );
    unfinished(last_status, why)
}

fn unfinished(last_status: String, why: String) -> WaitError {
    let status = if last_status.is_empty() {
        "unknown".to_owned()
    } else {
        last_status
    };
    WaitError::Unfinished(Unfinished { status, why })
}

/// The status in a session details response, or `""`.
pub(crate) fn session_status(details: &Value) -> &str {
    session_field(details, "status").unwrap_or("")
}

/// A string field of the session in a details response.
pub(crate) fn session_field<'v>(details: &'v Value, name: &str) -> Option<&'v str> {
    details
        .get("session")
        .and_then(|session| session.get(name))
        .or_else(|| details.get(name))
        .and_then(Value::as_str)
}

fn is_terminal(status: &str) -> bool {
    matches!(
        status,
        "stored" | "complete" | "assembly_failed" | "store_failed"
    )
}

/// Whether the session takes no more data: the server is storing the file, or
/// the session has ended.
fn is_past_sending(status: &str) -> bool {
    is_terminal(status) || matches!(status, "assemble" | "assembling" | "store" | "storing")
}

/// The last answer behind `err`, which may be wrapped as an unknown outcome.
pub(super) fn last_answer(err: &CliError) -> &CliError {
    match err {
        CliError::OutcomeUnknown { cause, .. } => cause,
        other => other,
    }
}

/// Whether the server refused the credential.
pub(crate) fn is_unauthorized(err: &CliError) -> bool {
    matches!(last_answer(err), CliError::Api(api) if api.http_status == 401)
}

/// Whether reading the status again can help after `err`.
fn is_transient(err: &CliError) -> bool {
    match err {
        CliError::Http(_) => true,
        CliError::Api(api) => api.http_status >= 500,
        other => unparseable_response_status(other).is_some_and(|status| status >= 500),
    }
}

/// Where to look for the outcome of an upload.
pub(crate) fn status_hint(upload_id: &str) -> String {
    format!("Check it with `fastio upload status {upload_id}`.")
}

/// The message for an upload that was not seen to finish.
pub(crate) fn still_processing(upload_id: &str, unfinished: &Unfinished) -> String {
    let Unfinished { status, why } = unfinished;
    format!(
        "{why}: upload {upload_id} was sent and may still finish on the server (status: \
         {status}). {}",
        status_hint(upload_id)
    )
}
