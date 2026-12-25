/// Auth command implementations for `fastio auth *`.
///
/// Handles browser login (PKCE), logout, status, email
/// verification, 2FA management, and API key management.
use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Value, json};

use fastio_cli::api;
use fastio_cli::api::auth::{
    ApiKeyScopeSpec, HINT_KEY_SCOPES_CHANGED, HINT_SESSION_SCOPES_CHANGED,
    map_scope_update_conflict,
};
use fastio_cli::auth::credentials::{CredentialsFile, StoredCredentials};
use fastio_cli::auth::loopback;
use fastio_cli::auth::pkce;
use fastio_cli::auth::token;
use fastio_cli::client::ApiClient;
use fastio_cli::config::Config;
use fastio_cli::error::CliError;
use fastio_cli::output::OutputFormat;

use super::CommandContext;

/// Execute an auth subcommand.
pub async fn execute(
    command: &AuthCommand,
    config: &Config,
    ctx: &CommandContext<'_>,
) -> Result<()> {
    match command {
        AuthCommand::Login {
            password_flags,
            no_browser,
            agent_name,
            access,
        } => {
            // Before anything else — no client, no request: the removed
            // password flags get an explanation, never a sign-in attempt.
            if *password_flags {
                anyhow::bail!(PASSWORD_LOGIN_MOVED);
            }
            let handback = if *no_browser {
                Handback::Paste {
                    read_line: read_stdin_line,
                }
            } else {
                Handback::Loopback {
                    listener: loopback::bind().await.context("browser sign-in failed")?,
                    open_browser: open_in_browser,
                    deadline: loopback::DEFAULT_DEADLINE,
                }
            };
            login_pkce(ctx, agent_name.as_deref(), *access, handback).await
        }
        AuthCommand::Logout => logout(ctx),
        AuthCommand::Signout => signout(config, ctx).await,
        AuthCommand::InvalidateAll => invalidate_all(ctx).await,
        AuthCommand::Status => status(ctx).await,
        AuthCommand::Verify { email, code } => verify(ctx, email, code.as_deref()).await,
        AuthCommand::TwoFa(cmd) => two_fa(cmd, ctx).await,
        AuthCommand::ApiKey(cmd) => api_key(cmd, ctx).await,
        AuthCommand::Check => check(ctx).await,
        AuthCommand::Session => session(ctx).await,
        AuthCommand::EmailCheck { email } => email_check(ctx, email).await,
        AuthCommand::PasswordResetRequest { email } => password_reset_request(ctx, email).await,
        AuthCommand::PasswordReset {
            code,
            password1,
            password2,
        } => password_reset(ctx, code, password1, password2).await,
        AuthCommand::Oauth(cmd) => oauth(cmd, ctx).await,
        AuthCommand::Scopes => scopes(ctx).await,
        AuthCommand::PasswordResetCheck { code } => password_reset_check(ctx, code).await,
    }
}

/// Access-mode ceiling requested at login, as asked for by `--admin`,
/// `--read-only` and `--account-settings`.
///
/// A ceiling, not a grant: the consent page may narrow what is actually
/// issued, which is why the PKCE path re-reads the granted set afterwards.
#[derive(Debug, Default, Clone, Copy)]
pub struct LoginAccess {
    /// Ask for an admin (`rwa`) access mode.
    pub admin: bool,
    /// Ask for a read-only (`r`) access mode.
    pub read_only: bool,
    /// Also ask for account settings changes (`userdetails:*:rw`).
    pub account_settings: bool,
}

impl LoginAccess {
    /// The wire form for the PKCE initiate call. `--admin` and `--read-only`
    /// are mutually exclusive at the clap layer, so at most one can be set.
    #[must_use]
    fn to_authorize_access(self) -> api::auth::AuthorizeAccess<'static> {
        let access_mode = if self.admin {
            Some("rwa")
        } else if self.read_only {
            Some("r")
        } else {
            None
        };
        api::auth::AuthorizeAccess {
            access_mode,
            account_settings: self.account_settings,
        }
    }
}

/// Auth subcommand variants.
#[derive(Clone)]
#[non_exhaustive]
pub enum AuthCommand {
    /// Log in through the browser (PKCE): a loopback callback by default, or
    /// a pasted code with `--no-browser`.
    Login {
        /// Whether the removed `--email`/`--password` flags were given. The
        /// command refuses with [`PASSWORD_LOGIN_MOVED`]; their values are
        /// never carried.
        password_flags: bool,
        /// Paste the displayed code instead of using a loopback listener.
        no_browser: bool,
        /// Agent instance label for the resulting credential.
        agent_name: Option<String>,
        /// Access-mode ceiling requested at the consent page.
        access: LoginAccess,
    },
    /// Clear stored credentials (local only).
    Logout,
    /// Server-side sign-out (revoke revocable session tokens) + local clear.
    Signout,
    /// Invalidate all sessions everywhere + local clear.
    InvalidateAll,
    /// Show authentication status.
    Status,
    /// Send or confirm email verification.
    Verify {
        /// Email address.
        email: String,
        /// Verification code (if confirming).
        code: Option<String>,
    },
    /// 2FA subcommands.
    TwoFa(TwoFaCommand),
    /// API key subcommands.
    ApiKey(ApiKeyCommand),
    /// Verify token validity.
    Check,
    /// Show session info from stored credentials.
    Session,
    /// Check email availability.
    EmailCheck {
        /// Email to check.
        email: String,
    },
    /// Request a password reset.
    PasswordResetRequest {
        /// Email address.
        email: String,
    },
    /// Complete a password reset.
    PasswordReset {
        /// Reset code.
        code: String,
        /// New password.
        password1: String,
        /// Confirm new password.
        password2: String,
    },
    /// OAuth session subcommands.
    Oauth(OauthCommand),
    /// Token scope introspection.
    Scopes,
    /// Check password reset code validity.
    PasswordResetCheck {
        /// Reset code to check.
        code: String,
    },
}

/// 2FA subcommand variants.
#[derive(Clone)]
#[non_exhaustive]
pub enum TwoFaCommand {
    /// Enable 2FA on a channel.
    Setup {
        /// Channel: sms, totp, or whatsapp.
        channel: String,
    },
    /// Verify a 2FA code.
    Verify {
        /// The 2FA verification code.
        code: String,
    },
    /// Disable 2FA.
    Disable {
        /// 2FA verification token.
        token: String,
    },
    /// Check 2FA status.
    Status,
    /// Send a 2FA code on a channel.
    Send {
        /// Channel: sms, totp, or whatsapp.
        channel: String,
    },
    /// Verify TOTP setup.
    VerifySetup {
        /// The TOTP verification token.
        token: String,
    },
}

/// API key subcommand variants.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ApiKeyCommand {
    /// Create a new API key.
    Create {
        /// Key label / memo.
        name: Option<String>,
        /// Scopes (JSON array string).
        scopes: Option<String>,
        /// Agent / application name for tracking.
        agent_name: Option<String>,
        /// Expiration datetime (strtotime-compatible).
        expires: Option<String>,
        /// Structured scope selectors (mutually exclusive with `scopes`).
        scope_spec: ApiKeyScopeSpec,
    },
    /// List all API keys.
    List,
    /// Delete an API key by ID.
    Delete {
        /// The API key ID.
        key_id: String,
    },
    /// Get API key details.
    Get {
        /// The API key ID.
        key_id: String,
    },
    /// Update an API key.
    Update {
        /// The API key ID.
        key_id: String,
        /// New label.
        name: Option<String>,
        /// New scopes.
        scopes: Option<String>,
        /// New agent / application name.
        agent_name: Option<String>,
        /// New expiration datetime (empty string clears).
        expires: Option<String>,
        /// Structured scope selectors (mutually exclusive with `scopes`).
        scope_spec: ApiKeyScopeSpec,
    },
}

/// OAuth session subcommand variants.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum OauthCommand {
    /// List OAuth sessions.
    List,
    /// Get OAuth session details.
    Details {
        /// Session ID.
        session_id: String,
    },
    /// Rename a session's display labels.
    Rename {
        /// Session ID.
        session_id: String,
        /// New device name (empty string clears).
        device_name: Option<String>,
        /// New agent name (empty string clears).
        agent_name: Option<String>,
    },
    /// Narrow a session's granted scopes (narrower-or-equal only).
    Narrow {
        /// Session ID.
        session_id: String,
        /// Replacement scopes (JSON array string).
        scopes: Option<String>,
        /// Structured scope selectors (mutually exclusive with `scopes`).
        scope_spec: ApiKeyScopeSpec,
    },
    /// Revoke a single session.
    Revoke {
        /// Session ID.
        session_id: String,
    },
    /// Revoke all sessions.
    RevokeAll {
        /// Session ID to keep active while revoking all others.
        exclude_current: Option<String>,
    },
}

/// Environment variable naming the agent instance behind a sign-in.
const AGENT_NAME_ENV: &str = "FASTIO_AGENT_NAME";

/// Resolve the agent label for a sign-in: `--agent-name`, else
/// `FASTIO_AGENT_NAME`, else nothing.
///
/// The env var matters more than the flag here. A fleet is typically several
/// agent processes on one machine sharing one credential — the default
/// resolves them all to a single identity — and per-process environment is the
/// one place an operator can distinguish them without rewriting each command.
///
/// Blank is treated as absent, so `FASTIO_AGENT_NAME=""` does not send an empty
/// label the server would have to interpret.
fn resolve_agent_name(flag: Option<&str>) -> Option<String> {
    let from_flag = flag
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(ToOwned::to_owned);
    from_flag.or_else(|| {
        std::env::var(AGENT_NAME_ENV)
            .ok()
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty())
    })
}

/// Error for the removed `--email`/`--password` login flags.
const PASSWORD_LOGIN_MOVED: &str = "Password sign-in moved to the browser: run `fastio auth login`. \
     For automation, use an API key.";

/// How the browser hands the authorization code back to `auth login`.
enum Handback {
    /// Default: the browser is redirected to a bound `127.0.0.1` listener.
    Loopback {
        /// The listener, bound BEFORE authorizing so the redirect URI names
        /// the port that is actually listening.
        listener: loopback::LoopbackListener,
        /// Opens the sign-in page. Failure is the opener's to ignore: the
        /// URL is always printed too.
        open_browser: fn(&str),
        /// Absolute deadline for the browser handback.
        deadline: Duration,
    },
    /// `--no-browser`: the page displays the code and the user pastes it.
    Paste {
        /// Reads one line of input (`""` at end of input).
        read_line: fn() -> std::io::Result<String>,
    },
}

/// Open `url` in the default browser, ignoring failure (the URL is printed).
///
/// Detached, so a launcher that blocks until the browser exits cannot delay
/// the loopback wait that starts after it.
fn open_in_browser(url: &str) {
    let _ = open::that_detached(url);
}

/// Read one line from stdin; `""` at end of input.
fn read_stdin_line() -> std::io::Result<String> {
    use std::io::BufRead as _;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line)
}

/// Check the server-supplied sign-in page before printing or opening it.
///
/// The URL is used as the server built it — never constructed or amended
/// here. A server without browser sign-in sends none, and that is an error
/// rather than a reason to guess one.
pub(crate) fn checked_login_url(login_url: Option<&str>) -> Result<&str> {
    let Some(login_url) = login_url.map(str::trim).filter(|u| !u.is_empty()) else {
        anyhow::bail!(
            "server does not support browser sign-in yet (no login_url); update the server \
             or try again later"
        );
    };
    if login_url.chars().any(char::is_control) {
        anyhow::bail!("refusing the server's sign-in URL: it contains control characters");
    }
    let parsed = url::Url::parse(login_url)
        .map_err(|_| anyhow::anyhow!("refusing the server's sign-in URL: it is not a valid URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("refusing the server's sign-in URL: only http(s) URLs can be opened");
    }
    Ok(login_url)
}

/// The `pkce` credentials to store for a completed token exchange: access
/// token, refresh token, expiry, and the granted scopes.
pub(crate) fn pkce_credentials(token_resp: &api::types::PkceTokenResponse) -> StoredCredentials {
    StoredCredentials {
        token: Some(SecretString::from(token_resp.access_token.clone())),
        refresh_token: token_resp.refresh_token.clone().map(SecretString::from),
        api_key: None,
        // An overflowing server lifetime is stored as no known expiry rather
        // than wrapping into a bogus timestamp.
        expires_at: chrono::Utc::now()
            .timestamp()
            .checked_add(token_resp.expires_in),
        user_id: None,
        email: None,
        auth_method: Some("pkce".to_owned()),
        // The granted entity array, normalized to the server's string form by
        // `deserialize_optional_scopes`: a string arrives as received, an array
        // is re-encoded to the same rendering, and a blank one reads as absent
        // rather than erasing a real grant.
        scopes: token_resp.scopes.clone(),
    }
}

/// Log in through the browser (PKCE).
///
/// One flow for both handbacks: authorize with the handback's redirect URI,
/// show (and, for loopback, open) the server's `login_url`, receive the code,
/// exchange it with the IDENTICAL redirect URI, and store `pkce` credentials.
async fn login_pkce(
    ctx: &CommandContext<'_>,
    agent_name: Option<&str>,
    access: LoginAccess,
    handback: Handback,
) -> Result<()> {
    let client = ApiClient::new(ctx.api_base, None).context("failed to create API client")?;

    let challenge = pkce::generate_challenge().context("failed to generate PKCE challenge")?;

    let agent_name = resolve_agent_name(agent_name);

    // The token exchange must repeat this exact string: the server matches the
    // authorize and exchange redirect URIs exactly.
    let redirect_uri = match &handback {
        Handback::Loopback { listener, .. } => listener.redirect_uri().to_owned(),
        Handback::Paste { .. } => pkce::PKCE_REDIRECT_URI.to_owned(),
    };
    let display_code = matches!(handback, Handback::Paste { .. });

    let auth_resp = api::auth::pkce_authorize(
        &client,
        pkce::PKCE_CLIENT_ID,
        &challenge.code_challenge,
        &challenge.state,
        &redirect_uri,
        agent_name.as_deref(),
        access.to_authorize_access(),
        display_code,
    )
    .await
    .context("failed to initiate PKCE authorization")?;

    let login_url = checked_login_url(auth_resp.login_url.as_deref())?;

    let code = match handback {
        Handback::Loopback {
            listener,
            open_browser,
            deadline,
        } => {
            eprintln!("Opening your browser to sign in. If it does not open, visit:");
            eprintln!("  {login_url}");
            eprintln!("Remote/SSH session? Rerun with --no-browser");
            open_browser(login_url);
            match listener.wait(challenge.state.clone(), deadline).await {
                Ok(loopback::LoopbackOutcome::Code(code)) => code,
                Ok(loopback::LoopbackOutcome::Denied) => anyhow::bail!("sign-in was declined"),
                Ok(_) => anyhow::bail!(
                    "sign-in did not complete in the browser; run `fastio auth login` again"
                ),
                Err(loopback::LoopbackError::Expired) => {
                    anyhow::bail!("sign-in timed out; run `fastio auth login` again")
                }
                Err(e) => return Err(e).context("browser sign-in failed"),
            }
        }
        Handback::Paste { read_line } => {
            eprintln!("Open this URL in a browser to sign in, then paste the code it shows:");
            eprintln!("  {login_url}");
            prompt_for_code(read_line)?
        }
    };

    let token_resp = api::auth::pkce_token_exchange(
        &client,
        code.expose_secret(),
        &challenge.code_verifier,
        pkce::PKCE_CLIENT_ID,
        &redirect_uri,
    )
    .await
    .context("failed to exchange authorization code for tokens")?;

    let creds = pkce_credentials(&token_resp);

    let mut creds_file =
        CredentialsFile::load(ctx.config_dir).context("failed to load credentials")?;
    creds_file
        .set(ctx.profile_name, creds, ctx.config_dir)
        .context("failed to save credentials")?;

    // `--admin` asks for a CEILING; the consent page decides. A login that
    // silently came back without admin would surface much later as a 403 on
    // the first admin operation, so confirm it once, here, while the user is
    // still looking. Never fatal — the login itself succeeded.
    // `--quiet` suppresses the WARNING, never the check. Quiet is an OUTPUT
    // flag: it must change what the command prints and nothing else, so the
    // introspection runs identically in both modes and only the printing is
    // conditional. It leaves no record either way — under `--quiet` the
    // refusal simply is not reported.
    if access.admin
        // Nothing in this block may fail the command: the credential is
        // already stored and works, so a client that will not build here is
        // one more reason to stay silent, never to exit non-zero.
        && let Ok(confirm_client) =
            ApiClient::new(ctx.api_base, Some(token_resp.access_token.clone()))
        && let Some(warning) = admin_grant_notice(&confirm_client, ctx.output.quiet).await
    {
        eprintln!("{} {warning}", "warning:".yellow().bold());
    }

    let value = json!({
        "status": "authenticated",
        "auth_method": "pkce",
        "expires_in": token_resp.expires_in,
        "profile": ctx.profile_name,
    });

    ctx.output.render(&value)?;
    Ok(())
}

/// Prompt for the code the sign-in page displays (`--no-browser`).
///
/// Empty input or end of input is an error, so no exchange is attempted.
fn prompt_for_code(read_line: fn() -> std::io::Result<String>) -> Result<SecretString> {
    use std::io::Write as _;

    eprint!("Authorization code: ");
    std::io::stderr().flush()?;

    let line = read_line().context("failed to read authorization code from stdin")?;
    let code = line.trim();
    if code.is_empty() {
        anyhow::bail!("no authorization code provided");
    }
    Ok(SecretString::from(code.to_owned()))
}

/// The post-login admin confirmation, with `--quiet` applied to the OUTPUT
/// only.
///
/// The introspection call runs either way so that the login's side effects are
/// the SAME in both modes: `--quiet` then changes only what is printed, never
/// what the command does. Branching on it would make the quiet path a
/// different command that happens to share a name, and the one visible
/// difference — the warning — is suppressed here rather than upstream.
async fn admin_grant_notice(client: &ApiClient, quiet: bool) -> Option<String> {
    let warning = admin_grant_warning(client).await;
    if quiet { None } else { warning }
}

/// Read back what the consent page actually granted, returning the warning
/// text when `--admin` was asked for and not given.
///
/// Returns `None` when admin is confirmed. Never returns an error: the
/// credential is already stored and works, so a failed introspection is worth
/// a softer word, not a non-zero exit.
async fn admin_grant_warning(client: &ApiClient) -> Option<String> {
    match api::auth::scopes(client).await {
        // Only an explicit `admin: true` confirms the ceiling. A missing or
        // wrong-typed field is UNCONFIRMED, not confirmed: reading it as "fine"
        // would report success for a login that never got admin.
        Ok(body) => match body.get("admin").and_then(Value::as_bool) {
            Some(true) => None,
            Some(false) => Some(
                "admin access was requested but the consent page did not grant it. \
                 Run `fastio auth scopes` to see what this login actually holds."
                    .to_owned(),
            ),
            None => Some(
                "admin access was requested but could not be confirmed (the scope \
                 introspection did not report it). \
                 Run `fastio auth scopes` to see what this login actually holds."
                    .to_owned(),
            ),
        },
        Err(e) => Some(format!(
            "admin access was requested but could not be confirmed ({e}). \
             Run `fastio auth scopes` to see what this login actually holds."
        )),
    }
}

/// Clear stored credentials for the active profile.
fn logout(ctx: &CommandContext<'_>) -> Result<()> {
    let mut creds_file =
        CredentialsFile::load(ctx.config_dir).context("failed to load credentials")?;
    creds_file
        .remove(ctx.profile_name, ctx.config_dir)
        .context("failed to clear credentials")?;

    let value = json!({
        "status": "logged_out",
        "profile": ctx.profile_name,
    });
    ctx.output.render(&value)?;
    Ok(())
}

/// Sign out server-side (invalidate the user's revocable sessions), then
/// clear local credentials for the active profile.
///
/// Best-effort when the credential cannot revoke its own session: a dead-bearer
/// 401 or a read-only 403 — or a stored token already expired client-side —
/// still clears local credentials, so a profile never wedges in a signed-in
/// state. The rendered `server_signout_completed` field reports which path was
/// taken.
///
/// The profile's credentials are revoked and cleared ONLY when that profile
/// supplied the bearer. With a `--token` / env bearer the server call is still
/// made, but the stored credentials are left alone and the output says so. The
/// two refusal arms additionally require the request to have gone to the
/// profile's own API base.
///
/// A profile with no usable credential signs out locally without a server call.
async fn signout(config: &Config, ctx: &CommandContext<'_>) -> Result<()> {
    let env_token = std::env::var("FASTIO_TOKEN").ok();
    let env_key = std::env::var("FASTIO_API_KEY").ok();
    signout_with_env(config, ctx, env_token.as_deref(), env_key.as_deref()).await
}

/// [`signout`] with the two environment credentials passed in rather than read
/// from the process environment.
///
/// Mirrors [`token::resolve_token_with_env`], for the same reason: those two
/// variables decide both which credential is sent AND whether the best-effort
/// local clear may fire, so a test that lets them come from the ambient process
/// environment is really testing whatever the runner inherited. The public
/// wrapper reads the environment once; this takes the values.
async fn signout_with_env(
    config: &Config,
    ctx: &CommandContext<'_>,
    env_token: Option<&str>,
    env_key: Option<&str>,
) -> Result<()> {
    let SignOutTarget {
        bearer,
        login,
        from_profile: profile_supplied_bearer,
    } = sign_out_target(ctx, env_token, env_key)?;
    // A stored token that is already expired client-side can never reach the
    // server (resolution refuses to send it) — the sign-out intent is still
    // satisfiable locally, so clear the profile instead of wedging it. The
    // `Auth` variant only ever originates from stored-profile expiry (flag
    // and env bearers return earlier in the precedence chain).
    let resolved = match bearer {
        Ok(r) => r,
        Err(CliError::Auth(_)) => {
            // The ACCESS token lapsed, which is precisely when the refresh token
            // matters most: it is the long-lived half and it is still live.
            // Revocation is unauthenticated, so an expired bearer cannot block
            // it — this path must revoke too, or the expiry case silently keeps
            // a decade-valid credential alive.
            let refresh_revoked = revoke_refresh_token(ctx, login.as_ref()).await;
            return clear_and_render(ctx, login.as_ref(), false, refresh_revoked, None);
        }
        Err(e) => return Err(e).context("failed to resolve token"),
    };
    let Some(t) = resolved else {
        let refresh_revoked = revoke_refresh_token(ctx, login.as_ref()).await;
        return clear_and_render(
            ctx,
            login.as_ref(),
            false,
            refresh_revoked,
            Some(&format!(
                "warning: profile \"{}\" had no usable credentials, so there was no server-side \
                 session to sign out of",
                ctx.profile_name
            )),
        );
    };

    let client = ApiClient::new(ctx.api_base, Some(t)).context("failed to create API client")?;

    // A dead-bearer 401 still clears local credentials — but ONLY when the
    // bearer came from the profile store (a dead `--token`/env token must
    // never wipe stored credentials it did not come from) AND the request
    // went to the profile's own API base (a foreign `--api-base` 401 says
    // nothing about the credential's validity on its real server). Any other
    // error (network, 5xx, 429) propagates without touching local state so
    // the user can retry. (`invalidate-all` stays strict on 401 entirely: a
    // dead caller key there means the account-wide invalidation did NOT
    // happen, and clearing local state would mask that failure.)
    // Revoke the OAuth refresh token BEFORE the session sign-out, and before
    // local credentials are cleared — once they are gone the token value is
    // unrecoverable and the server-side grant would outlive the "sign out"
    // silently. Per the published API docs, sign-out does not touch OAuth
    // tokens and callers must always revoke on logout; honouring only the first
    // half leaves a signed-out profile with a long-lived refresh token alive
    // (the doc's own example expires ten years out).
    //
    // The order matters for a browser login: sign-out does not end an OAuth
    // grant, and refuses one with narrow scopes. Revoking first ends the login
    // whatever its scopes, and the sign-out then answers that it is revoked.
    //
    // Per RFC 7009 the endpoint always answers success and is unauthenticated,
    // so there is nothing to learn from the result and nothing to gate on it —
    // a failure here must NOT block the sign-out that follows (the published
    // API docs: clear local storage regardless of the response).
    let refresh_revoked = if profile_supplied_bearer {
        revoke_refresh_token(ctx, login.as_ref()).await
    } else {
        None
    };

    // A read-only credential is REFUSED (403) rather than found dead, and the
    // recovery differs enough to be worth its own sentence — so the warning
    // text travels with the outcome instead of being re-derived downstream.
    let mut local_only_warning: Option<String> = None;
    let server_signout_completed = match api::auth::sign_out(&client).await {
        Ok(_) => true,
        // The revocation above ended this login, so there is none left to end.
        Err(ref err)
            if refresh_revoked == Some(true)
                && dead_session_401(err)
                && config.api_base(None, Some(ctx.profile_name)) == ctx.api_base =>
        {
            true
        }
        Err(ref err)
            if (dead_session_401(err) || read_only_signout_refusal(err))
                && profile_supplied_bearer
                && config.api_base(None, Some(ctx.profile_name)) == ctx.api_base =>
        {
            if read_only_signout_refusal(err) {
                local_only_warning = Some(read_only_signout_warning(err));
            }
            false
        }
        Err(e) => return Err(e).context("sign-out failed"),
    };

    if !profile_supplied_bearer {
        ctx.output.render(&json!({
            "status": "signed_out",
            "server_signout_completed": server_signout_completed,
            "stored_credentials_cleared": false,
            "message": stored_credentials_kept(ctx.profile_name),
        }))?;
        return Ok(());
    }

    clear_and_render(
        ctx,
        login.as_ref(),
        server_signout_completed,
        refresh_revoked,
        local_only_warning.as_deref(),
    )
}

/// What a sign-out acts on.
struct SignOutTarget {
    /// The bearer to send, as [`token::resolve_token_with_env`] resolves it.
    bearer: Result<Option<String>, CliError>,
    /// The login the profile held. Only this one is revoked and removed, not
    /// one that replaces it during the requests.
    login: Option<StoredCredentials>,
    /// Whether `bearer` is the credential of `login`.
    from_profile: bool,
}

/// Resolve the bearer, its origin and the profile's login from one read of the
/// credentials file. With two reads, a renewal in between would make the
/// profile's own bearer look like someone else's.
fn sign_out_target(
    ctx: &CommandContext<'_>,
    env_token: Option<&str>,
    env_key: Option<&str>,
) -> Result<SignOutTarget> {
    let file = CredentialsFile::load(ctx.config_dir).context("failed to load credentials")?;
    let from_profile = bearer_from_store(ctx.flag_token, env_token, env_key);
    let bearer = if from_profile {
        token::resolve_from_profile(&file, ctx.profile_name)
    } else {
        token::resolve_token_with_env(
            ctx.flag_token,
            env_token,
            env_key,
            ctx.profile_name,
            ctx.config_dir,
        )
    };
    Ok(SignOutTarget {
        bearer,
        login: file.get(ctx.profile_name).cloned(),
        from_profile,
    })
}

/// The output message for an operation that ran with a credential the profile
/// did not supply.
fn stored_credentials_kept(profile: &str) -> String {
    format!(
        "The credential used did not come from profile \"{profile}\", so that profile's stored \
         credentials were not changed."
    )
}

/// The stderr line for a sign-out that was refused because the credential is
/// read-only.
///
/// It REPLACES the default "already invalid" wording, which names the wrong
/// cause: the credential works, it simply may not write. It also carries the
/// refusal's own `hint:` line — the refusal never reaches the render layer (the
/// command exits `0`), so this is the only place that advice can be seen at
/// all, and without it a read-only sign-out looks like an unexplained partial
/// success.
fn read_only_signout_warning(err: &CliError) -> String {
    let mut warning = "warning: this credential is read-only, so it cannot revoke its own \
         server-side session; local credentials were cleared anyway"
        .to_owned();
    if let Some(hint) = err.suggestion() {
        // Every `scope_write_required` hint ends by pointing at `fastio auth
        // scopes`, which reads the CURRENT credential — and by the time this
        // line prints, `clear_and_render` has already deleted it. Forwarded
        // whole, the hint contradicts the sentence above it and sends the
        // reader to a command that can no longer authenticate.
        let applicable = hint
            .split_once("Run `fastio auth scopes`")
            .map_or(hint, |(head, _)| head.trim_end());
        warning.push_str("\nhint: ");
        warning.push_str(applicable);
    }
    warning
}

/// Revoke the OAuth refresh token of `login`, best-effort.
///
/// Returns `None` when it has no refresh token (an API-key or
/// password profile — nothing to revoke), `Some(true)` on a completed call and
/// `Some(false)` when the call itself failed. The caller must NOT gate sign-out
/// on the result: RFC 7009 makes the response uninformative by design, and a
/// network failure here is no reason to leave the user signed in locally.
async fn revoke_refresh_token(
    ctx: &CommandContext<'_>,
    login: Option<&StoredCredentials>,
) -> Option<bool> {
    let refresh = login?.expose_refresh_token()?;
    if refresh.trim().is_empty() {
        return None;
    }
    // Unauthenticated endpoint — build a bare client rather than reusing the
    // bearer one, so a dead access token cannot stop the revocation.
    let client = ApiClient::new(ctx.api_base, None).ok()?;
    Some(
        api::auth::oauth_revoke_token(&client, refresh)
            .await
            .is_ok(),
    )
}

/// Shared tail of the `signout` paths: drop `login` from the profile, unless
/// another login replaced it, and render the outcome. `server_signout_completed: false` means local
/// credentials were cleared without a completed server-side sign-out (the
/// credential was already dead or expired); a stderr warning says so.
fn clear_and_render(
    ctx: &CommandContext<'_>,
    login: Option<&StoredCredentials>,
    server_signout_completed: bool,
    refresh_revoked: Option<bool>,
    local_only_warning: Option<&str>,
) -> Result<()> {
    let replaced = clear_login(ctx, login)?;

    if !server_signout_completed {
        // A caller-supplied line REPLACES the default: the default names the
        // wrong cause for a live-but-read-only credential, and telling someone
        // their working credential was "already invalid" sends them off to
        // re-issue a key that is perfectly fine.
        if let Some(warning) = local_only_warning {
            eprintln!("{warning}");
        } else {
            eprintln!(
                "warning: this profile's credentials were already invalid (revoked, lapsed, or \
                 expired); local credentials were cleared without a server-side sign-out"
            );
        }
    }

    if refresh_revoked == Some(false) {
        eprintln!(
            "warning: the OAuth refresh token could not be revoked server-side; local \
             credentials were still cleared. Sign in again, find the session with \
             `fastio auth oauth list` and revoke it with `fastio auth oauth revoke <session_id>`."
        );
    }

    let mut value = json!({
        "status": "signed_out",
        "profile": ctx.profile_name,
        "server_signout_completed": server_signout_completed,
    });
    // Emitted only when there WAS a refresh token, so the common shape is
    // unchanged for API-key and password profiles.
    if let Some(revoked) = refresh_revoked {
        value["oauth_refresh_revoked"] = json!(revoked);
    }
    if replaced {
        value["stored_credentials_cleared"] = json!(false);
        value["message"] = json!(newer_login_kept(ctx.profile_name));
    }
    ctx.output.render(&value)?;
    Ok(())
}

/// Remove `login` from the profile. Returns whether the profile holds another
/// login instead, which is kept.
fn clear_login(ctx: &CommandContext<'_>, login: Option<&StoredCredentials>) -> Result<bool> {
    if let Some(login) = login
        && CredentialsFile::remove_login(ctx.config_dir, ctx.profile_name, login)
            .context("failed to clear credentials")?
    {
        return Ok(false);
    }
    let file = CredentialsFile::load(ctx.config_dir).context("failed to load credentials")?;
    Ok(file.get(ctx.profile_name).is_some())
}

/// The output message when the profile got another login during a sign-out.
fn newer_login_kept(profile: &str) -> String {
    format!(
        "Profile \"{profile}\" was signed in again meanwhile, so its new stored credentials were \
         kept."
    )
}

/// Map a `check_token` failure to the `reason` (and optional `message`) that
/// `auth status` reports.
///
/// **Do NOT collapse everything that is not `10587` into `token_invalid`.**
/// Several 401s mean the credential is VALID and merely not permitted for this
/// call, and reporting those as invalid is a lie the user acts on. `10175` in
/// particular is exactly what a `twofactor`-scoped token receives before 2FA is
/// completed, so classifying it as invalid tells a mid-2FA user their token is
/// dead and steers them at a re-login that spends another counted attempt.
///
/// This is one of several paths that could classify on HTTP status (or on a
/// single code) *before* [`ApiError::suggestion`] is ever consulted. Extracted
/// from the command body so it is unit-testable — the mapping has no coverage
/// while it lives inline.
fn status_reason(err: &CliError) -> (&'static str, Option<&'static str>) {
    match err {
        CliError::Api(api) if api.code == 10_587 => (
            "account_not_validated",
            Some(
                "Account email has not been verified. Run `fastio auth verify --email <your-email>` to resend the verification email.",
            ),
        ),
        CliError::Api(api) if api.code == 10_175 => (
            "token_scope_insufficient",
            Some(
                "This credential is valid but its scope does not cover this check. If you signed in to a 2FA-enabled account, finish verifying: `fastio auth 2fa verify --code <CODE>`.",
            ),
        ),
        _ => ("token_invalid", None),
    }
}

/// Codes that PROVE the presented bearer is dead — the only ones that may cause
/// [`clear_and_render`] to delete a stored credential.
///
/// **Measured 2026-08-24**, not assumed:
/// - `10011` — a genuinely REVOKED key. Minted a key, confirmed it worked
///   (HTTP 200), deleted it, called again: `401` / `10011`.
/// - `10001` — a malformed / unparseable bearer (garbage token), measured
///   earlier the same way.
/// - `189723` — the browser login behind the token was revoked. The API
///   documents it as final: sign in again, do not retry.
///
/// All mean "there is no live credential here", which is the only justification
/// for destroying local state.
const DEAD_BEARER_CODES: &[u32] = &[10_001, 10_011, 189_723];

/// True when the API proved the bearer itself is dead — the gate on `signout`'s
/// destructive local clear.
///
/// # This is a POSITIVE allowlist, and that inversion is the point
///
/// It used to be a NEGATIVE exclusion list: *every* HTTP 401 meant "dead session,
/// wipe the stored credential" unless a code was explicitly excluded. Three codes
/// had been excluded one at a time, each after someone noticed a specific
/// misfire — `10545`, `115069`, then `10175`.
///
/// **The structural problem: that list can only ever be as complete as the
/// failures already discovered.** A concrete path — a stored agent profile
/// calling `POST /user/auth/sign-out/` gets `401` / `261844` from the
/// containment gate, sails past every exclusion, and the client **deletes a
/// still-live key while telling the user it was revoked or expired.** A fourth
/// exclusion would fix that one case and leave the class open.
///
/// Inverted, the failure direction flips: an unknown or bodyless 401 now
/// PRESERVES the credential and surfaces the error, instead of destroying state
/// on a code nobody has classified yet. For an irreversible local delete, being
/// wrong in the direction of "keep it and tell the user" costs a confused
/// message; being wrong the other way costs the credential.
///
/// Consequence worth stating: a genuinely dead session whose code is NOT in
/// [`DEAD_BEARER_CODES`] no longer auto-clears — the user is shown the real
/// error and can run `fastio auth logout`. That is the intended trade.
///
/// The status check stays: `10175` moves to HTTP 403, where this predicate
/// cannot match anyway. Stranding local state there is the DESIRED behaviour,
/// not a second failure mode.
fn dead_session_401(err: &CliError) -> bool {
    matches!(
        err,
        CliError::Api(e) if e.http_status == 401 && DEAD_BEARER_CODES.contains(&e.code)
    )
}

/// `ERROR_SCOPE_WRITE_REQUIRED` — a read-only credential refused a
/// user-anchored mutation. Keyed alongside the `reason` because a refusal that
/// arrives WITHOUT the `params` object still carries its code.
const SCOPE_WRITE_REQUIRED_CODE: u32 = 10_770;

/// True when sign-out was refused because the credential itself is read-only.
///
/// This is NOT a dead credential — it is a live one that may not revoke its own
/// session, and no retry with it can ever succeed. Treating it as fatal would
/// wedge a read-only profile in a permanently signed-in state: the user asks to
/// sign out, is told 403, and the local credential stays on disk forever. So it
/// joins [`dead_session_401`] on the best-effort path — local credentials are
/// cleared, `server_signout_completed` reports `false`, and the refusal's own
/// recovery hint is printed so the read-only grant is not a silent surprise.
///
/// The GATES on that clear are unchanged and still apply: the bearer must have
/// come from the profile store, and the request must have gone to the profile's
/// own API base.
fn read_only_signout_refusal(err: &CliError) -> bool {
    matches!(
        err,
        CliError::Api(e)
            if e.http_status == 403
                && (e.code == SCOPE_WRITE_REQUIRED_CODE
                    || e.field_reason() == Some("scope_write_required"))
    )
}

/// True when the active bearer was resolved from the profile store — i.e. NOT
/// supplied via `--token` or the `FASTIO_TOKEN` / `FASTIO_API_KEY` env vars.
/// Mirrors `token::resolve_token` precedence exactly (empty strings are
/// ignored, same as resolution). Gates `signout`'s clear-on-401 path: a dead
/// flag/env token must never wipe stored credentials it did not come from.
fn bearer_from_store(
    flag_token: Option<&str>,
    env_token: Option<&str>,
    env_key: Option<&str>,
) -> bool {
    let present = |v: Option<&str>| v.is_some_and(|s| !s.is_empty());
    !present(flag_token) && !present(env_token) && !present(env_key)
}

/// Does the profile's stored grant describe the credential `auth status`
/// actually reported on?
///
/// [`bearer_from_store`] rules out a `--token` / env bearer. With nothing to
/// resolve at all, the payload is `authenticated: false`, and a `scopes` key
/// there would claim a grant for a credential the command could not find.
///
/// So the grant is reported only when the profile itself supplied the bearer —
/// and that is decided by IDENTITY, not by presence. "The profile holds some
/// credential" is a weaker claim than "the profile holds THIS one": between
/// resolution and this check another invocation can replace the profile's
/// credential. Comparing the resolved bearer against the record's own values
/// closes that window.
fn stored_scopes_describe_bearer(
    from_store: bool,
    resolved: Option<&str>,
    stored: Option<&StoredCredentials>,
) -> bool {
    let (Some(bearer), Some(stored)) = (resolved, stored) else {
        return false;
    };
    from_store && (stored.expose_api_key() == Some(bearer) || stored.expose_token() == Some(bearer))
}

/// Invalidate every login session for the user (sign out everywhere), then
/// clear the active profile's credentials if that profile supplied the bearer.
async fn invalidate_all(ctx: &CommandContext<'_>) -> Result<()> {
    let env_token = std::env::var("FASTIO_TOKEN").ok();
    let env_key = std::env::var("FASTIO_API_KEY").ok();
    let mut target = sign_out_target(ctx, env_token.as_deref(), env_key.as_deref())?;
    // Only this login is renewed and ended. Another account may sign in to the
    // profile meanwhile.
    if target.from_profile
        && let Some(login) = &target.login
        && login.api_key.is_none()
        && login.token.is_some()
        && let Some(refresh_token) = &login.refresh_token
    {
        let renewal = token::renew_login(
            ctx.api_base,
            ctx.profile_name,
            ctx.config_dir,
            refresh_token,
        )
        .await
        .context("failed to renew the stored login")?;
        match renewal {
            token::LoginRenewal::Current { token, .. } => {
                target.bearer = Ok(Some(
                    secrecy::ExposeSecret::expose_secret(&token).to_owned(),
                ));
            }
            token::LoginRenewal::Replaced => anyhow::bail!(
                "profile \"{}\" was signed out or signed in again meanwhile, so no session was \
                 ended. Run the command again to end the sessions of the login it holds now.",
                ctx.profile_name
            ),
            // The stored token is used as it is: it may not have expired yet.
            _ => {}
        }
    }
    let t = target
        .bearer
        .context("failed to resolve token")?
        .ok_or_else(|| anyhow::anyhow!(token::missing_credentials(ctx.profile_name)))?;
    let client = ApiClient::new(ctx.api_base, Some(t)).context("failed to create API client")?;

    api::auth::invalidate_all(&client)
        .await
        .context("session invalidation failed")?;

    let mut value = json!({
        "status": "all_sessions_invalidated",
        "profile": ctx.profile_name,
        "still_valid": "API keys and the logins of connected apps, including `fastio` on other \
                        computers. End those with `fastio auth api-key delete` and `fastio auth \
                        oauth revoke-all`.",
    });
    if target.from_profile {
        // The call above does not reach this browser sign-in, which would stay
        // valid on the server after its only copy is removed here.
        if let Some(revoked) = revoke_refresh_token(ctx, target.login.as_ref()).await {
            value["refresh_token_revoked"] = json!(revoked);
        }
        if clear_login(ctx, target.login.as_ref())? {
            value["stored_credentials_cleared"] = json!(false);
            value["message"] = json!(newer_login_kept(ctx.profile_name));
        }
    } else {
        value["stored_credentials_cleared"] = json!(false);
        value["message"] = json!(stored_credentials_kept(ctx.profile_name));
    }
    ctx.output.render(&value)?;
    Ok(())
}

/// Show authentication status.
async fn status(ctx: &CommandContext<'_>) -> Result<()> {
    let resolved = token::resolve_token(ctx.flag_token, ctx.profile_name, ctx.config_dir)
        .context("failed to resolve token")?;

    let creds_file = CredentialsFile::load(ctx.config_dir).context("failed to load credentials")?;
    let stored = creds_file.get(ctx.profile_name);

    // The client whose bearer passed `check_token`, kept for the best-effort
    // service account lookup below. `None` whenever the check did not succeed.
    let mut checked_client: Option<ApiClient> = None;
    let value = if let Some(t) = &resolved {
        // Try to validate the token
        let client =
            ApiClient::new(ctx.api_base, Some(t.clone())).context("failed to create API client")?;

        match api::auth::check_token(&client).await {
            Ok(check) => {
                checked_client = Some(client);
                json!({
                    "authenticated": true,
                    "user_id": check.id,
                    "email": stored.and_then(|s| s.email.clone()),
                    "auth_method": stored.and_then(|s| s.auth_method.clone()),
                    "expires_at": stored.and_then(|s| s.expires_at),
                    "expired": stored.and_then(|s| s.expires_at).map(|t| token::is_expired(Some(t))),
                    "profile": ctx.profile_name,
                })
            }
            Err(ref e) => {
                let (reason, message) = status_reason(e);
                let mut obj = json!({
                    "authenticated": false,
                    "reason": reason,
                    "profile": ctx.profile_name,
                });
                if let Some(msg) = message
                    && let Some(map) = obj.as_object_mut()
                {
                    map.insert("message".to_owned(), json!(msg));
                    // Still include stored email for convenience
                    if let Some(email) = stored.and_then(|s| s.email.clone()) {
                        map.insert("email".to_owned(), json!(email));
                    }
                }
                obj
            }
        }
    } else {
        json!({
            "authenticated": false,
            "reason": "no_credentials",
            "profile": ctx.profile_name,
        })
    };

    let mut value = value;
    let bearer_from_profile = stored_scopes_describe_bearer(
        bearer_from_store(
            ctx.flag_token,
            std::env::var("FASTIO_TOKEN").ok().as_deref(),
            std::env::var("FASTIO_API_KEY").ok().as_deref(),
        ),
        resolved.as_deref(),
        stored,
    );
    apply_stored_scopes(&mut value, bearer_from_profile, stored);

    // Best-effort: identify a service account key. Runs only after a
    // successful check, AFTER the stored scopes (so the live scopes win for a
    // service account), and is bounded so a slow lookup cannot hold up the
    // status of an ordinary login. Every failure is ignored.
    if let Some(client) = &checked_client
        && principal_lookup_needed(bearer_from_profile, stored)
        && let Ok(Ok(scopes)) =
            tokio::time::timeout(PRINCIPAL_LOOKUP_TIMEOUT, api::auth::scopes(client)).await
    {
        apply_service_account_principal(&mut value, &scopes, bearer_from_profile);
    }

    ctx.output.render(&value)?;
    Ok(())
}

/// Whether `auth status` should ask the server if the bearer is a service
/// account.
///
/// Not when the bearer came from the stored profile AND that profile signed in
/// through the browser (`auth_method: "pkce"`): a browser session is always a
/// person, so the extra round trip could never change the output. A `--token`
/// / env bearer, or a stored API key, may be a service account key and is
/// looked up.
fn principal_lookup_needed(bearer_from_profile: bool, stored: Option<&StoredCredentials>) -> bool {
    // A stored API key takes precedence over the profile's token when the
    // bearer is resolved, so only a profile WITHOUT one is a browser session.
    let browser_session = bearer_from_profile
        && stored.is_some_and(|s| {
            s.auth_method.as_deref() == Some("pkce") && s.expose_api_key().is_none()
        });
    !browser_session
}

/// Upper bound on the optional `GET /auth/scopes/` lookup in `auth status`.
const PRINCIPAL_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Describe a service account credential in an `auth status` payload.
///
/// Acts ONLY when the payload is an authenticated status and the
/// `GET /auth/scopes/` response names a `principal` of type
/// `"service_account"`. A person's credential (`type: "user"`), a response
/// without `principal`, or an unauthenticated payload leave `value` untouched,
/// byte for byte.
///
/// For a service account it adds `account_type`, `service_account_name`,
/// `service_account_id`, `workspace_id`, `org_id`, and `role`, and sets
/// `scopes` to the LIVE grant as one comma-separated string (a string, like the
/// stored grant, so table and CSV still render the whole record rather than
/// the scope list alone). When the bearer did not come from the profile,
/// the profile's own `email` / `auth_method` / `expires_at` / `expired`
/// describe a different credential and are removed.
fn apply_service_account_principal(value: &mut Value, scopes: &Value, bearer_from_profile: bool) {
    let Some(principal) = scopes.get("principal") else {
        return;
    };
    if principal.get("type").and_then(Value::as_str) != Some("service_account") {
        return;
    }
    if value.get("authenticated") != Some(&Value::Bool(true)) {
        return;
    }
    let Some(map) = value.as_object_mut() else {
        return;
    };

    if !bearer_from_profile {
        for field in ["email", "auth_method", "expires_at", "expired"] {
            map.shift_remove(field);
        }
    }
    map.insert("account_type".to_owned(), json!("service_account"));
    for (from, to) in [
        ("name", "service_account_name"),
        ("id", "service_account_id"),
        ("workspace_id", "workspace_id"),
        ("org_id", "org_id"),
        ("role", "role"),
    ] {
        if let Some(v) = principal.get(from).filter(|v| !v.is_null()) {
            map.insert(to.to_owned(), v.clone());
        }
    }
    let live_scopes = match scopes.get("scopes") {
        Some(Value::Array(items)) => Some(
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(","),
        ),
        Some(Value::String(s)) => Some(s.clone()),
        _ => None,
    };
    if let Some(live_scopes) = live_scopes {
        map.insert("scopes".to_owned(), json!(live_scopes));
    }
}

/// Attach the stored profile's granted scopes to an `auth status` payload —
/// but ONLY when the bearer actually came from that profile.
///
/// A `--token` / `FASTIO_TOKEN` / `FASTIO_API_KEY` bearer is a different
/// credential from whatever the profile happens to hold, so reporting the
/// profile's scopes alongside it would attribute one credential's authority to
/// another. Those calls omit the key entirely. When the profile IS the bearer
/// and it has no recorded grant (a basic-auth or pre-upgrade profile), the key
/// is present as `null` — absent means "not this credential's", `null` means
/// "this credential, nothing recorded".
fn apply_stored_scopes(value: &mut Value, from_store: bool, stored: Option<&StoredCredentials>) {
    let Some(stored) = stored.filter(|_| from_store) else {
        return;
    };
    if let Some(map) = value.as_object_mut() {
        map.insert("scopes".to_owned(), json!(stored.scopes));
    }
}

/// Send or confirm email verification.
async fn verify(ctx: &CommandContext<'_>, email: &str, code: Option<&str>) -> Result<()> {
    let resolved = token::resolve_token(ctx.flag_token, ctx.profile_name, ctx.config_dir)
        .context("failed to resolve token")?;
    let client = ApiClient::new(ctx.api_base, resolved).context("failed to create API client")?;

    api::auth::email_verify(&client, email, code)
        .await
        .context("email verification failed")?;

    let action = if code.is_some() { "verified" } else { "sent" };
    let value = json!({
        "status": action,
        "email": email,
    });
    ctx.output.render(&value)?;
    Ok(())
}

/// Handle 2FA subcommands.
async fn two_fa(cmd: &TwoFaCommand, ctx: &CommandContext<'_>) -> Result<()> {
    let resolved = token::resolve_token(ctx.flag_token, ctx.profile_name, ctx.config_dir)
        .context("failed to resolve token")?;
    let t =
        resolved.ok_or_else(|| anyhow::anyhow!(token::missing_credentials(ctx.profile_name)))?;
    let client =
        ApiClient::new(ctx.api_base, Some(t.clone())).context("failed to create API client")?;

    match cmd {
        TwoFaCommand::Setup { channel } => {
            let result = api::auth::two_factor_enable(&client, channel)
                .await
                .context("2FA setup failed")?;

            let mut value = json!({
                "status": "2fa_setup_initiated",
                "channel": channel,
            });
            if let Some(uri) = result.binding_uri {
                value["binding_uri"] = json!(uri);
            }
            ctx.output.render(&value)?;
        }
        TwoFaCommand::Verify { code } => {
            let result = api::auth::two_factor_verify(&client, code)
                .await
                .context("2FA verification failed")?;

            let expires_in = result.expires_in;
            let saved = save_verified_session(
                ctx,
                !super::credential_given(ctx.flag_token),
                &t,
                result.auth_token,
                expires_in,
            )?;

            let mut value = json!({
                "status": "authenticated",
                "message": "2FA verification successful",
                "expires_in": expires_in,
            });
            if !saved {
                value["session_saved"] = json!(false);
                value["message"] = json!(format!(
                    "2FA verification successful, but the new session was not saved. {}",
                    stored_credentials_kept(ctx.profile_name)
                ));
            }
            ctx.output.render(&value)?;
        }
        TwoFaCommand::Disable { token: tfa_token } => {
            api::auth::two_factor_disable(&client, tfa_token)
                .await
                .context("2FA disable failed")?;

            let value = json!({
                "status": "2fa_disabled",
            });
            ctx.output.render(&value)?;
        }
        TwoFaCommand::Status => {
            let result = api::auth::two_factor_status(&client)
                .await
                .context("2FA status check failed")?;

            let value = json!({
                "state": result.state,
                "totp": result.totp,
            });
            ctx.output.render(&value)?;
        }
        TwoFaCommand::Send { channel } => {
            let result = api::auth::two_factor_send(&client, channel)
                .await
                .context("2FA send failed")?;
            ctx.output.render(&result)?;
        }
        TwoFaCommand::VerifySetup { token: tfa_token } => {
            let result = api::auth::two_factor_verify_setup(&client, tfa_token)
                .await
                .context("2FA verify setup failed")?;
            ctx.output.render(&result)?;
        }
    }

    Ok(())
}

/// Store the session a 2FA verification returned, but only in the profile
/// whose own access token was verified. Returns whether it was saved.
fn save_verified_session(
    ctx: &CommandContext<'_>,
    from_store: bool,
    bearer: &str,
    new_token: String,
    expires_in: i64,
) -> Result<bool> {
    if !from_store {
        return Ok(false);
    }
    let saved = CredentialsFile::update(ctx.config_dir, |file| {
        let stored = file
            .profiles
            .get_mut(ctx.profile_name)
            .filter(|stored| stored.expose_token() == Some(bearer))?;
        stored.token = Some(SecretString::from(new_token));
        stored.expires_at = Some(chrono::Utc::now().timestamp().saturating_add(expires_in));
        Some(())
    })
    .context("failed to save credentials")?;
    Ok(saved.is_some())
}

/// Handle API key subcommands.
async fn api_key(cmd: &ApiKeyCommand, ctx: &CommandContext<'_>) -> Result<()> {
    let resolved = token::resolve_token(ctx.flag_token, ctx.profile_name, ctx.config_dir)
        .context("failed to resolve token")?;
    let t =
        resolved.ok_or_else(|| anyhow::anyhow!(token::missing_credentials(ctx.profile_name)))?;
    let client = ApiClient::new(ctx.api_base, Some(t)).context("failed to create API client")?;

    match cmd {
        ApiKeyCommand::Create {
            name,
            scopes,
            agent_name,
            expires,
            scope_spec,
        } => {
            // Raw `--scopes` and the structured selectors are mutually
            // exclusive at the clap layer, so at most one of these is `Some`.
            let resolved = api::auth::resolve_key_scopes(scope_spec)
                .context("could not build the requested scopes")?;
            let scopes = scopes.as_deref().or(resolved.as_deref());
            let result = api::auth::api_key_create(
                &client,
                name.as_deref(),
                scopes,
                agent_name.as_deref(),
                expires.as_deref(),
            )
            .await
            .context("API key creation failed")?;

            ctx.output.render(&api_key_create_value(&result))?;
        }
        ApiKeyCommand::List => {
            let result = api::auth::api_key_list(&client)
                .await
                .context("failed to list API keys")?;

            let keys = result.api_keys.unwrap_or_default();
            let value: Value = if keys.is_empty() {
                json!([])
            } else {
                Value::Array(keys)
            };
            ctx.output.render(&value)?;
        }
        ApiKeyCommand::Delete { key_id } => {
            api::auth::api_key_delete(&client, key_id)
                .await
                .context("API key deletion failed")?;

            let value = json!({
                "status": "deleted",
                "key_id": key_id,
            });
            ctx.output.render(&value)?;
        }
        ApiKeyCommand::Get { key_id } => {
            let result = api::auth::api_key_get(&client, key_id)
                .await
                .context("API key get failed")?;
            ctx.output.render(&result)?;
        }
        ApiKeyCommand::Update {
            key_id,
            name,
            scopes,
            agent_name,
            expires,
            scope_spec,
        } => {
            // An update REPLACES the scope set wholesale, so a half-specified
            // request must not reach the server — and the recovery is always
            // the same: look at what the key holds now, then send the whole
            // intended set.
            let resolved = api::auth::resolve_key_scopes(scope_spec).with_context(|| {
                format!(
                    "could not build the requested scopes. An update replaces the key's \
                     scopes wholesale — run `fastio auth api-key get {key_id}` to see the \
                     current set before replacing it"
                )
            })?;
            // `resolved.is_none()` is exactly "no structured selector was
            // given", so it doubles as the emptiness check for the guard.
            if name.is_none()
                && scopes.is_none()
                && agent_name.is_none()
                && expires.is_none()
                && resolved.is_none()
            {
                anyhow::bail!(
                    "at least one update field is required \
                     (--name, --scopes, --agent-name, --expires, or \
                     --org/--workspace/--share/--all/--account-settings)"
                );
            }
            let result = api::auth::api_key_update(
                &client,
                key_id,
                name.as_deref(),
                scopes.as_deref().or(resolved.as_deref()),
                agent_name.as_deref(),
                expires.as_deref(),
            )
            .await
            // The scope write is compare-and-swap server-side: a lost race is a
            // 409 whose generic "wait and retry" hint would talk the caller into
            // re-applying a set built from a stale read — and the update
            // REPLACES the whole set, so that retry would delete whatever won.
            .map_err(|e| map_scope_update_conflict(e, HINT_KEY_SCOPES_CHANGED))
            .context("API key update failed")?;
            ctx.output.render(&result)?;
        }
    }

    Ok(())
}

/// Render the whole key object the server returned on creation.
///
/// `POST /user/auth/key/` has no `response` sub-object, so the envelope's own
/// `result` flag arrives alongside the key fields — it is bookkeeping, not part
/// of the key, and is dropped here. The raw `api_key` is shown ONCE: this is
/// the only time the server ever returns it in full.
fn api_key_create_value(result: &api::types::ApiKeyCreateResponse) -> Value {
    let mut obj = serde_json::Map::new();
    for (key, val) in &result.extra {
        if key == "result" {
            continue;
        }
        obj.insert(key.clone(), val.clone());
    }
    // Last so the CLI's own fields always win over a same-named server field.
    obj.insert("status".to_owned(), json!("created"));
    obj.insert("api_key".to_owned(), json!(result.api_key));
    Value::Object(obj)
}

/// Verify the current token is valid.
async fn check(ctx: &CommandContext<'_>) -> Result<()> {
    let resolved = token::resolve_token(ctx.flag_token, ctx.profile_name, ctx.config_dir)
        .context("failed to resolve token")?;
    let t =
        resolved.ok_or_else(|| anyhow::anyhow!(token::missing_credentials(ctx.profile_name)))?;
    let client = ApiClient::new(ctx.api_base, Some(t)).context("failed to create API client")?;

    let result = api::auth::check_token(&client)
        .await
        .context("token check failed")?;
    let value = json!({
        "valid": true,
        "user_id": result.id,
    });
    ctx.output.render(&value)?;
    Ok(())
}

/// Show session info.
async fn session(ctx: &CommandContext<'_>) -> Result<()> {
    let resolved = token::resolve_token(ctx.flag_token, ctx.profile_name, ctx.config_dir)
        .context("failed to resolve token")?;
    let t =
        resolved.ok_or_else(|| anyhow::anyhow!(token::missing_credentials(ctx.profile_name)))?;
    let client = ApiClient::new(ctx.api_base, Some(t)).context("failed to create API client")?;

    let value = api::auth::session_info(&client)
        .await
        .context("session info failed")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Check email availability.
async fn email_check(ctx: &CommandContext<'_>, email: &str) -> Result<()> {
    let resolved = token::resolve_token(ctx.flag_token, ctx.profile_name, ctx.config_dir)
        .context("failed to resolve token")?;
    let client = ApiClient::new(ctx.api_base, resolved).context("failed to create API client")?;

    let value = api::auth::email_check(&client, email)
        .await
        .context("email check failed")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Request a password reset.
async fn password_reset_request(ctx: &CommandContext<'_>, email: &str) -> Result<()> {
    let client = ApiClient::new(ctx.api_base, None).context("failed to create API client")?;
    api::auth::password_reset_request(&client, email)
        .await
        .context("password reset request failed")?;
    let value = json!({
        "status": "sent",
        "email": email,
    });
    ctx.output.render(&value)?;
    Ok(())
}

/// Complete a password reset.
async fn password_reset(
    ctx: &CommandContext<'_>,
    code: &str,
    password1: &str,
    password2: &str,
) -> Result<()> {
    let client = ApiClient::new(ctx.api_base, None).context("failed to create API client")?;
    api::auth::password_reset_complete(&client, code, password1, password2)
        .await
        .context("password reset failed")?;
    let value = json!({
        "status": "reset_complete",
    });
    ctx.output.render(&value)?;
    Ok(())
}

/// Handle OAuth session subcommands.
async fn oauth(cmd: &OauthCommand, ctx: &CommandContext<'_>) -> Result<()> {
    let resolved = token::resolve_token(ctx.flag_token, ctx.profile_name, ctx.config_dir)
        .context("failed to resolve token")?;
    let t =
        resolved.ok_or_else(|| anyhow::anyhow!(token::missing_credentials(ctx.profile_name)))?;
    let client = ApiClient::new(ctx.api_base, Some(t)).context("failed to create API client")?;

    match cmd {
        OauthCommand::List => {
            let value = api::auth::oauth_list(&client)
                .await
                .context("failed to list OAuth sessions")?;
            ctx.output.render(&value)?;
        }
        OauthCommand::Details { session_id } => {
            let value = api::auth::oauth_details(&client, session_id)
                .await
                .context("failed to get OAuth session details")?;
            ctx.output.render(&value)?;
        }
        OauthCommand::Rename {
            session_id,
            device_name,
            agent_name,
        } => {
            if device_name.is_none() && agent_name.is_none() {
                anyhow::bail!("at least one of --device-name or --agent-name is required");
            }
            let value = api::auth::oauth_rename(
                &client,
                session_id,
                device_name.as_deref(),
                agent_name.as_deref(),
            )
            .await
            .context("failed to rename OAuth session")?;
            ctx.output.render(&value)?;
        }
        OauthCommand::Narrow {
            session_id,
            scopes,
            scope_spec,
        } => {
            let resolved = api::auth::resolve_key_scopes(scope_spec)
                .context("could not build the requested scopes")?;
            // A blank `--scopes ""` is not a narrowing request. Treat it as
            // absent so the bail below explains what to supply.
            let raw = scopes.as_deref().filter(|s| !s.trim().is_empty());
            let Some(scopes_json) = raw.or(resolved.as_deref()) else {
                anyhow::bail!(
                    "nothing to narrow to: supply --scopes <json>, or the structured \
                     selectors (--org/--workspace/--share/--all/--account-settings)"
                );
            };
            let value = api::auth::oauth_narrow(&client, session_id, scopes_json)
                .await
                // Same compare-and-swap surface as `api-key update`: a 409 here
                // means the session's stored scopes moved, and narrowing is
                // measured against what it holds NOW.
                .map_err(|e| map_scope_update_conflict(e, HINT_SESSION_SCOPES_CHANGED))
                .context("failed to narrow OAuth session scopes")?;
            ctx.output.render(&value)?;
        }
        OauthCommand::Revoke { session_id } => {
            api::auth::oauth_revoke(&client, session_id)
                .await
                .context("failed to revoke OAuth session")?;
            let value = json!({
                "status": "revoked",
                "session_id": session_id,
            });
            ctx.output.render(&value)?;
        }
        OauthCommand::RevokeAll { exclude_current } => {
            api::auth::oauth_revoke_all(&client, exclude_current.as_deref())
                .await
                .context("failed to revoke all OAuth sessions")?;
            let value = json!({
                "status": "all_revoked",
                "excluded_session": exclude_current,
            });
            ctx.output.render(&value)?;
        }
    }
    Ok(())
}

/// Token scope introspection.
async fn scopes(ctx: &CommandContext<'_>) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::auth::scopes(&client)
        .await
        .context("token scope introspection failed")?;
    // Row-shaping is a RENDERING concern for the two tabular formats only.
    // `json` and `markdown` stay byte-identical to the server's own payload.
    let value = match ctx.output.format {
        OutputFormat::Table | OutputFormat::Csv => scopes_rows_for_table(&value),
        // Any format added later renders the server payload untouched, which
        // is the safe default: only the tabular renderers need rows.
        _ => value,
    };
    ctx.output.render(&value)?;
    Ok(())
}

/// Reshape an `/auth/scopes/` payload into one row per scope for table/CSV.
///
/// The tabular renderers flatten an envelope to its first non-empty array, so
/// an introspection response renders as a bare list of scope strings with none
/// of the surrounding context — and, for a credential whose only array is
/// empty, as nothing at all. Rows come from `scopes_detail` when it carries
/// OBJECT entries (it is the hydrated form, with entity names), plus a
/// `{"scope": …}` row for every plain `scopes` string those objects do not
/// account for — so a mixed or partial `scopes_detail` cannot make a granted
/// scope vanish from the output. Each row then carries every credential-level
/// scalar so a single row is self-describing.
///
/// A payload with no scopes at all is returned unchanged — an unscoped
/// credential has no rows to show, and the top-level object is the answer.
/// The `entity_type:entity_id:access_mode` string one hydrated `scopes_detail`
/// entry stands for, so it can be matched against the plain `scopes` list.
///
/// Prefers an explicit `scope` field when the entry carries one; otherwise
/// rebuilds it from the three hydrated fields. `None` means the entry names no
/// recognizable scope, so it can account for nothing.
fn detail_scope_string(entry: &Value) -> Option<String> {
    if let Some(scope) = entry.get("scope").and_then(Value::as_str) {
        return Some(scope.to_owned());
    }
    let entity_type = entry.get("entity_type").and_then(Value::as_str)?;
    let entity_id = entry.get("entity_id").and_then(Value::as_str)?;
    let access_mode = entry.get("access_mode").and_then(Value::as_str)?;
    Some(format!("{entity_type}:{entity_id}:{access_mode}"))
}

fn scopes_rows_for_table(body: &Value) -> Value {
    let Some(map) = body.as_object() else {
        return body.clone();
    };

    // `scopes_detail` is a richer view only where it carries OBJECTS. A
    // non-empty array of plain strings (or the string half of a mixed one)
    // yields nothing a row can be built from, so the object entries are
    // selected first and the plain-`scopes` path covers the rest.
    let detail: Vec<Value> = map
        .get("scopes_detail")
        .and_then(Value::as_array)
        .map(|entries| entries.iter().filter(|e| e.is_object()).cloned().collect())
        .unwrap_or_default();

    let scope_strings: Vec<&str> = map
        .get("scopes")
        .and_then(Value::as_array)
        .map(|scopes| scopes.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    // A string in `scopes` that no detail object accounts for still gets a row:
    // filtering to objects must never make a scope disappear from the very
    // command the docs tell agents to run to confirm what they got. A detail
    // entry accounts for a string either by naming it in its own `scope` field
    // or by rebuilding it from `entity_type:entity_id:access_mode`, the shape
    // the hydrated form uses. When no entry yields either — an unrecognized
    // detail shape — the entries are taken to account for the first
    // `detail.len()` strings by position.
    let named: Vec<String> = detail.iter().filter_map(detail_scope_string).collect();
    let uncovered: Vec<&str> = if named.is_empty() {
        scope_strings.iter().skip(detail.len()).copied().collect()
    } else {
        scope_strings
            .iter()
            .filter(|s| !named.iter().any(|n| n == *s))
            .copied()
            .collect()
    };

    let mut rows: Vec<Value> = detail;
    rows.extend(uncovered.into_iter().map(|s| json!({ "scope": s })));

    if rows.is_empty() {
        return body.clone();
    }

    for row in &mut rows {
        let Some(obj) = row.as_object_mut() else {
            continue;
        };
        // EVERY top-level scalar is a credential-level fact, carried onto the
        // row generically: a fixed list silently drops whatever the server adds
        // next (`expires`, `is_agent`, `agent_name` were all lost that way).
        // Arrays and objects are the rows' own source, and `result` is envelope
        // bookkeeping.
        for (key, val) in map {
            if key == "result" || val.is_array() || val.is_object() {
                continue;
            }
            if obj.contains_key(key.as_str()) {
                // A per-row key describes THAT scope; the credential-level
                // field of the same name is a different fact. Both are kept,
                // under distinct keys, so neither is shadowed. The rule is
                // generic for the same reason the copy above is: naming the
                // colliding keys would silently drop whatever the server adds
                // next.
                obj.insert(format!("credential_{key}"), val.clone());
            } else {
                obj.insert(key.clone(), val.clone());
            }
        }
    }
    Value::Array(rows)
}

/// Check password reset code validity.
async fn password_reset_check(ctx: &CommandContext<'_>, code: &str) -> Result<()> {
    let client = ApiClient::new(ctx.api_base, None).context("failed to create API client")?;
    let value = api::auth::password_reset_check(&client, code)
        .await
        .context("password reset check failed")?;
    ctx.output.render(&value)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{bearer_from_store, dead_session_401, status_reason};
    use fastio_cli::error::{ApiError, CliError};

    fn api_err(code: u32, http_status: u16) -> CliError {
        CliError::Api(ApiError::new(code, None, "boom".to_owned(), http_status))
    }

    /// `auth status` must not report a VALID but scope-limited credential as
    /// invalid — the same misreport class as the sign-out one.
    #[test]
    fn status_does_not_report_a_valid_scoped_credential_as_invalid() {
        // `auth status` collapsed every non-`10587` failure into "token_invalid".
        // A `twofactor`-scoped token (pre-2FA) gets `10175` from `check_token`,
        // so a mid-2FA user was told their credential was dead — and the natural
        // response, re-running `auth login`, spends another counted attempt
        // toward the lockout.
        let (reason, message) = status_reason(&api_err(10_175, 401));
        assert_eq!(reason, "token_scope_insufficient");
        let msg = message.expect("a recovery message is the point of this arm");
        assert!(
            msg.contains("fastio auth 2fa verify --code <CODE>"),
            "must name the command that actually runs: {msg}"
        );
        // Unchanged behaviour for the two arms that were already correct.
        assert_eq!(
            status_reason(&api_err(10_587, 401)).0,
            "account_not_validated"
        );
        assert_eq!(status_reason(&api_err(10_011, 401)).0, "token_invalid");
        // And a genuinely dead credential still reads as invalid.
        assert_eq!(status_reason(&api_err(0, 401)).0, "token_invalid");
    }

    /// The clear-on-401 gate opens ONLY for codes measured to prove a dead
    /// bearer. Everything else — including an unknown or bodyless 401 —
    /// preserves the stored credential.
    #[test]
    fn dead_session_401_opens_only_for_measured_dead_bearer_codes() {
        // MEASURED 2026-08-24: a revoked key returns 10011; a malformed
        // bearer returns 10001. With 189723 below, these are the only codes that
        // may destroy local state.
        assert!(dead_session_401(&api_err(10_011, 401)));
        assert!(dead_session_401(&api_err(10_001, 401)));
        // Documented: the browser login behind the token was revoked for good.
        assert!(dead_session_401(&api_err(189_723, 401)));

        // THE INVERSION — an allowlist, not a denylist. Clearing on EVERY 401
        // unless explicitly excluded means exclusions accumulate one at a time
        // after each misfire. The concrete path: a stored agent profile calling
        // sign-out gets 401/261844 from the containment gate, passes every
        // exclusion, and the client DELETES A STILL-LIVE KEY while reporting it
        // as revoked/lapsed/expired. One more exclusion would close that case
        // and leave the class open.
        assert!(!dead_session_401(&api_err(261_844, 401)));
        // A bodyless 401 is ambiguous, and ambiguity must not destroy a
        // credential. This previously cleared.
        assert!(!dead_session_401(&api_err(0, 401)));
        // `1650` is an App\Error CLASS constant; per `error.rs` the value that
        // reaches `error.code` is a per-call-site code, so this was pinning a
        // value that likely never arrives. It no longer clears either.
        assert!(!dead_session_401(&api_err(1650, 401)));

        // The previously-excluded codes stay non-clearing, now by construction
        // rather than by enumeration.
        for code in [10_545_u32, 115_069, 10_175, 10_560] {
            assert!(
                !dead_session_401(&api_err(code, 401)),
                "code {code} must never read as a dead bearer"
            );
        }

        // Status still gates: 10175 moves to 403, where this cannot match.
        assert!(!dead_session_401(&api_err(10_175, 403)));
        // Non-401 statuses and non-API errors never clear.
        assert!(!dead_session_401(&api_err(10_011, 500)));
        assert!(!dead_session_401(&CliError::RateLimit {
            retry_after_secs: 30
        }));
        assert!(!dead_session_401(&CliError::Parse("html 401".to_owned())));
    }

    /// The bearer counts as profile-store-sourced only when neither the flag
    /// nor either env var supplies one — empty strings are ignored exactly as
    /// `token::resolve_token` ignores them.
    #[test]
    fn bearer_from_store_mirrors_resolution_precedence() {
        assert!(bearer_from_store(None, None, None));
        assert!(bearer_from_store(Some(""), Some(""), Some("")));
        assert!(!bearer_from_store(Some("t"), None, None));
        assert!(!bearer_from_store(None, Some("t"), None));
        assert!(!bearer_from_store(None, None, Some("k")));
        assert!(!bearer_from_store(Some(""), Some("t"), None));
    }
}

#[cfg(test)]
mod admin_scope_tests {
    use super::{
        ApiKeyCommand, ApiKeyScopeSpec, AuthCommand, CommandContext, HINT_KEY_SCOPES_CHANGED,
        HINT_SESSION_SCOPES_CHANGED, Handback, LoginAccess, OauthCommand, PASSWORD_LOGIN_MOVED,
        admin_grant_warning, api_key_create_value, apply_service_account_principal,
        apply_stored_scopes, checked_login_url, execute, login_pkce, pkce, pkce_credentials,
        principal_lookup_needed, read_only_signout_warning, scopes_rows_for_table,
        signout_with_env,
    };
    use fastio_cli::api::types::ApiKeyCreateResponse;
    use fastio_cli::auth::credentials::{CredentialsFile, StoredCredentials};
    use fastio_cli::client::ApiClient;
    use fastio_cli::config::Config;
    use fastio_cli::error::CliError;
    use fastio_cli::output::OutputConfig;
    use fastio_cli::output::format::filter_fields;
    use secrecy::{ExposeSecret as _, SecretString};
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A loopback address with nothing listening on it: bound to claim a free
    /// port, then released.
    fn closed_loopback_addr() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr").to_string();
        drop(listener);
        addr
    }

    /// Serve exactly one canned JSON response on a loopback port.
    async fn spawn_json_server(status_line: &'static str, body: &'static str) -> String {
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
                    "{status_line}\r\nContent-Type: application/json\r\n\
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

    fn client_for(addr: &str) -> ApiClient {
        ApiClient::new(&format!("http://{addr}"), Some("token".to_owned())).expect("client builds")
    }

    // ─── browser-only sign-in ──────────────────────────────────────────────

    /// One captured request: its request line and its (form) body.
    #[derive(Clone, Debug)]
    struct Captured {
        line: String,
        body: String,
    }

    impl Captured {
        /// A decoded query parameter from the request line.
        fn query(&self, key: &str) -> Option<String> {
            let target = self.line.split_whitespace().nth(1)?;
            let url = url::Url::parse(&format!("http://h{target}")).ok()?;
            url.query_pairs()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.into_owned())
        }

        /// A decoded form field from the body.
        fn form(&self, key: &str) -> Option<String> {
            url::form_urlencoded::parse(self.body.as_bytes())
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.into_owned())
        }
    }

    /// Read one whole HTTP request (headers plus `Content-Length` body).
    async fn read_request(sock: &mut tokio::net::TcpStream) -> Captured {
        use tokio::io::AsyncReadExt as _;
        let mut acc: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok(n) = sock.read(&mut buf).await else {
                break;
            };
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n]);
            if let Some(end) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&acc[..end]).into_owned();
                let len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                if acc.len() >= end + 4 + len {
                    let body = String::from_utf8_lossy(&acc[end + 4..end + 4 + len]).into_owned();
                    let line = head.lines().next().unwrap_or_default().to_owned();
                    return Captured { line, body };
                }
            }
        }
        Captured {
            line: String::new(),
            body: String::new(),
        }
    }

    /// Serve canned responses by request-line prefix and record every request.
    ///
    /// When `browser_code` is set, the authorize request also plays the
    /// browser: it reads `state` and `redirect_uri` back off the request and
    /// GETs `<redirect_uri>?code=<browser_code>&state=<state>` — exactly what
    /// the sign-in page's redirect does.
    async fn spawn_route_server(
        routes: Vec<(&'static str, String)>,
        browser_code: Option<&'static str>,
    ) -> (String, Arc<std::sync::Mutex<Vec<Captured>>>) {
        use tokio::io::AsyncWriteExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr").to_string();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let req = read_request(&mut sock).await;
                sink.lock().expect("capture lock").push(req.clone());
                let body = routes
                    .iter()
                    .find(|(prefix, _)| req.line.starts_with(prefix))
                    .map_or_else(
                        || r#"{"result":"no","error":{"code":1,"text":"no route"}}"#.to_owned(),
                        |(_, body)| body.clone(),
                    );
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(body.as_bytes()).await;
                let _ = sock.flush().await;
                drop(sock);
                if let (Some(code), true) =
                    (browser_code, req.line.starts_with("GET /oauth/authorize/"))
                {
                    let state = req.query("state").expect("authorize carries state");
                    let redirect = req.query("redirect_uri").expect("authorize carries uri");
                    tokio::spawn(async move {
                        let url = url::Url::parse(&redirect).expect("redirect uri parses");
                        let host = format!(
                            "{}:{}",
                            url.host_str().expect("host"),
                            url.port().expect("port")
                        );
                        let mut b = tokio::net::TcpStream::connect(host)
                            .await
                            .expect("browser reaches the listener");
                        let get = format!(
                            "GET {}?code={code}&state={state} HTTP/1.1\r\nHost: x\r\n\r\n",
                            url.path()
                        );
                        let _ = b.write_all(get.as_bytes()).await;
                        let mut sink = Vec::new();
                        let _ = tokio::io::AsyncReadExt::read_to_end(&mut b, &mut sink).await;
                    });
                }
            }
        });
        (addr, seen)
    }

    fn authorize_ok(login_url: Option<&str>) -> String {
        match login_url {
            Some(u) => format!(
                r#"{{"result":"yes","response":{{"auth_request_id":"ar1","login_url":"{u}"}}}}"#
            ),
            None => r#"{"result":"yes","response":{"auth_request_id":"ar1"}}"#.to_owned(),
        }
    }

    const TOKEN_OK: &str = r#"{"access_token":"at-1","token_type":"Bearer","expires_in":3600,
        "refresh_token":"rt-1","scopes":"[\"user:*:rw\"]"}"#;

    fn noop_opener(_: &str) {}

    #[allow(clippy::unnecessary_wraps)] // must match the `read_line` fn-pointer type
    fn pasted_code() -> std::io::Result<String> {
        Ok("pasted-code-1\n".to_owned())
    }

    #[allow(clippy::unnecessary_wraps)] // must match the `read_line` fn-pointer type
    fn pasted_nothing() -> std::io::Result<String> {
        Ok(String::new())
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fastio-login-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// The removed password flags — either alone or both — fail before any
    /// client is built. The API base is a CLOSED port: an attempted request
    /// would surface as a connection error, not this message.
    #[tokio::test]
    async fn the_removed_password_flags_error_before_any_request() {
        let dir = temp_dir("oldflags");
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let base = format!("http://{}", closed_loopback_addr());
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };
        let cmd = AuthCommand::Login {
            password_flags: true,
            no_browser: false,
            agent_name: None,
            access: LoginAccess::default(),
        };
        let err = execute(&cmd, &Config::default(), &ctx)
            .await
            .expect_err("the removed flags must fail");
        assert_eq!(format!("{err:#}"), PASSWORD_LOGIN_MOVED);
        assert!(
            CredentialsFile::load(&dir)
                .expect("load")
                .get("default")
                .is_none()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The default (loopback) flow: the authorize request carries the BOUND
    /// listener's redirect URI and no `display_code`, the exchange repeats the
    /// identical redirect URI with the code the browser delivered, and `pkce`
    /// credentials are stored with the refresh token and grant. The consent
    /// ceiling and agent label still reach the wire.
    #[tokio::test]
    async fn loopback_login_round_trips_the_bound_redirect_uri() {
        let dir = temp_dir("loopback");
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let (addr, seen) = spawn_route_server(
            vec![
                (
                    "GET /oauth/authorize/",
                    authorize_ok(Some("https://login.example.test/connect?r=ar1")),
                ),
                ("POST /oauth/token/", TOKEN_OK.to_owned()),
            ],
            Some("browser-code-1"),
        )
        .await;
        let base = format!("http://{addr}");
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };
        let listener = fastio_cli::auth::loopback::bind().await.expect("bind");
        let bound = listener.redirect_uri().to_owned();
        let handback = Handback::Loopback {
            listener,
            open_browser: noop_opener,
            deadline: std::time::Duration::from_secs(10),
        };
        let access = LoginAccess {
            account_settings: true,
            ..LoginAccess::default()
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            login_pkce(&ctx, Some("agent-7"), access, handback),
        )
        .await
        .expect("login completes")
        .expect("login succeeds");

        let reqs = seen.lock().expect("capture lock").clone();
        assert_eq!(reqs.len(), 2, "authorize + exchange only: {reqs:?}");
        let authorize = &reqs[0];
        assert!(bound.starts_with("http://127.0.0.1:"), "{bound}");
        assert_eq!(
            authorize.query("redirect_uri").as_deref(),
            Some(bound.as_str())
        );
        assert_eq!(authorize.query("display_code"), None, "{}", authorize.line);
        assert_eq!(authorize.query("agent_name").as_deref(), Some("agent-7"));
        assert_eq!(authorize.query("account_settings").as_deref(), Some("1"));
        let exchange = &reqs[1];
        assert!(exchange.line.starts_with("POST /oauth/token/"));
        assert_eq!(
            exchange.form("redirect_uri").as_deref(),
            Some(bound.as_str())
        );
        assert_eq!(exchange.form("code").as_deref(), Some("browser-code-1"));

        let file = CredentialsFile::load(&dir).expect("load");
        let stored = file.get("default").expect("stored");
        assert_eq!(stored.auth_method.as_deref(), Some("pkce"));
        assert_eq!(
            stored.token.as_ref().map(|t| t.expose_secret().to_owned()),
            Some("at-1".to_owned())
        );
        assert_eq!(
            stored
                .refresh_token
                .as_ref()
                .map(|t| t.expose_secret().to_owned()),
            Some("rt-1".to_owned())
        );
        assert_eq!(stored.scopes.as_deref(), Some("[\"user:*:rw\"]"));
        assert!(stored.expires_at.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--no-browser`: `display_code=true` with the registered redirect URI
    /// on authorize, the same URI on the exchange, and the pasted code.
    #[tokio::test]
    async fn no_browser_login_uses_display_code_and_the_registered_uri() {
        let dir = temp_dir("paste");
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let (addr, seen) = spawn_route_server(
            vec![
                (
                    "GET /oauth/authorize/",
                    authorize_ok(Some("https://login.example.test/connect?r=ar1")),
                ),
                ("POST /oauth/token/", TOKEN_OK.to_owned()),
            ],
            None,
        )
        .await;
        let base = format!("http://{addr}");
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };
        let handback = Handback::Paste {
            read_line: pasted_code,
        };
        login_pkce(&ctx, None, LoginAccess::default(), handback)
            .await
            .expect("login succeeds");

        let reqs = seen.lock().expect("capture lock").clone();
        assert_eq!(reqs.len(), 2, "{reqs:?}");
        assert_eq!(reqs[0].query("display_code").as_deref(), Some("true"));
        assert_eq!(
            reqs[0].query("redirect_uri").as_deref(),
            Some(pkce::PKCE_REDIRECT_URI)
        );
        assert_eq!(
            reqs[1].form("redirect_uri").as_deref(),
            Some(pkce::PKCE_REDIRECT_URI)
        );
        assert_eq!(reqs[1].form("code").as_deref(), Some("pasted-code-1"));
        let file = CredentialsFile::load(&dir).expect("load");
        assert_eq!(
            file.get("default")
                .and_then(|c| c.auth_method.clone())
                .as_deref(),
            Some("pkce")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Empty input (or end of input) at the paste prompt exits WITHOUT an
    /// exchange.
    #[tokio::test]
    async fn no_browser_login_with_no_pasted_code_never_exchanges() {
        let dir = temp_dir("paste-empty");
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let (addr, seen) = spawn_route_server(
            vec![
                (
                    "GET /oauth/authorize/",
                    authorize_ok(Some("https://login.example.test/c")),
                ),
                ("POST /oauth/token/", TOKEN_OK.to_owned()),
            ],
            None,
        )
        .await;
        let base = format!("http://{addr}");
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };
        let handback = Handback::Paste {
            read_line: pasted_nothing,
        };
        let err = login_pkce(&ctx, None, LoginAccess::default(), handback)
            .await
            .expect_err("no code, no login");
        assert!(format!("{err:#}").contains("no authorization code provided"));
        assert_eq!(seen.lock().expect("capture lock").len(), 1, "no exchange");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A server without browser sign-in sends no `login_url`: a dedicated
    /// error, no constructed fallback URL, and no exchange.
    #[tokio::test]
    async fn a_missing_login_url_is_a_dedicated_error() {
        let dir = temp_dir("nourl");
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let (addr, seen) =
            spawn_route_server(vec![("GET /oauth/authorize/", authorize_ok(None))], None).await;
        let base = format!("http://{addr}");
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };
        let handback = Handback::Loopback {
            listener: fastio_cli::auth::loopback::bind().await.expect("bind"),
            open_browser: noop_opener,
            deadline: std::time::Duration::from_secs(5),
        };
        let err = login_pkce(&ctx, None, LoginAccess::default(), handback)
            .await
            .expect_err("no login_url, no login");
        assert!(
            format!("{err:#}").contains("server does not support browser sign-in yet"),
            "{err:#}"
        );
        assert_eq!(seen.lock().expect("capture lock").len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `login_url` is shown and opened only when it is a plain http(s) URL.
    #[test]
    fn login_url_is_checked_before_it_is_opened() {
        for missing in [None, Some(""), Some("   ")] {
            let err = checked_login_url(missing).expect_err("missing must fail");
            assert!(
                err.to_string()
                    .contains("server does not support browser sign-in yet"),
                "{err}"
            );
        }
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "ftp://login.example.test/",
            "not a url",
            "https://login.example.test/\u{1b}[31m",
        ] {
            let err = checked_login_url(Some(bad)).expect_err("must refuse");
            assert!(err.to_string().contains("refusing"), "{bad}: {err}");
        }
        for good in [
            "https://login.example.test/connect?auth_request_id=ar1",
            "http://localhost:8080/connect",
        ] {
            assert_eq!(checked_login_url(Some(good)).expect("accepted"), good);
        }
    }

    /// An overflowing PKCE token lifetime is stored as no known expiry rather
    /// than wrapping into a bogus timestamp.
    #[test]
    fn pkce_credentials_overflowing_expires_in_stores_no_expiry() {
        let resp: fastio_cli::api::types::PkceTokenResponse = serde_json::from_str(&format!(
            r#"{{"access_token":"at","token_type":"Bearer","expires_in":{}}}"#,
            i64::MAX
        ))
        .expect("parses");
        assert_eq!(pkce_credentials(&resp).expires_at, None);
    }

    /// The ceiling is a request for an access MODE, and the two mode flags map
    /// to the two non-default modes. `--account-settings` is orthogonal: it
    /// never sets a mode of its own.
    #[test]
    fn login_access_maps_to_the_wire_access_mode() {
        let none = LoginAccess::default().to_authorize_access();
        assert_eq!(none.access_mode, None);
        assert!(!none.account_settings);

        let admin = LoginAccess {
            admin: true,
            ..LoginAccess::default()
        }
        .to_authorize_access();
        assert_eq!(admin.access_mode, Some("rwa"));

        let read_only = LoginAccess {
            read_only: true,
            ..LoginAccess::default()
        }
        .to_authorize_access();
        assert_eq!(read_only.access_mode, Some("r"));

        let settings = LoginAccess {
            account_settings: true,
            ..LoginAccess::default()
        }
        .to_authorize_access();
        assert_eq!(settings.access_mode, None);
        assert!(settings.account_settings);
    }

    // ─── the post-login admin confirmation ─────────────────────────────────

    /// `--admin` asks for a ceiling the consent page may decline. A login that
    /// silently came back without admin surfaces much later as a 403 on the
    /// first admin operation, so the mismatch is reported while the user is
    /// still looking.
    #[tokio::test]
    async fn admin_grant_warning_fires_when_admin_was_not_granted() {
        let addr = spawn_json_server(
            "HTTP/1.1 200 OK",
            r#"{"result":true,"auth_type":"jwt_v2","admin":false,"full_access":false,
                "scopes":["org:1:rw"]}"#,
        )
        .await;
        let warning = admin_grant_warning(&client_for(&addr))
            .await
            .expect("a declined admin request must warn");
        assert!(warning.contains("did not grant"), "{warning}");
        assert!(
            warning.contains("fastio auth scopes"),
            "the warning must name the inspection command: {warning}"
        );
    }

    /// POSITIVE CONTROL: a granted request is silent. Warning on every
    /// `--admin` login would train the user to ignore the line.
    #[tokio::test]
    async fn admin_grant_warning_is_silent_when_admin_was_granted() {
        let addr = spawn_json_server(
            "HTTP/1.1 200 OK",
            r#"{"result":true,"auth_type":"jwt_v2","admin":true,"full_access":false,
                "scopes":["org:1:rwa"]}"#,
        )
        .await;
        assert!(
            admin_grant_warning(&client_for(&addr)).await.is_none(),
            "a granted admin request must stay quiet"
        );
    }

    /// A failed introspection is not a failed login: the credential is already
    /// stored and works. The softer wording says admin could not be CONFIRMED,
    /// never that it was refused — and the function cannot return an error at
    /// all, so the login's exit code stays 0 by construction.
    #[tokio::test]
    async fn admin_grant_warning_softens_when_introspection_fails() {
        let addr = spawn_json_server(
            "HTTP/1.1 500 Internal Server Error",
            r#"{"result":false,"error":{"code":1,"text":"boom"}}"#,
        )
        .await;
        let warning = admin_grant_warning(&client_for(&addr))
            .await
            .expect("an unreadable grant is still worth a word");
        assert!(warning.contains("could not be confirmed"), "{warning}");
        assert!(!warning.contains("did not grant"), "{warning}");
        assert!(warning.contains("fastio auth scopes"), "{warning}");
    }

    /// `--quiet` suppresses the WARNING, never the check.
    ///
    /// The introspection is the one call that makes the requested ceiling
    /// verifiable; skipping it under `--quiet` would leave a scripted
    /// `--admin` login with no record that admin was refused. So the request
    /// must still reach the server, and only the printed line disappears.
    #[tokio::test]
    async fn admin_grant_notice_still_introspects_under_quiet() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr").to_string();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                if sock.read(&mut buf).await.is_ok() {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                let body = br#"{"result":true,"auth_type":"jwt_v2","admin":false,"scopes":[]}"#;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
            }
        });

        let quiet = super::admin_grant_notice(&client_for(&addr), true).await;
        assert!(quiet.is_none(), "quiet mode prints nothing: {quiet:?}");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "the scope introspection must still run under --quiet"
        );
    }

    /// The negative control: without `--quiet` the same refusal is reported.
    #[tokio::test]
    async fn admin_grant_notice_reports_the_refusal_when_not_quiet() {
        let addr = spawn_json_server(
            "HTTP/1.1 200 OK",
            r#"{"result":true,"auth_type":"jwt_v2","admin":false,"scopes":[]}"#,
        )
        .await;
        let warning = super::admin_grant_notice(&client_for(&addr), false)
            .await
            .expect("a declined admin request must warn");
        assert!(warning.contains("did not grant"), "{warning}");
    }

    /// Only an explicit `admin: true` confirms the ceiling. A response with no
    /// top-level `admin` field has not confirmed anything, and reading that
    /// silence as confirmation is how a login that never got admin reports
    /// success.
    #[tokio::test]
    async fn admin_grant_warning_fires_when_the_grant_is_not_reported() {
        let addr = spawn_json_server(
            "HTTP/1.1 200 OK",
            r#"{"result":true,"auth_type":"jwt_v2","full_access":false,
                "scopes":["org:1:rw"]}"#,
        )
        .await;
        let warning = admin_grant_warning(&client_for(&addr))
            .await
            .expect("an unreported grant must warn");
        assert!(warning.contains("could not be confirmed"), "{warning}");
        assert!(
            !warning.contains("did not grant"),
            "silence is not a refusal: {warning}"
        );
    }

    // ─── `auth oauth narrow` input guards ──────────────────────────────────

    /// `--scopes ""` is not a narrowing request. Forwarding it would send
    /// `scopes=` and leave the server to interpret an empty grant, so it must
    /// fall into the same bail as supplying nothing at all.
    #[tokio::test]
    async fn oauth_narrow_treats_blank_scopes_as_nothing_to_narrow_to() {
        use fastio_cli::auth::credentials::CredentialsFile;
        use secrecy::SecretString;

        let dir = std::env::temp_dir().join(format!(
            "fastio-cli-narrow-blank-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("create config dir");
        let mut file = CredentialsFile::load(&dir).expect("load credentials");
        file.set(
            "default",
            StoredCredentials {
                token: Some(SecretString::from("stored-token")),
                ..StoredCredentials::default()
            },
            &dir,
        )
        .expect("write default profile");

        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let base = format!("http://{}", closed_loopback_addr());
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };
        let cmd = AuthCommand::Oauth(super::OauthCommand::Narrow {
            session_id: "s1".to_owned(),
            scopes: Some("   ".to_owned()),
            scope_spec: fastio_cli::api::auth::ApiKeyScopeSpec::default(),
        });
        let err = execute(&cmd, &Config::default(), &ctx)
            .await
            .expect_err("a blank --scopes must not reach the server");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("nothing to narrow to"),
            "a blank value must bail like an absent one, got: {msg}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ─── `auth status` scope attribution ───────────────────────────────────

    /// The profile's grant describes the PROFILE'S credential. Reporting it
    /// next to a `--token` / env bearer would attribute one credential's
    /// authority to another, so those calls omit the key entirely — while a
    /// profile bearer with nothing recorded reports `null`, which is a
    /// different statement from silence.
    #[test]
    fn status_scopes_are_attributed_to_the_bearer() {
        let granted = StoredCredentials {
            scopes: Some(r#"["org:1:rwa"]"#.to_owned()),
            ..StoredCredentials::default()
        };
        let ungranted = StoredCredentials::default();

        let mut value = json!({"authenticated": true});
        apply_stored_scopes(&mut value, true, Some(&granted));
        assert_eq!(value["scopes"], json!(r#"["org:1:rwa"]"#));

        // Present-as-null: this credential, nothing recorded.
        let mut value = json!({"authenticated": true});
        apply_stored_scopes(&mut value, true, Some(&ungranted));
        assert_eq!(
            value.get("scopes"),
            Some(&Value::Null),
            "a stored profile with no grant reports null, not silence"
        );

        // A flag/env bearer omits the key, even though the profile has one.
        let mut value = json!({"authenticated": true});
        apply_stored_scopes(&mut value, false, Some(&granted));
        assert!(
            value.get("scopes").is_none(),
            "a flag/env bearer must never borrow the profile's grant: {value}"
        );

        // No stored profile at all: nothing to attribute.
        let mut value = json!({"authenticated": false});
        apply_stored_scopes(&mut value, true, None);
        assert!(value.get("scopes").is_none(), "{value}");
    }

    // ─── `auth status` service account principal ──────────────────────────

    /// The successful-check payload `status` builds, after the stored scopes
    /// were applied for a profile bearer.
    fn human_status_payload() -> Value {
        json!({
            "authenticated": true,
            "user_id": "1234567890123456789",
            "email": "person@example.com",
            "auth_method": "pkce",
            "expires_at": 1_900_000_000,
            "expired": false,
            "profile": "default",
            "scopes": r#"["user:*:rw"]"#,
        })
    }

    fn sa_scopes_response() -> Value {
        json!({
            "scopes": ["workspace:1000000000000000001:rw"],
            "principal": {
                "type": "service_account",
                "id": "5555555555555555555",
                "name": "ci-bot",
                "workspace_id": "1000000000000000001",
                "org_id": "2000000000000000002",
                "role": "editor"
            }
        })
    }

    /// A person's credential, a `principal.type` of `user`, a response with no
    /// principal, an unauthenticated payload, or an unexpected type: the
    /// payload is unchanged byte for byte — including the stored `scopes`
    /// STRING and every key's order.
    #[test]
    fn status_principal_merge_leaves_non_service_accounts_untouched() {
        let before = human_status_payload();
        let before_text = before.to_string();
        let responses = [
            json!({"scopes": ["user:*:rw"], "principal": {"type": "user"}}),
            json!({"scopes": ["user:*:rw"]}),
            json!({"principal": {"type": "agent", "name": "x"}}),
            json!({"principal": null}),
            json!([]),
        ];
        for response in &responses {
            for from_profile in [true, false] {
                let mut value = before.clone();
                apply_service_account_principal(&mut value, response, from_profile);
                assert_eq!(value.to_string(), before_text, "{response}");
            }
        }

        // A service account principal never annotates an UNAUTHENTICATED payload.
        let unauthenticated = json!({"authenticated": false, "reason": "token_invalid"});
        let mut value = unauthenticated.clone();
        apply_service_account_principal(&mut value, &sa_scopes_response(), false);
        assert_eq!(value, unauthenticated);
    }

    /// An env / flag bearer identified as a service account: identity fields
    /// added, the live scope as a STRING, and the profile's unrelated email /
    /// auth method / expiry removed.
    #[test]
    fn status_principal_merge_describes_a_service_account_bearer() {
        let mut value = json!({
            "authenticated": true,
            "user_id": "5555555555555555555",
            "email": "person@example.com",
            "auth_method": "pkce",
            "expires_at": 1_900_000_000,
            "expired": false,
            "profile": "default",
        });
        apply_service_account_principal(&mut value, &sa_scopes_response(), false);
        assert_eq!(value["account_type"], "service_account");
        assert_eq!(value["service_account_name"], "ci-bot");
        assert_eq!(value["service_account_id"], "5555555555555555555");
        assert_eq!(value["workspace_id"], "1000000000000000001");
        assert_eq!(value["org_id"], "2000000000000000002");
        assert_eq!(value["role"], "editor");
        assert_eq!(value["scopes"], "workspace:1000000000000000001:rw");
        for gone in ["email", "auth_method", "expires_at", "expired"] {
            assert!(value.get(gone).is_none(), "{gone} must be removed: {value}");
        }
        assert_eq!(value["profile"], "default");
        assert_eq!(value["user_id"], "5555555555555555555");
    }

    /// A profile that stores the service account key keeps its own metadata,
    /// and the live scope replaces the cached grant string.
    #[test]
    fn status_principal_merge_keeps_profile_metadata_for_a_profile_bearer() {
        let mut value = human_status_payload();
        apply_service_account_principal(&mut value, &sa_scopes_response(), true);
        assert_eq!(value["email"], "person@example.com");
        assert_eq!(value["auth_method"], "pkce");
        assert_eq!(value["scopes"], "workspace:1000000000000000001:rw");
        assert!(value["scopes"].is_string(), "scopes stays a string");
        assert_eq!(value["account_type"], "service_account");
    }

    /// The lookup is skipped ONLY for a browser (PKCE) session that the
    /// profile itself supplied; flag / env bearers and stored API keys are
    /// still looked up.
    #[test]
    fn status_principal_lookup_skips_only_profile_browser_sessions() {
        let pkce = StoredCredentials {
            auth_method: Some("pkce".to_owned()),
            ..StoredCredentials::default()
        };
        let api_key = StoredCredentials {
            auth_method: Some("api_key".to_owned()),
            ..StoredCredentials::default()
        };
        // A browser profile that also stores an API key resolves to the key.
        let pkce_with_key = StoredCredentials {
            auth_method: Some("pkce".to_owned()),
            api_key: Some(secrecy::SecretString::from("fio_sa_example")),
            ..StoredCredentials::default()
        };
        let unknown = StoredCredentials::default();

        assert!(!principal_lookup_needed(true, Some(&pkce)));
        assert!(principal_lookup_needed(true, Some(&pkce_with_key)));
        // A flag / env bearer beside a browser profile may be a service account key.
        assert!(principal_lookup_needed(false, Some(&pkce)));
        assert!(principal_lookup_needed(true, Some(&api_key)));
        assert!(principal_lookup_needed(false, Some(&api_key)));
        assert!(principal_lookup_needed(true, Some(&unknown)));
        assert!(principal_lookup_needed(false, None));
        assert!(principal_lookup_needed(true, None));
    }

    /// With no bearer at all the payload is `authenticated: false`. A `scopes`
    /// key there claims a grant for a credential the command could not even
    /// find.
    #[test]
    fn status_omits_scopes_when_there_is_no_bearer() {
        let stored = StoredCredentials {
            scopes: Some(r#"["org:1:rwa"]"#.to_owned()),
            ..StoredCredentials::default()
        };
        let describes = super::stored_scopes_describe_bearer(true, None, Some(&stored));
        assert!(
            !describes,
            "no bearer means nothing to attribute a grant to"
        );

        let mut value = json!({"authenticated": false, "reason": "no_credentials"});
        apply_stored_scopes(&mut value, describes, Some(&stored));
        assert!(
            value.get("scopes").is_none(),
            "an unauthenticated payload must carry no grant: {value}"
        );
    }

    /// POSITIVE CONTROL: a profile that DID supply the bearer still reports its
    /// grant. Without this, a guard that dropped `scopes` unconditionally would
    /// pass both tests above.
    #[test]
    fn status_reports_scopes_when_the_profile_supplied_the_bearer() {
        use secrecy::SecretString;

        let stored = StoredCredentials {
            token: Some(SecretString::from("profile-token")),
            scopes: Some(r#"["org:1:rwa"]"#.to_owned()),
            ..StoredCredentials::default()
        };
        assert!(super::stored_scopes_describe_bearer(
            true,
            Some("profile-token"),
            Some(&stored)
        ));

        let mut value = json!({"authenticated": true});
        apply_stored_scopes(&mut value, true, Some(&stored));
        assert_eq!(value["scopes"], json!(r#"["org:1:rwa"]"#));
    }

    // ─── `api-key create` rendering ────────────────────────────────────────

    /// The create endpoint has no `response` sub-object, so the envelope's own
    /// `result` flag arrives alongside the key fields. It is bookkeeping, not
    /// part of the key. Everything else the server sent is shown, because this
    /// is the only time the raw key is ever returned and the user needs the id
    /// and scopes beside it.
    #[test]
    fn api_key_create_renders_the_whole_key_without_the_envelope_flag() {
        let mut extra = serde_json::Map::new();
        extra.insert("result".to_owned(), json!(true));
        extra.insert("id".to_owned(), json!("key-1"));
        extra.insert("memo".to_owned(), json!("ci"));
        extra.insert("scopes".to_owned(), json!(["org:1:rwa"]));
        extra.insert("admin".to_owned(), json!(true));
        extra.insert("legacy".to_owned(), json!(false));
        let response = ApiKeyCreateResponse {
            api_key: "SECRET-KEY-VALUE".to_owned(),
            extra,
        };

        let rendered = api_key_create_value(&response);
        assert_eq!(rendered["status"], json!("created"));
        assert_eq!(rendered["id"], json!("key-1"));
        assert_eq!(rendered["memo"], json!("ci"));
        assert_eq!(rendered["scopes"], json!(["org:1:rwa"]));
        assert_eq!(rendered["admin"], json!(true));
        assert_eq!(rendered["legacy"], json!(false));
        assert!(
            rendered.get("result").is_none(),
            "the envelope flag is not part of the key: {rendered}"
        );

        let text = rendered.to_string();
        assert_eq!(
            text.matches("SECRET-KEY-VALUE").count(),
            1,
            "the raw key is shown exactly once: {text}"
        );
    }

    /// A server field named like one of the CLI's own must not displace it —
    /// `status` and `api_key` are written last for exactly that reason.
    #[test]
    fn api_key_create_keeps_its_own_fields_authoritative() {
        let mut extra = serde_json::Map::new();
        extra.insert("status".to_owned(), json!("something-else"));
        let response = ApiKeyCreateResponse {
            api_key: "K".to_owned(),
            extra,
        };
        let rendered = api_key_create_value(&response);
        assert_eq!(rendered["status"], json!("created"));
        assert_eq!(rendered["api_key"], json!("K"));
    }

    // ─── `auth scopes` row shaping ─────────────────────────────────────────

    fn detail_body() -> Value {
        json!({
            "result": true,
            "auth_type": "jwt_v2",
            "full_access": false,
            "admin": true,
            "legacy": false,
            "scopes": ["org:12345:rwa", "userdetails:*:rw"],
            "scopes_detail": [
                {"entity_type": "org", "entity_id": "12345", "access_mode": "rwa",
                 "name": "Example Org"},
                {"entity_type": "userdetails", "entity_id": "*", "access_mode": "rw"},
            ],
        })
    }

    /// The hydrated entries are the better rows — they carry entity names — and
    /// each is stamped with the credential-level facts so a single row answers
    /// "what is this credential, and what can it reach?" on its own.
    #[test]
    fn scopes_rows_use_the_hydrated_detail_when_present() {
        let rows = scopes_rows_for_table(&detail_body());
        let rows = rows.as_array().expect("an array of rows");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["entity_type"], json!("org"));
        assert_eq!(rows[0]["name"], json!("Example Org"));
        for row in rows {
            assert_eq!(row["auth_type"], json!("jwt_v2"));
            assert_eq!(row["full_access"], json!(false));
            assert_eq!(row["admin"], json!(true));
            assert_eq!(row["legacy"], json!(false));
        }
    }

    /// With no hydrated detail — a legacy credential, or one the server did not
    /// expand — the plain scope strings still become rows rather than a bare
    /// list of strings with no context.
    #[test]
    fn scopes_rows_fall_back_to_the_plain_strings() {
        let body = json!({
            "result": true,
            "auth_type": "api_key_scoped",
            "full_access": false,
            "admin": false,
            "legacy": true,
            "scopes": ["org:1:rw", "workspace:2:r"],
            "scopes_detail": [],
        });
        let rows = scopes_rows_for_table(&body);
        let rows = rows.as_array().expect("an array of rows");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["scope"], json!("org:1:rw"));
        assert_eq!(rows[1]["scope"], json!("workspace:2:r"));
        for row in rows {
            assert_eq!(row["auth_type"], json!("api_key_scoped"));
            assert_eq!(row["full_access"], json!(false));
            assert_eq!(row["admin"], json!(false));
            assert_eq!(row["legacy"], json!(true));
        }
    }

    /// An unscoped credential has no rows to show, so the top-level object IS
    /// the answer and is returned untouched.
    #[test]
    fn scopes_rows_leave_a_scopeless_payload_alone() {
        let body = json!({
            "result": true,
            "auth_type": "jwt_v1",
            "full_access": true,
            "scopes": [],
            "scopes_detail": [],
        });
        assert_eq!(scopes_rows_for_table(&body), body);
        // And a non-object payload is never reshaped either.
        let scalar = json!("nope");
        assert_eq!(scopes_rows_for_table(&scalar), scalar);
    }

    /// The reshape is a TABLE/CSV rendering concern. `json` and `markdown`
    /// render the server's payload, so the reshape must be a pure function the
    /// caller can decline to apply — never a mutation of the response.
    #[test]
    fn scopes_reshape_never_touches_the_source_payload() {
        let body = detail_body();
        let before = body.clone();
        let _ = scopes_rows_for_table(&body);
        assert_eq!(body, before, "the json path must see the original bytes");
    }

    /// The credential-level facts are carried GENERICALLY, so a field the
    /// server adds later reaches the table instead of being dropped by a fixed
    /// list. `expires`, `is_agent` and `agent_name` are exactly the fields an
    /// enumerated list had already lost.
    #[test]
    fn scopes_rows_carry_every_credential_level_scalar() {
        let body = json!({
            "result": true,
            "auth_type": "api_key_scoped",
            "full_access": false,
            "admin": false,
            "legacy": false,
            "is_agent": true,
            "agent_name": "ci-runner",
            "expires": "2026-12-31 23:59:59",
            "scopes": ["org:12345:rw"],
            "scopes_detail": [
                {"entity_type": "org", "entity_id": "12345", "access_mode": "rw"},
            ],
        });
        let rows = scopes_rows_for_table(&body);
        let rows = rows.as_array().expect("an array of rows");
        assert_eq!(rows.len(), 1);
        for row in rows {
            for key in [
                "auth_type",
                "full_access",
                "admin",
                "legacy",
                "is_agent",
                "agent_name",
                "expires",
            ] {
                assert!(row.get(key).is_some(), "{key} must reach the row: {row}");
            }
            assert_eq!(row["is_agent"], json!(true));
            assert_eq!(row["agent_name"], json!("ci-runner"));
            assert_eq!(row["expires"], json!("2026-12-31 23:59:59"));
            // The envelope flag is bookkeeping, not a credential fact.
            assert!(row.get("result").is_none(), "{row}");
            // The arrays are the rows' own source, never a cell.
            assert!(row.get("scopes").is_none(), "{row}");
            assert!(row.get("scopes_detail").is_none(), "{row}");
        }
    }

    /// A non-empty `scopes_detail` carrying no objects is not a hydrated view —
    /// there is nothing to build a row from, so the plain strings must still
    /// produce rows rather than a table of unusable entries.
    #[test]
    fn scopes_rows_fall_back_when_detail_holds_no_objects() {
        let body = json!({
            "result": true,
            "auth_type": "api_key_scoped",
            "scopes": ["org:1:rw", "workspace:2:r"],
            "scopes_detail": ["org:1:rw", "workspace:2:r"],
        });
        let rows = scopes_rows_for_table(&body);
        let rows = rows.as_array().expect("an array of rows");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["scope"], json!("org:1:rw"));
        assert_eq!(rows[1]["scope"], json!("workspace:2:r"));
        assert_eq!(rows[0]["auth_type"], json!("api_key_scoped"));
    }

    /// A MIXED array uses the hydrated object for the scope it describes, and
    /// falls back to a plain `{scope}` row for the one it does not — dropping
    /// the uncovered string would hide a granted scope on the very command the
    /// docs tell agents to run to confirm what they got.
    #[test]
    fn scopes_rows_keep_only_the_object_entries_of_a_mixed_detail() {
        let body = json!({
            "result": true,
            "auth_type": "jwt_v2",
            "scopes": ["org:1:rw", "workspace:2:r"],
            "scopes_detail": [
                "org:1:rw",
                {"entity_type": "workspace", "entity_id": "2", "access_mode": "r"},
            ],
        });
        let rows = scopes_rows_for_table(&body);
        let rows = rows.as_array().expect("an array of rows");
        assert_eq!(rows.len(), 2, "no granted scope may be dropped: {rows:?}");
        assert_eq!(rows[0]["entity_type"], json!("workspace"));
        assert!(
            rows[0].get("scope").is_none(),
            "the hydrated entry is used as-is: {}",
            rows[0]
        );
        assert_eq!(
            rows[1]["scope"],
            json!("org:1:rw"),
            "the uncovered string still gets a row: {}",
            rows[1]
        );
        for row in rows {
            assert_eq!(row["auth_type"], json!("jwt_v2"));
        }
    }

    /// A detail entry that names its scope with a `scope` field covers by that
    /// field rather than by position — a positional rule would credit the
    /// wrong string whenever a mixed array reorders or omits entries.
    #[test]
    fn a_detail_entry_covers_the_scope_string_it_names() {
        let body = json!({
            "result": true,
            "auth_type": "jwt_v2",
            "scopes": ["org:1:rw", "workspace:2:r", "share:3:r"],
            "scopes_detail": [
                {"scope": "share:3:r", "name": "Public share"},
            ],
        });
        let rows = scopes_rows_for_table(&body);
        let rows = rows.as_array().expect("an array of rows");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["name"], json!("Public share"));
        assert_eq!(rows[1]["scope"], json!("org:1:rw"));
        assert_eq!(rows[2]["scope"], json!("workspace:2:r"));
    }

    /// An unrecognizable detail shape names no scope at all, so it can only be
    /// taken to account for the entries it sits in front of. The remainder
    /// still reaches the table.
    #[test]
    fn an_unrecognizable_detail_entry_covers_by_position() {
        let body = json!({
            "result": true,
            "auth_type": "jwt_v2",
            "scopes": ["org:1:rw", "workspace:2:r"],
            "scopes_detail": [{"label": "something new"}],
        });
        let rows = scopes_rows_for_table(&body);
        let rows = rows.as_array().expect("an array of rows");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["label"], json!("something new"));
        assert_eq!(rows[1]["scope"], json!("workspace:2:r"));
    }

    /// A per-row key and the credential-level field of the same name are
    /// DIFFERENT facts. Letting the row value suppress the credential one hid
    /// whether the key itself is an admin credential, so both are carried —
    /// always, so the column set does not depend on the values. The rule is
    /// GENERIC: `expires` here collides on a name nobody enumerated, and must
    /// survive exactly as `admin` and `legacy` do.
    #[test]
    fn scopes_rows_keep_both_the_row_and_credential_admin() {
        let body = json!({
            "result": true,
            "auth_type": "jwt_v2",
            "admin": true,
            "legacy": false,
            "expires": "2026-12-31 23:59:59",
            "scopes": ["org:12345:rwa"],
            "scopes_detail": [
                {"entity_type": "org", "entity_id": "12345", "access_mode": "rwa",
                 "admin": false, "legacy": true, "expires": "2026-06-30 00:00:00"},
            ],
        });
        let rows = scopes_rows_for_table(&body);
        let rows = rows.as_array().expect("an array of rows");
        assert_eq!(rows[0]["admin"], json!(false), "the row's own value stands");
        assert_eq!(rows[0]["credential_admin"], json!(true));
        assert_eq!(rows[0]["legacy"], json!(true));
        assert_eq!(rows[0]["credential_legacy"], json!(false));
        assert_eq!(rows[0]["expires"], json!("2026-06-30 00:00:00"));
        assert_eq!(
            rows[0]["credential_expires"],
            json!("2026-12-31 23:59:59"),
            "an unenumerated collision must be kept too: {}",
            rows[0]
        );
    }

    /// `--fields` projects over whatever rows the renderer is given, so the
    /// reshaped rows must be projectable the same way any listing is.
    #[test]
    fn field_projection_works_over_the_reshaped_rows() {
        let rows = scopes_rows_for_table(&detail_body());
        let fields = ["entity_id".to_owned(), "access_mode".to_owned()];
        let projected = filter_fields(&rows, Some(&fields));
        let projected = projected.as_array().expect("an array of rows");
        assert_eq!(projected.len(), 2);
        assert_eq!(projected[0]["entity_id"], json!("12345"));
        assert_eq!(projected[0]["access_mode"], json!("rwa"));
        assert!(
            projected[0].get("auth_type").is_none(),
            "the projection must drop what was not asked for: {:?}",
            projected[0]
        );
    }

    // ─── the read-only sign-out refusal and the scope CAS conflicts ─────────

    /// Serve one canned response per connection, FOREVER, counting connections.
    ///
    /// The single-shot [`spawn_json_server`] cannot distinguish "the client sent
    /// one request" from "the client retried and the retry was refused by a
    /// closed listener" — and whether a conflict is silently retried is exactly
    /// what the 409 tests assert. Staying open makes a retry succeed at the
    /// socket level, so a retry that happens is COUNTED rather than hidden.
    async fn spawn_counting_server(
        status_line: &'static str,
        body: &'static str,
    ) -> (String, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr").to_string();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                if sock.read(&mut buf).await.is_err() {
                    continue;
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let header = format!(
                    "{status_line}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(body.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });
        (addr, hits)
    }

    /// The refusal a read-only credential gets on a user-anchored mutation.
    const SCOPE_WRITE_REQUIRED_BODY: &str = r#"{"result":"no","error":{"code":10770,
        "text":"read-only credential","params":{"reason":"scope_write_required",
        "required_access_mode":"rw","current_access_mode":"r",
        "credential_type":"api_key"}}}"#;

    /// A private config dir seeded with one live stored credential for the
    /// `default` profile, plus a `Config` whose profile points at `base`.
    ///
    /// The api-base match is not incidental: `signout`'s best-effort clear is
    /// gated on the request having gone to the PROFILE'S OWN base, so a config
    /// left at the production default would take the fatal path for the wrong
    /// reason and the test would pass while proving nothing.
    fn seeded_profile(slug: &str, base: &str) -> (std::path::PathBuf, Config) {
        let dir = std::env::temp_dir().join(format!(
            "fastio-signout-{slug}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create config dir");
        let mut creds = CredentialsFile::load(&dir).expect("load credentials");
        creds
            .set(
                "default",
                StoredCredentials {
                    token: Some(SecretString::from("live-token")),
                    // Far future: an expired token short-circuits before the
                    // request is ever sent, which is a different code path.
                    expires_at: Some(4_102_444_800),
                    auth_method: Some("api_key".to_owned()),
                    ..StoredCredentials::default()
                },
                &dir,
            )
            .expect("seed credentials");
        let mut config = Config::default();
        if let Some(profile) = config.profiles.get_mut("default") {
            profile.api_base = base.to_owned();
        }
        (dir, config)
    }

    /// A read-only credential cannot revoke its own session, so sign-out must
    /// still clear the local credential and exit 0.
    ///
    /// Driven through the injected-env seam: `FASTIO_TOKEN` / `FASTIO_API_KEY`
    /// in the runner's shell would otherwise win precedence 2-3, the
    /// best-effort clear would be gated shut, and this would fail for a reason
    /// unrelated to the code.
    ///
    /// Left fatal, the profile WEDGES: the user asks to sign out, is told 403,
    /// and the credential stays on disk with no command able to remove it — the
    /// same failure the dead-bearer 401 path exists to prevent, arriving on a
    /// different status.
    #[tokio::test]
    async fn signout_clears_locally_when_the_credential_is_read_only() {
        let addr = spawn_counting_server("HTTP/1.1 403 Forbidden", SCOPE_WRITE_REQUIRED_BODY)
            .await
            .0;
        let base = format!("http://{addr}");
        let (dir, config) = seeded_profile("readonly", &base);
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };

        signout_with_env(&config, &ctx, None, None)
            .await
            .expect("a read-only refusal must not fail the sign-out");

        let after = CredentialsFile::load(&dir).expect("reload credentials");
        assert!(
            after.get("default").is_none(),
            "the local credential must be gone — otherwise the profile is wedged \
             in a signed-in state no command can clear"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The gate is unchanged: a `--token` bearer's refusal must NOT wipe the
    /// stored credential it never came from. Same 403, opposite outcome.
    #[tokio::test]
    async fn signout_read_only_refusal_never_wipes_a_flag_token_profile() {
        let addr = spawn_counting_server("HTTP/1.1 403 Forbidden", SCOPE_WRITE_REQUIRED_BODY)
            .await
            .0;
        let base = format!("http://{addr}");
        let (dir, config) = seeded_profile("readonly-flag", &base);
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: Some("someone-elses-token"),
            config_dir: &dir,
        };

        let err = signout_with_env(&config, &ctx, None, None)
            .await
            .expect_err("a flag bearer's refusal stays fatal");
        assert!(
            format!("{err:#}").contains("sign-out failed"),
            "the refusal must surface, not be swallowed: {err:#}"
        );
        let after = CredentialsFile::load(&dir).expect("reload credentials");
        assert!(
            after.get("default").is_some(),
            "a --token refusal must never destroy stored credentials it did not \
             come from"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Seed `default` with a live token and a refresh token.
    fn seeded_with_refresh(slug: &str, base: &str) -> (std::path::PathBuf, Config) {
        let (dir, config) = seeded_profile(slug, base);
        let mut creds = CredentialsFile::load(&dir).expect("load credentials");
        let record = StoredCredentials {
            refresh_token: Some(SecretString::from("stored-refresh")),
            ..creds.get("default").cloned().expect("seeded")
        };
        creds.set("default", record, &dir).expect("seed refresh");
        (dir, config)
    }

    /// A successful sign-out with a given bearer neither revokes nor clears
    /// the stored profile.
    #[tokio::test]
    async fn signout_with_a_given_bearer_leaves_the_stored_profile_alone() {
        for (tag, flag, env_token, env_key) in [
            ("flag", Some("other"), None, None),
            ("env-token", None, Some("other"), None),
            ("env-key", None, None, Some("other")),
        ] {
            let (addr, hits) =
                spawn_counting_server("HTTP/1.1 200 OK", r#"{"result":"yes"}"#).await;
            let base = format!("http://{addr}");
            let (dir, config) = seeded_with_refresh(tag, &base);
            let output = OutputConfig::from_flags(Some("json"), None, true, true);
            let ctx = CommandContext {
                output: &output,
                profile_name: "default",
                api_base: &base,
                flag_token: flag,
                config_dir: &dir,
            };
            signout_with_env(&config, &ctx, env_token, env_key)
                .await
                .expect("sign-out succeeds");
            assert_eq!(
                hits.load(Ordering::SeqCst),
                1,
                "{tag}: only the sign-out may be sent, never a revocation"
            );
            let after = CredentialsFile::load(&dir).expect("reload credentials");
            assert!(after.get("default").is_some(), "{tag}: profile must stay");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The profile's own bearer still revokes, signs out and clears.
    #[tokio::test]
    async fn signout_with_the_profiles_own_bearer_revokes_and_clears() {
        let (addr, hits) = spawn_counting_server("HTTP/1.1 200 OK", r#"{"result":"yes"}"#).await;
        let base = format!("http://{addr}");
        let (dir, config) = seeded_with_refresh("own-bearer", &base);
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };
        signout_with_env(&config, &ctx, None, None)
            .await
            .expect("sign-out succeeds");
        assert_eq!(hits.load(Ordering::SeqCst), 2, "revocation and sign-out");
        let after = CredentialsFile::load(&dir).expect("reload credentials");
        assert!(after.get("default").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Revoking a browser login ends its access token, so the sign-out that
    /// follows is refused. That is a completed sign-out.
    #[tokio::test]
    async fn signout_accepts_that_its_revocation_ended_the_login() {
        use crate::commands::upload::tests::{ok, routed_server};
        let revoked = std::sync::atomic::AtomicBool::new(false);
        let (base, log) = routed_server(move |r| {
            if r.line.contains("/oauth/revoke/") {
                revoked.store(true, Ordering::SeqCst);
            } else if revoked.load(Ordering::SeqCst) {
                let body = r#"{"result":false,"error":{"code":189723,"text":"revoked","params":{"reason":"oauth_session_revoked"}}}"#;
                return Some((401, body.to_owned()));
            }
            ok(r#"{"result":true}"#)
        })
        .await;
        let (dir, config) = seeded_with_refresh("revoked-first", &base);
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };
        signout_with_env(&config, &ctx, None, None)
            .await
            .expect("signs out");
        assert_eq!(log.lock().expect("log lock").len(), 2);
        let after = CredentialsFile::load(&dir).expect("reload credentials");
        assert!(after.get("default").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A renewal by another process between two reads of the credentials file
    /// does not make the profile's own login look like someone else's.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_sign_out_during_a_renewal_still_ends_the_login() {
        if crate::commands::credential_given(None) {
            return; // the environment overrides the stored sign-in
        }
        for invalidate in [false, true] {
            let (addr, hits) =
                spawn_counting_server("HTTP/1.1 200 OK", r#"{"result":"yes"}"#).await;
            let base = format!("http://{addr}");
            let slug = if invalidate { "renewed-all" } else { "renewed" };
            let (dir, config) = seeded_with_refresh(slug, &base);
            // A pipe in place of the file gives each read the next version.
            let path = CredentialsFile::path(&dir);
            let first = std::fs::read_to_string(&path).expect("read");
            let second = first.replace("live-token", "renewed-token");
            std::fs::remove_file(&path).expect("remove");
            let made = std::process::Command::new("mkfifo").arg(&path).status();
            assert!(made.expect("run mkfifo").success());
            // `invalidate-all` reads the file once more, to renew the login.
            let versions = if invalidate {
                vec![first, second.clone(), second]
            } else {
                vec![first, second]
            };
            std::thread::spawn(move || {
                for version in versions {
                    if std::fs::write(&path, version).is_err() {
                        break;
                    }
                    // Let the reader see the end before the next version.
                    std::thread::sleep(std::time::Duration::from_millis(300));
                }
            });
            let output = OutputConfig::from_flags(Some("json"), None, true, true);
            let ctx = CommandContext {
                output: &output,
                profile_name: "default",
                api_base: &base,
                flag_token: None,
                config_dir: &dir,
            };
            let run = async {
                if invalidate {
                    super::invalidate_all(&ctx).await
                } else {
                    signout_with_env(&config, &ctx, None, None).await
                }
            };
            run.await.expect("signs out");
            assert_eq!(hits.load(Ordering::SeqCst), 2, "{slug}");
            // A regular file again: the removal replaced the pipe.
            assert!(CredentialsFile::path(&dir).is_file(), "{slug}: not removed");
            let after = CredentialsFile::load(&dir).expect("reload credentials");
            assert!(after.get("default").is_none(), "{slug}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A login stored while `invalidate-all` renews its own is not touched.
    #[tokio::test]
    async fn invalidate_all_never_ends_the_sessions_of_another_login() {
        use crate::commands::upload::tests::{ok, routed_server, write_sign_in};
        if crate::commands::credential_given(None) {
            return; // the environment overrides the stored sign-in
        }
        let (dir, _config) = seeded_profile("replaced-renewing", "http://127.0.0.1:1");
        write_sign_in(&dir, "a", Some("refresh-a"), -60);
        let store = dir.clone();
        let (base, log) = routed_server(move |r| {
            assert!(r.body.contains("refresh-a"), "only the renewal is sent");
            write_sign_in(&store, "b", Some("refresh-b"), 86_400);
            ok(r#"{"access_token":"a2","token_type":"Bearer","expires_in":3600}"#)
        })
        .await;
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };
        let err = super::invalidate_all(&ctx).await.expect_err("stops");
        assert!(err.to_string().contains("no session was"), "{err:#}");
        assert_eq!(log.lock().expect("log lock").len(), 1);
        let after = CredentialsFile::load(&dir).expect("reload credentials");
        let kept = after.get("default").and_then(|c| c.expose_refresh_token());
        assert_eq!(kept, Some("refresh-b"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Signing out of an empty profile succeeds and never uses another
    /// profile's credential.
    #[tokio::test]
    async fn signout_of_an_empty_profile_touches_no_other_profile() {
        let (addr, hits) = spawn_counting_server("HTTP/1.1 200 OK", r#"{"result":"yes"}"#).await;
        let base = format!("http://{addr}");
        let (dir, config) = seeded_with_refresh("empty", &base);
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "typo",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };
        signout_with_env(&config, &ctx, None, None)
            .await
            .expect("an empty profile signs out");
        assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing may be sent");
        let after = CredentialsFile::load(&dir).expect("reload credentials");
        assert!(after.get("default").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A login stored while a sign-out waits for the server is kept, whether or
    /// not the first login's token had expired, and for `invalidate-all` too.
    #[tokio::test]
    async fn a_sign_out_keeps_a_login_that_replaced_its_own_meanwhile() {
        use crate::commands::upload::tests::{ok, routed_server, write_sign_in};
        if crate::commands::credential_given(None) {
            return; // the environment overrides the stored sign-in
        }
        for (tag, expires_in) in [("live", 86_400), ("expired", -60), ("invalidate", 86_400)] {
            let (dir, config) = seeded_profile(&format!("replaced-{tag}"), "http://127.0.0.1:1");
            write_sign_in(&dir, "a", Some("refresh-a"), expires_in);
            let store = dir.clone();
            let (base, log) = routed_server(move |r| {
                assert!(!r.body.contains("refresh-b"), "only its own is revoked");
                write_sign_in(&store, "b", Some("refresh-b"), 86_400);
                ok(r#"{"result":"yes"}"#)
            })
            .await;
            let output = OutputConfig::from_flags(Some("json"), None, true, true);
            let ctx = CommandContext {
                output: &output,
                profile_name: "default",
                api_base: &base,
                flag_token: None,
                config_dir: &dir,
            };
            if tag == "invalidate" {
                super::invalidate_all(&ctx).await.expect("invalidates");
            } else {
                signout_with_env(&config, &ctx, None, None)
                    .await
                    .expect("signs out");
            }
            let revoked = log
                .lock()
                .expect("log lock")
                .iter()
                .any(|r| r.body.contains("refresh-a"));
            assert!(revoked, "{tag}: its own login is revoked");
            let after = CredentialsFile::load(&dir).expect("reload credentials");
            let kept = after.get("default").expect("the newer login is kept");
            assert_eq!(kept.expose_token(), Some("b"), "{tag}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn invalidate_all_with_a_given_bearer_keeps_the_stored_profile() {
        let (addr, _hits) = spawn_counting_server("HTTP/1.1 200 OK", r#"{"result":"yes"}"#).await;
        let base = format!("http://{addr}");
        let (dir, _config) = seeded_profile("invalidate-given", &base);
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: Some("other"),
            config_dir: &dir,
        };
        super::invalidate_all(&ctx).await.expect("invalidates");
        let after = CredentialsFile::load(&dir).expect("reload credentials");
        assert!(after.get("default").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A verification made with a given bearer must not write its session into
    /// the stored profile.
    #[tokio::test]
    async fn two_fa_verify_with_a_given_bearer_keeps_the_stored_profile() {
        let (addr, _hits) = spawn_counting_server(
            "HTTP/1.1 200 OK",
            r#"{"result":"yes","response":{"auth_token":"new-token","expires_in":3600}}"#,
        )
        .await;
        let base = format!("http://{addr}");
        let (dir, config) = seeded_with_refresh("2fa-given", &base);
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: Some("other"),
            config_dir: &dir,
        };
        let verify = AuthCommand::TwoFa(super::TwoFaCommand::Verify {
            code: "123456".to_owned(),
        });
        execute(&verify, &config, &ctx).await.expect("verifies");
        let after = CredentialsFile::load(&dir).expect("reload credentials");
        let record = after.get("default").expect("profile stays");
        assert_eq!(record.expose_token(), Some("live-token"));
        assert_eq!(record.expose_refresh_token(), Some("stored-refresh"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_verified_session_is_saved_only_over_the_token_it_replaces() {
        let (dir, _config) = seeded_with_refresh("2fa-own", "http://127.0.0.1:1");
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: "http://127.0.0.1:1",
            flag_token: None,
            config_dir: &dir,
        };
        let save = |from_store, bearer| {
            super::save_verified_session(&ctx, from_store, bearer, "new-token".to_owned(), 3600)
                .expect("credentials file is writable")
        };
        assert!(!save(false, "live-token"));
        assert!(!save(true, "replaced-meanwhile"));
        assert!(save(true, "live-token"));
        let after = CredentialsFile::load(&dir).expect("reload credentials");
        let record = after.get("default").expect("profile stays");
        assert_eq!(record.expose_token(), Some("new-token"));
        assert_eq!(record.expose_refresh_token(), Some("stored-refresh"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Positive control for the same gate: a named profile that DID supply the
    /// bearer is cleared, and only it.
    ///
    /// Exit 0 on a 403 is reachable only through the best-effort arm, which is
    /// what renders `server_signout_completed: false`.
    #[tokio::test]
    async fn signout_clears_a_named_profile_that_did_supply_the_bearer() {
        let (addr, hits) =
            spawn_counting_server("HTTP/1.1 403 Forbidden", SCOPE_WRITE_REQUIRED_BODY).await;
        let base = format!("http://{addr}");
        let (dir, mut config) = seeded_profile("readonly-owner", &base);
        let mut creds = CredentialsFile::load(&dir).expect("load credentials");
        creds
            .set(
                "owner",
                StoredCredentials {
                    token: Some(SecretString::from("owner-token")),
                    expires_at: Some(4_102_444_800),
                    auth_method: Some("api_key".to_owned()),
                    ..StoredCredentials::default()
                },
                &dir,
            )
            .expect("seed the bearer-holding profile");
        let profile = config
            .profiles
            .get("default")
            .expect("default profile")
            .clone();
        config.profiles.insert("owner".to_owned(), profile);

        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "owner",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };

        signout_with_env(&config, &ctx, None, None)
            .await
            .expect("the profile's own read-only refusal must not fail sign-out");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "the profile's own bearer must have been sent exactly once"
        );
        let after = CredentialsFile::load(&dir).expect("reload credentials");
        assert!(
            after.get("owner").is_none(),
            "the profile that supplied the refused bearer must be cleared, or \
             it wedges in a signed-in state"
        );
        assert!(
            after.get("default").is_some(),
            "no other profile may be touched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A profile whose own access token expired is cleared and its refresh
    /// token revoked: an expired token can never reach the server to be signed
    /// out, so failing here would leave the profile stuck.
    #[tokio::test]
    async fn signout_expiry_clears_the_profile_whose_own_token_expired() {
        let (addr, hits) = spawn_counting_server("HTTP/1.1 200 OK", r#"{"result":"yes"}"#).await;
        let base = format!("http://{addr}");
        let (dir, config) = seeded_profile("expiry-owner", &base);
        let mut creds = CredentialsFile::load(&dir).expect("load credentials");
        creds
            .set(
                "owner",
                StoredCredentials {
                    token: Some(SecretString::from("owner-stale-token")),
                    refresh_token: Some(SecretString::from("owner-refresh")),
                    expires_at: Some(1_000_000_000),
                    auth_method: Some("api_key".to_owned()),
                    ..StoredCredentials::default()
                },
                &dir,
            )
            .expect("seed the expired owner");

        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "owner",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };

        signout_with_env(&config, &ctx, None, None)
            .await
            .expect("an expired credential must still sign out locally");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "the expired access token is exactly when the long-lived refresh \
             token matters most, so its revocation must still go out"
        );
        let after = CredentialsFile::load(&dir).expect("reload credentials");
        assert!(
            after.get("owner").is_none(),
            "the profile whose own token expired must be cleared, or it wedges"
        );
        assert!(
            after.get("default").is_some(),
            "no other profile may be touched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Provenance is an IDENTITY check, not a presence check.
    ///
    /// The bearer is resolved once and the profile record is loaded again for
    /// the gate; between the two, a concurrent `auth login --profile x` can put
    /// a different credential into the profile. A presence test would then read that new credential as proof
    /// that `x` supplied the rejected bearer, and clear it. Only an exact match
    /// against the record's own values rules that out.
    #[test]
    fn stored_scopes_never_describe_a_bearer_the_profile_does_not_hold() {
        let token_profile = StoredCredentials {
            token: Some(SecretString::from("x-own-token")),
            scopes: Some(r#"["org:1:rwa"]"#.to_owned()),
            ..StoredCredentials::default()
        };
        assert!(
            !super::stored_scopes_describe_bearer(
                true,
                Some("default-token"),
                Some(&token_profile)
            ),
            "holding SOME credential is not having supplied THIS one"
        );
        assert!(
            super::stored_scopes_describe_bearer(true, Some("x-own-token"), Some(&token_profile)),
            "positive control: the profile's own token must still count"
        );

        let key_profile = StoredCredentials {
            api_key: Some(SecretString::from("x-own-key")),
            ..StoredCredentials::default()
        };
        assert!(
            !super::stored_scopes_describe_bearer(true, Some("x-own-token"), Some(&key_profile)),
            "an api-key profile must not claim another profile's token"
        );
        assert!(
            super::stored_scopes_describe_bearer(true, Some("x-own-key"), Some(&key_profile)),
            "positive control: the profile's own api key must still count"
        );
    }

    /// The dispatch arm and the environment-reading wrapper are exercised at
    /// least once.
    ///
    /// Every other sign-out test drives `signout_with_env` directly, so without
    /// this nothing proves `AuthCommand::Signout` reaches `signout` at all, nor
    /// that the wrapper passes `FASTIO_TOKEN` and `FASTIO_API_KEY` in the order
    /// resolution expects. The request counter is the assertion that holds
    /// whatever the runner's own environment contains; the local clear is
    /// checked only when that environment supplies no bearer of its own, since
    /// one would legitimately gate the clear shut.
    #[tokio::test]
    async fn signout_is_reachable_through_the_auth_command_dispatch() {
        let (addr, hits) =
            spawn_counting_server("HTTP/1.1 403 Forbidden", SCOPE_WRITE_REQUIRED_BODY).await;
        let base = format!("http://{addr}");
        let (dir, config) = seeded_profile("dispatch", &base);
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: None,
            config_dir: &dir,
        };

        let result = execute(&AuthCommand::Signout, &config, &ctx).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "the dispatch arm must reach `signout` and send exactly one sign-out"
        );
        if std::env::var_os("FASTIO_TOKEN").is_none()
            && std::env::var_os("FASTIO_API_KEY").is_none()
        {
            result.expect("a read-only refusal must not fail the sign-out");
            let after = CredentialsFile::load(&dir).expect("reload credentials");
            assert!(
                after.get("default").is_none(),
                "the wrapper must forward two absent env credentials, leaving the \
                 stored bearer as the resolved one and the clear ungated"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The stderr line for that path must name the REAL cause and carry the
    /// refusal's own recovery advice.
    ///
    /// The default wording says the credentials were "already invalid", which
    /// for a live read-only credential is false and sends the reader off to
    /// re-issue a key that works. And because the command exits 0, the refusal
    /// never reaches the render layer — this line is the only place its hint
    /// can be seen at all.
    #[test]
    fn the_read_only_signout_warning_explains_itself() {
        let err = CliError::Api(fastio_cli::error::ApiError::new(
            10_770,
            None,
            "read-only credential".to_owned(),
            403,
        ));
        let warning = read_only_signout_warning(&err);
        assert!(
            warning.contains("read-only"),
            "the cause must be named: {warning}"
        );
        assert!(
            !warning.contains("already invalid"),
            "a live read-only credential is not an invalid one: {warning}"
        );
        assert!(
            warning.contains("local credentials were cleared"),
            "the reader must be told what DID happen: {warning}"
        );
        assert!(
            warning.contains("hint: "),
            "the refusal's own recovery advice must ride along: {warning}"
        );
        assert!(
            warning.contains("--read-only"),
            "the advice must name the flag to drop: {warning}"
        );
        // The credential is already gone by the time this prints, so the hints'
        // shared "see what the CURRENT credential holds" tail is advice the
        // reader cannot act on — and it contradicts the line above it.
        assert!(
            !warning.contains("auth scopes"),
            "the warning must not send the reader to a command that needs the \
             credential it just deleted: {warning}"
        );
    }

    /// A lost compare-and-swap race on `api-key update` must be re-hinted, and
    /// must NOT be retried.
    ///
    /// The generic 409 advice is "wait and retry"; here the retry would resend a
    /// scope set built from a stale read, and the update REPLACES the whole set
    /// — so the retry deletes whatever won the race.
    #[tokio::test]
    async fn api_key_update_conflict_is_re_hinted_and_not_retried() {
        let (addr, hits) = spawn_counting_server(
            "HTTP/1.1 409 Conflict",
            r#"{"result":"no","error":{"code":181408,"text":"scopes changed"}}"#,
        )
        .await;
        let base = format!("http://{addr}");
        let dir = std::env::temp_dir().join(format!("fastio-cas-key-{}", std::process::id()));
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: Some("tok"),
            config_dir: &dir,
        };
        let cmd = AuthCommand::ApiKey(ApiKeyCommand::Update {
            key_id: "key-1".to_owned(),
            name: Some("renamed".to_owned()),
            scopes: None,
            agent_name: None,
            expires: None,
            scope_spec: ApiKeyScopeSpec::default(),
        });
        let err = execute(&cmd, &Config::default(), &ctx)
            .await
            .expect_err("a 409 is still a failure");
        let cli = err
            .downcast_ref::<CliError>()
            .expect("the conflict must survive as a CliError");
        assert_eq!(
            cli.suggestion(),
            Some(HINT_KEY_SCOPES_CHANGED),
            "the conflict must carry the key surface's re-read advice"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a scope conflict must NOT be retried — the caller has to re-read first"
        );
    }

    /// The same, on the session surface: `oauth narrow` writes scopes through
    /// the same compare-and-swap, and its re-read command is the session one.
    #[tokio::test]
    async fn oauth_narrow_conflict_is_re_hinted_and_not_retried() {
        let (addr, hits) = spawn_counting_server(
            "HTTP/1.1 409 Conflict",
            r#"{"result":"no","error":{"code":172160,"text":"scopes changed"}}"#,
        )
        .await;
        let base = format!("http://{addr}");
        let dir = std::env::temp_dir().join(format!("fastio-cas-sess-{}", std::process::id()));
        let output = OutputConfig::from_flags(Some("json"), None, true, true);
        let ctx = CommandContext {
            output: &output,
            profile_name: "default",
            api_base: &base,
            flag_token: Some("tok"),
            config_dir: &dir,
        };
        let cmd = AuthCommand::Oauth(OauthCommand::Narrow {
            session_id: "sess-1".to_owned(),
            scopes: Some(r#"["org:1:r"]"#.to_owned()),
            scope_spec: ApiKeyScopeSpec::default(),
        });
        let err = execute(&cmd, &Config::default(), &ctx)
            .await
            .expect_err("a 409 is still a failure");
        let cli = err
            .downcast_ref::<CliError>()
            .expect("the conflict must survive as a CliError");
        assert_eq!(
            cli.suggestion(),
            Some(HINT_SESSION_SCOPES_CHANGED),
            "the conflict must carry the SESSION surface's re-read advice"
        );
        assert_ne!(
            cli.suggestion(),
            Some(HINT_KEY_SCOPES_CHANGED),
            "the two surfaces must not share one re-read command"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a scope conflict must NOT be retried"
        );
    }
}
