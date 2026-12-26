/// Member command implementations for `fastio member *`.
///
/// Handles member listing, adding, removing, updating, and details
/// for workspaces (and shares in the future).
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use super::CommandContext;
use fastio_cli::api;
use fastio_cli::output::OutputFormat;

/// Known valid member roles.
const VALID_ROLES: &[&str] = &["admin", "member", "guest", "view"];

/// Validate that an email address has a basic valid format.
fn validate_email(email: &str) -> Result<()> {
    if email.contains('@') && email.contains('.') && email.len() >= 5 {
        Ok(())
    } else {
        bail!("invalid email address: {email}")
    }
}

/// Validate that a role is one of the known valid roles.
fn validate_role(role: &str) -> Result<()> {
    if VALID_ROLES.contains(&role) {
        Ok(())
    } else {
        bail!(
            "invalid role '{role}'. Valid roles: {}",
            VALID_ROLES.join(", ")
        )
    }
}

/// Member subcommand variants.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum MemberCommand {
    /// List members.
    List {
        /// Workspace ID.
        workspace: String,
        /// Max results per page.
        limit: Option<u32>,
        /// Offset for pagination.
        offset: Option<u32>,
    },
    /// Add a member.
    Add {
        /// Workspace ID.
        workspace: String,
        /// Email or user ID to add.
        email: String,
        /// Permission role.
        role: Option<String>,
    },
    /// Remove a member.
    Remove {
        /// Workspace ID.
        workspace: String,
        /// Member ID to remove.
        member_id: String,
    },
    /// Update a member's role.
    Update {
        /// Workspace ID.
        workspace: String,
        /// Member ID to update.
        member_id: String,
        /// New role.
        role: String,
    },
    /// Get member details.
    Info {
        /// Workspace ID.
        workspace: String,
        /// Member ID.
        member_id: String,
    },
}

/// Execute a member subcommand.
pub async fn execute(command: &MemberCommand, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        MemberCommand::List {
            workspace,
            limit,
            offset,
        } => list(ctx, workspace, *limit, *offset).await,
        MemberCommand::Add {
            workspace,
            email,
            role,
        } => add(ctx, workspace, email, role.as_deref()).await,
        MemberCommand::Remove {
            workspace,
            member_id,
        } => remove(ctx, workspace, member_id).await,
        MemberCommand::Update {
            workspace,
            member_id,
            role,
        } => update_role(ctx, workspace, member_id, role).await,
        MemberCommand::Info {
            workspace,
            member_id,
        } => info(ctx, workspace, member_id).await,
    }
}

/// List members of a workspace.
async fn list(
    ctx: &CommandContext<'_>,
    workspace: &str,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::member::list_members(&client, "workspace", workspace, limit, offset)
        .await
        .context("failed to list members")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Add a member to a workspace.
async fn add(
    ctx: &CommandContext<'_>,
    workspace: &str,
    email: &str,
    role: Option<&str>,
) -> Result<()> {
    validate_email(email)?;
    if let Some(r) = role {
        validate_role(r)?;
    }

    let client = ctx.build_client()?;
    let value = api::member::add_member(&client, "workspace", workspace, email, role)
        .await
        .context("failed to add member")?;
    ctx.output.render(&value)?;
    note_role_kept(ctx, &value, role, email);
    Ok(())
}

/// Remove a member from a workspace.
async fn remove(ctx: &CommandContext<'_>, workspace: &str, member_id: &str) -> Result<()> {
    let client = ctx.build_client()?;
    let response = api::member::remove_member(&client, "workspace", workspace, member_id)
        .await
        .context("failed to remove member")?;
    let value = json!({
        "status": "removed",
        "member_id": member_id,
    });
    render_removal(ctx, &response, value, member_id)
}

/// Render a removal as `value` plus the access fields the server reported, and
/// say on stderr when the person still has access.
pub(super) fn render_removal(
    ctx: &CommandContext<'_>,
    response: &Value,
    mut value: Value,
    member_id: &str,
) -> Result<()> {
    if let Some(object) = value.as_object_mut() {
        api::member::copy_access_fields(response, object);
    }
    render_access_change(ctx, &value)?;
    warn_remaining_access(ctx, response, &format!("member {member_id} still has"));
    Ok(())
}

/// Render a response that may carry `via_roles`.
///
/// Table and CSV pick a response's array as its rows, which would show the
/// roles and drop everything else, so those formats get the whole response as
/// one row.
pub(super) fn render_access_change(ctx: &CommandContext<'_>, value: &Value) -> Result<()> {
    if value.get("via_roles").is_some()
        && matches!(ctx.output.format, OutputFormat::Table | OutputFormat::Csv)
    {
        ctx.output.render(&Value::Array(vec![value.clone()]))?;
    } else {
        ctx.output.render(value)?;
    }
    Ok(())
}

/// Say on stderr which access is left after a removal or a leave, if any.
pub(super) fn warn_remaining_access(ctx: &CommandContext<'_>, response: &Value, subject: &str) {
    if let Some(note) = api::member::remaining_access_note(response, subject) {
        super::note(
            ctx,
            &format!("warning: only direct access was removed: {note}."),
        );
    }
}

/// Say on stderr that adding a current member left their role as it was.
pub(super) fn note_role_kept(
    ctx: &CommandContext<'_>,
    response: &Value,
    role: Option<&str>,
    subject: &str,
) {
    if let Some(note) = api::member::role_kept_note(response, role, subject) {
        super::note(ctx, &format!("note: {note}"));
    }
}

/// Update a member's role.
async fn update_role(
    ctx: &CommandContext<'_>,
    workspace: &str,
    member_id: &str,
    role: &str,
) -> Result<()> {
    validate_role(role)?;

    let client = ctx.build_client()?;
    let value = api::member::update_member_role(&client, "workspace", workspace, member_id, role)
        .await
        .context("failed to update member role")?;
    render_access_change(ctx, &value)?;
    note_higher_access(ctx, &value, role, member_id);
    Ok(())
}

/// Say on stderr when a role keeps someone's access above the direct level
/// that was just set.
pub(super) fn note_higher_access(
    ctx: &CommandContext<'_>,
    response: &Value,
    requested: &str,
    member_id: &str,
) {
    let subject = format!("member {member_id} still has");
    if let Some(note) = api::member::higher_access_note(response, requested, &subject) {
        super::note(ctx, &format!("note: {note}."));
    }
}

/// Get member details.
async fn info(ctx: &CommandContext<'_>, workspace: &str, member_id: &str) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::member::get_member_details(&client, "workspace", workspace, member_id)
        .await
        .context("failed to get member details")?;
    ctx.output.render(&value)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_role;

    #[test]
    fn accepts_known_roles() {
        for role in ["admin", "member", "guest", "view"] {
            assert!(validate_role(role).is_ok(), "expected '{role}' to be valid");
        }
    }

    #[test]
    fn rejects_unknown_roles() {
        for role in ["owner", "viewer", "", "VIEW"] {
            assert!(
                validate_role(role).is_err(),
                "expected '{role}' to be rejected"
            );
        }
    }

    #[test]
    fn rejection_message_lists_view() {
        let msg = validate_role("owner")
            .expect_err("owner must be rejected")
            .to_string();
        assert!(
            msg.contains("Valid roles: admin, member, guest, view"),
            "message should list view: {msg}"
        );
    }
}
