#![allow(clippy::missing_errors_doc)]

/// Invitation management API endpoints for the Fast.io REST API.
///
/// Handles invitation operations for workspaces and shares.
use std::collections::HashMap;

use serde_json::Value;

use crate::client::ApiClient;
use crate::error::CliError;

/// List invitations for an entity (workspace or share), optionally by state.
///
/// `GET /{entity_type}/{entity_id}/members/invitations/list/[{state}/]`
pub async fn list_invitations(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
    state: Option<&str>,
) -> Result<Value, CliError> {
    let path = if let Some(s) = state {
        format!(
            "/{}/{}/members/invitations/list/{}/",
            urlencoding::encode(entity_type),
            urlencoding::encode(entity_id),
            urlencoding::encode(s),
        )
    } else {
        format!(
            "/{}/{}/members/invitations/list/",
            urlencoding::encode(entity_type),
            urlencoding::encode(entity_id),
        )
    };
    client.get(&path).await
}

/// Parameters for updating an invitation (workspace or share).
///
/// All fields are optional — only provided fields are sent.
#[derive(Default)]
pub struct UpdateInvitationParams<'a> {
    /// New invitation state: only `pending` ([`check_new_state`]).
    pub new_state: Option<&'a str>,
    /// Updated permission level: `admin`, `member`, `guest`, `view`.
    pub permissions: Option<&'a str>,
    /// Updated notification preference.
    pub notify_options: Option<&'a str>,
    /// New deadline to accept the invitation.
    pub expires: Option<&'a str>,
}

/// Build the form body for [`update_invitation`] (pure; unit-tested).
fn build_update_invitation_form(params: &UpdateInvitationParams<'_>) -> HashMap<String, String> {
    let mut form = HashMap::new();
    if let Some(v) = params.new_state {
        form.insert("state".to_owned(), v.to_owned());
    }
    if let Some(v) = params.permissions {
        form.insert("permissions".to_owned(), v.to_owned());
    }
    if let Some(v) = params.notify_options {
        form.insert("notify_options".to_owned(), v.to_owned());
    }
    if let Some(v) = params.expires {
        form.insert("expires".to_owned(), v.to_owned());
    }
    form
}

/// Refuse a state that only the invited person may set. Setting it for them
/// adds nobody, and closes the invitation.
///
/// # Errors
/// [`CliError::Parse`] for any state other than `pending`.
pub fn check_new_state(state: Option<&str>) -> Result<(), CliError> {
    match state {
        None | Some("pending") => Ok(()),
        Some(_) => Err(CliError::Parse(
            "the state of someone else's invitation can only be set to 'pending'; the invited \
             person accepts or declines it"
                .to_owned(),
        )),
    }
}

/// Update an invitation.
///
/// `POST /{entity_type}/{entity_id}/members/invitation/{invitation_id}/`
pub async fn update_invitation(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
    invitation_id: &str,
    params: &UpdateInvitationParams<'_>,
) -> Result<Value, CliError> {
    check_new_state(params.new_state)?;
    let form = build_update_invitation_form(params);
    let path = format!(
        "/{}/{}/members/invitation/{}/",
        urlencoding::encode(entity_type),
        urlencoding::encode(entity_id),
        urlencoding::encode(invitation_id),
    );
    client.post(&path, &form).await
}

/// Delete an invitation.
///
/// `DELETE /{entity_type}/{entity_id}/members/invitation/{invitation_id}/`
pub async fn delete_invitation(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
    invitation_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/{}/{}/members/invitation/{}/",
        urlencoding::encode(entity_type),
        urlencoding::encode(entity_id),
        urlencoding::encode(invitation_id),
    );
    client.delete(&path).await
}

/// List user-level invitations (pending invitations for the current user).
///
/// `GET /user/invitations/list/`
///
/// The endpoint always answers in full; `limit` and `offset` are applied here.
pub async fn list_user_invitations(
    client: &ApiClient,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Value, CliError> {
    let body = client.get("/user/invitations/list/").await?;
    super::slice_list(body, "invitations", limit, offset)
}

/// Path of the invitee's own action on one invitation: `accept` or `decline`.
fn user_invitation_action_path(invitation_id: &str, action: &str) -> String {
    format!(
        "/user/invitation/{}/{action}/",
        urlencoding::encode(invitation_id)
    )
}

/// Accept one invitation addressed to the signed-in user, who joins the
/// organization, workspace or share. Repeating it is a success.
///
/// `POST /user/invitation/{invitation_id}/accept/`
///
/// Not [`update_invitation`], which is for people who manage members: that
/// only marks the invitation as accepted and adds no one.
pub async fn accept_user_invitation(
    client: &ApiClient,
    invitation_id: &str,
) -> Result<Value, CliError> {
    client
        .post(
            &user_invitation_action_path(invitation_id, "accept"),
            &HashMap::new(),
        )
        .await
}

/// Decline one invitation addressed to the signed-in user. Repeating it is a
/// success.
///
/// `POST /user/invitation/{invitation_id}/decline/`
pub async fn decline_user_invitation(
    client: &ApiClient,
    invitation_id: &str,
) -> Result<Value, CliError> {
    client
        .post(
            &user_invitation_action_path(invitation_id, "decline"),
            &HashMap::new(),
        )
        .await
}

/// Accept all pending user invitations.
///
/// `POST /user/invitations/acceptall/`
pub async fn accept_all_user_invitations(client: &ApiClient) -> Result<Value, CliError> {
    let form = HashMap::new();
    client.post("/user/invitations/acceptall/", &form).await
}

#[cfg(test)]
mod tests {
    use super::{UpdateInvitationParams, build_update_invitation_form};

    #[test]
    fn update_invitation_form_empty_when_no_fields() {
        let form = build_update_invitation_form(&UpdateInvitationParams::default());
        assert!(form.is_empty());
    }

    #[test]
    fn update_invitation_form_maps_new_state_to_state_key() {
        // The request field is `state`, not `new_state`.
        let form = build_update_invitation_form(&UpdateInvitationParams {
            new_state: Some("declined"),
            ..Default::default()
        });
        assert_eq!(form.get("state").map(String::as_str), Some("declined"));
        assert!(!form.contains_key("new_state"));
    }

    #[test]
    fn update_invitation_form_carries_all_fields() {
        let form = build_update_invitation_form(&UpdateInvitationParams {
            new_state: Some("pending"),
            permissions: Some("view"),
            notify_options: Some("Notify me in app"),
            expires: Some("2030-01-01 00:00:00"),
        });
        assert_eq!(form.get("state").map(String::as_str), Some("pending"));
        assert_eq!(form.get("permissions").map(String::as_str), Some("view"));
        assert_eq!(
            form.get("notify_options").map(String::as_str),
            Some("Notify me in app")
        );
        assert_eq!(
            form.get("expires").map(String::as_str),
            Some("2030-01-01 00:00:00")
        );
    }

    #[test]
    fn a_manager_cannot_accept_or_decline_for_someone_else() {
        assert!(super::check_new_state(None).is_ok());
        assert!(super::check_new_state(Some("pending")).is_ok());
        for state in ["accepted", "declined"] {
            assert!(super::check_new_state(Some(state)).is_err(), "{state}");
        }
    }
}
