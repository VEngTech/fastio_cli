#![allow(clippy::missing_errors_doc)]

/// Member management API endpoints for the Fast.io REST API.
///
/// Handles member operations for both workspaces and shares.
use std::collections::HashMap;

use serde_json::{Map, Value};

use crate::api::role::role_label;
use crate::client::ApiClient;
use crate::error::CliError;
use crate::output::one_line;

/// List members of a workspace or share.
///
/// `GET /{entity_type}/{entity_id}/members/list/`
pub async fn list_members(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
    limit: Option<u32>,
    offset: Option<u32>,
) -> Result<Value, CliError> {
    let mut params = HashMap::new();
    if let Some(l) = limit {
        params.insert("limit".to_owned(), l.to_string());
    }
    if let Some(o) = offset {
        params.insert("offset".to_owned(), o.to_string());
    }
    let path = format!(
        "/{}/{}/members/list/",
        urlencoding::encode(entity_type),
        urlencoding::encode(entity_id),
    );
    if params.is_empty() {
        client.get(&path).await
    } else {
        client.get_with_params(&path, &params).await
    }
}

/// Build the form body for [`add_member`]. An omitted role keeps the role of
/// someone who is already a member; a new member gets the server default.
fn add_member_form(role: Option<&str>) -> HashMap<String, String> {
    role.map(|r| ("permissions".to_owned(), r.to_owned()))
        .into_iter()
        .collect()
}

/// Add a member to a workspace or share.
///
/// `POST /{entity_type}/{entity_id}/members/{email_or_user_id}/`
pub async fn add_member(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
    email_or_user_id: &str,
    role: Option<&str>,
) -> Result<Value, CliError> {
    let form = add_member_form(role);
    let path = format!(
        "/{}/{}/members/{}/",
        urlencoding::encode(entity_type),
        urlencoding::encode(entity_id),
        urlencoding::encode(email_or_user_id),
    );
    client
        .post_no_replay(&path, &form, "Check the member and invitation lists before you retry: a repeated invitation is emailed again.")
        .await
}

/// A sentence for an add that named a role for someone who is already a member:
/// the server keeps the role they have.
///
/// `None` when no role was sent, or when the server did not report
/// `already_member: true`.
#[must_use]
pub fn role_kept_note(response: &Value, role: Option<&str>, subject: &str) -> Option<String> {
    role?;
    (response.get("already_member").and_then(Value::as_bool) == Some(true)).then(|| {
        format!(
            "{} is already a member. Their role was not changed.",
            crate::output::one_line(subject)
        )
    })
}

/// The access fields an update, a removal or a leave reports: the person's
/// access as it is afterwards.
const ACCESS_FIELDS: [&str; 3] = ["permissions", "direct_permission", "via_roles"];

/// Copy the access fields the server sent into `target`.
///
/// `null` means no access and is copied. A field the server left out was not
/// reported and stays absent, so it never reads as "no access".
pub fn copy_access_fields(response: &Value, target: &mut Map<String, Value>) {
    for key in ACCESS_FIELDS {
        if let Some(value) = response.get(key) {
            target.insert(key.to_owned(), value.clone());
        }
    }
}

/// A sentence naming the access that is left after a removal or a leave.
///
/// `subject` starts the sentence, for example `you still have`. `None` when no
/// access is left, and also when the server did not report the access: the two
/// differ only in the fields themselves.
#[must_use]
pub fn remaining_access_note(response: &Value, subject: &str) -> Option<String> {
    let level = response.get("permissions").and_then(Value::as_str);
    let roles: Vec<String> = response
        .get("via_roles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|role| role_label(role, Some("permissions")))
        .collect();
    if level.is_none() && roles.is_empty() {
        return None;
    }
    let access = level.map_or_else(
        || "access".to_owned(),
        |l| format!("`{}` access", one_line(l)),
    );
    Some(if roles.is_empty() {
        format!("{subject} {access} here; the response does not say where it comes from")
    } else {
        format!(
            "{subject} {access} here through {} {}. To end it, take the person out of the role, \
             or remove the role from here",
            if roles.len() == 1 {
                "the role"
            } else {
                "the roles"
            },
            roles.join(", ")
        )
    })
}

/// How high a level is, lowest first; `None` for one this version does not know.
fn level_rank(level: &str) -> Option<usize> {
    ["view", "guest", "member", "admin", "owner"]
        .iter()
        .position(|known| *known == level)
}

/// A sentence for an update that set the direct level to `requested` while the
/// person's effective level stays above it, because access adds up.
///
/// `subject` starts the sentence, for example `member 123 still has`. `None`
/// when the effective level is not higher, or was not reported.
#[must_use]
pub fn higher_access_note(response: &Value, requested: &str, subject: &str) -> Option<String> {
    let requested_rank = level_rank(requested)?;
    let above = |level: &str| level_rank(level).is_some_and(|rank| rank > requested_rank);
    let effective = response
        .get("permissions")
        .and_then(Value::as_str)
        .filter(|level| above(level))?;
    let roles: Vec<String> = response
        .get("via_roles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|role| {
            role.get("permissions")
                .and_then(Value::as_str)
                .is_some_and(above)
        })
        .map(|role| role_label(role, Some("permissions")))
        .collect();
    let source = if roles.is_empty() {
        "; the response does not say where it comes from".to_owned()
    } else {
        format!(
            " through {} {}. To lower it, change the level the role has here, or take the person \
             out of the role",
            if roles.len() == 1 {
                "the role"
            } else {
                "the roles"
            },
            roles.join(", ")
        )
    };
    Some(format!(
        "the direct level was set to `{requested}`, but {subject} `{effective}` access here{source}"
    ))
}

/// Remove a member's direct access to a workspace or share.
///
/// `DELETE /{entity_type}/{entity_id}/members/{member_id}/`
///
/// Someone who also has access through an organization role keeps it. The
/// response then carries the access that is left: see
/// [`remaining_access_note`].
pub async fn remove_member(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
    member_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/{}/{}/members/{}/",
        urlencoding::encode(entity_type),
        urlencoding::encode(entity_id),
        urlencoding::encode(member_id),
    );
    client.delete(&path).await
}

/// Parameters for updating a member (workspace or share).
///
/// All fields are optional — only provided fields are sent. `permissions`
/// cannot be set to `owner` (use transfer ownership). For shares, `permissions`
/// also accepts `view`.
#[derive(Default)]
pub struct UpdateMemberParams<'a> {
    /// New permission level.
    pub permissions: Option<&'a str>,
    /// Notification preference.
    pub notify_options: Option<&'a str>,
    /// Membership expiration `YYYY-MM-DD HH:MM:SS`; `null`/`""` to clear.
    pub expires: Option<&'a str>,
}

/// The wire name of the notification-preference field, which DIFFERS by entity.
///
/// Same concept, two spellings:
/// - workspace routes take **`notifications`**
/// - share routes take **`notify_options`**
///
/// `build_member_update_form` is shared between both, so it must select the
/// spelling per entity. Sending the wrong one makes
/// `fastio workspace member update --notify-options …` carry a field the
/// workspace route does not declare; the platform drops undeclared fields
/// silently, so the call returns 200 and changes nothing.
fn notify_field_for(entity_type: &str) -> &'static str {
    // Default to the share spelling for an unknown entity: that is the historical
    // behaviour, so an unrecognised value cannot make things worse than before.
    if entity_type == "workspace" {
        "notifications"
    } else {
        "notify_options"
    }
}

/// Build the form body for [`update_member`] (pure; unit-tested).
fn build_member_update_form(
    entity_type: &str,
    params: &UpdateMemberParams<'_>,
) -> HashMap<String, String> {
    let mut form = HashMap::new();
    if let Some(v) = params.permissions {
        form.insert("permissions".to_owned(), v.to_owned());
    }
    if let Some(v) = params.notify_options {
        form.insert(notify_field_for(entity_type).to_owned(), v.to_owned());
    }
    if let Some(v) = params.expires {
        form.insert("expires".to_owned(), v.to_owned());
    }
    form
}

/// Path for the member-update endpoint (pure; unit-tested).
fn member_update_path(entity_type: &str, entity_id: &str, member_id: &str) -> String {
    format!(
        "/{}/{}/member/{}/update/",
        urlencoding::encode(entity_type),
        urlencoding::encode(entity_id),
        urlencoding::encode(member_id),
    )
}

/// Update a member's permissions, notification preference, and/or expiration.
///
/// `POST /{entity_type}/{entity_id}/member/{member_id}/update/`
pub async fn update_member(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
    member_id: &str,
    params: &UpdateMemberParams<'_>,
) -> Result<Value, CliError> {
    let form = build_member_update_form(entity_type, params);
    let path = member_update_path(entity_type, entity_id, member_id);
    client.post(&path, &form).await
}

/// Update only a member's role (thin wrapper over [`update_member`]).
///
/// `POST /{entity_type}/{entity_id}/member/{member_id}/update/`
pub async fn update_member_role(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
    member_id: &str,
    role: &str,
) -> Result<Value, CliError> {
    update_member(
        client,
        entity_type,
        entity_id,
        member_id,
        &UpdateMemberParams {
            permissions: Some(role),
            ..Default::default()
        },
    )
    .await
}

/// Get member details.
///
/// `GET /{entity_type}/{entity_id}/member/{member_id}/details/`
pub async fn get_member_details(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
    member_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/{}/{}/member/{}/details/",
        urlencoding::encode(entity_type),
        urlencoding::encode(entity_id),
        urlencoding::encode(member_id),
    );
    client.get(&path).await
}

/// Transfer ownership of a workspace or share.
///
/// `POST /{entity_type}/{entity_id}/member/{member_id}/transfer_ownership/` —
/// POST is the canonical (mutating) verb; the body is empty and the target
/// member is a URL path part. (The server still accepts GET for backward
/// compatibility, but the CLI uses the canonical POST.)
pub async fn transfer_ownership(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
    member_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/{}/{}/member/{}/transfer_ownership/",
        urlencoding::encode(entity_type),
        urlencoding::encode(entity_id),
        urlencoding::encode(member_id),
    );
    client.post(&path, &HashMap::new()).await
}

/// Leave a workspace or share.
///
/// `DELETE /{entity_type}/{entity_id}/member/`
///
/// Drops direct access only, like [`remove_member`].
pub async fn leave(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/{}/{}/member/",
        urlencoding::encode(entity_type),
        urlencoding::encode(entity_id),
    );
    client.delete(&path).await
}

/// Join a workspace or share.
///
/// `POST /{entity_type}/{entity_id}/members/join/`
pub async fn join(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
) -> Result<Value, CliError> {
    let path = format!(
        "/{}/{}/members/join/",
        urlencoding::encode(entity_type),
        urlencoding::encode(entity_id),
    );
    client.post_json(&path, &serde_json::json!({})).await
}

/// Path for accepting or declining a keyed invitation.
///
/// Extracted and tested because this literal must take `entity_type` like every
/// other builder in this file: hardcoding `/workspace/` sends a *share*
/// invitation down the workspace route with a share id in the workspace slot.
/// The published API docs document the route family per entity.
fn join_invitation_path(
    entity_type: &str,
    entity_id: &str,
    invitation_key: &str,
    invitation_action: &str,
) -> String {
    format!(
        "/{}/{}/members/join/{}/{}/",
        urlencoding::encode(entity_type),
        urlencoding::encode(entity_id),
        urlencoding::encode(invitation_key),
        urlencoding::encode(invitation_action),
    )
}

/// Accept or decline a keyed workspace **or share** invitation.
///
/// `POST /{entity_type}/{entity_id}/members/join/{key}/{action}/`
///
/// This is the **invitation-key** route — the one an emailed invite link
/// carries. It is distinct from `fastio invitation accept|decline`, which works
/// off an invitation *id* through `/user/invitation/{id}/accept|decline/`.
pub async fn join_invitation(
    client: &ApiClient,
    entity_type: &str,
    entity_id: &str,
    invitation_key: &str,
    invitation_action: &str,
) -> Result<Value, CliError> {
    let path = join_invitation_path(entity_type, entity_id, invitation_key, invitation_action);
    client.post_json(&path, &serde_json::json!({})).await
}

#[cfg(test)]
mod tests {
    use super::{
        UpdateMemberParams, build_member_update_form, copy_access_fields, higher_access_note,
        join_invitation_path, member_update_path, remaining_access_note,
    };
    use serde_json::{Map, json};

    #[test]
    fn add_member_form_sends_a_role_only_when_given() {
        assert!(super::add_member_form(None).is_empty());
        assert_eq!(
            super::add_member_form(Some("view"))
                .get("permissions")
                .map(String::as_str),
            Some("view")
        );
    }

    #[test]
    fn role_kept_is_said_only_for_a_current_member_and_a_sent_role() {
        let kept = json!({"result": true, "already_member": true});
        assert_eq!(
            super::role_kept_note(&kept, Some("admin"), "a@example.com").as_deref(),
            Some("a@example.com is already a member. Their role was not changed.")
        );
        assert_eq!(super::role_kept_note(&kept, None, "a@example.com"), None);
        for other in [
            json!({"result": true, "already_member": false}),
            json!({"result": true}),
        ] {
            assert_eq!(super::role_kept_note(&other, Some("admin"), "a"), None);
        }
    }

    #[test]
    fn remaining_access_names_the_level_and_every_role() {
        let left = json!({
            "result": true,
            "permissions": "admin",
            "direct_permission": null,
            "via_roles": [
                {"id": "r1", "name": "Edi\u{1b}tors\n", "permissions": "member"},
                {"id": "r2", "name": "Leads", "permissions": "admin"}
            ]
        });
        let note = remaining_access_note(&left, "you still have").expect("access is left");
        assert!(
            note.starts_with(
                "you still have `admin` access here through the roles \
                 \"Editors \" (r1, member), \"Leads\" (r2, admin)."
            ),
            "{note}"
        );
    }

    #[test]
    fn a_level_a_role_keeps_higher_is_explained() {
        let after = |level: &str| {
            json!({
                "permissions": level, "direct_permission": "view",
                "via_roles": [
                    {"id": "r1", "name": "Editors", "permissions": "member"},
                    {"id": "r2", "name": "Readers", "permissions": "view"}
                ]
            })
        };
        let note = |response, requested| higher_access_note(&response, requested, "x still has");
        let text = note(after("member"), "view").expect("stays higher");
        assert!(
            text.contains("set to `view`, but x still has `member` access here through the role"),
            "{text}"
        );
        assert!(text.contains("\"Editors\" (r1, member)"), "{text}");
        assert!(!text.contains("Readers"), "not above the request: {text}");
        assert_eq!(note(after("member"), "member"), None);
        assert_eq!(note(after("member"), "admin"), None);
        assert_eq!(note(json!({"result": true}), "view"), None);
        let text = note(json!({"permissions": "admin"}), "view").expect("stays higher");
        assert!(text.contains("does not say where"), "{text}");
    }

    /// Only members of the organization are shown the role fields.
    #[test]
    fn remaining_access_without_role_fields_is_still_reported() {
        let note = remaining_access_note(&json!({"permissions": "view"}), "x still has")
            .expect("access is left");
        assert!(note.contains("`view` access"), "{note}");
        assert!(note.contains("does not say where"), "{note}");
    }

    /// Neither case has a sentence, but the copied fields tell them apart.
    #[test]
    fn no_access_and_not_reported_stay_distinct() {
        let none = json!({"permissions": null, "direct_permission": null, "via_roles": []});
        assert_eq!(remaining_access_note(&none, "x"), None);
        let mut out = Map::new();
        copy_access_fields(&none, &mut out);
        assert_eq!(json!(out), none);

        let silent = json!({"result": true});
        assert_eq!(remaining_access_note(&silent, "x"), None);
        let mut out = Map::new();
        copy_access_fields(&silent, &mut out);
        assert!(out.is_empty(), "nothing may be invented: {out:?}");
    }

    /// Asserts the FULL literal, per entity type. A `contains("members/join")`
    /// check also passes on a `/workspace/`-hardcoded path — the route looks
    /// right in every substring — so only the full literal catches the mistake.
    #[test]
    fn join_invitation_path_honours_the_entity_type() {
        assert_eq!(
            join_invitation_path("workspace", "123", "abc", "accept"),
            "/workspace/123/members/join/abc/accept/"
        );
        assert_eq!(
            join_invitation_path("share", "456", "def", "decline"),
            "/share/456/members/join/def/decline/",
            "a SHARE invitation must not be sent down the workspace route"
        );
        // Every segment is percent-encoded so an id cannot break out of its slot.
        let p = join_invitation_path("share", "a/b", "c d", "accept");
        assert!(p.contains("a%2Fb") && p.contains("c%20d"), "{p}");
    }

    #[test]
    fn update_path_targets_member_update_and_url_encodes() {
        assert_eq!(
            member_update_path("share", "123", "456"),
            "/share/123/member/456/update/"
        );
        // Path segments must be percent-encoded so an id can't break out.
        let p = member_update_path("share", "a/b", "c d");
        assert!(p.contains("a%2Fb"), "{p}");
        assert!(p.contains("c%20d"), "{p}");
    }

    #[test]
    fn update_form_empty_when_no_fields() {
        let form = build_member_update_form("share", &UpdateMemberParams::default());
        assert!(form.is_empty());
    }

    #[test]
    fn update_form_carries_permissions_notify_expires() {
        let form = build_member_update_form(
            "share",
            &UpdateMemberParams {
                permissions: Some("view"),
                notify_options: Some("Notify me in app"),
                expires: Some("2030-01-01 00:00:00"),
            },
        );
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

    /// The notification field is spelled DIFFERENTLY per entity, and the
    /// builder is shared between both.
    ///
    /// workspace → `notifications`; share → `notify_options`.
    ///
    /// The platform drops undeclared fields silently, so a workspace member
    /// update carrying the share spelling returns 200 and changes nothing.
    /// Asserting the wrong key is
    /// ABSENT is the load-bearing half — a test that only checks the right key
    /// is present would pass while both were sent.
    #[test]
    fn notification_field_is_spelled_per_entity_type() {
        let params = UpdateMemberParams {
            notify_options: Some("Notify me in app"),
            ..Default::default()
        };

        let ws = build_member_update_form("workspace", &params);
        assert_eq!(
            ws.get("notifications").map(String::as_str),
            Some("Notify me in app"),
            "a workspace takes `notifications`"
        );
        assert!(
            !ws.contains_key("notify_options"),
            "the share spelling must NOT be sent to a workspace route: {ws:?}"
        );

        let sh = build_member_update_form("share", &params);
        assert_eq!(
            sh.get("notify_options").map(String::as_str),
            Some("Notify me in app"),
            "a share takes `notify_options`"
        );
        assert!(
            !sh.contains_key("notifications"),
            "the workspace spelling must NOT be sent to a share route: {sh:?}"
        );

        // An unknown entity keeps the historical spelling rather than guessing.
        let other = build_member_update_form("fileshare", &params);
        assert!(other.contains_key("notify_options"));
    }

    #[test]
    fn update_form_only_permissions_when_role_only() {
        // The `update_member_role` wrapper sends ONLY permissions.
        let form = build_member_update_form(
            "share",
            &UpdateMemberParams {
                permissions: Some("admin"),
                ..Default::default()
            },
        );
        assert_eq!(form.len(), 1);
        assert_eq!(form.get("permissions").map(String::as_str), Some("admin"));
    }
}
