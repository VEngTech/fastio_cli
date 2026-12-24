#![allow(clippy::missing_errors_doc)]

//! Organization roles: named groups of organization members that give everyone
//! in them a level on each workspace and share they are assigned to.
//!
//! These are not the per-member permission levels of [`crate::api::member`].
//! Reference: <https://api.fast.io/current/llms/orgs/>.
//!
//! Three rules shape this module:
//!
//! - **Preview, then write.** A change to who has access takes two calls: a
//!   preview returns the outcome and a `plan_token`, and the write must carry
//!   that token. [`RoleChange`] is one such change; both calls are built from
//!   it, so the write is always the change that was previewed.
//! - **The token goes where the server reads it:** a form field on a POST, a
//!   query parameter on a DELETE (a DELETE body is not read).
//! - **Writes go out once.** They are never retried and never follow a
//!   redirect: a replay after the first request was saved would be refused as
//!   `stale_plan` or `role_name_taken`, reporting a saved change as failed.
//!   Previews and reads change nothing and use the retrying calls.
//!
//! Every id is validated before any request, and refusals get a hint keyed on
//! `params.reason` ([`map_role_error`]).

use std::collections::HashMap;

use serde_json::Value;

use crate::api::event::ChangeScope;
use crate::api::service_account::require_id;
use crate::api::watch::{Page, require_profile_id};
use crate::client::ApiClient;
use crate::error::{ApiError, CliError};

/// Key a single role is wrapped in (create, details, update).
pub const ROLE_KEY: &str = "role";
/// Levels a role can be assigned at. `owner` is never one of them.
pub const ROLE_LEVELS: &[&str] = &["admin", "member", "guest", "view"];
/// Most rows a role list or preview returns in one page.
pub const PAGE_MAX_LIMIT: u32 = 500;
/// Most people one `add-members` change may name.
pub const ADD_MEMBERS_MAX: usize = 1000;
/// Longest role name, in characters.
pub const NAME_MAX_CHARS: usize = 100;
/// Longest role description, in characters.
pub const DESCRIPTION_MAX_CHARS: usize = 500;

// ─── Validation and paths (pure; unit-tested) ────────────────────────────────

/// Validate a scope id (19 digits) before it reaches a path.
pub fn require_scope(scope: &ChangeScope<'_>) -> Result<(), CliError> {
    require_profile_id(scope.id(), &format!("{} ID", scope.kind()))
}

/// Validate a role id. It is an opaque string, so only what would address a
/// different route is refused.
pub fn require_role_id(role_id: &str) -> Result<(), CliError> {
    require_id(role_id, "role ID")
}

/// `/{org|workspace|share}/{id}/roles/`.
fn roles_path(scope: &ChangeScope<'_>) -> String {
    format!(
        "/{}/{}/roles/",
        scope.kind(),
        urlencoding::encode(scope.id())
    )
}

/// `…/roles/{role_id}/`.
fn role_path(scope: &ChangeScope<'_>, role_id: &str) -> String {
    format!("{}{}/", roles_path(scope), urlencoding::encode(role_id))
}

/// `limit` / `offset` as query pairs, `limit` checked against
/// [`PAGE_MAX_LIMIT`].
fn page_query(page: Page) -> Result<HashMap<String, String>, CliError> {
    let mut query = HashMap::new();
    if let Some(limit) = page.limit {
        if !(1..=PAGE_MAX_LIMIT).contains(&limit) {
            return Err(CliError::Parse(format!(
                "limit must be between 1 and {PAGE_MAX_LIMIT}"
            )));
        }
        query.insert("limit".to_owned(), limit.to_string());
    }
    if let Some(offset) = page.offset {
        query.insert("offset".to_owned(), offset.to_string());
    }
    Ok(query)
}

/// Parse a comma-separated list of user ids for `add-members`.
#[must_use]
pub fn split_user_ids(list: &str) -> Vec<String> {
    list.split(',').map(|id| id.trim().to_owned()).collect()
}

/// Refuse a blank or over-long role name.
fn check_name(name: &str) -> Result<(), CliError> {
    if name.trim().is_empty() {
        return Err(CliError::Parse("role name must not be empty".to_owned()));
    }
    check_length(name, "role name", NAME_MAX_CHARS)
}

fn check_length(value: &str, what: &str, max: usize) -> Result<(), CliError> {
    let chars = value.chars().count();
    if chars > max {
        return Err(CliError::Parse(format!(
            "{what} is too long ({chars} characters; at most {max})"
        )));
    }
    Ok(())
}

// ─── Reads ───────────────────────────────────────────────────────────────────

/// One role list. Everything a list can be asked for is validated by
/// [`RoleList::request`], before any request.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum RoleList<'a> {
    /// The organization's roles, or the roles assigned to a workspace or
    /// share. The filters are for an organization only.
    Roles {
        /// Where to list.
        scope: ChangeScope<'a>,
        /// Part of the role name.
        search: Option<&'a str>,
        /// Only the roles this person is in.
        user_id: Option<&'a str>,
    },
    /// The organization's roles not assigned to this workspace or share yet.
    Available {
        /// The workspace or share.
        scope: ChangeScope<'a>,
        /// Part of the role name.
        search: Option<&'a str>,
    },
    /// The people in a role.
    Members {
        /// The organization, or a place the role is assigned to.
        scope: ChangeScope<'a>,
        /// The role.
        role_id: &'a str,
    },
    /// The groups the organization's directory syncs.
    Groups {
        /// The organization.
        org_id: &'a str,
        /// Part of the group name.
        search: Option<&'a str>,
    },
    /// Every workspace and share a role is assigned to.
    Assignments {
        /// The organization.
        org_id: &'a str,
        /// The role.
        role_id: &'a str,
    },
    /// Every workspace of the organization with its roles, or every share of
    /// one workspace with its roles.
    Locations {
        /// The organization.
        org_id: &'a str,
        /// List this workspace's shares instead of the workspaces.
        workspace_id: Option<&'a str>,
        /// Part of the workspace or share name.
        search: Option<&'a str>,
    },
}

impl RoleList<'_> {
    /// The one response key the rows arrive under, as the slice the shared
    /// list renderers take.
    #[must_use]
    pub fn keys(&self) -> &'static [&'static str] {
        match self {
            Self::Roles { .. } | Self::Available { .. } => &["roles"],
            Self::Members { .. } => &["users"],
            Self::Groups { .. } => &["groups"],
            Self::Assignments { .. } => &["assignments"],
            Self::Locations { .. } => &["locations"],
        }
    }

    /// The path and query, everything validated.
    pub fn request(&self, page: Page) -> Result<(String, HashMap<String, String>), CliError> {
        let mut query = page_query(page)?;
        let mut search_for = None;
        let path = match *self {
            Self::Roles {
                scope,
                search,
                user_id,
            } => {
                require_scope(&scope)?;
                if !matches!(scope, ChangeScope::Org(_)) && (search.is_some() || user_id.is_some())
                {
                    return Err(CliError::Parse(
                        "search and user ID filter an organization's role list only".to_owned(),
                    ));
                }
                if let Some(user_id) = user_id {
                    require_profile_id(user_id, "user ID")?;
                    query.insert("user_id".to_owned(), user_id.to_owned());
                }
                search_for = search;
                format!("{}list/", roles_path(&scope))
            }
            Self::Available { scope, search } => {
                require_place(&scope)?;
                search_for = search;
                format!("{}available/", roles_path(&scope))
            }
            Self::Members { scope, role_id } => {
                require_scope(&scope)?;
                require_role_id(role_id)?;
                format!("{}members/list/", role_path(&scope, role_id))
            }
            Self::Groups { org_id, search } => {
                let scope = ChangeScope::Org(org_id);
                require_scope(&scope)?;
                search_for = search;
                format!("{}groups/list/", roles_path(&scope))
            }
            Self::Assignments { org_id, role_id } => {
                let scope = ChangeScope::Org(org_id);
                require_scope(&scope)?;
                require_role_id(role_id)?;
                format!("{}assignments/list/", role_path(&scope, role_id))
            }
            Self::Locations {
                org_id,
                workspace_id,
                search,
            } => {
                let scope = ChangeScope::Org(org_id);
                require_scope(&scope)?;
                search_for = search;
                let base = roles_path(&scope);
                match workspace_id {
                    Some(id) => {
                        require_profile_id(id, "workspace ID")?;
                        format!("{base}locations/{}/shares/list/", urlencoding::encode(id))
                    }
                    None => format!("{base}locations/list/"),
                }
            }
        };
        if let Some(search) = search_for {
            if search.trim().is_empty() {
                return Err(CliError::Parse("search must not be empty".to_owned()));
            }
            query.insert("search".to_owned(), search.to_owned());
        }
        Ok((path, query))
    }
}

/// Validate a scope that must be a workspace or share.
fn require_place(scope: &ChangeScope<'_>) -> Result<(), CliError> {
    if matches!(scope, ChangeScope::Org(_)) {
        return Err(CliError::Parse(
            "this needs a workspace or a share, not an organization".to_owned(),
        ));
    }
    require_scope(scope)
}

/// Fetch one page of a role list.
pub async fn role_list(
    client: &ApiClient,
    list: &RoleList<'_>,
    page: Page,
) -> Result<Value, CliError> {
    let (path, query) = list.request(page)?;
    client.get_with_params(&path, &query).await
}

/// One role of the organization.
pub async fn role_details(
    client: &ApiClient,
    org_id: &str,
    role_id: &str,
) -> Result<Value, CliError> {
    let scope = ChangeScope::Org(org_id);
    require_scope(&scope)?;
    require_role_id(role_id)?;
    client
        .get(&format!("{}details/", role_path(&scope, role_id)))
        .await
}

// ─── Create and update ───────────────────────────────────────────────────────

/// The form of a create (`name` required) or an update (at least one field;
/// an empty description clears it).
pub fn role_form(
    name: Option<&str>,
    description: Option<&str>,
) -> Result<HashMap<String, String>, CliError> {
    let mut form = HashMap::new();
    if let Some(name) = name {
        check_name(name)?;
        form.insert("name".to_owned(), name.to_owned());
    }
    if let Some(description) = description {
        check_length(description, "description", DESCRIPTION_MAX_CHARS)?;
        form.insert("description".to_owned(), description.to_owned());
    }
    if form.is_empty() {
        return Err(CliError::Parse(
            "nothing to update: pass a name, a description or both".to_owned(),
        ));
    }
    Ok(form)
}

/// Create a role. Sent once.
pub async fn role_create(
    client: &ApiClient,
    org_id: &str,
    name: &str,
    description: Option<&str>,
) -> Result<Value, CliError> {
    let scope = ChangeScope::Org(org_id);
    require_scope(&scope)?;
    let form = role_form(Some(name), description)?;
    client
        .post_once_no_redirect(&format!("{}create/", roles_path(&scope)), &form)
        .await
}

/// Rename a role or change its description. Sent once.
pub async fn role_update(
    client: &ApiClient,
    org_id: &str,
    role_id: &str,
    name: Option<&str>,
    description: Option<&str>,
) -> Result<Value, CliError> {
    let scope = ChangeScope::Org(org_id);
    require_scope(&scope)?;
    require_role_id(role_id)?;
    let form = role_form(name, description)?;
    client
        .post_once_no_redirect(&format!("{}update/", role_path(&scope, role_id)), &form)
        .await
}

// ─── Previewed changes ───────────────────────────────────────────────────────

/// What a [`RoleChange`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RoleAction<'a> {
    /// Add these people to the role (organization).
    AddMembers(&'a [String]),
    /// Take one person out of the role (organization).
    RemoveMember(&'a str),
    /// Have this synced group fill the role (organization).
    LinkGroup(&'a str),
    /// Unlink this group from the role (organization).
    UnlinkGroup(&'a str),
    /// Delete the role (organization).
    Delete,
    /// Assign the role at this level, or change its level (workspace, share).
    Assign(&'a str),
    /// Take the role off this place (workspace, share).
    Unassign,
}

impl RoleAction<'_> {
    /// The action's name, as the CLI and MCP spell it.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::AddMembers(_) => "add-members",
            Self::RemoveMember(_) => "remove-member",
            Self::LinkGroup(_) => "link-group",
            Self::UnlinkGroup(_) => "unlink-group",
            Self::Delete => "delete",
            Self::Assign(_) => "assign",
            Self::Unassign => "unassign",
        }
    }
}

/// The request that applies a [`RoleChange`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum RoleWrite {
    /// A form POST.
    Post(String, HashMap<String, String>),
    /// A DELETE whose parameters travel in the query string.
    Delete(String, HashMap<String, String>),
}

/// One access-changing role operation, validated on construction. The preview
/// and the write are both built from it.
#[derive(Debug, Clone, Copy)]
pub struct RoleChange<'a> {
    scope: ChangeScope<'a>,
    role_id: &'a str,
    action: RoleAction<'a>,
}

impl<'a> RoleChange<'a> {
    /// Check the ids, the inputs, and that the action belongs to the scope.
    pub fn new(
        scope: ChangeScope<'a>,
        role_id: &'a str,
        action: RoleAction<'a>,
    ) -> Result<Self, CliError> {
        match action {
            RoleAction::Assign(_) | RoleAction::Unassign => require_place(&scope)?,
            _ if !matches!(scope, ChangeScope::Org(_)) => {
                return Err(CliError::Parse(format!(
                    "{} needs an organization, not a {}",
                    action.name(),
                    scope.kind()
                )));
            }
            _ => require_scope(&scope)?,
        }
        require_role_id(role_id)?;
        match action {
            RoleAction::AddMembers(ids) => {
                if ids.is_empty() || ids.len() > ADD_MEMBERS_MAX {
                    return Err(CliError::Parse(format!(
                        "pass 1 to {ADD_MEMBERS_MAX} user IDs (got {})",
                        ids.len()
                    )));
                }
                for id in ids {
                    require_profile_id(id, "user ID")?;
                }
            }
            RoleAction::RemoveMember(id) => require_profile_id(id, "user ID")?,
            RoleAction::LinkGroup(id) | RoleAction::UnlinkGroup(id) => require_id(id, "group ID")?,
            RoleAction::Assign(level) if !ROLE_LEVELS.contains(&level) => {
                return Err(CliError::Parse(format!(
                    "unknown level: expected one of {}",
                    ROLE_LEVELS.join(", ")
                )));
            }
            RoleAction::Assign(_) | RoleAction::Unassign | RoleAction::Delete => {}
        }
        Ok(Self {
            scope,
            role_id,
            action,
        })
    }

    /// The organization, workspace or share the change is made in.
    #[must_use]
    pub fn scope(&self) -> ChangeScope<'a> {
        self.scope
    }

    /// The role being changed.
    #[must_use]
    pub fn role_id(&self) -> &'a str {
        self.role_id
    }

    /// What the change does.
    #[must_use]
    pub fn action(&self) -> RoleAction<'a> {
        self.action
    }

    /// The preview route with paging in the query string (digits only, so
    /// nothing needs encoding), and its form.
    fn preview(&self, page: Page) -> Result<(String, HashMap<String, String>), CliError> {
        let query = page_query(page)?;
        let mut path = format!("{}preview/", role_path(&self.scope, self.role_id));
        let paging: Vec<String> = ["limit", "offset"]
            .iter()
            .filter_map(|key| query.get(*key).map(|value| format!("{key}={value}")))
            .collect();
        if !paging.is_empty() {
            path = format!("{path}?{}", paging.join("&"));
        }
        let pairs: Vec<(&str, String)> = match self.action {
            RoleAction::AddMembers(ids) => vec![
                ("action", "add_members".to_owned()),
                ("user_ids", ids.join(",")),
            ],
            RoleAction::RemoveMember(id) => vec![
                ("action", "remove_members".to_owned()),
                ("user_ids", id.to_owned()),
            ],
            RoleAction::LinkGroup(id) => vec![
                ("action", "link_group".to_owned()),
                ("group_id", id.to_owned()),
            ],
            RoleAction::UnlinkGroup(id) => vec![
                ("action", "unlink_group".to_owned()),
                ("group_id", id.to_owned()),
            ],
            RoleAction::Delete => vec![("action", "delete".to_owned())],
            RoleAction::Assign(level) => vec![("level", level.to_owned())],
            RoleAction::Unassign => vec![("remove", "true".to_owned())],
        };
        Ok((path, to_map(pairs)))
    }

    /// The request that applies the change with `plan_token`.
    fn write(&self, plan_token: &str) -> Result<RoleWrite, CliError> {
        require_plan_token(plan_token)?;
        let role = role_path(&self.scope, self.role_id);
        let token = ("plan_token", plan_token.to_owned());
        Ok(match self.action {
            RoleAction::AddMembers(ids) => RoleWrite::Post(
                format!("{role}members/"),
                to_map(vec![("user_ids", ids.join(",")), token]),
            ),
            RoleAction::RemoveMember(id) => RoleWrite::Delete(
                format!("{role}members/{}/", urlencoding::encode(id)),
                to_map(vec![token]),
            ),
            RoleAction::LinkGroup(id) => RoleWrite::Post(
                format!("{role}group/"),
                to_map(vec![("group_id", id.to_owned()), token]),
            ),
            RoleAction::UnlinkGroup(id) => RoleWrite::Delete(
                format!("{role}group/"),
                to_map(vec![("group_id", id.to_owned()), token]),
            ),
            RoleAction::Delete | RoleAction::Unassign => {
                RoleWrite::Delete(role, to_map(vec![token]))
            }
            RoleAction::Assign(level) => {
                RoleWrite::Post(role, to_map(vec![("level", level.to_owned()), token]))
            }
        })
    }
}

fn to_map(pairs: Vec<(&str, String)>) -> HashMap<String, String> {
    pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

/// Refuse a blank plan token before any request.
pub fn require_plan_token(plan_token: &str) -> Result<(), CliError> {
    if plan_token.trim().is_empty() {
        return Err(CliError::Parse("plan token must not be empty".to_owned()));
    }
    Ok(())
}

/// Preview a change: who gains or loses access, and the `plan_token` that
/// applies it. Changes nothing.
pub async fn role_preview(
    client: &ApiClient,
    change: &RoleChange<'_>,
    page: Page,
) -> Result<Value, CliError> {
    let (path, form) = change.preview(page)?;
    client.post(&path, &form).await
}

/// Apply a previewed change. Sent once.
pub async fn role_apply(
    client: &ApiClient,
    change: &RoleChange<'_>,
    plan_token: &str,
) -> Result<Value, CliError> {
    match change.write(plan_token)? {
        RoleWrite::Post(path, form) => client.post_once_no_redirect(&path, &form).await,
        RoleWrite::Delete(path, params) => client.delete_once_no_redirect(&path, &params).await,
    }
}

// ─── Naming a role ───────────────────────────────────────────────────────────

/// The double quote and the characters that look like one.
const DOUBLE_QUOTES: &[char] = &[
    '"', '\u{ab}', '\u{bb}', '\u{201c}', '\u{201d}', '\u{201e}', '\u{201f}', '\u{ff02}', '\u{2ba}',
    '\u{2dd}', '\u{2033}', '\u{2036}', '\u{275d}', '\u{275e}', '\u{301d}', '\u{301e}', '\u{301f}',
];

/// A role reference (`{id, name, …}`) as `"Name" (id, level)`, for messages and
/// table cells that list several.
///
/// Members choose role names, so a name must not be able to look like a second
/// entry: it is quoted, kept on one line, and followed by the role's ID, and
/// anything in it that looks like a double quote becomes an apostrophe. (An
/// escape would not do: rendering the text as markdown removes it.)
/// `level_key` names the field with the level, if any.
#[must_use]
pub fn role_label(role: &Value, level_key: Option<&str>) -> String {
    let text = |key: &str| {
        role.get(key)
            .and_then(Value::as_str)
            .map(crate::output::one_line)
    };
    let name = text("name").map_or_else(
        || "unnamed role".to_owned(),
        |name| format!("\"{}\"", name.replace(DOUBLE_QUOTES, "'")),
    );
    let details: Vec<String> = [text("id"), level_key.and_then(text)]
        .into_iter()
        .flatten()
        .collect();
    if details.is_empty() {
        name
    } else {
        format!("{name} ({})", details.join(", "))
    }
}

// ─── Refusals (pure; unit-tested) ────────────────────────────────────────────

/// Hint for `stale_plan`.
pub const HINT_STALE_PLAN: &str = "This request changed nothing. The plan token is missing, \
     expired, already used or from another person's preview, or the outcome is no longer the one \
     that was previewed (for unlink-group: that group is not the linked one). Preview the change \
     again with --preview, check the new outcome, then apply it with the new --plan-token.";
/// Hint for `role_name_taken`.
pub const HINT_ROLE_NAME_TAKEN: &str = "The organization already has a role with this name. Find \
     it with `fastio role list --org <id> --search <name>`, or choose another name.";
/// Hint for `role_limit_reached`.
pub const HINT_ROLE_LIMIT_REACHED: &str = "The organization has as many roles as it may have \
     (`role_count` and `role_limit` in `fastio role list --org <id> --format json`). Delete a \
     role that is no longer needed, or reuse one.";
/// Hint for `member_limit_exceeded`.
pub const HINT_MEMBER_LIMIT_EXCEEDED: &str = "A workspace would have more members than it may \
     have, so nothing was changed. Preview the change with --preview to see each workspace's \
     limit, then make room there or change fewer people.";
/// Hint for `change_too_large`.
pub const HINT_CHANGE_TOO_LARGE: &str = "One change would give access to too many people and \
     places at once. Split it, for example by adding fewer people at a time.";
/// Hint for `not_org_member`.
pub const HINT_NOT_ORG_MEMBER: &str = "Only members of the organization can be in a role. See who \
     is one with `fastio org members list`, and invite the others first.";
/// Hint for `level_not_allowed`.
pub const HINT_LEVEL_NOT_ALLOWED: &str = "You cannot preview, assign, change or remove a role \
     above your own level in this workspace or share. The highest level you may assign is \
     `max_assignable_level` in its details; ask someone with a higher level there.";
/// Hint for `profile_not_supported`.
pub const HINT_PROFILE_NOT_SUPPORTED: &str = "This share belongs to a person, not to an \
     organization, so organization roles cannot be assigned to it. Add people to it directly.";
/// Hint for `directory_managed_member`.
pub const HINT_DIRECTORY_MANAGED_MEMBER: &str = "This person is in the role only through a synced \
     group. Take them out of the group in your directory, or unlink the group from the role.";
/// Hint for a 409 without a reason.
pub const HINT_CHANGE_IN_PROGRESS: &str = "Another change to the roles is in progress. Try again \
     shortly.";
/// Hint for a 503 without a reason.
pub const HINT_ROLES_UNREADABLE: &str = "The roles could not be read just now. Try again shortly.";
/// Hint for a 404 without a reason.
pub const HINT_NOT_FOUND: &str = "No such role, group, workspace or share here: one that belongs \
     to another organization is answered the same way. Check the IDs with `fastio role list` or \
     `fastio role groups`. Linking a group also needs a connected directory (`sync_connected` in \
     `fastio role groups`).";

/// The hint for a documented role refusal `reason`.
#[must_use]
pub fn role_hint(reason: &str) -> Option<&'static str> {
    Some(match reason {
        "stale_plan" => HINT_STALE_PLAN,
        "role_name_taken" => HINT_ROLE_NAME_TAKEN,
        "role_limit_reached" => HINT_ROLE_LIMIT_REACHED,
        "member_limit_exceeded" => HINT_MEMBER_LIMIT_EXCEEDED,
        "change_too_large" => HINT_CHANGE_TOO_LARGE,
        "not_org_member" => HINT_NOT_ORG_MEMBER,
        "level_not_allowed" => HINT_LEVEL_NOT_ALLOWED,
        "profile_not_supported" => HINT_PROFILE_NOT_SUPPORTED,
        "directory_managed_member" => HINT_DIRECTORY_MANAGED_MEMBER,
        "role_access_only" => crate::error::HINT_ROLE_ACCESS_ONLY,
        _ => return None,
    })
}

/// Give a refusal of a role call its hint: by `reason` when it has one, else
/// by what a bare 404, 409 or 503 means on these routes, else the shared
/// hint. Errors that are not API refusals pass through.
#[must_use]
pub fn map_role_error(err: CliError) -> CliError {
    let api = match err {
        CliError::Api(api) | CliError::MappedApi { api, .. } => api,
        other => return other,
    };
    let hint = hint_for(&api);
    CliError::MappedApi { api, hint }
}

fn hint_for(api: &ApiError) -> Option<&'static str> {
    match (api.field_reason(), api.http_status) {
        (Some(reason), _) => role_hint(reason).or_else(|| api.suggestion()),
        (None, 404) => Some(HINT_NOT_FOUND),
        (None, 409) => Some(HINT_CHANGE_IN_PROGRESS),
        (None, 503) => Some(HINT_ROLES_UNREADABLE),
        (None, _) => api.suggestion(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ORG: &str = "1000000000000000001";
    const WS: &str = "1000000000000000002";
    const USER: &str = "1000000000000000009";

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn page(limit: Option<u32>, offset: Option<u32>) -> Page {
        Page { limit, offset }
    }

    #[test]
    fn ids_are_encoded_and_dot_segments_refused() {
        let change =
            RoleChange::new(ChangeScope::Org(ORG), "a/b?c", RoleAction::Delete).expect("valid");
        assert_eq!(
            change.write("t").expect("write"),
            RoleWrite::Delete(
                format!("/org/{ORG}/roles/a%2Fb%3Fc/"),
                map(&[("plan_token", "t")])
            )
        );
        for bad in ["", " ", ".", ".."] {
            assert!(RoleChange::new(ChangeScope::Org(ORG), bad, RoleAction::Delete).is_err());
            assert!(
                RoleChange::new(ChangeScope::Org(ORG), "r", RoleAction::LinkGroup(bad)).is_err()
            );
        }
        assert!(RoleChange::new(ChangeScope::Org("12"), "r", RoleAction::Delete).is_err());
        // A group id's format is the directory's business, not ours.
        assert!(
            RoleChange::new(ChangeScope::Org(ORG), "r", RoleAction::LinkGroup("g:1 x")).is_ok()
        );
    }

    #[test]
    fn preview_pages_in_the_query_and_the_rest_in_the_form() {
        let ids = [USER.to_owned(), WS.to_owned()];
        let change = RoleChange::new(ChangeScope::Org(ORG), "r", RoleAction::AddMembers(&ids))
            .expect("valid");
        let (path, form) = change.preview(page(Some(5), Some(10))).expect("preview");
        assert_eq!(
            path,
            format!("/org/{ORG}/roles/r/preview/?limit=5&offset=10")
        );
        assert_eq!(
            form,
            map(&[
                ("action", "add_members"),
                ("user_ids", &format!("{USER},{WS}"))
            ])
        );
        let (path, _) = change.preview(page(None, Some(10))).expect("preview");
        assert!(path.ends_with("/preview/?offset=10"), "{path}");
        assert!(change.preview(page(Some(0), None)).is_err());
        assert!(change.preview(page(Some(501), None)).is_err());
        assert!(change.preview(page(Some(500), None)).is_ok());
    }

    #[test]
    fn the_token_is_a_form_field_on_post_and_a_query_parameter_on_delete() {
        let write = |scope, action| {
            RoleChange::new(scope, "r", action)
                .expect("valid")
                .write("tok")
                .expect("write")
        };
        let org = ChangeScope::Org(ORG);
        assert_eq!(
            write(org, RoleAction::UnlinkGroup("g1")),
            RoleWrite::Delete(
                format!("/org/{ORG}/roles/r/group/"),
                map(&[("group_id", "g1"), ("plan_token", "tok")])
            )
        );
        assert_eq!(
            write(org, RoleAction::RemoveMember(USER)),
            RoleWrite::Delete(
                format!("/org/{ORG}/roles/r/members/{USER}/"),
                map(&[("plan_token", "tok")])
            )
        );
        assert_eq!(
            write(ChangeScope::Share(WS), RoleAction::Assign("view")),
            RoleWrite::Post(
                format!("/share/{WS}/roles/r/"),
                map(&[("level", "view"), ("plan_token", "tok")])
            )
        );
        let change = RoleChange::new(org, "r", RoleAction::Delete).expect("valid");
        assert!(change.write(" ").is_err());
    }

    #[test]
    fn actions_belong_to_their_scope() {
        let ws = ChangeScope::Workspace(WS);
        let org = ChangeScope::Org(ORG);
        assert!(RoleChange::new(ws, "r", RoleAction::Delete).is_err());
        assert!(RoleChange::new(ws, "r", RoleAction::RemoveMember(USER)).is_err());
        assert!(RoleChange::new(org, "r", RoleAction::Unassign).is_err());
        assert!(RoleChange::new(org, "r", RoleAction::Assign("member")).is_err());
        assert!(RoleChange::new(ws, "r", RoleAction::Assign("member")).is_ok());
        assert!(RoleChange::new(ws, "r", RoleAction::Assign("owner")).is_err());
    }

    #[test]
    fn add_members_takes_one_to_a_thousand_valid_ids() {
        let check = |ids: &[String]| {
            RoleChange::new(ChangeScope::Org(ORG), "r", RoleAction::AddMembers(ids)).is_ok()
        };
        assert!(!check(&[]));
        assert!(check(&vec![USER.to_owned(); 1000]));
        assert!(!check(&vec![USER.to_owned(); 1001]));
        assert!(!check(&split_user_ids(&format!("{USER},"))));
        assert!(check(&split_user_ids(&format!("{USER}, {WS}"))));
    }

    #[test]
    fn list_filters_are_validated_and_scoped() {
        let roles = |scope, search, user_id| {
            RoleList::Roles {
                scope,
                search,
                user_id,
            }
            .request(Page::default())
        };
        let (path, query) = roles(ChangeScope::Org(ORG), Some("des"), Some(USER)).expect("ok");
        assert_eq!(path, format!("/org/{ORG}/roles/list/"));
        assert_eq!(query, map(&[("search", "des"), ("user_id", USER)]));
        assert!(roles(ChangeScope::Workspace(WS), Some("des"), None).is_err());
        assert!(roles(ChangeScope::Org(ORG), Some(" "), None).is_err());
        assert!(roles(ChangeScope::Org(ORG), None, Some("me")).is_err());
        let (path, _) = RoleList::Locations {
            org_id: ORG,
            workspace_id: Some(WS),
            search: None,
        }
        .request(Page::default())
        .expect("ok");
        assert_eq!(
            path,
            format!("/org/{ORG}/roles/locations/{WS}/shares/list/")
        );
        assert!(
            RoleList::Available {
                scope: ChangeScope::Org(ORG),
                search: None
            }
            .request(Page::default())
            .is_err()
        );
    }

    #[test]
    fn role_form_checks_lengths_in_characters() {
        assert!(role_form(None, None).is_err());
        assert!(role_form(Some(" "), None).is_err());
        assert!(role_form(Some(&"é".repeat(100)), None).is_ok());
        assert!(role_form(Some(&"é".repeat(101)), None).is_err());
        assert!(role_form(None, Some(&"é".repeat(500))).is_ok());
        assert!(role_form(None, Some(&"é".repeat(501))).is_err());
        assert_eq!(
            role_form(None, Some("")).expect("clears"),
            map(&[("description", "")])
        );
    }

    #[test]
    fn hints_follow_the_reason_then_the_bare_status() {
        let hint = |status: u16, params: Value| {
            map_role_error(CliError::Api(
                ApiError::new(1, None, "no".to_owned(), status)
                    .with_details(json!({ "params": params })),
            ))
            .suggestion()
        };
        // The reason wins over the status, whatever the status is.
        assert_eq!(
            hint(409, json!({"reason": "role_name_taken"})),
            Some(HINT_ROLE_NAME_TAKEN)
        );
        assert_eq!(
            hint(404, json!({"reason": "stale_plan"})),
            Some(HINT_STALE_PLAN)
        );
        assert_eq!(hint(409, json!({})), Some(HINT_CHANGE_IN_PROGRESS));
        assert_eq!(hint(503, json!({})), Some(HINT_ROLES_UNREADABLE));
        assert_eq!(hint(404, json!({})), Some(HINT_NOT_FOUND));
        // An unknown reason is not mistaken for "in progress".
        assert_ne!(
            hint(409, json!({"reason": "something_new"})),
            Some(HINT_CHANGE_IN_PROGRESS)
        );
    }

    /// A name written to read like further entries stays inside its quotes.
    #[test]
    fn a_role_name_cannot_imitate_another_entry() {
        let role = json!({"id": "r1", "name": "A\" (r9, admin), \u{201c}B\u{201d}\u{201e}\u{201f}\u{ff02}\u{ab}\u{bb}\\\n\u{202e}", "level": "view"});
        assert_eq!(
            role_label(&role, Some("level")),
            r#""A' (r9, admin), 'B''''''\ " (r1, view)"#
        );
        assert_eq!(
            role_label(&json!({"id": "r1", "name": "Ops"}), None),
            "\"Ops\" (r1)"
        );
        assert_eq!(role_label(&json!({"id": "r1"}), None), "unnamed role (r1)");
    }

    #[test]
    fn hints_name_no_plan_tier_or_price() {
        for reason in [
            "stale_plan",
            "role_name_taken",
            "role_limit_reached",
            "member_limit_exceeded",
            "change_too_large",
            "not_org_member",
            "level_not_allowed",
            "profile_not_supported",
            "directory_managed_member",
            "role_access_only",
        ] {
            let hint = role_hint(reason).expect(reason).to_lowercase();
            for word in [
                "starter",
                "business",
                "enterprise",
                "upgrade",
                "price",
                "billing",
                "$",
            ] {
                assert!(!hint.contains(word), "{reason}: {word}");
            }
        }
    }
}
