// `CallToolResult` is the refusal every handler returns by value; see `tools.rs`.
#![allow(clippy::result_large_err)]

//! Questions only the person can answer.
//!
//! Some tool calls give other people access, make something public, move data to
//! another workspace or delete an organization. The arguments of a call are
//! written by the model, so a `confirm` argument proves nothing about what the
//! person wants. For these calls the server asks the person itself, through the
//! MCP client (`elicitation/create`), and sends nothing until they agree.
//!
//! A client that cannot ask gets a refusal that names the CLI command.

use std::fmt::Write as _;
use std::time::Duration;

use fastio_cli::api;
use rmcp::model::CallToolResult;
use rmcp::service::{ElicitationError, RequestContext, ServiceError};
use rmcp::{RoleServer, elicit_safe};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::McpState;
use super::tools::{
    TRANSFER_REJECTION, check_role_change, error_text, fileshare_strict_expiry, optional_bool,
    optional_str_strict, require_auth, required_str,
};

/// How long the person has to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(600);

/// How long all name lookups for one question may take.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);

/// Longest value shown in a question, in characters.
const SHOWN_CHARS: usize = 300;

/// Most entries of a list shown in a question.
const SHOWN_ENTRIES: usize = 25;

/// Lengths, in characters, of a message the server sends with an invitation. It
/// leaves out any other without an error.
const MESSAGE_CHARS: std::ops::RangeInclusive<usize> = 10..=255;

/// The only share access level that can have a password.
const ANYONE: &str = "Anyone with the link";

/// Share access levels that admit only people of the organization.
const MEMBERS_ONLY: [&str; 2] = [
    "Only members of the Share or Workspace",
    "Members of the Share, Workspace or Org",
];

/// The File Share access level that admits only the people it was granted to.
const NAMED_PEOPLE: &str = "named_people";

/// Where the person does what no CLI command does.
const WEB_APP: &str = "";

/// The form the person fills in.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
struct Answer {
    /// Yes, do this.
    #[schemars(title = "Yes, do this")]
    confirm: bool,
}
elicit_safe!(Answer);

/// Something a question names by ID, whose name the server can look up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subject<'a> {
    /// An organization, workspace or share: its type and ID.
    Place(&'a str, &'a str),
    /// A member of a place: the place's type, its ID, and the user ID.
    Member(&'a str, &'a str, &'a str),
    /// An organization role: the organization ID and the role ID.
    Role(&'a str, &'a str),
    /// A file or folder: the workspace ID and the node ID.
    Node(&'a str, &'a str),
    /// The workspace data goes to. Refused when the server does not know it as
    /// a workspace: the same field also takes a share.
    Target(&'a str),
    /// Who can open a share: the share ID.
    Access(&'a str),
    /// The file behind a File Share: the File Share ID.
    LinkedFile(&'a str),
    /// The person invited: the place's type, its ID, and the invitation ID.
    Invited(&'a str, &'a str, &'a str),
}

/// What the person is asked.
#[derive(Debug, PartialEq, Eq)]
struct Question<'a> {
    /// What the call does, as an instruction.
    what: &'static str,
    /// The CLI command that does the same, or [`WEB_APP`].
    command: &'static str,
    /// What it applies to: a label, the value sent, and what it names.
    lines: Vec<(&'static str, String, Option<Subject<'a>>)>,
}

impl<'a> Question<'a> {
    fn new(what: &'static str, command: &'static str) -> Self {
        Self {
            what,
            command,
            lines: Vec::new(),
        }
    }

    /// Add a value exactly as it is sent.
    fn value(mut self, label: &'static str, value: &str) -> Self {
        self.lines.push((label, shown(value), None));
        self
    }

    /// Add a value, if the call has one.
    fn maybe(self, label: &'static str, value: Option<&str>) -> Self {
        match value {
            Some(value) => self.value(label, value),
            None => self,
        }
    }

    /// Add an ID whose name is looked up.
    fn named(mut self, label: &'static str, id: &str, subject: Subject<'a>) -> Self {
        self.lines.push((label, shown(id), Some(subject)));
        self
    }

    /// Add the message of an invitation in full, or say that the server leaves
    /// it out.
    fn invitation_message(mut self, value: Option<&str>) -> Self {
        let Some(value) = value.filter(|text| !text.is_empty()) else {
            return self;
        };
        let line = if MESSAGE_CHARS.contains(&value.chars().count()) {
            one_line(value)
        } else {
            format!(
                "(left out: it must have {} to {} characters)",
                MESSAGE_CHARS.start(),
                MESSAGE_CHARS.end()
            )
        };
        self.lines
            .push(("Message, if a new invitation is sent", line, None));
        self
    }

    /// The File Share `id`; its file is looked up.
    fn file_share(self, id: &'a str) -> Self {
        self.named("File Share of", id, Subject::LinkedFile(id))
    }

    /// The invitation `id`; the person it invites is looked up.
    fn invitation(self, id: &'a str, entity_type: &'a str, entity_id: &'a str) -> Self {
        self.named(
            "Invitation",
            id,
            Subject::Invited(entity_type, entity_id, id),
        )
    }

    /// The person or user ID `target`. An email address says who it is; a user
    /// ID is looked up.
    fn person(self, target: &'a str, entity_type: &'a str, entity_id: &'a str) -> Self {
        if target.contains('@') {
            self.value("Person", target)
        } else {
            self.named(
                "Person",
                target,
                Subject::Member(entity_type, entity_id, target),
            )
        }
    }
}

/// `value` on one line, without characters that could disguise it.
fn one_line(value: &str) -> String {
    let text: String = value
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !fastio_cli::output::is_hidden_char(*c))
        .collect();
    if text.trim().is_empty() {
        "(empty)".to_owned()
    } else {
        text
    }
}

/// [`one_line`], cut to a length that still fits a question.
fn shown(value: &str) -> String {
    let line = one_line(value);
    let mut text: String = line.chars().take(SHOWN_CHARS).collect();
    if line.chars().count() > SHOWN_CHARS {
        text.push_str("… (cut)");
    }
    text
}

/// Whether `value` clears the setting it is sent for.
fn clears(value: &str) -> bool {
    value.trim().is_empty() || value.trim().eq_ignore_ascii_case("null")
}

/// An argument as text: a list becomes its entries.
fn arg_text(args: &Map<String, Value>, key: &str) -> Option<String> {
    let scalar = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    match args.get(key)? {
        Value::Null => None,
        Value::Array(items) => {
            let mut text = items
                .iter()
                .take(SHOWN_ENTRIES)
                .map(|item| shown(&scalar(item)))
                .collect::<Vec<_>>()
                .join(", ");
            if items.len() > SHOWN_ENTRIES {
                let _ = write!(text, " and {} more", items.len() - SHOWN_ENTRIES);
            }
            Some(text)
        }
        other => Some(scalar(other)),
    }
}

/// The question a call needs, `None` when it needs none.
///
/// # Errors
/// A refusal, when the call lacks an argument its handler requires.
fn question<'a>(
    tool: &str,
    action: &str,
    args: &'a Map<String, Value>,
) -> Result<Option<Question<'a>>, CallToolResult> {
    match tool {
        "org" => org_question(action, args),
        "member" => member_question(action, args),
        "share" => share_question(action, args),
        "fileshare" => fileshare_question(action, args),
        "invitation" if action == "update" => {
            let place = place_type(required_str(args, "entity_type")?);
            let id = required_str(args, "entity_id")?;
            Ok(Some(
                Question::new(
                    "Change a pending invitation",
                    match place {
                        "org" => "fastio org invitations update",
                        "share" => "fastio share invitation update",
                        _ => WEB_APP,
                    },
                )
                .named("Where", id, Subject::Place(place, id))
                .invitation(required_str(args, "invitation_id")?, place, id)
                .maybe("Role", optional_str_strict(args, "role")?)
                .maybe("State", optional_str_strict(args, "state")?)
                .maybe("Accept by", optional_str_strict(args, "expires")?),
            ))
        }
        "files" if action == "transfer" => {
            let from = required_str(args, "workspace_id")?;
            let node = required_str(args, "node_id")?;
            let to = required_str(args, "to_workspace")?;
            Ok(Some(
                Question::new(
                    "Copy a file or folder to another workspace, where its members can open it",
                    "fastio files transfer",
                )
                .named("Item", node, Subject::Node(from, node))
                .named("From workspace", from, Subject::Place("workspace", from))
                .named("To workspace", to, Subject::Target(to)),
            ))
        }
        "workspace" if action == "import-share" => {
            let ws = required_str(args, "workspace_id")?;
            let id = required_str(args, "share_id")?;
            Ok(Some(
                Question::new(
                    "Move a share of yours into a workspace, where its members can open it. An \
                     archived share is opened again if the plan includes that",
                    WEB_APP,
                )
                .named("Share", id, Subject::Place("share", id))
                .named("Who can open it", "unchanged", Subject::Access(id))
                .named("To workspace", ws, Subject::Place("workspace", ws)),
            ))
        }
        "role_manage" => role_question(action, args),
        _ => Ok(None),
    }
}

/// `entity_type` as one of the types whose details can be looked up.
fn place_type(entity_type: &str) -> &'static str {
    match entity_type {
        "org" => "org",
        "share" => "share",
        "workspace" => "workspace",
        _ => "",
    }
}

fn org_question<'a>(
    action: &str,
    args: &'a Map<String, Value>,
) -> Result<Option<Question<'a>>, CallToolResult> {
    if action == "update" {
        return Ok(
            match optional_str_strict(args, "perm_authorized_domains")? {
                Some(domain) if !matches!(domain, "" | "null") => {
                    let org = required_str(args, "org_id")?;
                    Some(
                        Question::new(
                            "Let everyone with a verified email address at a domain join an organization",
                            "fastio org update",
                        )
                        .named("Organization", org, Subject::Place("org", org))
                        .value("Domain", domain),
                    )
                }
                _ => None,
            },
        );
    }
    let (what, command) = match action {
        "delete" => (
            "Delete an organization, with everything in it",
            "fastio org delete",
        ),
        "transfer" => (
            "Make someone else the owner of an organization. You cannot take it back yourself",
            "fastio org transfer",
        ),
        "members-invite" => (
            "Give someone access to an organization",
            "fastio org members invite",
        ),
        "members-update-role" => (
            "Change someone's role in an organization",
            "fastio org members update-role",
        ),
        "invitations-update" => (
            "Change a pending invitation to an organization",
            "fastio org invitations update",
        ),
        _ => return Ok(None),
    };
    if action == "transfer" && optional_bool(args, "confirm_transfer") != Some(true) {
        return Err(error_text(TRANSFER_REJECTION));
    }
    let org = required_str(args, "org_id")?;
    let asked = Question::new(what, command).named("Organization", org, Subject::Place("org", org));
    Ok(Some(match action {
        "delete" => {
            required_str(args, "confirm")?;
            asked
        }
        "transfer" => asked.person(required_str(args, "new_owner_id")?, "org", org),
        "members-invite" => asked
            .person(required_str(args, "email")?, "org", org)
            .value("Role", required_str(args, "role")?),
        "members-update-role" => asked
            .person(required_str(args, "member_id")?, "org", org)
            .value("New role", required_str(args, "role")?),
        _ => asked
            .invitation(required_str(args, "invitation_id")?, "org", org)
            .maybe("Role", optional_str_strict(args, "role")?)
            .maybe("State", optional_str_strict(args, "state")?),
    }))
}

fn member_question<'a>(
    action: &str,
    args: &'a Map<String, Value>,
) -> Result<Option<Question<'a>>, CallToolResult> {
    let (what, who) = match action {
        "add" => ("Give someone access to a workspace or share", "email"),
        "update" => ("Change someone's role in a workspace or share", "member_id"),
        "transfer-ownership" => (
            "Make someone else the owner. You cannot take it back yourself",
            "member_id",
        ),
        _ => return Ok(None),
    };
    if action == "transfer-ownership" && optional_bool(args, "confirm_transfer") != Some(true) {
        return Err(error_text(TRANSFER_REJECTION));
    }
    let entity_type = optional_str_strict(args, "entity_type")?.unwrap_or("workspace");
    let id = required_str(args, "entity_id")?;
    let place = place_type(entity_type);
    let command = match (action, place) {
        ("add", "workspace") => "fastio member add",
        ("add", "share") => "fastio share members add",
        ("update", "workspace") => "fastio member update",
        ("update", "share") => "fastio share members update",
        ("transfer-ownership", "share") => "fastio share members transfer",
        _ => WEB_APP,
    };
    Ok(Some(
        Question::new(what, command)
            .value("Type", entity_type)
            .named("Where", id, Subject::Place(place, id))
            .person(required_str(args, who)?, place, id)
            .maybe("Role", optional_str_strict(args, "role")?),
    ))
}

fn share_question<'a>(
    action: &str,
    args: &'a Map<String, Value>,
) -> Result<Option<Question<'a>>, CallToolResult> {
    if action == "members-add" {
        let id = required_str(args, "share_id")?;
        let who = required_str(args, "email")?;
        let message = optional_str_strict(args, "message")?;
        let accept_by = optional_str_strict(args, "invitation_expires")?;
        let ends = optional_str_strict(args, "expires")?;
        let asked = Question::new("Give someone access to a share", "fastio share members add")
            .named("Share", id, Subject::Place("share", id))
            .person(who, "share", id)
            .maybe("Role", optional_str_strict(args, "role")?)
            .maybe(
                "Email them again if they are a member",
                arg_text(args, "force_notification").as_deref(),
            );
        let asked = asked.maybe(
            "Requested end of access (an invitation already sent keeps its own)",
            ends,
        );
        // Only an email address can get an invitation, with a deadline and a
        // message. An invitation that is sent again keeps its first ones.
        return Ok(Some(if who.contains('@') {
            asked
                .maybe(
                    "Accept by, if a new invitation is sent (at most 72 hours from now)",
                    accept_by,
                )
                .invitation_message(message)
        } else {
            asked
        }));
    }
    if action == "unarchive" {
        let id = required_str(args, "share_id")?;
        return Ok(Some(
            Question::new(
                "Open an archived share again, for everyone who could open it before",
                "fastio share unarchive",
            )
            .named("Share", id, Subject::Place("share", id))
            .named("Who can open it", "unchanged", Subject::Access(id)),
        ));
    }
    if !matches!(action, "create" | "update") {
        return Ok(None);
    }
    // Any level not known to be for members only counts as public.
    let access = optional_str_strict(args, "access_options")?;
    let public = access.is_some_and(|level| !MEMBERS_ONLY.contains(&level));
    // An empty or "null" password clears it.
    let blank = optional_str_strict(args, "password")?.is_some_and(clears);
    let unprotected = action == "update" && blank;
    let until = optional_str_strict(args, "expires")?.map(|date| {
        if clears(date) {
            "no end date".to_owned()
        } else {
            date.to_owned()
        }
    });
    if !public && !unprotected && (action == "create" || until.is_none()) {
        return Ok(None);
    }
    let asked = if action == "create" {
        let ws = required_str(args, "workspace_id")?;
        Question::new(
            "Create a share that people outside the organization can open",
            "fastio share create",
        )
        .value("Share", required_str(args, "name")?)
        .named("Workspace", ws, Subject::Place("workspace", ws))
    } else {
        let id = required_str(args, "share_id")?;
        Question::new(
            if public {
                "Let people outside the organization open a share"
            } else if unprotected {
                "Remove the password of a share"
            } else {
                "Change when guest access to a share ends"
            },
            "fastio share update",
        )
        .named("Share", id, Subject::Place("share", id))
    };
    let password = if action == "update" && access.is_some_and(|level| level != ANYONE) {
        // The server clears it with the change of access.
        Some("removed, if there is one")
    } else {
        password_line(
            action,
            public,
            unprotected,
            optional_str_strict(args, "password")?.is_some() && !blank,
        )
    };
    let asked = if access.is_none() && action == "update" {
        let id = required_str(args, "share_id")?;
        asked.named("Who can open it", "unchanged", Subject::Access(id))
    } else {
        asked.maybe("Who can open it", access)
    };
    Ok(Some(
        asked
            .maybe("Password", password)
            .maybe("Guest access until", until.as_deref()),
    ))
}

fn fileshare_question<'a>(
    action: &str,
    args: &'a Map<String, Value>,
) -> Result<Option<Question<'a>>, CallToolResult> {
    if action == "grants-add" {
        return Ok(Some(
            Question::new(
                "Give someone access to a file",
                "fastio fileshare grants add",
            )
            .file_share(required_str(args, "fileshare_id")?)
            .maybe("Person", arg_text(args, "email").as_deref())
            .maybe("User ID", arg_text(args, "user").as_deref())
            .maybe("They can", arg_text(args, "capability").as_deref()),
        ));
    }
    if !matches!(action, "create" | "update") {
        return Ok(None);
    }
    let access = optional_str_strict(args, "access_option")?;
    let public = access.is_some_and(|level| level != NAMED_PEOPLE);
    // An update with exactly "" or "null" clears the password.
    let password = optional_str_strict(args, "password")?;
    let unprotected = action == "update"
        && (matches!(password, Some("" | "null"))
            || optional_bool(args, "clear_password") == Some(true));
    let sets_password = !unprotected && password.is_some_and(|p| !p.is_empty());
    let until = match fileshare_strict_expiry(args)? {
        _ if action == "update" && optional_bool(args, "clear_expires") == Some(true) => {
            Some("no end date".to_owned())
        }
        (Some(seconds), _) => Some(format!("{seconds} seconds from now")),
        (None, date) => date,
    };
    if !public && !unprotected && (action == "create" || until.is_none()) {
        return Ok(None);
    }
    let asked = if action == "create" {
        let ws = required_str(args, "workspace_id")?;
        let node = required_str(args, "node_id")?;
        Question::new(
            "Create a link to a file that people outside the organization can open",
            "fastio fileshare create",
        )
        .named("File", node, Subject::Node(ws, node))
        .named("Workspace", ws, Subject::Place("workspace", ws))
    } else {
        Question::new(
            if public {
                "Let people outside the organization open a file"
            } else if unprotected {
                "Remove the password of a file link"
            } else {
                "Change how long a file link works"
            },
            "fastio fileshare update",
        )
        .file_share(required_str(args, "fileshare_id")?)
    };
    let password = password_line(action, public, unprotected, sets_password);
    Ok(Some(
        asked
            .maybe("Who can open it", access)
            .maybe("Password", password)
            .maybe("Works until", until.as_deref()),
    ))
}

/// What a call does to the password of a link, `None` when that says nothing.
/// The password itself is never shown.
fn password_line(action: &str, public: bool, unprotected: bool, set: bool) -> Option<&'static str> {
    if unprotected {
        Some("removed")
    } else if set {
        Some("a new one is set")
    } else if action == "create" {
        Some("none")
    } else {
        public.then_some("none is set by this change")
    }
}

/// The entries of a list argument that [`check_role_change`] accepted: an array
/// of strings, or one string with commas.
fn entries<'a>(args: &'a Map<String, Value>, key: &str) -> Vec<&'a str> {
    match args.get(key) {
        Some(Value::String(list)) => list.split(',').map(str::trim).collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .collect(),
        _ => Vec::new(),
    }
}

fn role_question<'a>(
    action: &str,
    args: &'a Map<String, Value>,
) -> Result<Option<Question<'a>>, CallToolResult> {
    let (what, command) = match action {
        "delete" => (
            "Delete a role. Its people lose the access it gave them",
            "fastio role delete",
        ),
        "add-members" => (
            "Add people to a role, with the access it gives",
            "fastio role members add",
        ),
        "remove-member" => ("Take someone out of a role", "fastio role members remove"),
        "link-group" => (
            "Give everyone in a directory group a role",
            "fastio role link-group",
        ),
        "unlink-group" => (
            "Take a role away from a directory group",
            "fastio role unlink-group",
        ),
        "assign" => (
            "Give everyone in a role access to a workspace or share",
            "fastio role assign",
        ),
        "unassign" => (
            "Take a role off a workspace or share",
            "fastio role unassign",
        ),
        // A new role reaches nothing, and a rename changes no access.
        _ => return Ok(None),
    };
    check_role_change(action, args)?;
    let mut asked = Question::new(what, command);
    let role = arg_text(args, "role_id").unwrap_or_default();
    let org = args.get("org_id").and_then(Value::as_str);
    asked = match (org, args.get("role_id").and_then(Value::as_str)) {
        (Some(org), Some(id)) => asked.named("Role", &role, Subject::Role(org.trim(), id.trim())),
        _ => asked.value("Role", &role),
    };
    for (label, key, place) in [
        ("Organization", "org_id", "org"),
        ("Workspace", "workspace_id", "workspace"),
        ("Share", "share_id", "share"),
    ] {
        asked = match (arg_text(args, key), args.get(key).and_then(Value::as_str)) {
            (Some(text), Some(id)) => asked.named(label, &text, Subject::Place(place, id.trim())),
            (Some(text), None) => asked.value(label, &text),
            (None, _) => asked,
        };
    }
    if let (Some(org), Some(user)) = (org, args.get("user_id").and_then(Value::as_str)) {
        asked = asked.person(user.trim(), "org", org.trim());
    } else {
        asked = asked.maybe("User ID", arg_text(args, "user_id").as_deref());
    }
    let people = entries(args, "user_ids");
    if people.len() > SHOWN_ENTRIES {
        return Err(refusal(&format!(
            "{} people are too many to show to the person who has to agree. Add at most \
             {SHOWN_ENTRIES} at a time, each with its own preview.",
            people.len()
        )));
    }
    if !people.is_empty() {
        asked = asked.value("Number of people", &people.len().to_string());
    }
    for user in people {
        asked = asked.person(user, "org", org.unwrap_or_default().trim());
    }
    Ok(Some(
        asked
            .maybe("Group", arg_text(args, "group_id").as_deref())
            .maybe("Level", arg_text(args, "level").as_deref()),
    ))
}

/// The name of `subject`, or `None` when the server does not give one.
async fn look_up(client: &fastio_cli::client::ApiClient, subject: Subject<'_>) -> Option<String> {
    let text = |value: &Value, keys: &[&str]| {
        keys.iter()
            .filter_map(|key| value.get(key).and_then(Value::as_str))
            .find(|s| !s.trim().is_empty())
            .map(str::to_owned)
    };
    match subject {
        Subject::Place("org", id) => {
            let v = api::org::get_org(client, id).await.ok()?;
            text(v.get("org")?, &["name", "domain"])
        }
        Subject::Place("workspace", id) | Subject::Target(id) => {
            let v = api::workspace::get_workspace(client, id).await.ok()?;
            text(v.get("workspace")?, &["name", "folder_name"])
        }
        Subject::Place("share", id) => {
            let v = api::share::get_share_details(client, id).await.ok()?;
            text(v.get("share")?, &["title", "name", "custom_name"])
        }
        Subject::Access(id) => {
            let v = api::share::get_share_details(client, id).await.ok()?;
            text(v.get("share")?, &["access_options"])
        }
        Subject::LinkedFile(id) => {
            let v = api::fileshare::get_details(client, id, None).await.ok()?;
            let link = v.get("fileshare")?;
            // The file's name first: the title can be anything.
            link.get("file")
                .and_then(|file| text(file, &["name"]))
                .or_else(|| text(link, &["title"]))
        }
        Subject::Invited(place, id, invitation) if !place.is_empty() => {
            let v = api::invitation::list_invitations(client, place, id, None)
                .await
                .ok()?;
            let plain = |id: &str| id.replace('-', "");
            let found = v.get("invitations")?.as_array()?.iter().find(|entry| {
                entry
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| plain(id) == plain(invitation))
            })?;
            text(found, &["invitee_email"])
        }
        Subject::Member(place, id, user) if !place.is_empty() => {
            let v = api::member::get_member_details(client, place, id, user)
                .await
                .ok()?;
            text(v.get("user")?, &["email_address"])
        }
        Subject::Place(..) | Subject::Member(..) | Subject::Invited(..) => None,
        Subject::Role(org, id) => {
            let v = api::role::role_details(client, org, id).await.ok()?;
            text(v.get("role")?, &["name"])
        }
        Subject::Node(ws, id) => {
            let v = api::storage::get_file_details(client, "workspace", ws, id)
                .await
                .ok()?;
            text(v.get("node")?, &["name"])
        }
    }
}

/// The text shown to the person. A name is what the server calls the ID, in
/// quotes and next to the ID, so that neither can pass for the other.
fn message(question: &Question<'_>, names: &[Option<String>]) -> String {
    let mut text = format!(
        "An AI assistant asks to do this with your Fast.io account:\n\n{}.\n",
        question.what
    );
    for (n, (label, value, _)) in question.lines.iter().enumerate() {
        match names.get(n).and_then(Option::as_deref) {
            Some(name) => {
                let _ = write!(text, "\n{label}: \"{}\" ({value})", shown(name));
            }
            None => {
                let _ = write!(text, "\n{label}: {value}");
            }
        }
    }
    text.push_str("\n\nSay yes only if this is what you want.");
    text
}

/// The refusal of a call the person did not agree to.
fn refusal(why: &str) -> CallToolResult {
    error_text(&format!("{why} Nothing was sent."))
}

/// Ask the person about a call that needs their agreement.
///
/// `Ok` when they agreed, or when the call needs no question.
///
/// # Errors
/// The refusal to return instead of making the call.
pub(super) async fn ask(
    state: &McpState,
    ctx: Option<&RequestContext<RoleServer>>,
    tool: &str,
    action: &str,
    args: &Map<String, Value>,
) -> Result<(), CallToolResult> {
    let Some(question) = question(tool, action, args)? else {
        return Ok(());
    };
    require_auth(state).await?;
    let cannot_ask = || {
        let place = if question.command == WEB_APP {
            "in the Fast.io web app".to_owned()
        } else {
            format!("in a terminal with `{}`", question.command)
        };
        refusal(&format!(
            "{tool} {action} needs the person's own agreement, and this MCP client cannot ask them \
             (it does not support elicitation). Tell the person what you wanted to do, and that \
             they can do it themselves {place}."
        ))
    };
    let Some(ctx) = ctx else {
        return Err(cannot_ask());
    };
    if ctx.peer.supported_elicitation_modes().is_empty() {
        return Err(cannot_ask());
    }
    // Both under the client lock: the question is about this sign-in.
    let (client, sign_in) = {
        let client = state.client().read().await;
        (client.detached(), state.sign_in_count())
    };
    let lookups = question.lines.iter().map(|(_, _, subject)| async {
        match subject {
            Some(subject) => tokio::time::timeout(LOOKUP_TIMEOUT, look_up(&client, *subject))
                .await
                .ok()
                .flatten(),
            None => None,
        }
    });
    let names = futures_util::future::join_all(lookups).await;
    let unknown_target = question
        .lines
        .iter()
        .zip(&names)
        .any(|((_, _, subject), name)| {
            matches!(subject, Some(Subject::Target(_))) && name.is_none()
        });
    if unknown_target {
        return Err(refusal(
            "The target could not be read as a workspace of this account, so the person cannot be \
             told where the copy would go. Check the ID (a share is not a workspace), or try again.",
        ));
    }
    let asked = ctx
        .peer
        .elicit_with_timeout::<Answer>(message(&question, &names), Some(ANSWER_TIMEOUT));
    let cancelled = || refusal("The call was cancelled.");
    let answer = tokio::select! {
        biased;
        () = ctx.ct.cancelled() => return Err(cancelled()),
        answer = asked => answer,
    };
    match answer {
        Ok(Some(Answer { confirm: true })) => {
            // The answer can take minutes, long enough for the token to expire.
            state.renew_stored_session().await;
            if ctx.ct.is_cancelled() {
                Err(cancelled())
            } else if state.sign_in_count() != sign_in {
                Err(refusal(
                    "The signed-in account changed while the person was being asked. Call again if \
                     this should be done with the account that is signed in now.",
                ))
            } else {
                Ok(())
            }
        }
        Ok(_) | Err(ElicitationError::UserDeclined | ElicitationError::UserCancelled) => Err(
            refusal("The person did not agree to this. Do not try again unless they ask for it."),
        ),
        Err(ElicitationError::CapabilityNotSupported) => Err(cannot_ask()),
        Err(ElicitationError::Service(ServiceError::Timeout { .. })) => Err(refusal(
            "The person did not answer in time. Ask them before you try again.",
        )),
        Err(e) => Err(refusal(&format!(
            "The person could not be asked ({}).",
            shown(&e.to_string())
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::{Question, message, question, shown};
    use serde_json::{Map, Value, json};

    const ORG: &str = "1234567890123456789";
    const PLACE: &str = "2234567890123456789";

    fn args(value: &Value) -> Map<String, Value> {
        value.as_object().expect("an object").clone()
    }

    fn assert_asks(calls: &[(&str, &str, Value)]) {
        for (tool, action, input) in calls {
            let input = args(input);
            let asked = question(tool, action, &input)
                .unwrap_or_else(|e| panic!("{tool} {action} refused: {e:?}"));
            assert!(asked.is_some(), "{tool} {action} must ask");
        }
    }

    #[test]
    fn calls_that_give_people_access_need_an_answer() {
        assert_asks(&[
            ("org", "delete", json!({"org_id": ORG, "confirm": "x"})),
            (
                "org",
                "transfer",
                json!({"org_id": ORG, "new_owner_id": PLACE, "confirm_transfer": true}),
            ),
            (
                "org",
                "members-invite",
                json!({"org_id": ORG, "email": "a@example.com", "role": "admin"}),
            ),
            (
                "org",
                "members-update-role",
                json!({"org_id": ORG, "member_id": PLACE, "role": "admin"}),
            ),
            (
                "org",
                "invitations-update",
                json!({"org_id": ORG, "invitation_id": "i", "role": "admin"}),
            ),
            (
                "member",
                "add",
                json!({"entity_id": PLACE, "email": "a@example.com"}),
            ),
            (
                "member",
                "update",
                json!({"entity_id": PLACE, "member_id": ORG, "role": "admin"}),
            ),
            (
                "member",
                "transfer-ownership",
                json!({"entity_id": PLACE, "member_id": ORG, "confirm_transfer": "true"}),
            ),
            (
                "invitation",
                "update",
                json!({"entity_type": "org", "entity_id": ORG, "invitation_id": "i"}),
            ),
            (
                "share",
                "members-add",
                json!({"share_id": PLACE, "email": "a@example.com"}),
            ),
        ]);
    }

    #[test]
    fn calls_that_open_or_move_data_need_an_answer() {
        let link = "Anyone with the link";
        let role = "2abcd-efghi-jklmn-opqrs-tuvwx-yzab";
        assert_asks(&[
            (
                "share",
                "create",
                json!({"workspace_id": PLACE, "name": "n", "access_options": link}),
            ),
            (
                "share",
                "update",
                json!({"share_id": PLACE, "access_options": "Anyone with a registered account"}),
            ),
            // A level this version does not know counts as public.
            (
                "share",
                "update",
                json!({"share_id": PLACE, "access_options": "Everybody"}),
            ),
            (
                "share",
                "update",
                json!({"share_id": PLACE, "password": "null"}),
            ),
            (
                "share",
                "update",
                json!({"share_id": PLACE, "password": ""}),
            ),
            (
                "fileshare",
                "create",
                json!({"workspace_id": PLACE, "node_id": "n", "access_option": "any_registered"}),
            ),
            (
                "fileshare",
                "update",
                json!({"fileshare_id": "f", "access_option": "anyone_with_link"}),
            ),
            (
                "fileshare",
                "update",
                json!({"fileshare_id": "f", "clear_password": "true"}),
            ),
            (
                "fileshare",
                "grants-add",
                json!({"fileshare_id": "f", "email": "a@example.com", "capability": "edit"}),
            ),
            (
                "files",
                "transfer",
                json!({"workspace_id": PLACE, "node_id": "n", "to_workspace": ORG}),
            ),
            (
                "role_manage",
                "assign",
                json!({"workspace_id": PLACE, "role_id": role, "level": "admin", "plan_token": "t"}),
            ),
        ]);
    }

    #[test]
    fn calls_that_reopen_or_extend_access_need_an_answer() {
        let date = "2030-01-01 00:00:00";
        assert_asks(&[
            ("share", "unarchive", json!({"share_id": PLACE})),
            (
                "workspace",
                "import-share",
                json!({"workspace_id": ORG, "share_id": PLACE}),
            ),
            (
                "org",
                "update",
                json!({"org_id": ORG, "perm_authorized_domains": "example.com"}),
            ),
            (
                "share",
                "update",
                json!({"share_id": PLACE, "expires": date}),
            ),
            (
                "share",
                "update",
                json!({"share_id": PLACE, "expires": "null"}),
            ),
            (
                "fileshare",
                "update",
                json!({"fileshare_id": "f", "expires": "3600"}),
            ),
            (
                "fileshare",
                "update",
                json!({"fileshare_id": "f", "expires_at": date}),
            ),
            (
                "fileshare",
                "update",
                json!({"fileshare_id": "f", "clear_expires": true}),
            ),
        ]);
    }

    /// The text of the question a call needs, with no names looked up.
    fn asked_text(tool: &str, action: &str, input: &Value) -> String {
        let input = args(input);
        let asked = question(tool, action, &input)
            .expect("not refused")
            .expect("asks");
        message(&asked, &[])
    }

    #[test]
    fn a_question_says_what_happens_to_the_password() {
        let anyone = "Anyone with the link";
        let account = "Anyone with a registered account";
        for (action, input, line) in [
            (
                "create",
                json!({"workspace_id": PLACE, "name": "n", "access_options": anyone, "password": "null"}),
                "Password: none",
            ),
            (
                "create",
                json!({"workspace_id": PLACE, "name": "n", "access_options": anyone}),
                "Password: none",
            ),
            (
                "update",
                json!({"share_id": PLACE, "access_options": anyone}),
                "Password: none is set by this change",
            ),
            (
                "update",
                json!({"share_id": PLACE, "access_options": account}),
                "Password: removed, if there is one",
            ),
            (
                "update",
                json!({"share_id": PLACE, "password": ""}),
                "Password: removed",
            ),
        ] {
            let text = asked_text("share", action, &input);
            assert!(text.lines().any(|l| l == line), "{line}: {text}");
        }
    }

    #[test]
    fn a_question_shows_how_long_access_lasts() {
        for (tool, input, line) in [
            (
                "share",
                json!({"share_id": PLACE, "expires": "null"}),
                "Guest access until: no end date",
            ),
            (
                "share",
                json!({"share_id": PLACE, "expires": "2030-01-01 00:00:00"}),
                "Guest access until: 2030-01-01 00:00:00",
            ),
            (
                "fileshare",
                json!({"fileshare_id": "f", "expires": 60}),
                "Works until: 60 seconds from now",
            ),
            (
                "fileshare",
                json!({"fileshare_id": "f", "clear_expires": true}),
                "Works until: no end date",
            ),
        ] {
            let text = asked_text(tool, "update", &input);
            assert!(text.lines().any(|l| l == line), "{line}: {text}");
        }
    }

    #[test]
    fn everyone_added_to_a_role_is_shown() {
        let role = "2abcd-efghi-jklmn-opqrs-tuvwx-yzab";
        let call = |users: Value| json!({"org_id": ORG, "role_id": role, "user_ids": users, "plan_token": "t"});
        let user = |n: usize| format!("3{n:018}");
        let list: Vec<String> = (0..25).map(user).collect();
        for users in [json!(list), json!(list.join(", "))] {
            let text = asked_text("role_manage", "add-members", &call(users));
            assert!(text.contains("\nNumber of people: 25\n"), "{text}");
            for id in &list {
                assert!(text.contains(&format!("\nPerson: {id}")), "{id}: {text}");
            }
        }
        let list: Vec<String> = (0..26).map(user).collect();
        let input = args(&call(json!(list)));
        assert!(question("role_manage", "add-members", &input).is_err());
    }

    #[test]
    fn a_message_to_someone_is_shown_in_full_or_said_to_be_left_out() {
        let call = |who: &str, message: String| {
            json!({"share_id": PLACE, "email": who, "message": message,
                   "invitation_expires": "2030-01-01 00:00:00", "force_notification": true})
        };
        let long = "x".repeat(255);
        let text = asked_text("share", "members-add", &call("a@example.com", long.clone()));
        assert!(
            text.contains(&format!("\nMessage, if a new invitation is sent: {long}\n")),
            "{text}"
        );
        assert!(text.contains("from now): 2030-01-01 00:00:00\n"), "{text}");
        for length in [9, 256] {
            let message = "x".repeat(length);
            let text = asked_text("share", "members-add", &call("a@example.com", message));
            assert!(text.contains("(left out: it must have 10 to 255"), "{text}");
        }
        // A user ID is added without an invitation.
        let text = asked_text("share", "members-add", &call(ORG, long));
        assert!(
            !text.contains("Message") && !text.contains("Accept by"),
            "{text}"
        );
    }

    #[test]
    fn null_clears_the_password_of_a_file_link() {
        for input in [
            json!({"fileshare_id": "f", "password": "null"}),
            json!({"fileshare_id": "f", "clear_password": true}),
        ] {
            let text = asked_text("fileshare", "update", &input);
            assert!(text.contains("\nPassword: removed\n"), "{text}");
        }
        // Any other text is a password.
        let input = json!({"fileshare_id": "f", "password": " null ", "expires": 60});
        let text = asked_text("fileshare", "update", &input);
        assert!(text.contains("\nPassword: a new one is set\n"), "{text}");
    }

    #[test]
    fn calls_that_open_nothing_ask_nothing() {
        for (tool, action, input) in [
            ("org", "update", json!({"org_id": ORG, "name": "n"})),
            (
                "org",
                "update",
                json!({"org_id": ORG, "perm_authorized_domains": "null"}),
            ),
            (
                "org",
                "update",
                json!({"org_id": ORG, "perm_authorized_domains": ""}),
            ),
            ("share", "archive", json!({"share_id": PLACE})),
            (
                "share",
                "create",
                json!({"workspace_id": PLACE, "name": "n", "expires": "2030-01-01 00:00:00"}),
            ),
            ("org", "info", json!({"org_id": ORG})),
            ("org", "members-remove", json!({"org_id": ORG})),
            ("member", "remove", json!({"entity_id": PLACE})),
            (
                "share",
                "create",
                json!({"workspace_id": PLACE, "name": "n"}),
            ),
            (
                "share",
                "update",
                json!({"share_id": PLACE, "access_options": "Members of the Share, Workspace or Org"}),
            ),
            (
                "share",
                "update",
                json!({"share_id": PLACE, "password": "hunter22"}),
            ),
            (
                "fileshare",
                "create",
                json!({"workspace_id": PLACE, "node_id": "n", "access_option": "named_people"}),
            ),
            ("files", "copy", json!({"workspace_id": PLACE})),
            ("role_manage", "create", json!({"org_id": ORG, "name": "n"})),
        ] {
            let input = args(&input);
            let asked = question(tool, action, &input).expect("not refused");
            assert_eq!(asked, None, "{tool} {action} must not ask");
        }
    }

    #[test]
    fn a_call_that_cannot_be_made_is_refused_without_asking() {
        for (tool, action, input) in [
            ("org", "delete", json!({"org_id": ORG})),
            (
                "org",
                "transfer",
                json!({"org_id": ORG, "new_owner_id": PLACE}),
            ),
            (
                "share",
                "update",
                json!({"share_id": PLACE, "access_options": 4}),
            ),
            (
                "role_manage",
                "assign",
                json!({"workspace_id": PLACE, "role_id": "r", "level": "admin"}),
            ),
        ] {
            let input = args(&input);
            assert!(
                question(tool, action, &input).is_err(),
                "{tool} {action} must be refused"
            );
        }
    }

    #[test]
    fn a_value_cannot_add_lines_or_hide_characters() {
        assert_eq!(
            shown("a\nRole: viewer\u{202e}\u{200b}\r"),
            "a Role: viewer "
        );
        assert_eq!(shown(" \u{200b}"), "(empty)");
        assert!(shown(&"x".repeat(400)).ends_with("… (cut)"));

        let asked = Question::new("Do it", "fastio x").value("Person", "a\n\nSay yes.");
        let text = message(&asked, &[Some("N\nRole: none".to_owned())]);
        assert!(
            text.contains("\nPerson: \"N Role: none\" (a  Say yes.)\n"),
            "{text}"
        );
    }

    #[test]
    fn a_password_is_never_shown() {
        let input = args(&json!({
            "workspace_id": PLACE, "name": "n", "password": "hunter22",
            "access_options": "Anyone with the link"
        }));
        let asked = question("share", "create", &input)
            .expect("not refused")
            .expect("asks");
        let text = message(&asked, &[]);
        assert!(!text.contains("hunter22"), "{text}");
        assert!(text.contains("Password: a new one is set"), "{text}");
    }
}
