/// MCP prompt definitions for the Fast.io CLI MCP server.
///
/// Provides a "get-started" prompt to guide new users.
use rmcp::ErrorData as McpError;
use rmcp::model::{GetPromptResult, ListPromptsResult, Prompt, PromptMessage, Role};
use serde_json::{Map, Value};

/// List available MCP prompts.
pub fn list_prompts() -> ListPromptsResult {
    ListPromptsResult {
        prompts: vec![Prompt::new(
            "get-started",
            Some("Guide for first-time Fast.io MCP server setup"),
            Some(vec![]),
        )],
        next_cursor: None,
        meta: None,
        ..Default::default()
    }
}

/// Get a specific prompt by name.
pub fn get_prompt(
    name: &str,
    _arguments: Option<Map<String, Value>>,
) -> Result<GetPromptResult, McpError> {
    match name {
        "get-started" => Ok(get_started_prompt()),
        _ => Err(McpError::invalid_params(
            "Unknown prompt",
            Some(serde_json::json!({ "name": name })),
        )),
    }
}

/// Build the get-started prompt content.
fn get_started_prompt() -> GetPromptResult {
    let messages = vec![
        PromptMessage::new_text(
            Role::Assistant,
            "I'll help you get started with Fast.io through the CLI's MCP server.",
        ),
        PromptMessage::new_text(Role::User, GET_STARTED_TEXT),
    ];

    // Constructor + `with_description`: this type is `#[non_exhaustive]`.
    GetPromptResult::new(messages)
        .with_description("Guide for getting started with the Fast.io MCP server")
}

/// Static text for the get-started prompt.
const GET_STARTED_TEXT: &str = "\
# Getting Started with Fast.io MCP Server

## First: offload to Ripley
Before hand-driving a chain of low-level primitives, consider asking **Ripley**
(Fast.io's delegated AI agent, acting on your behalf) to find or do the
multi-step work. Use the `ripley` tool with `action: \"ask\"`, a `context_id`
(the workspace or share ID), an optional `context_type` (\"workspace\" by
default, or \"share\"), plus your question — it creates a chat, runs the work,
and returns the answer. (Ripley is the former `ai` tool; `ai` still works as a
hidden alias.)

## Step 1: Authentication
Check if you're authenticated by reading the `session://status` resource.

If not authenticated, either:
- Use the `auth` tool with `action: \"login-start\"`, ask the user to open the
  returned `login_url` in a browser and sign in, then call `action: \"login-status\"`
  until it reports `authenticated`
- Or run `fastio auth login` in a terminal (with the same `--profile` as this
  server, if any); no restart is needed
- Or, to use an API key, start this server with the `FASTIO_API_KEY` environment
  variable set

Once authenticated, call the `auth` tool with `action: \"scopes\"` to learn what
the credential is actually allowed to do — the access mode it holds on each
entity, and whether it has admin.

## Step 2: Explore Your Organizations
Use the `org` tool with `action: \"list\"` to see your organizations.

## Step 3: List Workspaces
Use the `workspace` tool with `action: \"list\"` and provide your org_id.

## Step 4: Browse Files (or just ask Ripley)
Use the `files` tool with `action: \"list\"` and provide your workspace_id —
or skip the manual browse and let `ripley` `ask` answer over the content.

## Available Tool Domains
This is the FULL default surface; the operator may restrict it by starting the
server with `fastio mcp --tools <a,b,...>`, in which case `list_tools` (and the
server intro `instructions`) reflect only the enabled subset — call `list_tools`
for the authoritative live set.
- auth, user, org, workspace
- search, files, upload, download, share, fileshare
- ripley, member, comment, event, watch, webhook, webhook_manage, invitation, dashboard
- role, role_manage (organization roles; preview an access change and show it to the person first)
- preview, asset, apps, lock, metadata
- system, id, howto

Each tool uses an `action` parameter to select the operation; every
tool supports
`action: \"describe\"` for an authoritative per-action reference.";
