/// MCP resource definitions for the Fast.io CLI MCP server.
///
/// Exposes session status and the agent skill guide as readable MCP resources.
use rmcp::ErrorData as McpError;
use rmcp::model::{ListResourcesResult, ReadResourceResult, Resource, ResourceContents};

use super::McpState;

/// The agent skill guide, embedded at compile time from the repo-root
/// `AGENTS.md`.
///
/// This is the SAME source the `fastio skill` CLI command prints (see
/// `main.rs`), so the `skill://guide` MCP resource and `fastio skill` stay in
/// sync from one file. The path is four levels up from this module
/// (`src/bin/fastio/mcp/`) to the repository root.
const SKILL_GUIDE: &str = include_str!("../../../../AGENTS.md");

/// URI of the agent skill-guide resource.
const SKILL_GUIDE_URI: &str = "skill://guide";

/// List available MCP resources.
pub async fn list_resources(state: &McpState) -> ListResourcesResult {
    let authenticated = state.is_usable().await;
    let session_description = if authenticated {
        "Current session status (authenticated)"
    } else {
        "Current session status (not authenticated)"
    };
    let session = Resource::new("session://status", session_description);

    let guide = Resource::new(SKILL_GUIDE_URI, "Fast.io agent skill guide")
        .with_description("Agent guide for the Fast.io CLI (same content as `fastio skill`).")
        .with_mime_type("text/markdown");

    ListResourcesResult {
        resources: vec![session, guide],
        next_cursor: None,
        meta: None,
        ..Default::default()
    }
}

/// Read a specific MCP resource by URI.
pub async fn read_resource(state: &McpState, uri: &str) -> Result<ReadResourceResult, McpError> {
    match uri {
        "session://status" => {
            state.renew_stored_session().await;
            let status = if let Some(problem) = state.auth_problem().await {
                serde_json::json!({
                    "authenticated": false,
                    "api_base": state.api_base(),
                    "hint": problem,
                })
            } else {
                serde_json::json!({
                    "authenticated": true,
                    "api_base": state.api_base(),
                    "hint": "Session is active. You can call any tool. This resource does not check what the credential is allowed to do — call the auth tool with action=\"scopes\" for the live view of that."
                })
            };
            // Constructor, not a struct literal: these types are
            // `#[non_exhaustive]`.
            Ok(ReadResourceResult::new(vec![ResourceContents::text(
                fastio_cli::output::markdown::to_markdown(&status),
                uri.to_owned(),
            )]))
        }
        SKILL_GUIDE_URI => Ok(ReadResourceResult::new(vec![ResourceContents::text(
            SKILL_GUIDE,
            uri.to_owned(),
        )])),
        _ => Err(McpError::resource_not_found(
            "resource_not_found",
            Some(serde_json::json!({ "uri": uri })),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The words after each `fastio ` in `text` that starts a line or an inline
    /// code span, up to the end of that line or span.
    fn named_commands(text: &str) -> Vec<Vec<String>> {
        // Join string literals continued on the next line.
        let mut joined = String::new();
        let mut rest = text;
        while let Some((head, tail)) = rest.split_once("\\\n") {
            joined.push_str(head);
            rest = tail.trim_start();
        }
        joined.push_str(rest);
        let mut found = Vec::new();
        for (at, name) in joined.match_indices("fastio ") {
            let span = joined[..at].ends_with('`');
            let line_start = joined[..at].rfind('\n').map_or(0, |i| i + 1);
            // Environment assignments may precede a command in a code block.
            let starts_line = joined[line_start..at]
                .split_whitespace()
                .all(|word| word.contains('=') && !word.contains('`'));
            if !span && !starts_line {
                continue;
            }
            let rest = &joined[at + name.len()..];
            let end = rest.find(if span { '`' } else { '\n' });
            let command = &rest[..end.unwrap_or(rest.len())];
            found.push(command.split_whitespace().map(str::to_owned).collect());
        }
        found
    }

    /// Why `words` name no command of the CLI, if they do not.
    fn unknown_command(words: &[String]) -> Option<String> {
        use clap::CommandFactory as _;
        let mut command = crate::cli::Cli::command();
        let mut words = words.iter();
        while let Some(word) = words.next() {
            if let Some(flag) = word.strip_prefix("--") {
                let takes_value = command
                    .get_arguments()
                    .any(|arg| arg.get_long() == Some(flag) && arg.get_action().takes_values());
                if takes_value {
                    words.next();
                }
                continue;
            }
            // A placeholder, or a pattern for several commands, names none.
            let plain = word.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
            if !command.has_subcommands() || !plain {
                return None;
            }
            let Some(next) = command.find_subcommand(word).cloned() else {
                return Some(format!("{} has no command {word:?}", command.get_name()));
            };
            command = next;
        }
        None
    }

    /// Every `fastio ...` command named in the server's texts and in the guides
    /// exists.
    #[test]
    fn named_commands_exist() {
        let mut count = 0;
        let mut problems = Vec::new();
        for (file, text) in [
            ("mod.rs", include_str!("mod.rs")),
            ("tools.rs", include_str!("tools.rs")),
            ("prompts.rs", include_str!("prompts.rs")),
            ("local_files.rs", include_str!("local_files.rs")),
            ("AGENTS.md", include_str!("../../../../AGENTS.md")),
            ("README.md", include_str!("../../../../README.md")),
            (
                "ARCHITECTURE.md",
                include_str!("../../../../ARCHITECTURE.md"),
            ),
        ] {
            for words in named_commands(text) {
                count += 1;
                if let Some(problem) = unknown_command(&words) {
                    problems.push(format!("{file}: fastio {}: {problem}", words.join(" ")));
                }
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
        assert!(count > 200, "found only {count}");
        let bad = ["--profile", "work", "auth", "no-such"].map(str::to_owned);
        assert!(unknown_command(&bad).is_some());
    }

    /// `list_resources` must advertise the `skill://guide` resource with a
    /// markdown mime type so agents can discover the guide.
    #[tokio::test]
    async fn list_resources_includes_skill_guide() {
        let state = McpState::new_unauthenticated_for_test("https://api.fast.io/current");
        let listed = list_resources(&state).await;

        let guide = listed
            .resources
            .iter()
            .find(|r| r.uri == SKILL_GUIDE_URI)
            .expect("skill://guide must be listed");
        assert_eq!(guide.mime_type.as_deref(), Some("text/markdown"));
    }

    /// `read_resource("skill://guide")` must return non-empty markdown text
    /// sourced from the root `AGENTS.md`.
    #[tokio::test]
    async fn read_resource_skill_guide_returns_markdown() {
        let state = McpState::new_unauthenticated_for_test("https://api.fast.io/current");
        let result = read_resource(&state, SKILL_GUIDE_URI)
            .await
            .expect("skill://guide must be readable");

        let text = match result.contents.first() {
            Some(ResourceContents::TextResourceContents { text, .. }) => text.clone(),
            _ => panic!("skill://guide must return text contents"),
        };
        assert!(!text.trim().is_empty(), "guide text must not be empty");
        assert!(
            text.contains("Fast.io CLI"),
            "guide text should be the AGENTS.md guide"
        );
        // The guide is the only scope documentation an MCP agent ever sees, so
        // pin the vocabulary it must teach: entity scopes carry an ACCESS MODE,
        // and `--admin` asks for a ceiling rather than granting a role.
        assert!(
            text.contains("access mode"),
            "guide text must explain entity-scope access modes"
        );
        assert!(
            text.contains("ceiling, not a grant"),
            "guide text must describe --admin as a ceiling, not a role"
        );
        // A read-only credential is refused on account operations, and the only
        // remedy is a read-write one. An agent that never learns the word
        // cannot tell that refusal apart from the admin one, and would try
        // `--admin` — a higher ceiling that does not fix it.
        // Keyed on the refusal's own `reason` string, which appears nowhere in
        // the guide before this paragraph — `read-only` alone would pass on the
        // unrelated `--read-only` flag prose and measure nothing.
        assert!(
            text.contains("scope_write_required"),
            "guide text must teach the read-only refusal by name"
        );
    }

    /// `session://status` reports what this process holds in memory. It must
    /// stay a LOCAL read and point at the `auth` tool's `scopes` action for the
    /// live view of what the credential is actually allowed to do — "I have a
    /// token" and "that token can do X" are different questions, and answering
    /// the second here would need a network round trip on every status read.
    ///
    /// The state points at a black-hole listener that accepts but never
    /// answers, so a network call would hang rather than fail fast; the bounded
    /// timeout is therefore what proves no call was made.
    #[tokio::test]
    async fn read_resource_session_status_is_local_and_names_the_scopes_action() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr").to_string();
        tokio::spawn(async move {
            // Accept and hold open: a request here never gets a response.
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });

        let state = McpState::new_unauthenticated_for_test(&format!("http://{addr}"));
        state.set_token("test-token".to_owned()).await;

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            read_resource(&state, "session://status"),
        )
        .await
        .expect("session://status must not make a network call")
        .expect("session://status must be readable");

        let text = match result.contents.first() {
            Some(ResourceContents::TextResourceContents { text, .. }) => text.clone(),
            _ => panic!("session://status must return text contents"),
        };
        assert!(
            text.contains("action=\"scopes\""),
            "the hint must name the auth tool's scopes action as the live view \
             of the credential's abilities, got: {text}"
        );
    }

    /// An unknown resource URI must surface a not-found error rather than the
    /// guide or session content.
    #[tokio::test]
    async fn read_resource_unknown_uri_is_not_found() {
        let state = McpState::new_unauthenticated_for_test("https://api.fast.io/current");
        let err = read_resource(&state, "skill://does-not-exist")
            .await
            .expect_err("unknown resource must error");
        let _ = err;
    }
}
