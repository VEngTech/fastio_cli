//! Core library for the Fast.io CLI and MCP server.
//!
//! Provides the API client, authentication, configuration, error handling,
//! and output formatting shared by both the CLI and MCP interfaces.

/// REST API endpoint abstractions for the Fast.io platform.
pub mod api;
/// Authentication and credential management (OAuth PKCE, API keys, tokens).
pub mod auth;
/// HTTP client with auth headers, retry logic, and API envelope unwrapping.
pub mod client;
/// Profile and credential configuration (XDG-based).
pub mod config;
/// One-time legacy-command deprecation notices (shared by CLI and MCP).
pub mod deprecation;
/// Structured error types with context-aware suggestions.
pub mod error;
/// Offline classification of Fast.io `OpaqueId` strings (type-prefix → entity).
pub mod opaque_id;
/// Output formatting: table, JSON, and CSV renderers with TTY detection.
pub mod output;
/// Validation of request paths before they become a URL.
pub mod request_path;
