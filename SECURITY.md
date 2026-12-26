# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in the Fast.io CLI, please report it responsibly.

**Do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please email **security@fast.io** with:

- A description of the vulnerability
- Steps to reproduce
- The potential impact
- Any suggested fixes (optional)

We will acknowledge your report within 48 hours and aim to provide a fix within 7 days for critical issues.

## Supported Versions

| Version | Supported |
|---------|-----------|
| Latest release | Yes |
| Older releases | No |

We recommend always using the latest release.

## Security Features

- **Credential storage**: Tokens are stored in `credentials.json` in the platform config directory (`~/.config/fastio-cli` on Linux, `~/Library/Application Support/fastio-cli` on macOS, `%APPDATA%\fastio-cli` on Windows), with `0600` file permissions (Unix)
- **Secret handling**: Stored credentials and the client's bearer token use `secrecy::SecretString` with memory zeroization on drop
- **TLS**: The default API address uses HTTPS with platform-native TLS; an address given with `--api-base` is used as written
- **PKCE**: OAuth authentication uses RFC 7636 S256 challenge method
- **Your own yes in MCP**: The MCP server asks you before it gives people access, changes roles, makes something public, copies to another workspace, or deletes an organization. No argument written by the AI model can replace your answer
- **No shell execution**: The CLI does not execute shell commands with user-supplied input
- **URL encoding**: All API path parameters are encoded to prevent injection
- **Filename sanitization**: Downloaded filenames are sanitized to prevent path traversal
