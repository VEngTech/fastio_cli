/// Download command implementations for `fastio download *`.
///
/// Handles downloading individual files, folders as ZIP, and batch downloads
/// with progress bars.
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use indicatif::{ProgressBar, ProgressStyle};
use serde_json::{Value, json};

use super::CommandContext;
use fastio_cli::api;
use fastio_cli::auth::token;
use fastio_cli::client::{ApiClient, ExistingFile, is_stdout_path};
use fastio_cli::output::{OutputConfig, strip_terminal_hostile};

/// Download subcommand variants.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum DownloadCommand {
    /// Download a single file.
    File {
        /// Workspace ID (omit when downloading via a share).
        workspace: Option<String>,
        /// Share ID to download through (alternative to workspace).
        share: Option<String>,
        /// Node ID of the file to download.
        node_id: String,
        /// Output file path (auto-determined if omitted).
        output_path: Option<String>,
        /// Specific version `OpaqueId` to download (latest if omitted).
        version: Option<String>,
    },
    /// Download a folder as a ZIP archive.
    Folder {
        /// Workspace ID (omit when downloading via a share).
        workspace: Option<String>,
        /// Share ID to download through (alternative to workspace).
        share: Option<String>,
        /// Node ID of the folder to download.
        node_id: String,
        /// Output file path (auto-determined if omitted).
        output_path: Option<String>,
    },
    /// Download multiple files.
    Batch {
        /// Workspace ID.
        workspace: String,
        /// Node IDs to download.
        node_ids: Vec<String>,
        /// Output directory (defaults to current directory).
        output_dir: Option<String>,
    },
}

/// Resolve the storage context (`type`, `id`) from a workspace/share
/// selector. Exactly one must be supplied.
fn resolve_dl_ctx<'a>(
    workspace: Option<&'a str>,
    share: Option<&'a str>,
) -> Result<(&'static str, &'a str)> {
    match (workspace, share) {
        (Some(w), None) => {
            anyhow::ensure!(!w.trim().is_empty(), "workspace ID must not be empty");
            Ok(("workspace", w))
        }
        (None, Some(s)) => {
            anyhow::ensure!(!s.trim().is_empty(), "share ID must not be empty");
            Ok(("share", s))
        }
        (Some(_), Some(_)) => anyhow::bail!("provide either --workspace or --share, not both"),
        (None, None) => anyhow::bail!("provide --workspace or --share"),
    }
}

/// Execute a download subcommand.
pub async fn execute(command: &DownloadCommand, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        DownloadCommand::File {
            workspace,
            share,
            node_id,
            output_path,
            version,
        } => {
            let (context_type, context_id) =
                resolve_dl_ctx(workspace.as_deref(), share.as_deref())?;
            download_file(
                ctx,
                context_type,
                context_id,
                node_id,
                output_path.as_deref(),
                version.as_deref(),
            )
            .await
        }
        DownloadCommand::Folder {
            workspace,
            share,
            node_id,
            output_path,
        } => {
            let (context_type, context_id) =
                resolve_dl_ctx(workspace.as_deref(), share.as_deref())?;
            download_folder(
                ctx,
                context_type,
                context_id,
                node_id,
                output_path.as_deref(),
            )
            .await
        }
        DownloadCommand::Batch {
            workspace,
            node_ids,
            output_dir,
        } => download_batch(ctx, workspace, node_ids, output_dir.as_deref()).await,
    }
}

/// Resolve authentication token.
fn resolve_auth(
    profile_name: &str,
    flag_token: Option<&str>,
    config_dir: &std::path::Path,
) -> Result<String> {
    let resolved = token::resolve_token(flag_token, profile_name, config_dir)
        .context("failed to resolve token")?;
    resolved.ok_or_else(|| anyhow::anyhow!(token::missing_credentials(profile_name)))
}

/// Format bytes as a human-readable string.
#[allow(clippy::cast_precision_loss)]
pub(crate) fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Create a progress bar for downloads.
///
/// Returns a hidden progress bar when `output.quiet` is set, and uses
/// plain (uncolored) templates when `output.no_color` is set.
fn create_progress_bar(total: Option<u64>, output: &OutputConfig) -> ProgressBar {
    if output.quiet {
        return ProgressBar::hidden();
    }

    let pb = if let Some(total) = total {
        ProgressBar::new(total)
    } else {
        ProgressBar::new_spinner()
    };

    let style = if total.is_some() {
        let template = if output.no_color {
            "{spinner} [{bar:40}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})"
        } else {
            "{spinner:.green} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})"
        };
        ProgressStyle::with_template(template)
            .unwrap_or_else(|_| ProgressStyle::default_bar())
            .progress_chars("#>-")
    } else {
        let template = if output.no_color {
            "{spinner} {bytes} ({bytes_per_sec})"
        } else {
            "{spinner:.green} {bytes} ({bytes_per_sec})"
        };
        ProgressStyle::with_template(template).unwrap_or_else(|_| ProgressStyle::default_spinner())
    };

    pb.set_style(style);
    pb
}

/// Determine output filename from node details or use a default.
///
/// Node details are only fetched in a `workspace` context (the only one with
/// a details builder); in a `share` context the default `{node_id}{ext}` name
/// is used unless the caller passes an explicit output path. A name taken from
/// the node details gets `default_ext` when it does not already end in it.
///
/// Only an explicit output path may replace an existing file; a default name
/// that is already taken is an error.
async fn determine_output_path(
    client: &ApiClient,
    context_type: &str,
    context_id: &str,
    node_id: &str,
    user_path: Option<&str>,
    default_ext: &str,
) -> Result<(PathBuf, ExistingFile)> {
    if let Some(p) = user_path {
        let path = PathBuf::from(p);
        super::export::check_output_path(&path)?;
        return Ok((path, ExistingFile::Replace));
    }

    // Get file details to determine name (workspace context only).
    let details = if context_type == "workspace" {
        api::download::get_node_details_for_download(client, context_id, node_id)
            .await
            .ok()
    } else {
        None
    };

    let filename = details
        .as_ref()
        .and_then(api::download::extract_filename)
        .map_or_else(
            || api::download::sanitize_filename(&format!("{node_id}{default_ext}")),
            |name| with_extension(name, default_ext),
        );

    let path = PathBuf::from(filename);
    super::convert::check_new_output(&path)?;
    Ok((path, ExistingFile::Keep))
}

/// `name` ending in `ext` (such as `.zip`), compared ignoring ASCII case.
fn with_extension(name: String, ext: &str) -> String {
    if name
        .to_ascii_lowercase()
        .ends_with(&ext.to_ascii_lowercase())
    {
        name
    } else {
        name + ext
    }
}

/// Where a batch item is saved in `dir`: under `name`, or with the node ID
/// added to the stem when that is taken. `None` when both are taken.
fn batch_output_path(dir: &Path, name: &str, node_id: &str) -> Option<PathBuf> {
    let as_path = Path::new(name);
    let stem = as_path.file_stem().unwrap_or_default().to_string_lossy();
    let ext = as_path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let with_id = api::download::sanitize_filename(&format!("{stem}-{node_id}{ext}"));
    [name.to_owned(), with_id]
        .into_iter()
        .map(|candidate| dir.join(candidate))
        .find(|path| {
            // Asking the file system also catches names that differ only in case.
            matches!(
                std::fs::symlink_metadata(path),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            )
        })
}

/// Download a single file.
async fn download_file(
    ctx: &CommandContext<'_>,
    context_type: &str,
    context_id: &str,
    node_id: &str,
    user_output: Option<&str>,
    version: Option<&str>,
) -> Result<()> {
    anyhow::ensure!(!node_id.trim().is_empty(), "node ID must not be empty");
    let client = ctx.build_client()?;

    // Determine output path
    let (output_path, existing) =
        determine_output_path(&client, context_type, context_id, node_id, user_output, "").await?;

    if !ctx.output.quiet {
        eprintln!("Downloading to: {}", output_path.display());
    }

    // Get download token
    let token_resp =
        api::download::get_download_url_ctx(&client, context_type, context_id, node_id, version)
            .await
            .context("failed to get download URL")?;

    let download_token = api::download::extract_download_token(&token_resp)
        .ok_or_else(|| anyhow::anyhow!("server returned empty download token"))?;

    let download_url = api::download::build_download_url_ctx(
        ctx.api_base,
        context_type,
        context_id,
        node_id,
        &download_token,
        version,
    )?;

    // Stream download with progress
    let pb = create_progress_bar(None, ctx.output);

    let total_bytes = api::download::download_file(
        &download_url,
        &output_path,
        None, // Token is in the URL
        existing,
        |downloaded, total| {
            if let Some(t) = total {
                pb.set_length(t);
            }
            pb.set_position(downloaded);
        },
    )
    .await
    .context("download failed")?;

    pb.finish_with_message("Download complete");

    let value = json!({
        "status": "downloaded",
        "node_id": node_id,
        "output": output_path.display().to_string(),
        "size": total_bytes,
        "size_human": format_bytes(total_bytes),
    });
    render_saved(ctx, &output_path, &value)
}

/// Render the record of a file saved to `path`. When the file itself went to
/// standard output, nothing may follow it there.
pub(super) fn render_saved(ctx: &CommandContext<'_>, path: &Path, record: &Value) -> Result<()> {
    if is_stdout_path(path) {
        super::note(ctx, "Download complete");
        return Ok(());
    }
    ctx.output.render(record)?;
    Ok(())
}

/// Download a folder as a ZIP archive.
async fn download_folder(
    ctx: &CommandContext<'_>,
    context_type: &str,
    context_id: &str,
    node_id: &str,
    user_output: Option<&str>,
) -> Result<()> {
    anyhow::ensure!(!node_id.trim().is_empty(), "node ID must not be empty");
    let token_str = resolve_auth(ctx.profile_name, ctx.flag_token, ctx.config_dir)?;
    let client = ApiClient::new(ctx.api_base, Some(token_str.clone()))
        .context("failed to create API client")?;

    // Determine output path
    let (output_path, existing) = determine_output_path(
        &client,
        context_type,
        context_id,
        node_id,
        user_output,
        ".zip",
    )
    .await?;

    if !ctx.output.quiet {
        eprintln!("Downloading folder as ZIP to: {}", output_path.display());
    }

    let zip_url = api::download::get_zip_url_ctx(ctx.api_base, context_type, context_id, node_id)?;

    // Stream download with progress (ZIP requires auth header)
    let pb = create_progress_bar(None, ctx.output);

    let archive = api::download::download_zip(
        &zip_url,
        &output_path,
        Some(&token_str),
        existing,
        |downloaded, total| {
            if let Some(t) = total {
                pb.set_length(t);
            }
            pb.set_position(downloaded);
        },
    )
    .await
    .context("folder download failed")?;

    pb.finish_with_message("Download complete");

    let mut value = json!({
        "status": "downloaded",
        "node_id": node_id,
        "output": output_path.display().to_string(),
        "size": archive.bytes,
        "size_human": format_bytes(archive.bytes),
        "format": "zip",
    });
    if archive.marked_incomplete {
        let message = format!(
            "some items were left out of this archive; see {} inside it",
            api::download::ZIP_INCOMPLETE_MARKER
        );
        super::note(ctx, &format!("warning: {message}"));
        value["status"] = json!("incomplete");
        value["message"] = json!(message);
    }
    ctx.output.render(&value)?;
    anyhow::ensure!(
        !archive.marked_incomplete,
        "the folder download is incomplete; the archive was saved to {}",
        output_path.display()
    );
    Ok(())
}

/// Download multiple files.
async fn download_batch(
    ctx: &CommandContext<'_>,
    workspace: &str,
    node_ids: &[String],
    output_dir: Option<&str>,
) -> Result<()> {
    anyhow::ensure!(
        !workspace.trim().is_empty(),
        "workspace ID must not be empty"
    );
    let client = ctx.build_client()?;

    let dir = output_dir.map_or_else(|| PathBuf::from("."), PathBuf::from);
    if !dir.exists() {
        std::fs::create_dir_all(&dir).context("failed to create output directory")?;
    }

    let mut results = Vec::new();

    for node_id in node_ids {
        if !ctx.output.quiet {
            eprintln!("Downloading {node_id}...");
        }

        match download_batch_item(ctx, &client, workspace, node_id, &dir).await {
            Ok((output_path, total_bytes)) => results.push(json!({
                "node_id": node_id,
                "status": "downloaded",
                "output": output_path.display().to_string(),
                "size": total_bytes,
                "size_human": format_bytes(total_bytes),
            })),
            Err(e) => {
                let error = format!("{e:#}");
                if !ctx.output.quiet {
                    let line = format!("  Failed to download {node_id}: {error}");
                    eprintln!("{}", strip_terminal_hostile(&line));
                }
                results.push(json!({
                    "node_id": node_id,
                    "status": "failed",
                    "error": error,
                }));
            }
        }
    }

    let failed = results.iter().filter(|r| r["status"] == "failed").count();
    let total = results.len();
    let value = json!({
        "downloads": results,
    });
    ctx.output.render(&value)?;
    anyhow::ensure!(failed == 0, "{failed} of {total} download(s) failed");
    Ok(())
}

/// Download one file of a batch into `dir`, never replacing an existing file.
/// Returns where it was saved and its size.
async fn download_batch_item(
    ctx: &CommandContext<'_>,
    client: &ApiClient,
    workspace: &str,
    node_id: &str,
    dir: &Path,
) -> Result<(PathBuf, u64)> {
    let filename = api::download::get_node_details_for_download(client, workspace, node_id)
        .await
        .ok()
        .as_ref()
        .and_then(api::download::extract_filename)
        .unwrap_or_else(|| api::download::sanitize_filename(node_id));
    let output_path = batch_output_path(dir, &filename, node_id).with_context(|| {
        format!("{filename} already exists, both with and without the node ID added")
    })?;

    let token_resp = api::download::get_download_url(client, workspace, node_id)
        .await
        .context("failed to get download URL")?;
    let download_token =
        api::download::extract_download_token(&token_resp).context("empty download token")?;
    let download_url =
        api::download::build_download_url(ctx.api_base, workspace, node_id, &download_token)?;

    let pb = create_progress_bar(None, ctx.output);
    let downloaded = api::download::download_file(
        &download_url,
        &output_path,
        None,
        ExistingFile::Keep,
        |downloaded, total| {
            if let Some(t) = total {
                pb.set_length(t);
            }
            pb.set_position(downloaded);
        },
    )
    .await;
    pb.finish_with_message(if downloaded.is_ok() { "done" } else { "failed" });
    Ok((output_path, downloaded?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_extension_is_added_once() {
        assert_eq!(with_extension("Photos".to_owned(), ".zip"), "Photos.zip");
        assert_eq!(with_extension("Old.ZIP".to_owned(), ".zip"), "Old.ZIP");
        assert_eq!(with_extension("a.txt".to_owned(), ""), "a.txt");
    }

    #[test]
    fn batch_names_never_reuse_a_taken_path() {
        let dir = std::env::temp_dir().join(format!("fastio-batch-name-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let target = |id: &str| batch_output_path(&dir, "a.txt", id);
        assert_eq!(target("n1"), Some(dir.join("a.txt")));
        std::fs::write(dir.join("a.txt"), b"1").expect("write");
        assert_eq!(target("n2"), Some(dir.join("a-n2.txt")));
        std::fs::write(dir.join("a-n2.txt"), b"2").expect("write");
        assert_eq!(target("n2"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
