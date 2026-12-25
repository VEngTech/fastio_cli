/// Upload command implementations for `fastio upload *`.
///
/// Handles chunked file uploads with progress bars, text file upload,
/// and URL imports.
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};
use serde_json::{Value, json};

use super::CommandContext;
use fastio_cli::api;
use fastio_cli::api::upload::response_id;
use fastio_cli::api::upload_integrity::{ChunkIntegrity, SequentialChunkCrc32c};
use fastio_cli::auth::token;
use fastio_cli::client::ApiClient;
use fastio_cli::error::CliError;
use fastio_cli::output::strip_terminal_hostile;

pub(super) mod session;

use session::{
    SendFailure, SessionKind, UploadClient, WaitError, WaitPolicy, is_unauthorized, last_answer,
    session_field, session_status, status_hint, still_processing,
};

/// Fallback chunk size when the plan's limits cannot be read: 4 MB.
///
/// Used only when the plan's limits cannot be read: the chunk size is
/// **plan-dependent**, and the chunk `order` "must not exceed plan's chunk
/// limit" — 500 on the documented plan. A fixed 4 MB chunk therefore caps an
/// upload at 500 × 4 MB = **2 GB**, on a plan whose documented maximum file size
/// is 40 GB, and nothing detects that up front: the upload runs normally and
/// fails at chunk 501, two gigabytes in.
const DEFAULT_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// The chunking parameters resolved from `GET /upload/limits/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ChunkPlan {
    /// Bytes per chunk for this upload.
    pub(super) chunk_size: usize,
}

/// Choose a chunk size that fits BOTH the plan's per-chunk cap and its chunk
/// count, or explain up front why the file cannot be uploaded at all.
///
/// Sizing rules, in order:
/// 1. A file larger than `limits.size` is rejected **before** a session exists,
///    rather than after uploading most of it.
/// 2. Otherwise start from `preferred` bytes per chunk, which sets the memory
///    use and the retry granularity of small files.
/// 3. Grow only as far as the chunk COUNT demands (`ceil(size / limits.chunks)`),
///    never past `limits.chunk_size`.
/// 4. If even the maximum chunk size cannot cover the file within the chunk
///    count, say so now instead of failing mid-flight.
///
/// A missing or unparseable field falls back to `preferred`: this must
/// never make an upload that used to work start failing because a limits lookup
/// returned something unexpected.
pub(super) fn plan_chunks(
    limits: Option<&Value>,
    file_size: u64,
    preferred: usize,
) -> Result<ChunkPlan> {
    let read_u64 = |key: &str| -> Option<u64> {
        limits?
            .get("limits")
            .unwrap_or(limits?)
            .get(key)
            .and_then(Value::as_u64)
            .filter(|v| *v > 0)
    };

    if let Some(max_size) = read_u64("size")
        && file_size > max_size
    {
        anyhow::bail!(
            "file is {} but this plan allows at most {} per upload — \
             refusing before starting rather than failing part-way through",
            format_bytes(file_size),
            format_bytes(max_size),
        );
    }

    let cap = read_u64("chunk_size")
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(preferred)
        .max(1);
    let mut chunk_size = preferred.min(cap);

    if let Some(max_chunks) = read_u64("chunks") {
        let needed = file_size.div_ceil(max_chunks);
        if let Ok(needed) = usize::try_from(needed) {
            chunk_size = chunk_size.max(needed);
        }
        if chunk_size > cap {
            anyhow::bail!(
                "file is {} — at this plan's maximum chunk size ({}) that needs more \
                 than the {max_chunks} chunks allowed per session. Refusing before \
                 starting rather than failing at chunk {}.",
                format_bytes(file_size),
                format_bytes(cap as u64),
                max_chunks + 1,
            );
        }
    }

    Ok(ChunkPlan {
        chunk_size: chunk_size.min(cap).max(1),
    })
}

/// Fetch the plan's upload limits for this target, then size the chunks.
///
/// A failed lookup is NOT fatal — it falls back to the historical 4 MB. The
/// point of this call is to lift a cap, never to add a new way for an upload to
/// fail before it starts.
async fn resolve_chunk_plan(
    client: &ApiClient,
    instance_id: &str,
    folder: &str,
    file_size: u64,
) -> Result<ChunkPlan> {
    let folder = (!folder.is_empty()).then_some(folder);
    let limits = api::upload::upload_limits(
        client,
        Some("create"),
        None,
        Some(instance_id),
        folder,
        None,
    )
    .await
    .ok();
    plan_chunks(limits.as_ref(), file_size, DEFAULT_CHUNK_SIZE)
}

/// Upload subcommand variants.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum UploadCommand {
    /// Upload one or more local files.
    ///
    /// When `file_paths` has exactly one entry and `preserve_tree` is `None`,
    /// the single-file pipeline is used. Otherwise the batch orchestrator
    /// runs: small files go through `/upload/batch/` (≤ 200 files,
    /// ≤ 100 MB, ≤ 4 MB/file) and oversize files fall back to the chunked
    /// single-file pipeline.
    File {
        /// Workspace ID.
        workspace: String,
        /// Paths to local files (positional). Empty when `preserve_tree` is set.
        file_paths: Vec<String>,
        /// Destination folder node ID (defaults to root).
        folder: Option<String>,
        /// Directory to walk, preserving sub-folder structure via
        /// per-file `relative_path`.
        preserve_tree: Option<String>,
        /// Exit 0 even if some files in a batch errored.
        allow_partial: bool,
        /// Optional echo-back correlation tag.
        creator: Option<String>,
    },
    /// Upload text content as a file.
    Text {
        /// Workspace ID (omit when targeting a share).
        workspace: Option<String>,
        /// Share ID (alternative upload target to `--workspace`).
        share: Option<String>,
        /// Filename for the uploaded file.
        name: String,
        /// Text content to upload.
        content: String,
        /// Destination folder node ID (defaults to root).
        folder: Option<String>,
    },
    /// Import a file from a URL.
    Url {
        /// Workspace ID.
        workspace: String,
        /// Source URL.
        url: String,
        /// Destination folder node ID (defaults to root).
        folder: Option<String>,
        /// Override filename (derived from URL if omitted).
        name: Option<String>,
    },
    /// Create an upload session manually.
    CreateSession {
        /// Workspace ID (omit when targeting a share).
        workspace: Option<String>,
        /// Share ID (alternative upload target to `--workspace`).
        share: Option<String>,
        /// Filename.
        filename: String,
        /// File size in bytes.
        filesize: u64,
        /// Destination folder node ID (defaults to root).
        folder: Option<String>,
    },
    /// Upload a single chunk.
    Chunk {
        /// Upload key/ID.
        upload_key: String,
        /// Chunk number.
        chunk_num: u32,
        /// Path to chunk data file.
        file: String,
    },
    /// Trigger assembly.
    Finalize {
        /// Upload key/ID.
        upload_key: String,
    },
    /// Check upload status.
    Status {
        /// Upload key/ID.
        upload_key: String,
    },
    /// Cancel an upload.
    Cancel {
        /// Upload key/ID.
        upload_key: String,
    },
    /// List active upload sessions.
    ListSessions,
    /// Cancel all uploads.
    CancelAll,
    /// Check chunk status.
    ChunkStatus {
        /// Upload key/ID.
        upload_key: String,
    },
    /// Delete a chunk.
    ChunkDelete {
        /// Upload key/ID.
        upload_key: String,
        /// Chunk number.
        chunk_num: u32,
    },
    /// List web imports.
    WebList {
        /// Maximum number of jobs to return.
        limit: Option<u32>,
        /// Offset for pagination.
        offset: Option<u32>,
        /// Filter by job status.
        status: Option<String>,
    },
    /// Cancel a web import.
    WebCancel {
        /// Upload ID.
        upload_id: String,
    },
    /// Check web import status.
    WebStatus {
        /// Upload ID.
        upload_id: String,
    },
    /// Get upload limits (optionally in a target context).
    Limits {
        /// Limit-resolution action context: `create` or `update`.
        action: Option<String>,
        /// Organization ID for limit resolution (used when no action).
        org: Option<String>,
        /// Target workspace or share ID (required when action=create).
        instance_id: Option<String>,
        /// Target folder `OpaqueId` or `root`.
        folder_id: Option<String>,
        /// File ID for update context (required when action=update).
        file_id: Option<String>,
    },
    /// List supported upload hash algorithms.
    Algos,
    /// Get restricted extensions.
    Extensions {
        /// Plan whose extension limits to return.
        plan: Option<String>,
    },
    /// Upload a local file via streaming (no exact size required upfront).
    Stream {
        /// Workspace ID (omit when targeting a share).
        workspace: Option<String>,
        /// Share ID (alternative upload target to `--workspace`).
        share: Option<String>,
        /// Path to the local file (use `-` for stdin).
        file_path: String,
        /// Destination folder node ID (defaults to root).
        folder: Option<String>,
        /// Maximum upload size in bytes (defaults to plan limit).
        max_size: Option<u64>,
        /// Override filename (required for stdin, derived from path otherwise).
        name: Option<String>,
        /// Pre-computed hash of the file content for integrity verification.
        hash: Option<String>,
        /// Hash algorithm used (e.g. sha256).
        hash_algo: Option<String>,
    },
    /// Create a streaming upload session manually.
    CreateStreamSession {
        /// Workspace ID (omit when targeting a share).
        workspace: Option<String>,
        /// Share ID (alternative upload target to `--workspace`).
        share: Option<String>,
        /// Filename.
        filename: String,
        /// Destination folder node ID (defaults to root).
        folder: Option<String>,
        /// Maximum upload size in bytes (defaults to plan limit).
        max_size: Option<u64>,
    },
    /// Send data to a streaming upload session (auto-finalizes).
    StreamSend {
        /// Upload key/ID from create-stream-session.
        upload_key: String,
        /// Path to data file.
        file: String,
        /// Maximum file size in bytes (rejects before reading if exceeded).
        max_size: Option<u64>,
        /// Pre-computed hash of the file content.
        hash: Option<String>,
        /// Hash algorithm used (e.g. sha256).
        hash_algo: Option<String>,
    },
}

/// Execute an upload subcommand.
#[allow(clippy::too_many_lines)]
pub async fn execute(command: &UploadCommand, ctx: &CommandContext<'_>) -> Result<()> {
    match command {
        UploadCommand::File {
            workspace,
            file_paths,
            folder,
            preserve_tree,
            allow_partial,
            creator,
        } => {
            dispatch_upload_file(
                ctx,
                workspace,
                file_paths,
                folder.as_deref().unwrap_or("root"),
                preserve_tree.as_deref(),
                *allow_partial,
                creator.as_deref(),
            )
            .await
        }
        UploadCommand::Text {
            workspace,
            share,
            name,
            content,
            folder,
        } => {
            let (instance_id, profile_type) =
                resolve_upload_target(workspace.as_deref(), share.as_deref())?;
            upload_text(
                ctx,
                instance_id,
                profile_type,
                name,
                content,
                folder.as_deref().unwrap_or("root"),
            )
            .await
        }
        UploadCommand::Url {
            workspace,
            url,
            folder,
            name,
        } => {
            upload_url(
                ctx,
                workspace,
                url,
                folder.as_deref().unwrap_or("root"),
                name.as_deref(),
            )
            .await
        }
        UploadCommand::CreateSession {
            workspace,
            share,
            filename,
            filesize,
            folder,
        } => {
            let (instance_id, profile_type) =
                resolve_upload_target(workspace.as_deref(), share.as_deref())?;
            create_session(
                ctx,
                instance_id,
                profile_type,
                filename,
                *filesize,
                folder.as_deref(),
            )
            .await
        }
        UploadCommand::Chunk {
            upload_key,
            chunk_num,
            file,
        } => upload_chunk(ctx, upload_key, *chunk_num, file).await,
        UploadCommand::Finalize { upload_key } => finalize(ctx, upload_key).await,
        UploadCommand::Status { upload_key } => status(ctx, upload_key).await,
        UploadCommand::Cancel { upload_key } => cancel(ctx, upload_key).await,
        UploadCommand::ListSessions => list_sessions(ctx).await,
        UploadCommand::CancelAll => cancel_all(ctx).await,
        UploadCommand::ChunkStatus { upload_key } => chunk_status(ctx, upload_key).await,
        UploadCommand::ChunkDelete {
            upload_key,
            chunk_num,
        } => chunk_delete(ctx, upload_key, *chunk_num).await,
        UploadCommand::WebList {
            limit,
            offset,
            status,
        } => web_list(ctx, *limit, *offset, status.as_deref()).await,
        UploadCommand::WebCancel { upload_id } => web_cancel(ctx, upload_id).await,
        UploadCommand::WebStatus { upload_id } => web_status(ctx, upload_id).await,
        UploadCommand::Limits {
            action,
            org,
            instance_id,
            folder_id,
            file_id,
        } => {
            upload_limits(
                ctx,
                action.as_deref(),
                org.as_deref(),
                instance_id.as_deref(),
                folder_id.as_deref(),
                file_id.as_deref(),
            )
            .await
        }
        UploadCommand::Algos => upload_algos(ctx).await,
        UploadCommand::Extensions { plan } => upload_extensions(ctx, plan.as_deref()).await,
        UploadCommand::Stream {
            workspace,
            share,
            file_path,
            folder,
            max_size,
            name,
            hash,
            hash_algo,
        } => {
            let (instance_id, profile_type) =
                resolve_upload_target(workspace.as_deref(), share.as_deref())?;
            stream_file(
                ctx,
                instance_id,
                profile_type,
                file_path,
                folder.as_deref().unwrap_or("root"),
                *max_size,
                name.as_deref(),
                hash.as_deref(),
                hash_algo.as_deref(),
            )
            .await
        }
        UploadCommand::CreateStreamSession {
            workspace,
            share,
            filename,
            folder,
            max_size,
        } => {
            let (instance_id, profile_type) =
                resolve_upload_target(workspace.as_deref(), share.as_deref())?;
            create_stream_session(
                ctx,
                instance_id,
                profile_type,
                filename,
                folder.as_deref(),
                *max_size,
            )
            .await
        }
        UploadCommand::StreamSend {
            upload_key,
            file,
            max_size,
            hash,
            hash_algo,
        } => {
            stream_send(
                ctx,
                upload_key,
                file,
                *max_size,
                hash.as_deref(),
                hash_algo.as_deref(),
            )
            .await
        }
    }
}

/// Resolve the upload target `(instance_id, profile_type)` from a
/// `--workspace` / `--share` selector. Exactly one must be supplied.
fn resolve_upload_target<'a>(
    workspace: Option<&'a str>,
    share: Option<&'a str>,
) -> Result<(&'a str, &'static str)> {
    match (workspace, share) {
        (Some(w), None) => {
            anyhow::ensure!(!w.trim().is_empty(), "workspace ID must not be empty");
            Ok((w, "workspace"))
        }
        (None, Some(s)) => {
            anyhow::ensure!(!s.trim().is_empty(), "share ID must not be empty");
            Ok((s, "share"))
        }
        (Some(_), Some(_)) => anyhow::bail!("provide either --workspace or --share, not both"),
        (None, None) => anyhow::bail!("provide --workspace or --share"),
    }
}

/// Create an upload session.
async fn create_session(
    ctx: &CommandContext<'_>,
    instance_id: &str,
    profile_type: &str,
    filename: &str,
    filesize: u64,
    folder: Option<&str>,
) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::upload::create_upload_session(
        &client,
        instance_id,
        profile_type,
        folder.unwrap_or("root"),
        filename,
        filesize,
    )
    .await
    .context("failed to create upload session")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Upload a single chunk.
async fn upload_chunk(
    ctx: &CommandContext<'_>,
    upload_key: &str,
    chunk_num: u32,
    file: &str,
) -> Result<()> {
    let token_str = resolve_auth(ctx.profile_name, ctx.flag_token, ctx.config_dir)?;
    let data = std::fs::read(file).context("failed to read chunk file")?;
    // A standalone chunk carries its own CRC-32C; the whole-file value is
    // unknown here, so no `file_crc32c` is sent.
    let integrity = ChunkIntegrity::for_chunk(&data);
    let value = api::upload::upload_chunk(
        &token_str,
        ctx.api_base,
        upload_key,
        chunk_num,
        data,
        &integrity,
    )
    .await
    .context("failed to upload chunk")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Finalize an upload.
async fn finalize(ctx: &CommandContext<'_>, upload_key: &str) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::upload::complete_upload(&client, upload_key)
        .await
        .context("failed to finalize upload")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Check upload status.
async fn status(ctx: &CommandContext<'_>, upload_key: &str) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::upload::get_upload_status(&client, upload_key)
        .await
        .context("failed to get upload status")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Cancel an upload.
async fn cancel(ctx: &CommandContext<'_>, upload_key: &str) -> Result<()> {
    let client = ctx.build_client()?;
    api::upload::cancel_upload(&client, upload_key)
        .await
        .context("failed to cancel upload")?;
    let value = json!({ "status": "cancelled", "upload_key": upload_key });
    ctx.output.render(&value)?;
    Ok(())
}

/// List active upload sessions.
async fn list_sessions(ctx: &CommandContext<'_>) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::upload::list_sessions(&client)
        .await
        .context("failed to list upload sessions")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Cancel all uploads.
async fn cancel_all(ctx: &CommandContext<'_>) -> Result<()> {
    let client = ctx.build_client()?;
    api::upload::cancel_all(&client)
        .await
        .context("failed to cancel all uploads")?;
    let value = json!({ "status": "all_cancelled" });
    ctx.output.render(&value)?;
    Ok(())
}

/// Check chunk status.
async fn chunk_status(ctx: &CommandContext<'_>, upload_key: &str) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::upload::chunk_status(&client, upload_key)
        .await
        .context("failed to get chunk status")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Delete a chunk.
async fn chunk_delete(ctx: &CommandContext<'_>, upload_key: &str, chunk_num: u32) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::upload::chunk_delete(&client, upload_key, chunk_num)
        .await
        .context("failed to delete chunk")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// List web imports.
async fn web_list(
    ctx: &CommandContext<'_>,
    limit: Option<u32>,
    offset: Option<u32>,
    status: Option<&str>,
) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::upload::web_list(&client, limit, offset, status)
        .await
        .context("failed to list web imports")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Cancel a web import.
async fn web_cancel(ctx: &CommandContext<'_>, upload_id: &str) -> Result<()> {
    let client = ctx.build_client()?;
    api::upload::web_cancel(&client, upload_id)
        .await
        .context("failed to cancel web import")?;
    let value = json!({ "status": "cancelled", "upload_id": upload_id });
    ctx.output.render(&value)?;
    Ok(())
}

/// Check web import status.
async fn web_status(ctx: &CommandContext<'_>, upload_id: &str) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::upload::web_import_status(&client, upload_id)
        .await
        .context("failed to get web import status")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Validate the per-action required arguments for `upload limits`.
///
/// The `/upload/limits/` handler derives the profile type from `instance_id`
/// for both the `create` and `update` contexts, so `instance_id` is required
/// whenever an `--action` is given; `update` additionally requires `file_id`.
/// (`handleOnUpdate` marks `instance_id` `Optional` in its input spec but then
/// rejects a missing/invalid one when resolving the profile type.) Without an
/// `--action`, limits resolve from the caller's plan (optionally scoped by
/// `--org`) and neither field is required.
pub(crate) fn validate_limits_action_context(
    action: Option<&str>,
    instance_id: Option<&str>,
    file_id: Option<&str>,
) -> Result<()> {
    match action {
        Some("create") => anyhow::ensure!(
            instance_id.is_some(),
            "--instance-id is required when --action create (target workspace or share ID)"
        ),
        Some("update") => {
            anyhow::ensure!(
                instance_id.is_some(),
                "--instance-id is required when --action update (target workspace or share ID)"
            );
            anyhow::ensure!(
                file_id.is_some(),
                "--file-id is required when --action update"
            );
        }
        _ => {}
    }
    Ok(())
}

/// Get upload limits, optionally resolved in a target context.
async fn upload_limits(
    ctx: &CommandContext<'_>,
    action: Option<&str>,
    org: Option<&str>,
    instance_id: Option<&str>,
    folder_id: Option<&str>,
    file_id: Option<&str>,
) -> Result<()> {
    validate_limits_action_context(action, instance_id, file_id)?;
    let client = ctx.build_client()?;
    let value = api::upload::upload_limits(&client, action, org, instance_id, folder_id, file_id)
        .await
        .context("failed to get upload limits")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// List supported upload hash algorithms.
async fn upload_algos(ctx: &CommandContext<'_>) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::upload::algos(&client)
        .await
        .context("failed to get upload algorithms")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Get restricted extensions.
async fn upload_extensions(ctx: &CommandContext<'_>, plan: Option<&str>) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::upload::upload_extensions(&client, plan)
        .await
        .context("failed to get upload extensions")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Build an authenticated client and resolve the token string.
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
fn format_bytes(bytes: u64) -> String {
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

/// Create a progress bar for file uploads.
fn create_progress_bar(file_size: u64, quiet: bool, no_color: bool) -> ProgressBar {
    let pb = if quiet {
        ProgressBar::hidden()
    } else {
        ProgressBar::new(file_size)
    };
    let template = if no_color {
        "{spinner} [{bar:40}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})"
    } else {
        "{spinner:.green} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})"
    };
    pb.set_style(
        ProgressStyle::with_template(template)
            .unwrap_or_else(|_| ProgressStyle::default_bar())
            .progress_chars("#>-"),
    );
    pb
}

/// Check the bytes read so far against the size the upload session was
/// created with.
///
/// `read_so_far` includes the chunk about to be sent; `at_eof` is true when the
/// read that produced it hit end of file. A file that grows past `declared`
/// would otherwise be streamed to EOF with the whole-file checksum attached to
/// the wrong chunk; one that shrinks would leave the session short. Either way
/// the local file changed underneath the upload, so stop before sending.
pub(super) fn check_read_against_declared(
    read_so_far: u64,
    declared: u64,
    at_eof: bool,
) -> Result<()> {
    if read_so_far > declared {
        anyhow::bail!("file changed during upload (grew past {declared} bytes); upload it again");
    }
    if at_eof && read_so_far < declared {
        anyhow::bail!(
            "file changed during upload (shrank to {read_so_far} of {declared} bytes); \
             upload it again"
        );
    }
    Ok(())
}

/// Upload file chunks from a file handle, reporting progress.
async fn send_chunks(
    client: &mut UploadClient<'_>,
    file_handle: &mut std::fs::File,
    file_size: u64,
    upload_id: &str,
    pb: &ProgressBar,
    plan: ChunkPlan,
) -> Result<(), SendFailure> {
    use std::io::Read;

    let chunk_size = plan.chunk_size;
    let total_chunks = file_size.div_ceil(chunk_size as u64);
    let mut chunk_number: u32 = 0;
    let mut bytes_uploaded: u64 = 0;
    // Per-chunk CRC-32C plus the running whole-file value; the chunk that
    // reaches `file_size` (the size the session was created with) is the last
    // and carries `file_crc32c`.
    let mut integrity_state = SequentialChunkCrc32c::new(file_size);

    loop {
        let mut buf = vec![0u8; chunk_size];
        let mut total_read = 0;
        let mut at_eof = false;
        loop {
            let n = file_handle
                .read(&mut buf[total_read..])
                .context("failed to read file chunk")?;
            if n == 0 {
                at_eof = true;
                break;
            }
            total_read += n;
            if total_read >= chunk_size {
                break;
            }
        }
        check_read_against_declared(
            bytes_uploaded.saturating_add(total_read as u64),
            file_size,
            at_eof,
        )?;
        if total_read == 0 {
            break;
        }
        buf.truncate(total_read);

        chunk_number = chunk_number
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("too many chunks"))?;

        let integrity = integrity_state.next_chunk(&buf);
        bytes_uploaded = bytes_uploaded.saturating_add(total_read as u64);
        client
            .send_chunk(
                SessionKind::Storage,
                upload_id,
                chunk_number,
                buf,
                &integrity,
            )
            .await
            .with_context(|| format!("failed to upload chunk {chunk_number}/{total_chunks}"))
            .map_err(|error| SendFailure {
                error,
                may_have_finished: bytes_uploaded == file_size,
            })?;
        pb.set_position(std::cmp::min(bytes_uploaded, file_size));
    }

    pb.finish_with_message("Upload complete, assembling...");
    Ok(())
}

/// Send a file to an existing session and have the server assemble it.
///
/// Returns the session's details when they had to be read on the way, for
/// [`wait_until_stored`].
async fn send_file(
    client: &mut UploadClient<'_>,
    file_handle: &mut std::fs::File,
    file_size: u64,
    upload_id: &str,
    pb: &ProgressBar,
    plan: ChunkPlan,
) -> Result<Option<Value>> {
    if let Err(failure) = send_chunks(client, file_handle, file_size, upload_id, pb, plan).await {
        return client
            .settle_failed_send(SessionKind::Storage, upload_id, failure)
            .await
            .map(Some);
    }
    complete_session(client, upload_id).await
}

/// Have the server assemble a fully sent session (see
/// [`UploadClient::complete`]).
async fn complete_session(client: &mut UploadClient<'_>, upload_id: &str) -> Result<Option<Value>> {
    client
        .complete(SessionKind::Storage, upload_id)
        .await
        .with_context(|| {
            format!(
                "failed to complete upload {upload_id}. {}",
                status_hint(upload_id)
            )
        })
}

/// A finished upload.
#[derive(Debug)]
struct StoredUpload {
    /// `stored` or `complete`.
    status: String,
    /// The new file's node id, when the server reported it.
    node_id: Option<String>,
}

/// Read a session with a terminal status: stored, or an error saying why not.
fn terminal_outcome(details: &Value) -> Result<StoredUpload> {
    let status = session_status(details);
    if matches!(status, "stored" | "complete") {
        return Ok(StoredUpload {
            status: status.to_owned(),
            node_id: session_field(details, "new_file_id")
                .filter(|id| !id.trim().is_empty())
                .map(ToOwned::to_owned),
        });
    }
    // A whole-file CRC-32C mismatch is terminal: nothing was stored.
    if let Some(integrity) = api::upload_integrity::session_integrity_failure(details) {
        anyhow::bail!("upload failed ({status}): {integrity}");
    }
    let msg = session_field(details, "status_message").unwrap_or("unknown error");
    anyhow::bail!("upload failed ({status}): {msg}");
}

/// Wait until a sent upload is stored; any other outcome is an error. `seen` is
/// as for [`UploadClient::wait_terminal`].
async fn wait_until_stored(
    client: &mut UploadClient<'_>,
    upload_id: &str,
    policy: WaitPolicy,
    seen: Option<Value>,
) -> Result<StoredUpload> {
    match client
        .wait_terminal(SessionKind::Storage, upload_id, policy, seen)
        .await
    {
        Ok(details) => terminal_outcome(&details),
        Err(WaitError::Unfinished(open)) => {
            anyhow::bail!("upload {}", still_processing(upload_id, &open))
        }
        Err(WaitError::Read(e)) => Err(status_read_error(upload_id, e)),
    }
}

/// The error for a sent upload whose status the server refuses to report.
fn status_read_error(upload_id: &str, cause: CliError) -> anyhow::Error {
    anyhow::Error::from(cause).context(format!(
        "failed to get the status of upload {upload_id}. {}",
        status_hint(upload_id)
    ))
}

/// The node id of a single-call upload. When the response does not carry it,
/// the upload it names is followed until it is stored.
async fn single_call_node(
    client: &mut UploadClient<'_>,
    response: &Value,
    size: u64,
) -> Result<Option<String>> {
    if let Some(node_id) = response_id(response, "new_file_id") {
        return Ok(Some(node_id.to_owned()));
    }
    let upload_id = response_id(response, "id")
        .ok_or_else(|| anyhow::anyhow!("the upload did not return a session ID"))?;
    let policy = client.wait_policy(size);
    let stored = wait_until_stored(client, upload_id, policy, None).await?;
    Ok(stored.node_id)
}

/// Build one batch manifest item from a file's bytes, attaching the entry
/// checksum (CRC-32C) the server verifies.
fn batch_item(
    filename: String,
    relative_path: Option<String>,
    raw: Vec<u8>,
) -> api::upload::BatchUploadItem {
    let entry_hash = api::upload_integrity::batch_entry_hash(&raw);
    api::upload::BatchUploadItem {
        filename,
        relative_path,
        data: bytes::Bytes::from(raw),
        hash: Some(entry_hash.hash),
        hash_algo: Some(entry_hash.algo.to_owned()),
    }
}

/// One resolved input to the batch orchestrator.
///
/// `relative_path` is optional and, when present, encodes the source tree
/// position under the batch-level `folder_id`.
#[derive(Debug, Clone)]
struct ResolvedInput {
    absolute_path: PathBuf,
    filename: String,
    relative_path: Option<String>,
    size: u64,
}

/// Route the user's `fastio upload file` invocation to either the single-file
/// pipeline or the batch orchestrator.
///
/// - Exactly one positional path, no `--preserve-tree`: single-file pipeline
///   (preserves the existing single-call / chunked behavior).
/// - Two or more paths, or `--preserve-tree DIR`: batch orchestrator.
async fn dispatch_upload_file(
    ctx: &CommandContext<'_>,
    workspace: &str,
    file_paths: &[String],
    folder: &str,
    preserve_tree: Option<&str>,
    allow_partial: bool,
    creator: Option<&str>,
) -> Result<()> {
    anyhow::ensure!(
        !workspace.trim().is_empty(),
        "workspace ID must not be empty"
    );

    if let Some(tree_root) = preserve_tree {
        let TreeWalk { inputs, skipped } = walk_tree_inputs(tree_root)?;
        if skipped > 0 {
            super::note(
                ctx,
                &format!(
                    "{} skipped {skipped} symlink(s) or special file(s) under {tree_root}",
                    "warning:".yellow().bold(),
                ),
            );
        }
        anyhow::ensure!(
            !inputs.is_empty(),
            "no files found under --preserve-tree root: {tree_root}"
        );
        let job = BatchJob {
            workspace,
            folder,
            creator,
            inputs: &inputs,
            skipped,
        };
        return run_batch_upload(ctx, &job, allow_partial).await;
    }

    match file_paths.len() {
        // Unreachable under normal CLI invocation — clap enforces
        // `required_unless_present = "preserve_tree"`. Kept as a defensive
        // guard for library consumers who call this directly.
        0 => anyhow::bail!("no files provided"),
        1 => upload_file(ctx, workspace, &file_paths[0], folder).await,
        _ => {
            let inputs = resolve_file_inputs(file_paths)?;
            let job = BatchJob {
                workspace,
                folder,
                creator,
                inputs: &inputs,
                skipped: 0,
            };
            run_batch_upload(ctx, &job, allow_partial).await
        }
    }
}

/// Resolve a list of bare file paths into [`ResolvedInput`] entries.
///
/// Follows symlinks for explicit user-supplied paths (same behavior as
/// `cat`, `cp`, `tar`). Symlinks are filtered out only during
/// [`walk_tree_inputs`] where they could create cycles or surface files
/// outside the user's intended root.
///
/// Two inputs with the same destination are refused, because the second would
/// replace the first.
fn resolve_file_inputs(file_paths: &[String]) -> Result<Vec<ResolvedInput>> {
    let mut out = Vec::with_capacity(file_paths.len());
    for p in file_paths {
        let path = Path::new(p);
        let metadata = std::fs::metadata(path).with_context(|| format!("failed to stat: {p}"))?;
        if !metadata.is_file() {
            anyhow::bail!("not a regular file: {p} (use --preserve-tree for directories)");
        }
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid filename: {p}"))?
            .to_owned();
        fastio_cli::api::upload::validate_filename(&filename)
            .map_err(|e| anyhow::anyhow!("invalid filename {filename:?}: {e}"))?;
        out.push(ResolvedInput {
            absolute_path: path.to_path_buf(),
            filename,
            relative_path: None,
            size: metadata.len(),
        });
    }
    refuse_shared_destinations(&out)?;
    Ok(out)
}

/// Refuse inputs that would be stored under the same folder and name.
fn refuse_shared_destinations(inputs: &[ResolvedInput]) -> Result<()> {
    let mut seen: HashMap<(&str, &str), &Path> = HashMap::with_capacity(inputs.len());
    let mut clashes = Vec::new();
    for input in inputs {
        let folder = input.relative_path.as_deref().unwrap_or("");
        match seen.entry((folder, &input.filename)) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(&input.absolute_path);
            }
            std::collections::hash_map::Entry::Occupied(first) => clashes.push(format!(
                "{} and {} (both {folder}{})",
                first.get().display(),
                input.absolute_path.display(),
                input.filename,
            )),
        }
    }
    anyhow::ensure!(
        clashes.is_empty(),
        "these files have the same destination, so one would replace the other: {}. \
         Nothing was uploaded; rename one or upload them to different folders",
        clashes.join("; "),
    );
    Ok(())
}

/// What a directory walk found.
struct TreeWalk {
    inputs: Vec<ResolvedInput>,
    /// Symlinks and special files that were left out.
    skipped: usize,
}

/// The server-side folder path for a directory below the walk root: forward
/// slashes with a trailing one, or `None` for the root itself.
///
/// A folder name that is not UTF-8 or contains a backslash (which the server
/// reads as a separator) is refused, because its files would land elsewhere.
fn relative_folder(dir: &Path) -> Result<Option<String>> {
    let mut path = String::new();
    for component in dir.components() {
        let std::path::Component::Normal(name) = component else {
            continue;
        };
        let name = name
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("folder name is not valid UTF-8: {}", dir.display()))?;
        anyhow::ensure!(
            !name.contains('\\'),
            "folder name contains a backslash: {}",
            dir.display()
        );
        path.push_str(name);
        path.push('/');
    }
    Ok((!path.is_empty()).then_some(path))
}

/// Recursively walk `root`, returning [`ResolvedInput`] entries with
/// `relative_path` set so the server reconstructs the sub-folder tree under
/// the batch-level `folder_id`.
///
/// `DirEntry::file_type` does not follow symlinks, so symlinks are classified
/// as neither file nor directory and are skipped and counted — preventing cycles
/// and preventing a symlink target outside `root` from being uploaded.
fn walk_tree_inputs(root: &str) -> Result<TreeWalk> {
    let root_path = Path::new(root);
    let root_meta =
        std::fs::metadata(root_path).with_context(|| format!("failed to stat: {root}"))?;
    if !root_meta.is_dir() {
        anyhow::bail!("not a directory: {root}");
    }

    let mut out = Vec::new();
    let mut skipped = 0;
    let mut stack = vec![root_path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .with_context(|| format!("failed to read directory: {}", dir.display()))?;
        for entry in entries {
            let entry = entry.context("failed to read directory entry")?;
            let file_type = entry
                .file_type()
                .context("failed to read dir entry file type")?;
            let entry_path = entry.path();
            if file_type.is_dir() {
                stack.push(entry_path);
                continue;
            }
            // Skip symlinks and other non-regular files (sockets, fifos,
            // devices) — we only upload ordinary files.
            if !file_type.is_file() {
                skipped += 1;
                continue;
            }
            // DirEntry::metadata is lstat-equivalent on Unix and cheap on
            // Windows, avoiding the symlink-follow race that std::fs::metadata
            // would open here.
            let size = entry
                .metadata()
                .with_context(|| format!("failed to stat: {}", entry_path.display()))?
                .len();
            let rel = entry_path
                .strip_prefix(root_path)
                .with_context(|| format!("path outside root: {}", entry_path.display()))?;
            let filename = rel
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| anyhow::anyhow!("invalid filename: {}", entry_path.display()))?
                .to_owned();
            fastio_cli::api::upload::validate_filename(&filename)
                .map_err(|e| anyhow::anyhow!("invalid filename {:?}: {e}", entry_path.display()))?;
            let relative_path = rel.parent().map(relative_folder).transpose()?.flatten();
            // Validate here, where the path is CONSTRUCTED, so every consumer
            // of a `ResolvedInput` is covered. Validating only inside the batch
            // orchestrator would leave the non-batch upload path forwarding an
            // over-long segment, which the server accepts and then silently
            // shortens — merging two distinct folders without an error.
            if let Some(rp) = &relative_path {
                fastio_cli::api::upload::validate_relative_path(rp).map_err(|e| {
                    anyhow::anyhow!("invalid relative_path for {}: {e}", entry_path.display())
                })?;
            }
            out.push(ResolvedInput {
                absolute_path: entry_path,
                filename,
                relative_path,
                size,
            });
        }
    }
    // Deterministic order — helps reproducibility and diff-friendly output.
    out.sort_by(|a, b| a.absolute_path.cmp(&b.absolute_path));
    Ok(TreeWalk {
        inputs: out,
        skipped,
    })
}

/// Aggregate outcome from a multi-batch orchestration run.
#[derive(Default)]
struct BatchRun {
    succeeded: Vec<BatchEntryOk>,
    /// Sent, but not confirmed as stored; `note` says why.
    pending: Vec<BatchEntryOk>,
    errored: Vec<BatchEntryErr>,
}

struct BatchEntryOk {
    filename: String,
    relative_path: Option<String>,
    upload_id: Option<String>,
    /// `None` until the server has assigned the node.
    node_id: Option<String>,
    size: u64,
    via: &'static str,
    /// Why a pending file is not confirmed.
    note: Option<String>,
}

struct BatchEntryErr {
    filename: String,
    relative_path: Option<String>,
    error_code: Option<u32>,
    error_message: String,
    via: &'static str,
}

impl BatchEntryErr {
    fn new(
        inp: &ResolvedInput,
        error_code: Option<u32>,
        error_message: String,
        via: &'static str,
    ) -> Self {
        Self {
            filename: inp.filename.clone(),
            relative_path: inp.relative_path.clone(),
            error_code,
            error_message,
            via,
        }
    }
}

/// What a multi-file upload sends, and where.
struct BatchJob<'a> {
    workspace: &'a str,
    folder: &'a str,
    creator: Option<&'a str>,
    inputs: &'a [ResolvedInput],
    /// Entries left out while collecting `inputs`.
    skipped: usize,
}

/// Total bytes per batch: the server's cap minus 10% for multipart overhead.
const BATCH_BODY_BUDGET: u64 =
    api::upload::BATCH_MAX_BODY_BYTES - api::upload::BATCH_MAX_BODY_BYTES / 10;

/// Upload several files, render what happened to each, and fail unless all of
/// them were stored or `allow_partial` is set.
async fn run_batch_upload(
    ctx: &CommandContext<'_>,
    job: &BatchJob<'_>,
    allow_partial: bool,
) -> Result<()> {
    // Fail fast on a bad --creator tag: the server would reject the whole
    // batch (HTTP 4xx) after the request body is uploaded.
    if let Some(tag) = job.creator {
        api::upload::validate_creator_tag(tag)
            .map_err(|e| anyhow::anyhow!("invalid --creator tag: {e}"))?;
    }

    // Validate relative_paths up-front so the user sees input errors without
    // a half-run batch.
    for inp in job.inputs {
        if let Some(rp) = &inp.relative_path {
            api::upload::validate_relative_path(rp)
                .map_err(|e| anyhow::anyhow!("invalid relative_path for {}: {e}", inp.filename))?;
        }
    }

    let mut client = UploadClient::connect(ctx).await?;
    let run = upload_all(ctx, &mut client, job).await;
    report_problems(&run);
    ctx.output.render(&batch_summary(&run, job))?;
    batch_verdict(&run, job.inputs.len(), allow_partial)
}

/// Orchestrate a multi-file upload:
/// - Files > 4 MB fall back to the chunked single-file pipeline.
/// - Files ≤ 4 MB are packed into sequential batches capped by file count
///   and total body size.
///
/// A failure is recorded for the files it concerns and the rest still upload,
/// unless it would hit every later request too (see [`stops_run`]).
async fn upload_all(
    ctx: &CommandContext<'_>,
    client: &mut UploadClient<'_>,
    job: &BatchJob<'_>,
) -> BatchRun {
    if !ctx.output.quiet {
        eprintln!(
            "Uploading {} file(s), {} total",
            job.inputs.len(),
            format_bytes(job.inputs.iter().map(|i| i.size).sum()),
        );
    }

    let (large, small): (Vec<_>, Vec<_>) = job
        .inputs
        .iter()
        .partition(|i| i.size > api::upload::BATCH_MAX_FILE_BYTES);
    let sizes: Vec<u64> = small.iter().map(|i| i.size).collect();
    let batches = pack_batches(&sizes, api::upload::BATCH_MAX_FILES, BATCH_BODY_BUDGET);
    let total_batches = batches.len();

    let mut run = BatchRun::default();
    // Why the run stopped early, once it has.
    let mut stopped: Option<String> = None;

    for inp in large {
        if let Some(reason) = &stopped {
            run.errored.push(not_attempted(inp, reason));
            continue;
        }
        match upload_large_via_chunked(ctx, client, job, inp).await {
            Ok(sent) => record_large_upload(&mut run, inp, sent),
            Err(e) => {
                let cause = e.chain().find_map(|c| c.downcast_ref::<CliError>());
                if cause.is_some_and(stops_run) {
                    stopped = Some(format!("{e:#}"));
                }
                let code = cause.and_then(api_error_code);
                let mut message = format!("{e:#}");
                if let Some(CliError::OutcomeUnknown { check, .. }) = cause {
                    message = format!("{message}. {check}");
                }
                run.errored
                    .push(BatchEntryErr::new(inp, code, message, "chunked"));
            }
        }
    }

    for (batch_idx, group) in batches.into_iter().enumerate() {
        let batch: Vec<&ResolvedInput> = group.into_iter().map(|idx| small[idx]).collect();
        if let Some(reason) = &stopped {
            run.errored
                .extend(batch.into_iter().map(|inp| not_attempted(inp, reason)));
            continue;
        }
        let (kept, items) = read_batch_items(&batch, &mut run.errored);
        if items.is_empty() {
            continue;
        }

        // Counted after reading, so the line shows what is really sent.
        let label = format!("Batch {}/{total_batches}", batch_idx + 1);
        if !ctx.output.quiet {
            let bytes: u64 = items.iter().map(|i| i.data.len() as u64).sum();
            eprintln!("{label}: {} files, {}", items.len(), format_bytes(bytes));
        }

        match send_batch(client, job, &items).await {
            Ok(resp) => {
                if resp.results.len() != items.len() && !ctx.output.quiet {
                    eprintln!(
                        "{} {label}: server returned {} results for {} submitted files",
                        "warning:".yellow().bold(),
                        resp.results.len(),
                        items.len(),
                    );
                }
                record_batch_results(&mut run, &kept, &resp.results);
            }
            Err(e) => {
                if stops_run(&e) {
                    stopped = Some(e.to_string());
                }
                let message = if api::upload::send_outcome_is_unknown(&e) {
                    format!("{OUTCOME_UNKNOWN} ({e})")
                } else {
                    format!("batch failed: {e}")
                };
                let code = api_error_code(&e);
                run.errored.extend(
                    kept.into_iter()
                        .map(|inp| BatchEntryErr::new(inp, code, message.clone(), "batch")),
                );
            }
        }
    }

    settle_pending(client, &mut run).await;
    run
}

/// Record a large file that was sent, as stored or as pending.
fn record_large_upload(run: &mut BatchRun, inp: &ResolvedInput, sent: LargeUpload) {
    let (list, node_id, note) = match sent.stored {
        Ok(stored) => (&mut run.succeeded, stored.node_id, None),
        Err(note) => (&mut run.pending, None, Some(note)),
    };
    list.push(BatchEntryOk {
        filename: inp.filename.clone(),
        relative_path: inp.relative_path.clone(),
        upload_id: Some(sent.upload_id),
        node_id,
        size: inp.size,
        via: "chunked",
        note,
    });
}

/// The per-file batch error for a file size the server does not take.
const FILE_SIZE_NOT_VALID: u32 = 194_937;

/// The error of a batch file that may or may not have been stored.
const OUTCOME_UNKNOWN: &str = "outcome unknown: the server did not confirm this batch, so the \
     file may already be stored; check the destination before uploading it again";

/// The row for a file that was not sent because the run had stopped.
fn not_attempted(inp: &ResolvedInput, reason: &str) -> BatchEntryErr {
    BatchEntryErr::new(
        inp,
        None,
        format!("not uploaded: the run stopped after an earlier error ({reason})"),
        "skipped",
    )
}

/// The numeric code of an API error.
fn api_error_code(err: &CliError) -> Option<u32> {
    match last_answer(err) {
        CliError::Api(api) => Some(api.code),
        _ => None,
    }
}

/// Whether `err` means later uploads would be refused too: the credential is
/// not accepted, or the account is out of credits or upload quota.
fn stops_run(err: &CliError) -> bool {
    /// Too many open upload sessions / too many bytes in them.
    const SESSION_QUOTA_CODES: [u32; 2] = [10504, 191_740];
    match last_answer(err) {
        CliError::Auth(_) => true,
        CliError::Api(api) => {
            matches!(api.http_status, 401 | 402)
                || SESSION_QUOTA_CODES.contains(&api.code)
                || api.field_reason() == Some("credits_exhausted")
        }
        _ => false,
    }
}

/// Read the files of one batch, returning the inputs that can be sent and their
/// manifest items in the same order.
///
/// A file can change between the scan and this read, so the limits are checked
/// again. A file that is unreadable or no longer fits is recorded in `errored`
/// and left out.
fn read_batch_items<'i>(
    batch: &[&'i ResolvedInput],
    errored: &mut Vec<BatchEntryErr>,
) -> (Vec<&'i ResolvedInput>, Vec<api::upload::BatchUploadItem>) {
    let mut kept = Vec::with_capacity(batch.len());
    let mut items = Vec::with_capacity(batch.len());
    let mut total: u64 = 0;
    for &inp in batch {
        let raw = match std::fs::read(&inp.absolute_path) {
            Ok(raw) => raw,
            Err(e) => {
                let message = format!("failed to read {}: {e}", inp.absolute_path.display());
                errored.push(BatchEntryErr::new(inp, None, message, "skipped"));
                continue;
            }
        };
        let len = raw.len() as u64;
        if len > api::upload::BATCH_MAX_FILE_BYTES {
            let message = format!(
                "file grew past {} between scan and upload (now {len} bytes)",
                format_bytes(api::upload::BATCH_MAX_FILE_BYTES),
            );
            errored.push(BatchEntryErr::new(inp, None, message, "skipped"));
            continue;
        }
        if total.saturating_add(len) > BATCH_BODY_BUDGET {
            let message = format!(
                "batch body grew past {} between scan and upload",
                format_bytes(BATCH_BODY_BUDGET),
            );
            errored.push(BatchEntryErr::new(inp, None, message, "skipped"));
            continue;
        }
        total += len;
        items.push(batch_item(
            inp.filename.clone(),
            inp.relative_path.clone(),
            raw,
        ));
        kept.push(inp);
    }
    (kept, items)
}

/// Send one batch, once more with a renewed bearer if the first is refused.
async fn send_batch(
    client: &mut UploadClient<'_>,
    job: &BatchJob<'_>,
    items: &[api::upload::BatchUploadItem],
) -> Result<api::upload::BatchUploadResponse, CliError> {
    client.renew().await;
    let mut renewed = false;
    loop {
        let result = api::upload::upload_batch(
            client.bearer(),
            client.api_base(),
            job.workspace,
            (!job.folder.is_empty()).then_some(job.folder),
            job.creator,
            items,
        )
        .await;
        match result {
            Err(e) if !renewed && is_unauthorized(&e) && client.renew_after_refusal().await => {
                renewed = true;
            }
            other => return other.map_err(|e| client.explain_refusal(e)),
        }
    }
}

/// Book each result of a batch under the input it belongs to.
///
/// Results are paired by manifest index, not by position, so a reordered,
/// truncated or oversized response cannot credit the wrong file. Every input
/// gets exactly one outcome: one without a result, or with several, is
/// unconfirmed. A result for no input is not counted.
fn record_batch_results(
    run: &mut BatchRun,
    kept: &[&ResolvedInput],
    results: &[api::upload::BatchUploadResult],
) {
    let mut rows: Vec<Vec<&api::upload::BatchUploadResult>> = vec![Vec::new(); kept.len()];
    for entry in results {
        if let Some(own) = rows.get_mut(entry.index as usize) {
            own.push(entry);
        }
    }
    for (&inp, own) in kept.iter().zip(rows) {
        let unconfirmed = |why: &str| {
            BatchEntryErr::new(inp, None, format!("{OUTCOME_UNKNOWN} ({why})"), "batch")
        };
        let entry = match own.as_slice() {
            [entry] => *entry,
            [] => {
                run.errored
                    .push(unconfirmed("the server returned no result for this file"));
                continue;
            }
            _ => {
                run.errored.push(unconfirmed(
                    "the server returned more than one result for this file",
                ));
                continue;
            }
        };
        if entry.status == "ok" {
            let present = |id: Option<String>| id.filter(|id| !id.trim().is_empty());
            let node_id = present(entry.node_id.clone().flatten());
            let upload_id = present(entry.upload_id.clone());
            if node_id.is_none() && upload_id.is_none() {
                run.errored.push(unconfirmed(
                    "the server named neither the stored file nor the upload",
                ));
                continue;
            }
            let stored = node_id.is_some();
            let ok = BatchEntryOk {
                filename: inp.filename.clone(),
                relative_path: inp.relative_path.clone(),
                upload_id,
                node_id,
                size: inp.size,
                via: "batch",
                note: None,
            };
            if stored {
                run.succeeded.push(ok);
            } else {
                run.pending.push(ok);
            }
        } else if entry.status == "error" || entry.error_code.is_some() {
            let message = if inp.size == 0 && entry.error_code == Some(FILE_SIZE_NOT_VALID) {
                "the file is empty, and empty files cannot be uploaded".to_owned()
            } else {
                entry
                    .error_message
                    .clone()
                    .unwrap_or_else(|| "unknown per-file error".to_owned())
            };
            run.errored
                .push(BatchEntryErr::new(inp, entry.error_code, message, "batch"));
        } else {
            run.errored.push(unconfirmed(
                "the server's result does not say whether the file was stored",
            ));
        }
    }
}

/// Wait for the batch files the server accepted but had not stored yet, moving
/// each to its outcome. All of them share one deadline; what is still open then,
/// or when a rate limit outlasts it, stays pending with the reason. A file whose status the server refuses to report is an error
/// with that cause.
async fn settle_pending(client: &mut UploadClient<'_>, run: &mut BatchRun) {
    let (waiting, mut unsettled): (Vec<_>, Vec<_>) = std::mem::take(&mut run.pending)
        .into_iter()
        .partition(|entry| entry.via == "batch");
    let policy = client.wait_policy(waiting.iter().map(|entry| entry.size).sum());
    let deadline = tokio::time::Instant::now() + policy.deadline;
    // The refusal of the credential, which the remaining reads would get too.
    let mut refused: Option<(Option<u32>, String)> = None;
    for mut entry in waiting {
        let Some(upload_id) = entry.upload_id.clone() else {
            unsettled.push(entry);
            continue;
        };
        let (error_code, error_message) = if let Some((code, reason)) = &refused {
            (
                *code,
                format!(
                    "the status of upload {upload_id} was not read ({reason}). {}",
                    status_hint(&upload_id)
                ),
            )
        } else {
            let policy = WaitPolicy {
                deadline: deadline.saturating_duration_since(tokio::time::Instant::now()),
                ..policy
            };
            match client
                .wait_terminal(SessionKind::Storage, &upload_id, policy, None)
                .await
            {
                Ok(details) => match terminal_outcome(&details) {
                    Ok(stored) => {
                        entry.node_id = stored.node_id;
                        run.succeeded.push(entry);
                        continue;
                    }
                    Err(e) => (None, format!("{e:#}")),
                },
                Err(WaitError::Unfinished(open)) => {
                    entry.note = Some(still_processing(&upload_id, &open));
                    unsettled.push(entry);
                    continue;
                }
                Err(WaitError::Read(cause)) => {
                    let code = api_error_code(&cause);
                    if is_unauthorized(&cause) {
                        refused = Some((code, cause.to_string()));
                    }
                    (code, format!("{:#}", status_read_error(&upload_id, cause)))
                }
            }
        };
        run.errored.push(BatchEntryErr {
            filename: entry.filename,
            relative_path: entry.relative_path,
            error_code,
            error_message,
            via: "batch",
        });
    }
    run.pending = unsettled;
}

/// Name every file that failed or is not confirmed on stderr, with the reason.
/// The rendered table or CSV has room only for the files that succeeded.
fn report_problems(run: &BatchRun) {
    use std::io::Write as _;
    let mut stderr = std::io::stderr().lock();
    for line in problem_lines(run) {
        // Best effort: a closed stderr must not hide the summary.
        let _ = writeln!(stderr, "{line}");
    }
}

/// The lines of [`report_problems`], without control characters.
fn problem_lines(run: &BatchRun) -> Vec<String> {
    let line = |kind: &str, folder: Option<&str>, name: &str, reason: &str| {
        let text = format!("{kind}: {}{name}: {reason}", folder.unwrap_or_default());
        strip_terminal_hostile(&text.replace(['\n', '\t'], " "))
    };
    let failed = run.errored.iter().map(|e| {
        let folder = e.relative_path.as_deref();
        line(
            "not uploaded or unconfirmed",
            folder,
            &e.filename,
            &e.error_message,
        )
    });
    let pending = run.pending.iter().map(|e| {
        let reason = e.note.as_deref().unwrap_or("still being stored");
        let folder = e.relative_path.as_deref();
        line("not confirmed yet", folder, &e.filename, reason)
    });
    failed.chain(pending).collect()
}

/// The rendered result of a multi-file upload.
fn batch_summary(run: &BatchRun, job: &BatchJob<'_>) -> Value {
    let sent_row = |entry: &BatchEntryOk| {
        let mut row = json!({
            "filename": entry.filename,
            "relative_path": entry.relative_path,
            "size": entry.size,
            "upload_id": entry.upload_id,
            "node_id": entry.node_id,
            "via": entry.via,
        });
        if let Some(note) = &entry.note {
            row["message"] = json!(note);
        }
        row
    };
    let error_row = |entry: &BatchEntryErr| {
        json!({
            "filename": entry.filename,
            "relative_path": entry.relative_path,
            "error_code": entry.error_code,
            "error_message": entry.error_message,
            "via": entry.via,
        })
    };
    json!({
        "count_total": job.inputs.len(),
        "count_succeeded": run.succeeded.len(),
        "count_pending": run.pending.len(),
        "count_errored": run.errored.len(),
        "count_skipped": job.skipped,
        "succeeded": run.succeeded.iter().map(sent_row).collect::<Vec<_>>(),
        "pending": run.pending.iter().map(sent_row).collect::<Vec<_>>(),
        "errored": run.errored.iter().map(error_row).collect::<Vec<_>>(),
    })
}

/// Fail unless every file was stored or partial success is allowed.
fn batch_verdict(run: &BatchRun, total: usize, allow_partial: bool) -> Result<()> {
    if allow_partial || (run.errored.is_empty() && run.pending.is_empty()) {
        return Ok(());
    }
    let mut problems = Vec::new();
    if !run.errored.is_empty() {
        problems.push(format!("{} failed or unconfirmed", run.errored.len()));
    }
    if !run.pending.is_empty() {
        problems.push(format!(
            "{} still being stored (see `fastio upload status <upload_id>`)",
            run.pending.len()
        ));
    }
    anyhow::bail!(
        "of {total} file(s): {} (pass --allow-partial to exit 0 on partial success)",
        problems.join(", "),
    );
}

/// A > 4 MB file that was sent completely.
struct LargeUpload {
    upload_id: String,
    /// Why it is not confirmed, when the server was not seen to finish.
    stored: Result<StoredUpload, String>,
}

/// Upload a single > 4 MB file of a multi-file run via the chunked pipeline.
async fn upload_large_via_chunked(
    ctx: &CommandContext<'_>,
    client: &mut UploadClient<'_>,
    job: &BatchJob<'_>,
    inp: &ResolvedInput,
) -> Result<LargeUpload> {
    if !ctx.output.quiet {
        eprintln!(
            "Large file (> 4 MB) → chunked: {} ({})",
            inp.filename,
            format_bytes(inp.size),
        );
    }

    client.renew().await;
    // Resolved, and the file opened, BEFORE the session exists, so a file that
    // cannot be uploaded leaves no session behind.
    let plan = resolve_chunk_plan(client.api(), job.workspace, job.folder, inp.size).await?;
    let mut file_handle = std::fs::File::open(&inp.absolute_path)
        .with_context(|| format!("failed to open {}", inp.absolute_path.display()))?;

    let target = api::upload::UploadTarget::Storage {
        instance_id: job.workspace,
        profile_type: "workspace",
        folder_id: job.folder,
        relative_path: inp.relative_path.as_deref(),
    };
    let session =
        api::upload::create_upload_session_to(client.api(), target, &inp.filename, inp.size)
            .await
            .map_err(|e| client.explain_refusal(e))
            .context("failed to create upload session")?;
    let upload_id = session
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("upload session did not return an ID"))?
        .to_owned();

    let pb = create_progress_bar(inp.size, ctx.output.quiet, ctx.output.no_color);
    let seen = send_file(client, &mut file_handle, inp.size, &upload_id, &pb, plan).await?;

    let policy = client.wait_policy(inp.size);
    let stored = match client
        .wait_terminal(SessionKind::Storage, &upload_id, policy, seen)
        .await
    {
        Ok(details) => {
            Ok(terminal_outcome(&details).with_context(|| format!("upload {upload_id} failed"))?)
        }
        // The file was sent; only the confirmation is missing.
        Err(WaitError::Unfinished(open)) => Err(still_processing(&upload_id, &open)),
        Err(WaitError::Read(e)) => return Err(status_read_error(&upload_id, e)),
    };
    Ok(LargeUpload { upload_id, stored })
}

/// Upload a local file with NO storage destination, billed to `org_id`, and
/// wait until the session is `complete`. Returns the upload session id.
///
/// This is the upload half of a chat attachment: the session is created
/// without `action` / `instance_id` / `folder_id` (see
/// [`api::upload::UploadTarget::Unplaced`]) and must be claimed within about
/// three minutes, so the session is deliberately NOT deleted here. Files ≤ 4 MB
/// go in one call; larger ones use the same chunked pipeline (CRC-32C, retry,
/// plan-sized chunks) as [`upload_file`].
///
/// Make the claim with the same `client`: its bearer may have been renewed.
pub(crate) async fn upload_unplaced(
    ctx: &CommandContext<'_>,
    client: &mut UploadClient<'_>,
    org_id: &str,
    path: &Path,
    filename: &str,
    file_size: u64,
) -> Result<String> {
    client.renew().await;
    let target = api::upload::UploadTarget::Unplaced { org_id };

    if !ctx.output.quiet {
        eprintln!("Uploading {} ({})", filename, format_bytes(file_size));
    }

    let (upload_id, seen) = if file_size <= api::upload::SINGLE_CALL_MAX_SIZE {
        let file_data =
            std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
        let resp = api::upload::single_call_upload_to(
            client.bearer(),
            ctx.api_base,
            target,
            filename,
            file_data,
        )
        .await
        .map_err(|e| client.explain_refusal(e))
        .context("upload failed")?;
        let upload_id = response_id(&resp, "id")
            .ok_or_else(|| anyhow::anyhow!("the upload did not return a session ID"))?;
        (upload_id.to_owned(), None)
    } else {
        let limits = api::upload::upload_limits(client.api(), None, Some(org_id), None, None, None)
            .await
            .ok();
        let plan = plan_chunks(limits.as_ref(), file_size, DEFAULT_CHUNK_SIZE)?;
        let mut file_handle = std::fs::File::open(path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        let session =
            api::upload::create_upload_session_to(client.api(), target, filename, file_size)
                .await
                .map_err(|e| client.explain_refusal(e))
                .context("failed to create upload session")?;
        let upload_id = session
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("upload session did not return an ID"))?
            .to_owned();
        let pb = create_progress_bar(file_size, ctx.output.quiet, ctx.output.no_color);
        let seen = send_file(client, &mut file_handle, file_size, &upload_id, &pb, plan).await?;
        (upload_id, seen)
    };

    let policy = client.wait_policy(file_size);
    wait_until_stored(client, &upload_id, policy, seen).await?;
    Ok(upload_id)
}

/// The error of an upload sent in one request. When the outcome is `unknown`,
/// it says so and names the `place` to check before sending the file again; the
/// lost answer would have carried the upload id, so there is none to report.
pub(super) fn single_send_error(error: anyhow::Error, unknown: bool, place: &str) -> anyhow::Error {
    if unknown {
        error.context(format!(
            "outcome unknown: the server did not confirm the upload, so the file may already be \
             stored; check {place} before uploading it again"
        ))
    } else {
        error.context("single-call upload failed")
    }
}

/// Upload a local file with chunking and progress bar.
///
/// Files ≤ 4 MB use a single-call upload (one request, immediate result).
/// Larger files use the multi-step chunked flow.
#[allow(clippy::too_many_lines)]
async fn upload_file(
    ctx: &CommandContext<'_>,
    workspace: &str,
    file_path: &str,
    folder: &str,
) -> Result<()> {
    anyhow::ensure!(
        !workspace.trim().is_empty(),
        "workspace ID must not be empty"
    );
    let path = Path::new(file_path);
    if !path.exists() {
        anyhow::bail!("file not found: {file_path}");
    }

    let metadata = std::fs::metadata(path).context("failed to read file metadata")?;
    let file_size = metadata.len();
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid filename"))?;

    let mut client = UploadClient::connect(ctx).await?;

    if !ctx.output.quiet {
        eprintln!("Uploading {} ({})", filename, format_bytes(file_size));
    }

    // Use single-call upload for small files (≤ 4 MB)
    if file_size <= api::upload::SINGLE_CALL_MAX_SIZE {
        let file_data = std::fs::read(path).context("failed to read file")?;

        let resp = api::upload::single_call_upload(
            client.bearer(),
            ctx.api_base,
            workspace,
            "workspace",
            folder,
            filename,
            file_data,
        )
        .await
        .map_err(|e| {
            let unknown = api::upload::send_outcome_is_unknown(&e);
            single_send_error(anyhow::Error::from(e), unknown, "the destination folder")
        })?;

        let new_file_id = single_call_node(&mut client, &resp, file_size).await?;

        let value = json!({
            "status": "uploaded",
            "filename": filename,
            "size": file_size,
            "size_human": format_bytes(file_size),
            "upload_id": response_id(&resp, "id"),
            "new_file_id": new_file_id.as_deref().unwrap_or("unknown"),
            "final_status": "stored",
        });
        ctx.output.render(&value)?;
        return Ok(());
    }

    // Multi-step chunked upload for larger files. The file is opened before the
    // session exists, so an unreadable one leaves no session behind.
    let mut file_handle = std::fs::File::open(path).context("failed to open file for reading")?;
    let plan = resolve_chunk_plan(client.api(), workspace, folder, file_size).await?;

    let session = api::upload::create_upload_session(
        client.api(),
        workspace,
        "workspace",
        folder,
        filename,
        file_size,
    )
    .await
    .context("failed to create upload session")?;

    let upload_id = session
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("upload session did not return an ID"))?
        .to_owned();

    let pb = create_progress_bar(file_size, ctx.output.quiet, ctx.output.no_color);
    let seen = send_file(
        &mut client,
        &mut file_handle,
        file_size,
        &upload_id,
        &pb,
        plan,
    )
    .await?;

    let policy = client.wait_policy(file_size);
    let stored = wait_until_stored(&mut client, &upload_id, policy, seen).await?;

    // `wait_until_stored` returns ONLY "stored" or "complete" — every other
    // status is an error — so this branch fires only on "complete",
    // which that fn already treats as terminal success. On a finished session the
    // DELETE reaps the session record and leaves the stored file alone (the web
    // client does the same on every successful upload), so this is session
    // reaping, not cancellation. Reads like data loss; is not.
    if stored.status != "stored" {
        let _ = api::upload::cancel_upload(client.api(), &upload_id).await;
    }

    let value = json!({
        "status": "uploaded",
        "filename": filename,
        "size": file_size,
        "size_human": format_bytes(file_size),
        "upload_id": upload_id,
        "new_file_id": stored.node_id.as_deref().unwrap_or("unknown"),
        "final_status": stored.status,
    });
    ctx.output.render(&value)?;
    Ok(())
}

/// Upload text content as a file.
///
/// Text content ≤ 4 MB uses a single-call upload. Larger content falls back
/// to the multi-step chunked flow.
async fn upload_text(
    ctx: &CommandContext<'_>,
    instance_id: &str,
    profile_type: &str,
    name: &str,
    content: &str,
    folder: &str,
) -> Result<()> {
    let mut client = UploadClient::connect(ctx).await?;

    let content_bytes = content.as_bytes();
    let file_size = u64::try_from(content_bytes.len()).context("content size exceeds u64 range")?;

    if !ctx.output.quiet {
        eprintln!("Uploading text file {} ({})", name, format_bytes(file_size));
    }

    // Use single-call upload for small content (≤ 4 MB)
    if file_size <= api::upload::SINGLE_CALL_MAX_SIZE {
        let resp = api::upload::single_call_upload(
            client.bearer(),
            ctx.api_base,
            instance_id,
            profile_type,
            folder,
            name,
            content_bytes.to_vec(),
        )
        .await
        .map_err(|e| {
            let unknown = api::upload::send_outcome_is_unknown(&e);
            single_send_error(anyhow::Error::from(e), unknown, "the destination folder")
        })?;

        let new_file_id = single_call_node(&mut client, &resp, file_size).await?;

        let value = json!({
            "status": "uploaded",
            "filename": name,
            "size": file_size,
            "size_human": format_bytes(file_size),
            "new_file_id": new_file_id.as_deref().unwrap_or("unknown"),
        });
        ctx.output.render(&value)?;
        return Ok(());
    }

    // Multi-step chunked upload for larger content
    let session = api::upload::create_upload_session(
        client.api(),
        instance_id,
        profile_type,
        folder,
        name,
        file_size,
    )
    .await
    .context("failed to create upload session")?;

    let upload_id = session
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("upload session did not return an ID"))?
        .to_owned();

    // Upload as single chunk — it is also the last, so it carries the
    // whole-file CRC-32C.
    let integrity = ChunkIntegrity::for_only_chunk(content_bytes);
    let sent = client
        .send_chunk(
            SessionKind::Storage,
            &upload_id,
            1,
            content_bytes.to_vec(),
            &integrity,
        )
        .await;
    let seen = if let Err(e) = sent {
        let failure = SendFailure {
            error: anyhow::Error::from(e).context("failed to upload content"),
            may_have_finished: true,
        };
        let details = client
            .settle_failed_send(SessionKind::Storage, &upload_id, failure)
            .await?;
        Some(details)
    } else {
        complete_session(&mut client, &upload_id).await?
    };

    let policy = client.wait_policy(file_size);
    let stored = wait_until_stored(&mut client, &upload_id, policy, seen).await?;

    // `wait_until_stored` returns ONLY "stored" or "complete" — every other
    // status is an error — so this branch fires only on "complete",
    // which that fn already treats as terminal success. On a finished session the
    // DELETE reaps the session record and leaves the stored file alone (the web
    // client does the same on every successful upload), so this is session
    // reaping, not cancellation. Reads like data loss; is not.
    if stored.status != "stored" {
        let _ = api::upload::cancel_upload(client.api(), &upload_id).await;
    }

    let value = json!({
        "status": "uploaded",
        "filename": name,
        "size": file_size,
        "size_human": format_bytes(file_size),
    });
    ctx.output.render(&value)?;
    Ok(())
}

/// Upload a file via streaming mode.
///
/// Creates a stream session (no exact size required), reads the file into
/// memory, and POSTs the raw body to the `/stream/` endpoint which
/// auto-finalizes on completion.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn stream_file(
    ctx: &CommandContext<'_>,
    instance_id: &str,
    profile_type: &str,
    file_path: &str,
    folder: &str,
    max_size: Option<u64>,
    name_override: Option<&str>,
    hash: Option<&str>,
    hash_algo: Option<&str>,
) -> Result<()> {
    let (data, filename) = if file_path == "-" {
        use std::io::Read;
        let name = name_override
            .ok_or_else(|| anyhow::anyhow!("--name is required when reading from stdin"))?;
        let mut buf = Vec::new();
        if let Some(limit) = max_size {
            // Read at most `limit + 1` bytes so we can detect overflow
            // without consuming unbounded memory.
            let mut handle = std::io::stdin().take(limit.saturating_add(1));
            handle
                .read_to_end(&mut buf)
                .context("failed to read from stdin")?;
            anyhow::ensure!(
                u64::try_from(buf.len()).unwrap_or(u64::MAX) <= limit,
                "stdin data exceeds --max-size limit ({})",
                format_bytes(limit),
            );
        } else {
            std::io::stdin()
                .read_to_end(&mut buf)
                .context("failed to read from stdin")?;
        }
        (buf, name.to_owned())
    } else {
        let path = Path::new(file_path);
        if !path.exists() {
            anyhow::bail!("file not found: {file_path}");
        }
        // Check file size against max_size before reading into memory.
        let metadata = std::fs::metadata(path).context("failed to read file metadata")?;
        let file_size = metadata.len();
        if let Some(limit) = max_size {
            anyhow::ensure!(
                file_size <= limit,
                "file size ({}) exceeds --max-size limit ({})",
                format_bytes(file_size),
                format_bytes(limit),
            );
        }
        let data = std::fs::read(path).context("failed to read file")?;
        let derived = name_override.map_or_else(
            || {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .map(String::from)
                    .ok_or_else(|| anyhow::anyhow!("invalid filename"))
            },
            |n| Ok(n.to_owned()),
        )?;
        (data, derived)
    };

    let data_len = u64::try_from(data.len()).context("data size exceeds u64 range")?;
    if let Some(limit) = max_size {
        anyhow::ensure!(
            data_len <= limit,
            "data size ({}) exceeds --max-size limit ({})",
            format_bytes(data_len),
            format_bytes(limit),
        );
    }
    let data_bytes = bytes::Bytes::from(data);
    // Resolved after the input is read, which can take long for a pipe.
    let mut client = UploadClient::connect(ctx).await?;

    if !ctx.output.quiet {
        eprintln!("Streaming upload {} ({})", filename, format_bytes(data_len));
    }

    let session = api::upload::create_stream_session(
        client.api(),
        instance_id,
        profile_type,
        folder,
        &filename,
        max_size,
    )
    .await
    .context("failed to create stream session")?;

    let upload_id = session
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("stream session did not return an ID"))?
        .to_owned();

    // Use a spinner instead of a progress bar — the stream is sent in a
    // single request so there is no incremental progress to report.
    let spinner = if ctx.output.quiet {
        ProgressBar::hidden()
    } else {
        let sp = ProgressBar::new_spinner();
        let template = if ctx.output.no_color {
            "{spinner} Uploading {msg}"
        } else {
            "{spinner:.green} Uploading {msg}"
        };
        sp.set_style(
            ProgressStyle::with_template(template)
                .unwrap_or_else(|_| ProgressStyle::default_spinner()),
        );
        sp.set_message(format!("{} ({})", filename, format_bytes(data_len)));
        sp.enable_steady_tick(std::time::Duration::from_millis(120));
        sp
    };

    let result = api::upload::stream_upload(
        client.bearer(),
        client.api_base(),
        &upload_id,
        data_bytes,
        hash,
        hash_algo,
    )
    .await
    .context("failed to stream upload data");

    let stored = finish_stream(&mut client, &upload_id, data_len, result).await;
    match &stored {
        Ok(_) => spinner.finish_with_message(format!(
            "{} ({}) — complete",
            filename,
            format_bytes(data_len)
        )),
        Err(_) => spinner.finish_with_message("failed"),
    }
    let stored = stored?;

    let value = json!({
        "status": "uploaded",
        "mode": "stream",
        "filename": filename,
        "size": data_len,
        "size_human": format_bytes(data_len),
        "upload_id": upload_id,
        "new_file_id": stored.node_id.as_deref().unwrap_or("unknown"),
        "final_status": stored.status,
    });
    ctx.output.render(&value)?;
    Ok(())
}

/// Follow a stream request to the outcome of its session. The stream finalizes
/// the session by itself, so a failed request may still have stored the file.
async fn finish_stream(
    client: &mut UploadClient<'_>,
    upload_id: &str,
    size: u64,
    sent: Result<Value>,
) -> Result<StoredUpload> {
    let seen = if let Err(error) = sent {
        let failure = SendFailure {
            error,
            may_have_finished: true,
        };
        let details = client
            .settle_failed_send(SessionKind::Storage, upload_id, failure)
            .await?;
        Some(details)
    } else {
        None
    };
    let policy = client.wait_policy(size);
    wait_until_stored(client, upload_id, policy, seen).await
}

/// Create a streaming upload session manually.
async fn create_stream_session(
    ctx: &CommandContext<'_>,
    instance_id: &str,
    profile_type: &str,
    filename: &str,
    folder: Option<&str>,
    max_size: Option<u64>,
) -> Result<()> {
    let client = ctx.build_client()?;
    let value = api::upload::create_stream_session(
        &client,
        instance_id,
        profile_type,
        folder.unwrap_or("root"),
        filename,
        max_size,
    )
    .await
    .context("failed to create stream session")?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Send data to a streaming upload session (auto-finalizes).
async fn stream_send(
    ctx: &CommandContext<'_>,
    upload_key: &str,
    file: &str,
    max_size: Option<u64>,
    hash: Option<&str>,
    hash_algo: Option<&str>,
) -> Result<()> {
    let token_str = resolve_auth(ctx.profile_name, ctx.flag_token, ctx.config_dir)?;
    // Check file size before reading into memory.
    let metadata = std::fs::metadata(file).context("failed to read file metadata")?;
    if let Some(limit) = max_size {
        anyhow::ensure!(
            metadata.len() <= limit,
            "file size ({}) exceeds --max-size limit ({})",
            format_bytes(metadata.len()),
            format_bytes(limit),
        );
    }
    let raw = std::fs::read(file).context("failed to read data file")?;
    // Post-read size check guards against TOCTOU (file grew between stat and read).
    if let Some(limit) = max_size {
        anyhow::ensure!(
            raw.len() as u64 <= limit,
            "file size ({}) exceeds --max-size limit ({})",
            format_bytes(raw.len() as u64),
            format_bytes(limit),
        );
    }
    let data = bytes::Bytes::from(raw);
    let value =
        api::upload::stream_upload(&token_str, ctx.api_base, upload_key, data, hash, hash_algo)
            .await
            .map_err(|e| {
                let unknown = api::upload::send_outcome_is_unknown(&e);
                let error = anyhow::Error::from(e).context("failed to stream upload data");
                if unknown {
                    error.context(format!(
                        "outcome unknown: the server did not confirm the data, so upload \
                         {upload_key} may already be stored. {}",
                        status_hint(upload_key)
                    ))
                } else {
                    error
                }
            })?;
    ctx.output.render(&value)?;
    Ok(())
}

/// Pack file sizes into batch groups honoring both the file-count cap and a
/// total-bytes cap. Returns groups of original indices.
///
/// Greedy first-fit: each file is appended to the current batch; when adding
/// it would exceed either cap, the batch is closed and a fresh one starts.
/// Tested directly (see `tests::pack_batches_*`).
fn pack_batches(sizes: &[u64], max_files: usize, max_bytes: u64) -> Vec<Vec<usize>> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut current: Vec<usize> = Vec::new();
    let mut current_bytes: u64 = 0;
    for (i, &sz) in sizes.iter().enumerate() {
        let would_overflow = current_bytes.saturating_add(sz) > max_bytes;
        if !current.is_empty() && (current.len() >= max_files || would_overflow) {
            groups.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current_bytes = current_bytes.saturating_add(sz);
        current.push(i);
    }
    if !current.is_empty() {
        groups.push(current);
    }
    groups
}

/// Import a file from a URL.
async fn upload_url(
    ctx: &CommandContext<'_>,
    workspace: &str,
    url: &str,
    folder: &str,
    name: Option<&str>,
) -> Result<()> {
    anyhow::ensure!(
        !workspace.trim().is_empty(),
        "workspace ID must not be empty"
    );
    let client = ctx.build_client()?;

    if !ctx.output.quiet {
        eprintln!("Importing from URL: {url}");
    }

    let result = api::upload::web_import(&client, workspace, folder, url, name)
        .await
        .context("failed to start web import")?;

    ctx.output.render(&result)?;
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::DEFAULT_CHUNK_SIZE;

    // ─── chunk planning: the 2 GB cap ──────────────────────────────────────

    /// The documented plan shape.
    fn plan_limits() -> serde_json::Value {
        serde_json::json!({"limits": {
            "chunk_size": 104_857_600_u64,   // 100 MB
            "size": 42_949_672_960_u64,      // 40 GB
            "chunks": 500_u64,
        }})
    }

    /// THE REGRESSION THIS PIN EXISTS FOR.
    ///
    /// A fixed 4 MB chunk × the plan's 500-chunk ceiling caps an upload at 2 GB
    /// on a plan documented for 40 GB, and fails at chunk 501 after two
    /// gigabytes have already been sent. A 10 GB file must grow its chunks to
    /// fit inside 500 of them.
    #[test]
    fn a_ten_gigabyte_file_grows_its_chunks_to_fit_the_chunk_ceiling() {
        let ten_gb = 10 * 1024 * 1024 * 1024_u64;
        let plan = super::plan_chunks(Some(&plan_limits()), ten_gb, DEFAULT_CHUNK_SIZE)
            .expect("must be uploadable");
        let chunks = ten_gb.div_ceil(plan.chunk_size as u64);
        assert!(
            chunks <= 500,
            "{ten_gb} bytes in {}-byte chunks needs {chunks} chunks, over the plan's 500",
            plan.chunk_size
        );
        assert!(
            plan.chunk_size <= 104_857_600,
            "must not exceed the plan's per-chunk cap: {}",
            plan.chunk_size
        );
        // The old behaviour, stated as a number so the fix cannot silently revert.
        assert!(
            plan.chunk_size > super::DEFAULT_CHUNK_SIZE,
            "4 MB chunks cannot carry 10 GB within 500 chunks"
        );
    }

    /// Small files keep TODAY's 4 MB chunking — memory profile and retry
    /// granularity are unchanged for the common case.
    #[test]
    fn a_small_file_still_uses_four_megabyte_chunks() {
        let plan = super::plan_chunks(Some(&plan_limits()), 50 * 1024 * 1024, DEFAULT_CHUNK_SIZE)
            .expect("ok");
        assert_eq!(plan.chunk_size, super::DEFAULT_CHUNK_SIZE);
    }

    /// A file over the plan's maximum is refused UP FRONT, not after uploading
    /// most of it — that is the difference this change is really about.
    #[test]
    fn an_oversize_file_is_refused_before_anything_is_uploaded() {
        let err = super::plan_chunks(
            Some(&plan_limits()),
            50 * 1024 * 1024 * 1024,
            DEFAULT_CHUNK_SIZE,
        )
        .expect_err("50 GB exceeds the 40 GB plan maximum");
        let msg = err.to_string();
        assert!(
            msg.contains("40") && msg.contains("refusing before starting"),
            "the message must name the limit and say it stopped early: {msg}"
        );
    }

    /// A missing / unreadable limits response must fall back to today's
    /// behaviour. Lifting a cap must never introduce a NEW way for an upload
    /// that used to work to fail.
    #[test]
    fn absent_or_malformed_limits_fall_back_to_the_historical_chunk_size() {
        for limits in [
            None,
            Some(serde_json::json!({})),
            Some(serde_json::json!({"limits": {"chunk_size": 0, "chunks": 0, "size": 0}})),
            Some(serde_json::json!({"limits": {"chunk_size": "big"}})),
        ] {
            let plan = super::plan_chunks(limits.as_ref(), 100 * 1024 * 1024, DEFAULT_CHUNK_SIZE)
                .expect("a bad limits payload must not fail the upload");
            assert_eq!(
                plan.chunk_size,
                super::DEFAULT_CHUNK_SIZE,
                "fallback must be the historical 4 MB for {limits:?}"
            );
        }
    }

    /// An unwrapped payload (no `limits` envelope) is read too — the endpoint's
    /// documented shape wraps, but the client layer unwraps envelopes, so both
    /// must work rather than one silently degrading to the fallback.
    #[test]
    fn limits_are_read_wrapped_or_unwrapped() {
        let flat = serde_json::json!({"chunk_size": 104_857_600_u64, "chunks": 500_u64});
        let ten_gb = 10 * 1024 * 1024 * 1024_u64;
        let plan = super::plan_chunks(Some(&flat), ten_gb, DEFAULT_CHUNK_SIZE).expect("ok");
        assert!(ten_gb.div_ceil(plan.chunk_size as u64) <= 500);
    }

    use super::{pack_batches, validate_limits_action_context};

    #[test]
    fn limits_create_requires_instance_id() {
        assert!(validate_limits_action_context(Some("create"), None, None).is_err());
        assert!(validate_limits_action_context(Some("create"), Some("19"), None).is_ok());
    }

    #[test]
    fn limits_update_requires_instance_id_and_file_id() {
        // Missing both, missing instance_id, and missing file_id all fail.
        assert!(validate_limits_action_context(Some("update"), None, None).is_err());
        assert!(validate_limits_action_context(Some("update"), None, Some("f1")).is_err());
        assert!(validate_limits_action_context(Some("update"), Some("19"), None).is_err());
        // Both present succeeds.
        assert!(validate_limits_action_context(Some("update"), Some("19"), Some("f1")).is_ok());
    }

    #[test]
    fn limits_no_action_requires_nothing() {
        assert!(validate_limits_action_context(None, None, None).is_ok());
    }

    #[test]
    fn pack_batches_count_boundary() {
        // 201 files of size 1 — should split into 200 + 1 at the count cap.
        let sizes = vec![1u64; 201];
        let groups = pack_batches(&sizes, 200, 100 * 1024 * 1024);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].len(), 200);
        assert_eq!(groups[1].len(), 1);
    }

    #[test]
    fn pack_batches_bytes_boundary() {
        // 30 files × 4 MB = 120 MB total; body cap 100 MB means at most 25
        // files (100 MB) fit in one batch. Next file starts a new batch.
        let four_mb = 4u64 * 1024 * 1024;
        let sizes = vec![four_mb; 30];
        let groups = pack_batches(&sizes, 200, 100 * 1024 * 1024);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].len(), 25);
        assert_eq!(groups[1].len(), 5);
    }

    #[test]
    fn pack_batches_empty_input_yields_no_groups() {
        let groups = pack_batches(&[], 200, 100 * 1024 * 1024);
        assert!(groups.is_empty());
    }

    #[test]
    fn pack_batches_single_small_file_one_group() {
        let groups = pack_batches(&[42], 200, 100 * 1024 * 1024);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0], vec![0]);
    }

    #[test]
    fn pack_batches_exact_count_fits_one_group() {
        // Exactly 200 1-byte files should fit in a single group.
        let sizes = vec![1u64; 200];
        let groups = pack_batches(&sizes, 200, 100 * 1024 * 1024);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].len(), 200);
    }

    // ─── CRC-32C on the sequential chunk loop ──────────────────────────────

    use super::{ApiClient, ChunkPlan, ProgressBar, send_chunks};

    /// Minimal scripted loopback server: answers request `i` with
    /// `responses[i]` (the last repeats) and records each request line.
    async fn scripted_server(
        responses: Vec<(u16, &'static str)>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr").to_string();
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&log);
        tokio::spawn(async move {
            let mut served = 0usize;
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let mut tmp = vec![0u8; 64 * 1024];
                // Read headers, then the Content-Length body.
                let header_end = loop {
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(p + 4);
                    }
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break None,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let Some(header_end) = header_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while buf.len() - header_end < len {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&buf[..header_end])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                sink.lock().expect("log lock").push(line);
                let (status, body) = responses
                    .get(served)
                    .or_else(|| responses.last())
                    .copied()
                    .unwrap_or((200, r#"{"result":"yes"}"#));
                served += 1;
                let header = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(body.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });
        (format!("http://{addr}"), log)
    }

    fn query_value(request_line: &str, key: &str) -> Option<String> {
        let target = request_line.split_whitespace().nth(1)?;
        let (_, query) = target.split_once('?')?;
        query.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            (k == key).then(|| v.to_owned())
        })
    }

    /// Run `send_chunks` over a temp file of `len` bytes with `chunk_size`
    /// chunks against a scripted server, returning the request lines.
    async fn run_send_chunks(len: usize, chunk_size: usize) -> (Vec<u8>, Vec<String>) {
        let (data, result, lines) = run_send_chunks_declared(len, len as u64, chunk_size).await;
        result.expect("send_chunks succeeds");
        (data, lines)
    }

    /// Like [`run_send_chunks`], but the session is declared as `declared`
    /// bytes while the file on disk holds `len` — i.e. the file changed size
    /// between session creation and the chunk loop.
    async fn run_send_chunks_declared(
        len: usize,
        declared: u64,
        chunk_size: usize,
    ) -> (Vec<u8>, anyhow::Result<()>, Vec<String>) {
        let data: Vec<u8> = (0..len)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let path = std::env::temp_dir().join(format!(
            "fastio-crc32c-send-chunks-{}-{len}-{declared}-{chunk_size}.bin",
            std::process::id()
        ));
        std::fs::write(&path, &data).expect("write temp file");
        let (base, log) = scripted_server(vec![(200, r#"{"result":"yes"}"#)]).await;
        let mut handle = std::fs::File::open(&path).expect("open temp file");
        let output = quiet_output();
        let ctx = context(&output, &base, Some("tok"), Path::new("/nonexistent"));
        let result = send_chunks(
            &mut quick_client(&ctx, "tok"),
            &mut handle,
            declared,
            "sess",
            &ProgressBar::hidden(),
            ChunkPlan { chunk_size },
        )
        .await
        .map_err(|failure| failure.error);
        let _ = std::fs::remove_file(&path);
        let lines = log.lock().expect("log lock").clone();
        (data, result, lines)
    }

    #[tokio::test]
    async fn send_chunks_bails_when_file_grew_before_sending_extra_chunk() {
        // Declared 2 chunks, file now holds 3: chunks 1-2 go out, chunk 3 is
        // refused before it is sent.
        let (_data, result, lines) = run_send_chunks_declared(3 * 64, 2 * 64, 64).await;
        let msg = format!("{:#}", result.expect_err("a grown file must fail"));
        assert!(
            msg.contains("file changed during upload (grew past 128 bytes)"),
            "{msg}"
        );
        assert_eq!(lines.len(), 2, "the overflowing chunk is never sent");
    }

    #[tokio::test]
    async fn send_chunks_bails_when_file_shrank_before_sending_short_chunk() {
        // Declared 128 bytes, file now holds 100: chunk 1 goes out, the short
        // final read hits EOF below the declared size and is refused.
        let (_data, result, lines) = run_send_chunks_declared(100, 128, 64).await;
        let msg = format!("{:#}", result.expect_err("a shrunk file must fail"));
        assert!(
            msg.contains("file changed during upload (shrank to 100 of 128 bytes)"),
            "{msg}"
        );
        assert_eq!(lines.len(), 1, "the truncated chunk is never sent");
    }

    #[test]
    fn batch_item_carries_crc32c_of_its_bytes() {
        let item = super::batch_item(
            "a.txt".to_owned(),
            Some("dir/a.txt".to_owned()),
            b"123456789".to_vec(),
        );
        assert_eq!(item.hash.as_deref(), Some("e3069283"));
        assert_eq!(item.hash_algo.as_deref(), Some("crc32c"));
        assert_eq!(item.filename, "a.txt");
        assert_eq!(item.relative_path.as_deref(), Some("dir/a.txt"));
        assert_eq!(item.data.as_ref(), b"123456789");
    }

    #[test]
    fn check_read_against_declared_accepts_exact_sizes() {
        use super::check_read_against_declared;
        // Exact multiple: the trailing 0-byte read at EOF is not an error.
        assert!(check_read_against_declared(128, 128, true).is_ok());
        assert!(check_read_against_declared(64, 128, false).is_ok());
        // Zero-byte file: immediate EOF matches the declared size.
        assert!(check_read_against_declared(0, 0, true).is_ok());
        assert!(check_read_against_declared(129, 128, false).is_err());
        assert!(check_read_against_declared(127, 128, true).is_err());
    }

    #[tokio::test]
    async fn send_chunks_sends_chunk_crc_everywhere_and_file_crc_only_last() {
        use fastio_cli::api::upload_integrity::crc32c_hex;
        // Exact multiple, a 1-byte last chunk, and a single short chunk.
        for (len, chunk_size) in [(4 * 64, 64), (3 * 64 + 1, 64), (10, 64)] {
            let (data, lines) = run_send_chunks(len, chunk_size).await;
            let pieces: Vec<&[u8]> = data.chunks(chunk_size).collect();
            assert_eq!(
                lines.len(),
                pieces.len(),
                "len {len}: one request per chunk"
            );
            for (i, (line, piece)) in lines.iter().zip(&pieces).enumerate() {
                assert_eq!(query_value(line, "order"), Some((i + 1).to_string()));
                assert_eq!(query_value(line, "hash_algo").as_deref(), Some("crc32c"));
                assert_eq!(query_value(line, "hash"), Some(crc32c_hex(piece)));
                let expected_file = (i + 1 == pieces.len()).then(|| crc32c_hex(&data));
                assert_eq!(
                    query_value(line, "file_crc32c"),
                    expected_file,
                    "len {len} chunk {i}"
                );
            }
        }
    }

    async fn wait_for(base: &str) -> anyhow::Result<super::StoredUpload> {
        let output = quiet_output();
        let ctx = context(&output, base, Some("tok"), Path::new("/nonexistent"));
        let mut client = quick_client(&ctx, "tok");
        super::wait_until_stored(&mut client, "sess", quick_policy(0), None).await
    }

    #[tokio::test]
    async fn poll_treats_crc32c_assembly_failure_as_terminal() {
        let (base, log) = scripted_server(vec![(
            200,
            r#"{"result":"yes","session":{"status":"assembly_failed","file_crc32c":"7a3c19e4","integrity_failure":{"reason":"file_crc32c_mismatch","expected_crc32c":"7a3c19e4","computed_crc32c":"1c2f9a07","error_code":10778}}}"#,
        )])
        .await;
        let err = wait_for(&base)
            .await
            .expect_err("assembly_failed is a failure");
        let msg = format!("{err:#}");
        assert!(msg.contains("assembly_failed"), "{msg}");
        assert!(
            msg.contains("7a3c19e4") && msg.contains("1c2f9a07"),
            "{msg}"
        );
        assert!(msg.contains("nothing was stored"), "{msg}");
        assert_eq!(
            log.lock().expect("log lock").len(),
            1,
            "terminal on first poll"
        );
    }

    #[tokio::test]
    async fn poll_never_reports_a_non_complete_status_as_success() {
        let (base, _log) = scripted_server(vec![(
            200,
            r#"{"result":"yes","session":{"status":"uploading"}}"#,
        )])
        .await;
        let err = wait_for(&base)
            .await
            .expect_err("a non-terminal status is not success");
        assert!(format!("{err:#}").contains("uploading"));
    }

    // ─── Whole upload flows against a routed loopback server ───────────────

    use super::session::{UploadClient, WaitPolicy};
    use super::{BatchJob, ResolvedInput, batch_summary, batch_verdict, upload_all};
    use crate::commands::CommandContext;
    use fastio_cli::auth::credentials::{CredentialsFile, StoredCredentials};
    use fastio_cli::output::{OutputConfig, OutputFormat};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// One request as the server saw it.
    #[derive(Clone, Debug)]
    pub(in crate::commands) struct Seen {
        /// `METHOD /path?query`
        pub(in crate::commands) line: String,
        pub(in crate::commands) bearer: String,
        pub(in crate::commands) body: String,
    }

    pub(in crate::commands) type Requests = Arc<Mutex<Vec<Seen>>>;

    /// Loopback server answering each request with `route(request)`; `None`
    /// drops the connection without an answer.
    pub(in crate::commands) async fn routed_server(
        route: impl Fn(&Seen) -> Option<(u16, String)> + Send + 'static,
    ) -> (String, Requests) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let log: Requests = Arc::default();
        let sink = Arc::clone(&log);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let mut tmp = vec![0u8; 64 * 1024];
                let mut want = usize::MAX;
                let mut head = String::new();
                while buf.len() < want {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                    if head.is_empty()
                        && let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        head = String::from_utf8_lossy(&buf[..end]).into_owned();
                        let len = header(&head, "content-length")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(0);
                        want = end + 4 + len;
                    }
                }
                if head.is_empty() {
                    continue;
                }
                let line = head.lines().next().unwrap_or_default();
                let seen = Seen {
                    line: line.trim_end_matches(" HTTP/1.1").to_owned(),
                    bearer: header(&head, "authorization")
                        .unwrap_or_default()
                        .trim_start_matches("Bearer ")
                        .to_owned(),
                    body: String::from_utf8_lossy(&buf[head.len() + 4..]).into_owned(),
                };
                let answer = route(&seen);
                sink.lock().expect("log lock").push(seen);
                let Some((status, body)) = answer else {
                    continue;
                };
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });
        (format!("http://{addr}"), log)
    }

    fn header(head: &str, name: &str) -> Option<String> {
        head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    }

    pub(in crate::commands) fn count(log: &Requests, needle: &str) -> usize {
        let log = log.lock().expect("log lock");
        log.iter().filter(|r| r.line.contains(needle)).count()
    }

    #[allow(clippy::unnecessary_wraps)] // the shape a route returns
    pub(in crate::commands) fn ok(body: &str) -> Option<(u16, String)> {
        Some((200, body.to_owned()))
    }

    fn details(status: &str) -> Option<(u16, String)> {
        ok(&format!(
            r#"{{"result":true,"session":{{"status":"{status}","new_file_id":"node-1"}}}}"#
        ))
    }

    #[allow(clippy::unnecessary_wraps)] // the shape a route returns
    pub(in crate::commands) fn refusal(status: u16, code: u32) -> Option<(u16, String)> {
        Some((
            status,
            format!(r#"{{"result":false,"error":{{"code":{code},"text":"refused"}}}}"#),
        ))
    }

    fn quick_policy(_size: u64) -> WaitPolicy {
        WaitPolicy {
            deadline: Duration::from_millis(300),
            interval: Duration::from_millis(5),
            long_poll: Duration::ZERO,
        }
    }

    /// A temp directory removed on drop.
    pub(in crate::commands) struct Scratch(pub(in crate::commands) PathBuf);

    impl Scratch {
        pub(in crate::commands) fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("fastio-up-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create scratch dir");
            Self(dir)
        }

        pub(in crate::commands) fn file(&self, name: &str, len: usize) -> PathBuf {
            let path = self.0.join(name);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
            std::fs::write(&path, vec![7u8; len]).expect("write scratch file");
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(in crate::commands) fn quiet_output() -> OutputConfig {
        OutputConfig {
            format: OutputFormat::Json,
            fields: None,
            no_color: true,
            quiet: true,
            detail: None,
            page_flags: Vec::new(),
        }
    }

    pub(in crate::commands) fn context<'a>(
        output: &'a OutputConfig,
        base: &'a str,
        flag_token: Option<&'a str>,
        config_dir: &'a Path,
    ) -> CommandContext<'a> {
        CommandContext {
            output,
            profile_name: "default",
            api_base: base,
            flag_token,
            config_dir,
        }
    }

    fn quick_client<'a>(ctx: &CommandContext<'a>, bearer: &str) -> UploadClient<'a> {
        let api = ApiClient::new(ctx.api_base, Some(bearer.to_owned())).expect("client");
        UploadClient::from_client(ctx, api).with_wait_policy(quick_policy)
    }

    fn input(path: &Path, relative_path: Option<&str>) -> ResolvedInput {
        ResolvedInput {
            absolute_path: path.to_path_buf(),
            filename: path
                .file_name()
                .and_then(|n| n.to_str())
                .expect("name")
                .to_owned(),
            relative_path: relative_path.map(ToOwned::to_owned),
            size: std::fs::metadata(path).expect("stat").len(),
        }
    }

    /// Run a multi-file upload and return its summary and exit verdict.
    async fn run_batch(
        base: &str,
        dir: &Scratch,
        inputs: &[ResolvedInput],
    ) -> (serde_json::Value, anyhow::Result<()>) {
        let output = quiet_output();
        let ctx = context(&output, base, Some("tok"), &dir.0);
        let mut client = quick_client(&ctx, "tok");
        let job = BatchJob {
            workspace: "1",
            folder: "root",
            creator: None,
            inputs,
            skipped: 0,
        };
        let run = upload_all(&ctx, &mut client, &job).await;
        (
            batch_summary(&run, &job),
            batch_verdict(&run, inputs.len(), false),
        )
    }

    /// Send a 128-byte file as two chunks through a session `sess`.
    async fn send_two_chunks(
        base: &str,
        dir: &Scratch,
        flag_token: Option<&str>,
        bearer: &str,
    ) -> anyhow::Result<super::StoredUpload> {
        let output = quiet_output();
        let ctx = context(&output, base, flag_token, &dir.0);
        let mut client = quick_client(&ctx, bearer);
        let path = dir.file("two-chunks.bin", 128);
        let mut handle = std::fs::File::open(path).expect("open");
        let seen = super::send_file(
            &mut client,
            &mut handle,
            128,
            "sess",
            &ProgressBar::hidden(),
            ChunkPlan { chunk_size: 64 },
        )
        .await?;
        super::wait_until_stored(&mut client, "sess", quick_policy(0), seen).await
    }

    const LARGE: usize = 4 * 1024 * 1024 + 1;

    #[tokio::test]
    async fn large_tree_files_keep_their_folder() {
        let dir = Scratch::new("tree");
        let (base, log) = routed_server(|r| {
            if r.line == "POST /upload/" {
                ok(r#"{"result":true,"id":"sess"}"#)
            } else if r.line.contains("/details/") {
                details("complete")
            } else {
                ok(r#"{"result":true}"#)
            }
        })
        .await;
        let inputs = [input(&dir.file("a/video.mp4", LARGE), Some("a/"))];
        let (summary, verdict) = run_batch(&base, &dir, &inputs).await;
        verdict.expect("stored");
        assert_eq!(summary["succeeded"][0]["node_id"], "node-1");
        let log = log.lock().expect("log lock");
        let create = log
            .iter()
            .find(|r| r.line == "POST /upload/")
            .expect("session create");
        assert!(
            create.body.contains("relative_path=a%2F"),
            "{}",
            create.body
        );
    }

    /// Store a browser sign-in, with the fields that `auth login` stores.
    pub(in crate::commands) fn write_sign_in(
        dir: &Path,
        token: &str,
        refresh: Option<&str>,
        expires_in: i64,
    ) {
        let creds = StoredCredentials {
            token: Some(token.to_owned().into()),
            refresh_token: refresh.map(|r| r.to_owned().into()),
            api_key: None,
            expires_at: Some(chrono::Utc::now().timestamp() + expires_in),
            user_id: None,
            email: None,
            auth_method: Some("pkce".to_owned()),
            scopes: None,
        };
        let mut file = CredentialsFile::load(dir).expect("load credentials");
        file.set("default", creds, dir).expect("store credentials");
    }

    #[tokio::test]
    async fn a_refused_chunk_is_sent_again_with_the_renewed_token() {
        if crate::commands::credential_given(None) {
            return; // the environment overrides the stored sign-in
        }
        let dir = Scratch::new("renew401");
        write_sign_in(&dir.0, "old", Some("refresh"), 86_400);
        let config = dir.0.clone();
        let (base, log) = routed_server(move |r| {
            if r.line.contains("/details/") {
                details("complete")
            } else if r.line.contains("order=2") && r.bearer == "old" {
                write_sign_in(&config, "new", Some("refresh"), 86_400);
                refusal(401, 10011)
            } else {
                ok(r#"{"result":true}"#)
            }
        })
        .await;
        send_two_chunks(&base, &dir, None, "old")
            .await
            .expect("the renewed token is accepted");
        assert_eq!(count(&log, "order=1"), 1);
        assert_eq!(count(&log, "order=2"), 2);
        assert_eq!(count(&log, "DELETE"), 0);
    }

    #[tokio::test]
    async fn a_token_near_expiry_is_renewed_before_the_next_chunk() {
        if crate::commands::credential_given(None) {
            return; // the environment overrides the stored sign-in
        }
        let dir = Scratch::new("renewsoon");
        write_sign_in(&dir.0, "old", Some("refresh"), 60);
        let (base, log) = routed_server(|r| {
            if r.line.contains("/oauth/token/") {
                ok(r#"{"access_token":"new","token_type":"Bearer","expires_in":3600}"#)
            } else if r.line.contains("/details/") {
                details("complete")
            } else {
                ok(r#"{"result":true}"#)
            }
        })
        .await;
        send_two_chunks(&base, &dir, None, "old")
            .await
            .expect("upload succeeds");
        assert_eq!(count(&log, "/oauth/token/"), 1);
        let log = log.lock().expect("log lock");
        assert!(
            log.iter()
                .filter(|r| r.line.contains("/chunk/"))
                .all(|r| r.bearer == "new"),
            "{log:?}"
        );
    }

    /// A sign-in to the same profile during an upload is not used for the rest
    /// of it, whether the first token is refused or about to expire.
    #[tokio::test]
    async fn another_login_in_the_profile_is_never_adopted() {
        if crate::commands::credential_given(None) {
            return; // the environment overrides the stored sign-in
        }
        for (tag, expires_in, other) in [
            ("refused", 86_400, Some("refresh-b")),
            ("expiring", 60, Some("refresh-b")),
            ("without-refresh", 86_400, None),
        ] {
            let dir = Scratch::new(&format!("otherlogin-{tag}"));
            write_sign_in(&dir.0, "a", Some("refresh-a"), expires_in);
            let config = dir.0.clone();
            let (base, log) = routed_server(move |r| {
                if r.line.contains("/oauth/token/") {
                    refusal(503, 1)
                } else if r.line.contains("order=1") {
                    write_sign_in(&config, "b", other, 86_400);
                    ok(r#"{"result":true}"#)
                } else if r.line.contains("/chunk/") {
                    refusal(401, 10011)
                } else {
                    details("uploading")
                }
            })
            .await;
            let err = send_two_chunks(&base, &dir, None, "a")
                .await
                .expect_err("the first login is refused");
            let msg = format!("{err:#}");
            assert!(msg.contains("signed out or now holds another"), "{msg}");
            let log = log.lock().expect("log lock");
            assert!(log.iter().all(|r| r.bearer != "b"), "{tag}: {log:?}");
        }
    }

    /// Only the selected profile can renew a token, not `default` holding the
    /// same one.
    #[tokio::test]
    async fn a_token_is_never_renewed_through_another_profile() {
        if crate::commands::credential_given(None) {
            return; // the environment overrides the stored sign-in
        }
        let dir = Scratch::new("otherprofile");
        write_sign_in(&dir.0, "old", Some("refresh"), 86_400);
        let output = quiet_output();
        let ctx = CommandContext {
            profile_name: "work",
            ..context(&output, "http://127.0.0.1:1", None, &dir.0)
        };
        let mut client = quick_client(&ctx, "old");
        write_sign_in(&dir.0, "new", Some("refresh"), 86_400);
        assert!(!client.renew_after_refusal().await);
        assert_eq!(client.bearer(), "old");
    }

    #[tokio::test]
    async fn a_given_token_is_never_replaced_by_the_stored_one() {
        let dir = Scratch::new("giventoken");
        write_sign_in(&dir.0, "stored", Some("refresh"), 86_400);
        let (base, log) = routed_server(|r| {
            if r.line.contains("/chunk/") {
                refusal(401, 10011)
            } else {
                ok(r#"{"result":true}"#)
            }
        })
        .await;
        send_two_chunks(&base, &dir, Some("given"), "given")
            .await
            .expect_err("a refused token fails the upload");
        assert_eq!(count(&log, "/chunk/"), 1);
    }

    #[tokio::test]
    async fn a_refused_batch_does_not_stop_later_batches() {
        let dir = Scratch::new("batch406");
        let (base, _log) = routed_server(|r| {
            if r.body.contains("f000.txt") {
                refusal(406, 113_702)
            } else {
                ok(
                    r#"{"result":true,"results":[{"index":0,"filename":"f200.txt","status":"ok","upload_id":"s","node_id":"n"}]}"#,
                )
            }
        })
        .await;
        let inputs: Vec<_> = (0..201)
            .map(|i| input(&dir.file(&format!("f{i:03}.txt"), 1), None))
            .collect();
        let (summary, verdict) = run_batch(&base, &dir, &inputs).await;
        assert_eq!(summary["count_total"], 201);
        assert_eq!(summary["count_errored"], 200);
        assert_eq!(summary["succeeded"][0]["filename"], "f200.txt");
        assert_eq!(summary["errored"][0]["error_code"], 113_702);
        verdict.expect_err("a partial failure exits non-zero");
    }

    #[tokio::test]
    async fn a_refused_credential_or_spent_account_stops_the_run() {
        for status in [401, 402] {
            let dir = Scratch::new(&format!("stop{status}"));
            let (base, log) = routed_server(move |_| refusal(status, 10713)).await;
            let inputs: Vec<_> = (0..201)
                .map(|i| input(&dir.file(&format!("f{i:03}.txt"), 1), None))
                .collect();
            let (summary, _) = run_batch(&base, &dir, &inputs).await;
            assert_eq!(count(&log, "/upload/batch/"), 1, "HTTP {status}");
            assert_eq!(summary["count_errored"], 201);
            let last = summary["errored"][200]["error_message"]
                .as_str()
                .expect("message");
            assert!(last.contains("not uploaded"), "{last}");
        }
    }

    #[tokio::test]
    async fn a_batch_without_a_clear_answer_is_reported_as_unknown() {
        for status in [None, Some(502), Some(504)] {
            let dir = Scratch::new(&format!("unknown{status:?}"));
            let (base, log) =
                routed_server(move |_| status.map(|s| (s, "<html></html>".to_owned()))).await;
            let inputs = [input(&dir.file("a.txt", 1), None)];
            let (summary, _) = run_batch(&base, &dir, &inputs).await;
            let message = summary["errored"][0]["error_message"]
                .as_str()
                .expect("message");
            assert!(message.contains("outcome unknown"), "{status:?}: {message}");
            assert_eq!(count(&log, "/upload/batch/"), 1, "{status:?}: sent once");
        }
    }

    #[tokio::test]
    async fn batch_files_without_a_node_are_followed_to_their_outcome() {
        let dir = Scratch::new("pending");
        let (base, _log) = routed_server(|r| {
            if r.line.contains("/upload/batch/") {
                let rows: Vec<String> = ["done", "failed", "slow"]
                    .iter()
                    .enumerate()
                    .map(|(i, id)| {
                        format!(
                            r#"{{"index":{i},"filename":"{id}.txt","status":"ok","upload_id":"{id}","node_id":null}}"#
                        )
                    })
                    .collect();
                ok(&format!(r#"{{"result":true,"results":[{}]}}"#, rows.join(",")))
            } else if r.line.contains("/done/") {
                details("complete")
            } else if r.line.contains("/failed/") {
                details("store_failed")
            } else {
                details("storing")
            }
        })
        .await;
        let inputs =
            ["done.txt", "failed.txt", "slow.txt"].map(|name| input(&dir.file(name, 1), None));
        let (summary, verdict) = run_batch(&base, &dir, &inputs).await;
        assert_eq!(summary["succeeded"][0]["filename"], "done.txt");
        assert_eq!(summary["succeeded"][0]["node_id"], "node-1");
        assert_eq!(summary["errored"][0]["filename"], "failed.txt");
        assert_eq!(summary["pending"][0]["filename"], "slow.txt");
        assert_eq!(summary["count_succeeded"], 1);
        verdict.expect_err("a pending file is not a success");
    }

    /// A batch response accepting `ids` without a node for any of them.
    fn accepted(ids: &[&str]) -> Option<(u16, String)> {
        let rows: Vec<String> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| {
                format!(
                    r#"{{"index":{i},"filename":"{i}.txt","status":"ok","upload_id":"{id}","node_id":null}}"#
                )
            })
            .collect();
        ok(&format!(
            r#"{{"result":true,"results":[{}]}}"#,
            rows.join(",")
        ))
    }

    #[tokio::test]
    async fn a_batch_file_whose_status_is_refused_is_an_error_with_the_cause() {
        for (status, code, reads) in [(404, 10_509, 2), (401, 10_011, 1)] {
            let dir = Scratch::new(&format!("status{status}"));
            let (base, log) = routed_server(move |r| {
                if r.line.contains("/upload/batch/") {
                    accepted(&["s0", "s1"])
                } else {
                    refusal(status, code)
                }
            })
            .await;
            let inputs = ["0.txt", "1.txt"].map(|name| input(&dir.file(name, 1), None));
            let (summary, _) = run_batch(&base, &dir, &inputs).await;
            assert_eq!(summary["count_pending"], 0, "HTTP {status}");
            assert_eq!(summary["count_errored"], 2);
            for (row, id) in [(0, "s0"), (1, "s1")] {
                assert_eq!(summary["errored"][row]["error_code"], code);
                let message = summary["errored"][row]["error_message"]
                    .as_str()
                    .expect("message");
                assert!(message.contains("refused"), "{message}");
                assert!(message.contains(id), "{message}");
            }
            assert_eq!(count(&log, "/details/"), reads, "HTTP {status}");
        }
    }

    #[tokio::test]
    async fn a_large_file_whose_status_is_refused_is_an_error_with_the_cause() {
        let dir = Scratch::new("largestatus");
        let (base, _log) = routed_server(|r| {
            if r.line == "POST /upload/" {
                ok(r#"{"result":true,"id":"sess"}"#)
            } else if r.line.contains("/details/") {
                refusal(404, 10_509)
            } else {
                ok(r#"{"result":true}"#)
            }
        })
        .await;
        let inputs = [input(&dir.file("big.bin", LARGE), None)];
        let (summary, _) = run_batch(&base, &dir, &inputs).await;
        assert_eq!(summary["count_pending"], 0);
        assert_eq!(summary["errored"][0]["error_code"], 10_509);
    }

    /// Every input gets one outcome, whatever rows the server returns.
    #[tokio::test]
    async fn each_batch_file_gets_exactly_one_outcome() {
        let dir = Scratch::new("batchrows");
        let (base, _log) = routed_server(|_| {
            ok(r#"{"result":true,"results":[
                {"index":0,"filename":"0.txt","status":"ok","node_id":"n0"},
                {"index":0,"filename":"0.txt","status":"error","error_code":1},
                {"index":2,"filename":"2.txt","status":"ok","node_id":" ","upload_id":" "},
                {"index":3,"filename":"3.txt","status":"error","error_code":194937,
                 "error_message":"size not valid"},
                {"index":4,"filename":"other","status":"ok","node_id":"n4"},
                {"index":9,"filename":"9.txt","status":"error","error_code":1}
            ]}"#)
        })
        .await;
        let inputs: Vec<_> = [
            ("0.txt", 1),
            ("1.txt", 1),
            ("2.txt", 1),
            ("3.txt", 0),
            ("4.txt", 1),
        ]
        .iter()
        .map(|(name, len)| input(&dir.file(name, *len), None))
        .collect();
        let (summary, verdict) = run_batch(&base, &dir, &inputs).await;
        verdict.expect_err("not every file is stored");
        assert_eq!(summary["count_succeeded"], 1, "{summary}");
        assert_eq!(summary["succeeded"][0]["filename"], "4.txt");
        let errored = summary["errored"].as_array().expect("rows");
        assert_eq!(errored.len(), 4, "{summary}");
        for (row, name) in errored.iter().zip(["0.txt", "1.txt", "2.txt"]) {
            assert_eq!(row["filename"], name);
            let message = row["error_message"].as_str().unwrap_or_default();
            assert!(message.contains("outcome unknown"), "{row}");
        }
        assert_eq!(errored[3]["filename"], "3.txt");
        assert_eq!(
            errored[3]["error_message"],
            "the file is empty, and empty files cannot be uploaded"
        );
    }

    /// A rate limit longer than the time left ends the checks of every file.
    #[tokio::test]
    async fn a_long_rate_limit_ends_the_checks_of_the_whole_batch() {
        let dir = Scratch::new("batchlimit");
        let (base, log) = routed_server(|r| {
            if r.line.contains("/upload/batch/") {
                accepted(&["s0", "s1", "s2"])
            } else {
                Some((
                    429,
                    r#"{"result":false,"error":{"code":1671,"text":"slow down","params":{"retry_after_seconds":300}}}"#
                        .to_owned(),
                ))
            }
        })
        .await;
        let inputs = ["0.txt", "1.txt", "2.txt"].map(|name| input(&dir.file(name, 1), None));
        let (summary, _) = run_batch(&base, &dir, &inputs).await;
        assert_eq!(count(&log, "/details/"), 1, "no check before it is over");
        assert_eq!(summary["count_pending"], 3, "{summary}");
        for row in summary["pending"].as_array().expect("rows") {
            let message = row["message"].as_str().unwrap_or_default();
            assert!(message.contains("rate limit"), "{row}");
        }
    }

    /// Each file that is not stored is named with its reason, on one clean line.
    #[test]
    fn problem_lines_name_every_file_with_its_reason() {
        let run = super::BatchRun {
            errored: vec![super::BatchEntryErr {
                filename: "a\u{1b}[2J.txt".to_owned(),
                relative_path: Some("sub/".to_owned()),
                error_code: Some(1),
                error_message: "no\nroom".to_owned(),
                via: "batch",
            }],
            pending: vec![super::BatchEntryOk {
                filename: "b.txt".to_owned(),
                relative_path: None,
                upload_id: Some("s".to_owned()),
                node_id: None,
                size: 1,
                via: "batch",
                note: Some("timed out".to_owned()),
            }],
            ..super::BatchRun::default()
        };
        let lines = super::problem_lines(&run);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("sub/a[2J.txt: no room"), "{lines:?}");
        assert!(lines[1].contains("b.txt: timed out"), "{lines:?}");
    }

    /// The details read after a failed request decide the result, without a
    /// second read.
    #[tokio::test]
    async fn a_failure_seen_after_a_failed_request_is_reported_as_it_is() {
        for lost in ["order=2", "/complete/"] {
            let dir = Scratch::new(&format!("seen{}", lost.trim_matches('/')));
            let (base, log) = routed_server(move |r| {
                if r.line.contains("/details/") {
                    ok(r#"{"result":true,"session":{"status":"assembly_failed","integrity_failure":{"reason":"file_crc32c_mismatch","expected_crc32c":"7a3c19e4","computed_crc32c":"1c2f9a07"}}}"#)
                } else if r.line.contains(lost) {
                    Some((504, "<html></html>".to_owned()))
                } else {
                    ok(r#"{"result":true}"#)
                }
            })
            .await;
            let err = send_two_chunks(&base, &dir, Some("tok"), "tok")
                .await
                .expect_err("assembly failed");
            let msg = format!("{err:#}");
            assert!(msg.contains("7a3c19e4"), "{lost}: {msg}");
            assert_eq!(count(&log, "/details/"), 1, "{lost}");
            assert_eq!(count(&log, "DELETE"), 0, "{lost}");
        }
    }

    /// A last chunk without an answer may have arrived, so its session is kept.
    #[tokio::test]
    async fn a_last_chunk_without_an_answer_keeps_its_session() {
        let dir = Scratch::new("lostlast");
        let (base, log) = routed_server(|r| {
            if r.line.contains("/details/") {
                details("uploading")
            } else if r.line.contains("order=2") {
                refusal(503, 90213)
            } else {
                ok(r#"{"result":true}"#)
            }
        })
        .await;
        let err = send_two_chunks(&base, &dir, Some("tok"), "tok")
            .await
            .expect_err("nothing shows that the file is stored");
        let msg = format!("{err:#}");
        assert!(msg.contains("outcome unknown"), "{msg}");
        assert!(msg.contains("fastio upload status sess"), "{msg}");
        assert_eq!(count(&log, "DELETE"), 0);
    }

    /// The refusal of a retry does not show what became of the first attempt.
    #[tokio::test]
    async fn a_last_chunk_refused_after_a_lost_answer_keeps_its_session() {
        let dir = Scratch::new("busylast");
        let sends = std::sync::atomic::AtomicUsize::new(0);
        let (base, log) = routed_server(move |r| {
            if r.line.contains("/details/") {
                details("uploading")
            } else if !r.line.contains("order=2") {
                ok(r#"{"result":true}"#)
            } else if sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                Some((504, "<html></html>".to_owned()))
            } else {
                refusal(503, 10513)
            }
        })
        .await;
        let err = send_two_chunks(&base, &dir, Some("tok"), "tok")
            .await
            .expect_err("nothing shows that the file is stored");
        let msg = format!("{err:#}");
        assert!(msg.contains("outcome unknown"), "{msg}");
        assert_eq!(count(&log, "order=2"), 4);
        assert_eq!(count(&log, "DELETE"), 0);
    }

    /// Reads that follow a failed request keep to the rate limit as well.
    #[tokio::test]
    async fn recovery_reads_share_the_rate_limit() {
        use super::session::SessionKind;
        let dir = Scratch::new("sharedlimit");
        let (base, log) = routed_server(|r| {
            if r.line.contains("/details/") {
                Some((
                    429,
                    r#"{"result":false,"error":{"code":1671,"text":"slow down","params":{"retry_after_seconds":300}}}"#
                        .to_owned(),
                ))
            } else {
                refusal(406, 10507)
            }
        })
        .await;
        let output = quiet_output();
        let ctx = context(&output, &base, Some("tok"), &dir.0);
        let mut client = quick_client(&ctx, "tok");
        for id in ["s0", "s1"] {
            let err = client
                .complete(SessionKind::Storage, id)
                .await
                .expect_err("refused");
            assert_eq!(super::api_error_code(&err), Some(10507), "{err:?}");
        }
        let failure = super::SendFailure {
            error: anyhow::anyhow!("refused"),
            may_have_finished: true,
        };
        let settled = client.settle_failed_send(SessionKind::Storage, "s2", failure);
        settled.await.expect_err("the status is not known");
        assert_eq!(count(&log, "/details/"), 1);
        assert_eq!(count(&log, "DELETE"), 0);
    }

    #[tokio::test]
    async fn an_accepted_batch_file_without_any_id_is_an_unknown_outcome() {
        let dir = Scratch::new("batchnoid");
        let (base, _log) = routed_server(|_| accepted(&[""])).await;
        let inputs = [input(&dir.file("0.txt", 1), None)];
        let (summary, _) = run_batch(&base, &dir, &inputs).await;
        assert_eq!(summary["count_pending"], 0);
        let message = summary["errored"][0]["error_message"]
            .as_str()
            .expect("message");
        assert!(message.contains("outcome unknown"), "{message}");
    }

    /// Run the end of a stream upload whose request had the given result.
    async fn run_finish_stream(
        base: &str,
        dir: &Scratch,
        sent: anyhow::Result<serde_json::Value>,
    ) -> anyhow::Result<super::StoredUpload> {
        let output = quiet_output();
        let ctx = context(&output, base, Some("tok"), &dir.0);
        let mut client = quick_client(&ctx, "tok");
        super::finish_stream(&mut client, "sess", 1, sent).await
    }

    #[tokio::test]
    async fn a_stream_that_was_not_stored_is_an_error() {
        let dir = Scratch::new("streamfail");
        let (base, _log) = routed_server(|_| details("store_failed")).await;
        let err = run_finish_stream(&base, &dir, Ok(serde_json::json!({"result": true})))
            .await
            .expect_err("store_failed is a failure");
        assert!(format!("{err:#}").contains("store_failed"), "{err:#}");
    }

    #[tokio::test]
    async fn a_stream_with_a_lost_answer_is_followed_to_its_outcome() {
        let dir = Scratch::new("streamlost");
        let (base, log) = routed_server(|_| details("complete")).await;
        let stored = run_finish_stream(&base, &dir, Err(anyhow::anyhow!("timed out")))
            .await
            .expect("the server stored the file");
        assert_eq!(stored.node_id.as_deref(), Some("node-1"));
        assert_eq!(count(&log, "DELETE"), 0);
    }

    #[tokio::test]
    async fn a_refused_last_chunk_of_a_finished_session_is_a_success() {
        let dir = Scratch::new("lastchunk");
        let (base, log) = routed_server(|r| {
            if r.line.contains("/details/") {
                details("complete")
            } else if r.line.contains("order=2") {
                refusal(406, 10507)
            } else {
                ok(r#"{"result":true}"#)
            }
        })
        .await;
        send_two_chunks(&base, &dir, Some("tok"), "tok")
            .await
            .expect("the session already has the whole file");
        assert_eq!(count(&log, "DELETE"), 0);
    }

    #[tokio::test]
    async fn a_failed_send_cancels_its_session_and_names_it() {
        // Refused before the last chunk, and on the last one with the session
        // still waiting for data.
        for refused in ["order=1", "order=2"] {
            let dir = Scratch::new(&format!("cancel{refused}"));
            let (base, log) = routed_server(move |r| {
                if r.line.contains("/details/") {
                    details("uploading")
                } else if r.line.contains(refused) {
                    refusal(406, 10511)
                } else {
                    ok(r#"{"result":true}"#)
                }
            })
            .await;
            let err = send_two_chunks(&base, &dir, Some("tok"), "tok")
                .await
                .expect_err("the send failed");
            assert!(format!("{err:#}").contains("upload sess failed"), "{err:#}");
            assert_eq!(count(&log, "DELETE /upload/sess/"), 1, "{refused}");
        }
    }

    #[tokio::test]
    async fn a_poll_timeout_keeps_the_session_and_says_how_to_check_it() {
        let dir = Scratch::new("polltimeout");
        let (base, log) = routed_server(|r| {
            if r.line.contains("/details/") {
                details("assembling")
            } else {
                ok(r#"{"result":true}"#)
            }
        })
        .await;
        let err = send_two_chunks(&base, &dir, Some("tok"), "tok")
            .await
            .expect_err("never finishes");
        let msg = format!("{err:#}");
        assert!(msg.contains("fastio upload status sess"), "{msg}");
        assert!(msg.contains("assembling"), "{msg}");
        assert_eq!(count(&log, "DELETE"), 0);
    }

    /// Poll a session whose first status request is rate limited for
    /// `pause_secs`, within `deadline`. Returns the outcome and the requests.
    async fn poll_rate_limited(
        pause_secs: u64,
        deadline: Duration,
    ) -> (anyhow::Result<super::StoredUpload>, usize) {
        let polls = std::sync::atomic::AtomicUsize::new(0);
        let (base, log) = routed_server(move |_| {
            if polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                Some((
                    429,
                    format!(
                        r#"{{"result":false,"error":{{"code":1671,"text":"slow down","params":{{"retry_after_seconds":{pause_secs}}}}}}}"#
                    ),
                ))
            } else {
                details("complete")
            }
        })
        .await;
        let output = quiet_output();
        let ctx = context(&output, &base, Some("tok"), Path::new("/nonexistent"));
        let policy = WaitPolicy {
            deadline,
            ..quick_policy(0)
        };
        let mut client = quick_client(&ctx, "tok");
        let result = super::wait_until_stored(&mut client, "sess", policy, None).await;
        let requests = count(&log, "/details/");
        (result, requests)
    }

    #[tokio::test]
    async fn polling_survives_a_rate_limit_that_fits_the_deadline() {
        let (result, requests) = poll_rate_limited(1, Duration::from_secs(20)).await;
        result.expect("completes after the rate limit");
        assert_eq!(requests, 2);
    }

    #[tokio::test]
    async fn a_rate_limit_longer_than_the_time_left_ends_the_wait() {
        let started = std::time::Instant::now();
        let (result, requests) = poll_rate_limited(300, Duration::from_secs(20)).await;
        let msg = format!("{:#}", result.expect_err("no time left to ask again"));
        assert!(msg.contains("rate limit"), "{msg}");
        assert_eq!(requests, 1, "never asked before the limit is over");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn the_wait_grows_with_the_file_up_to_an_hour() {
        let secs = |size| WaitPolicy::for_size(size).deadline.as_secs();
        assert_eq!(secs(0), 120);
        assert_eq!(secs(8 * 1024 * 1024 * 1024), 120 + 1024);
        assert_eq!(secs(u64::MAX), 3600);
    }

    // ─── Collecting inputs ─────────────────────────────────────────────────

    #[test]
    fn inputs_with_the_same_destination_are_refused() {
        let dir = Scratch::new("clash");
        let paths = ["jan/report.pdf", "feb/report.pdf", "feb/Report.pdf"]
            .map(|name| dir.0.join(name).display().to_string());
        // Checked without the third name on disk: file systems may ignore case.
        dir.file("jan/report.pdf", 1);
        dir.file("feb/report.pdf", 1);
        let err = super::resolve_file_inputs(&paths[..2]).expect_err("same name twice");
        let msg = err.to_string();
        assert!(msg.contains(&paths[0]) && msg.contains(&paths[1]), "{msg}");

        let at = |name: &str, folder: Option<&str>| ResolvedInput {
            absolute_path: PathBuf::from(name),
            filename: name.to_owned(),
            relative_path: folder.map(ToOwned::to_owned),
            size: 1,
        };
        let distinct = [
            at("report.pdf", None),
            at("Report.pdf", None),
            at("report.pdf", Some("feb/")),
        ];
        assert!(super::refuse_shared_destinations(&distinct).is_ok());
    }

    #[test]
    fn folder_names_the_server_would_misread_are_refused() {
        assert_eq!(super::relative_folder(Path::new("")).expect("root"), None);
        assert_eq!(
            super::relative_folder(Path::new("a/b"))
                .expect("plain")
                .as_deref(),
            Some("a/b/")
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let bad = Path::new("a").join(std::ffi::OsStr::from_bytes(b"\xff"));
            assert!(super::relative_folder(&bad).is_err());
            assert!(super::relative_folder(Path::new("a\\b")).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_tree_walk_counts_the_symlinks_it_leaves_out() {
        let dir = Scratch::new("walk");
        let target = dir.file("a/real.txt", 1);
        std::os::unix::fs::symlink(&target, dir.0.join("link.txt")).expect("symlink");
        let walk = super::walk_tree_inputs(&dir.0.display().to_string()).expect("walk");
        assert_eq!(walk.skipped, 1);
        assert_eq!(walk.inputs.len(), 1);
        assert_eq!(walk.inputs[0].relative_path.as_deref(), Some("a/"));
        let job = BatchJob {
            workspace: "1",
            folder: "root",
            creator: None,
            inputs: &walk.inputs,
            skipped: walk.skipped,
        };
        assert_eq!(
            batch_summary(&super::BatchRun::default(), &job)["count_skipped"],
            1
        );
    }

    #[tokio::test]
    async fn a_small_file_or_text_without_an_answer_is_reported_as_unknown() {
        assert_single_calls_unknown("single", None).await;
    }

    #[tokio::test]
    async fn a_small_file_or_text_without_an_id_is_reported_as_unknown() {
        let body = r#"{"result":true,"id":"","new_file_id":""}"#;
        assert_single_calls_unknown("noid", Some(body)).await;
    }

    /// An empty node id is not the stored file: the upload is followed.
    #[tokio::test]
    async fn a_small_file_with_an_empty_node_id_is_followed_to_its_outcome() {
        let dir = Scratch::new("emptynode");
        let (base, log) = routed_server(|r| {
            if r.line.contains("/details/") {
                details("store_failed")
            } else {
                ok(r#"{"result":true,"id":"sess","new_file_id":""}"#)
            }
        })
        .await;
        let output = quiet_output();
        let ctx = context(&output, &base, Some("tok"), &dir.0);
        let path = dir.file("a.txt", 3).display().to_string();
        let err = super::upload_file(&ctx, "1", &path, "root")
            .await
            .expect_err("the file was not stored");
        assert!(format!("{err:#}").contains("store_failed"), "{err:#}");
        assert_eq!(count(&log, "/details/"), 1);
    }

    #[tokio::test]
    async fn sending_a_stream_without_a_clear_answer_names_the_upload() {
        let dir = Scratch::new("streamsend");
        let (base, log) = routed_server(|_| Some((307, String::new()))).await;
        let output = quiet_output();
        let ctx = context(&output, &base, Some("tok"), &dir.0);
        let path = dir.file("a.bin", 3).display().to_string();
        let err = super::stream_send(&ctx, "sess", &path, None, None, None)
            .await
            .expect_err("a redirect is not a success");
        let msg = format!("{err:#}");
        assert!(msg.contains("outcome unknown"), "{msg}");
        assert!(msg.contains("fastio upload status sess"), "{msg}");
        assert_eq!(count(&log, "/stream/"), 1);
    }

    async fn assert_single_calls_unknown(tag: &str, answer: Option<&'static str>) {
        let dir = Scratch::new(tag);
        let (base, log) = routed_server(move |_| answer.and_then(ok)).await;
        let output = quiet_output();
        let ctx = context(&output, &base, Some("tok"), &dir.0);
        let path = dir.file("a.txt", 3).display().to_string();
        let file = super::upload_file(&ctx, "1", &path, "root").await;
        let text = super::upload_text(&ctx, "1", "workspace", "a.txt", "abc", "root").await;
        for result in [file, text] {
            let msg = format!("{:#}", result.expect_err("no proof of storage"));
            assert!(msg.contains("outcome unknown"), "{msg}");
            assert!(msg.contains("check the destination folder"), "{msg}");
        }
        assert_eq!(count(&log, "POST /upload/"), 2, "each is sent once");
    }
}
