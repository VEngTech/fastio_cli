/// Upload command implementations for `fastio upload *`.
///
/// Handles chunked file uploads with progress bars, text file upload,
/// and URL imports.
use std::path::Path;

use anyhow::{Context, Result};
use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};
use serde_json::{Value, json};

use super::CommandContext;
use fastio_cli::api;
use fastio_cli::api::upload_integrity::{ChunkIntegrity, SequentialChunkCrc32c};
use fastio_cli::auth::token;
use fastio_cli::client::ApiClient;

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
struct ChunkPlan {
    /// Bytes per chunk for this upload.
    chunk_size: usize,
}

/// Choose a chunk size that fits BOTH the plan's per-chunk cap and its chunk
/// count, or explain up front why the file cannot be uploaded at all.
///
/// Sizing rules, in order:
/// 1. A file larger than `limits.size` is rejected **before** a session exists,
///    rather than after uploading most of it.
/// 2. Otherwise start from the current 4 MB — small files keep today's memory
///    profile and today's retry granularity.
/// 3. Grow only as far as the chunk COUNT demands (`ceil(size / limits.chunks)`),
///    never past `limits.chunk_size`.
/// 4. If even the maximum chunk size cannot cover the file within the chunk
///    count, say so now instead of failing mid-flight.
///
/// A missing or unparseable field falls back to today's behaviour: this must
/// never make an upload that used to work start failing because a limits lookup
/// returned something unexpected.
fn plan_chunks(limits: Option<&Value>, file_size: u64) -> Result<ChunkPlan> {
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
        .unwrap_or(DEFAULT_CHUNK_SIZE)
        .max(1);
    let mut chunk_size = DEFAULT_CHUNK_SIZE.min(cap);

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
    plan_chunks(limits.as_ref(), file_size)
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
    resolved.ok_or_else(|| anyhow::anyhow!("authentication required. Run: fastio auth login"))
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
    file_handle: &mut std::fs::File,
    file_size: u64,
    token_str: &str,
    api_base: &str,
    upload_id: &str,
    pb: &ProgressBar,
    plan: ChunkPlan,
) -> Result<()> {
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
        api::upload::upload_chunk(
            token_str,
            api_base,
            upload_id,
            chunk_number,
            buf,
            &integrity,
        )
        .await
        .with_context(|| format!("failed to upload chunk {chunk_number}/{total_chunks}"))?;

        bytes_uploaded = bytes_uploaded.saturating_add(total_read as u64);
        pb.set_position(std::cmp::min(bytes_uploaded, file_size));
    }

    pb.finish_with_message("Upload complete, assembling...");
    Ok(())
}

/// Poll upload status until completion or failure.
async fn poll_upload_completion(
    client: &ApiClient,
    upload_id: &str,
    max_attempts: u32,
) -> Result<String> {
    let mut attempts = 0;
    loop {
        attempts += 1;
        let status_resp = api::upload::get_upload_status(client, upload_id)
            .await
            .context("failed to get upload status")?;

        let status_str = status_resp
            .get("session")
            .and_then(|s| s.get("status"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        match status_str {
            "stored" | "complete" => return Ok(status_str.to_owned()),
            "assembly_failed" | "store_failed" => {
                // A whole-file CRC-32C mismatch is terminal: nothing was stored.
                if let Some(integrity) =
                    api::upload_integrity::session_integrity_failure(&status_resp)
                {
                    anyhow::bail!("upload failed ({status_str}): {integrity}");
                }
                let msg = status_resp
                    .get("session")
                    .and_then(|s| s.get("status_message"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown error");
                anyhow::bail!("upload failed ({status_str}): {msg}");
            }
            _ => {
                if attempts >= max_attempts {
                    anyhow::bail!(
                        "upload timed out after {max_attempts} attempts (status: {status_str})"
                    );
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    }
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
    absolute_path: std::path::PathBuf,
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
        let inputs = walk_tree_inputs(tree_root)?;
        anyhow::ensure!(
            !inputs.is_empty(),
            "no files found under --preserve-tree root: {tree_root}"
        );
        return run_batch_upload(ctx, workspace, folder, &inputs, allow_partial, creator).await;
    }

    match file_paths.len() {
        // Unreachable under normal CLI invocation — clap enforces
        // `required_unless_present = "preserve_tree"`. Kept as a defensive
        // guard for library consumers who call this directly.
        0 => anyhow::bail!("no files provided"),
        1 => upload_file(ctx, workspace, &file_paths[0], folder).await,
        _ => {
            let inputs = resolve_file_inputs(file_paths)?;
            run_batch_upload(ctx, workspace, folder, &inputs, allow_partial, creator).await
        }
    }
}

/// Resolve a list of bare file paths into [`ResolvedInput`] entries.
///
/// Follows symlinks for explicit user-supplied paths (same behavior as
/// `cat`, `cp`, `tar`). Symlinks are filtered out only during
/// [`walk_tree_inputs`] where they could create cycles or surface files
/// outside the user's intended root.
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
    Ok(out)
}

/// Recursively walk `root`, returning [`ResolvedInput`] entries with
/// `relative_path` set so the server reconstructs the sub-folder tree under
/// the batch-level `folder_id`.
///
/// `DirEntry::file_type` does not follow symlinks, so symlinks are classified
/// as neither file nor directory and are silently skipped — preventing cycles
/// and preventing a symlink target outside `root` from being uploaded.
fn walk_tree_inputs(root: &str) -> Result<Vec<ResolvedInput>> {
    let root_path = Path::new(root);
    let root_meta =
        std::fs::metadata(root_path).with_context(|| format!("failed to stat: {root}"))?;
    if !root_meta.is_dir() {
        anyhow::bail!("not a directory: {root}");
    }

    let mut out = Vec::new();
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
            let relative_path = rel.parent().and_then(|p| {
                if p.as_os_str().is_empty() {
                    None
                } else {
                    // Always forward slashes, always trailing slash. Normalizes
                    // Windows `\` to server-expected `/`.
                    let joined: Vec<String> = p
                        .components()
                        .filter_map(|c| match c {
                            std::path::Component::Normal(s) => s.to_str().map(ToOwned::to_owned),
                            _ => None,
                        })
                        .collect();
                    if joined.is_empty() {
                        None
                    } else {
                        let mut s = joined.join("/");
                        s.push('/');
                        Some(s)
                    }
                }
            });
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
    Ok(out)
}

/// Aggregate outcome from a multi-batch orchestration run.
struct BatchRun {
    succeeded: Vec<BatchEntryOk>,
    errored: Vec<BatchEntryErr>,
}

struct BatchEntryOk {
    filename: String,
    relative_path: Option<String>,
    upload_id: Option<String>,
    /// `Some(id)` when finalize completed inline, `None` when storage is async.
    node_id: Option<String>,
    size: u64,
    via: &'static str,
}

struct BatchEntryErr {
    filename: String,
    relative_path: Option<String>,
    error_code: Option<u32>,
    error_message: String,
    via: &'static str,
}

/// Orchestrate a multi-file upload:
/// - Files > 4 MB fall back to the chunked single-file pipeline.
/// - Files ≤ 4 MB are packed into sequential batches capped by file count
///   and total body size.
/// - Rate-limit / retry handling is inherited from `api::upload::upload_batch`.
#[allow(clippy::too_many_lines)]
async fn run_batch_upload(
    ctx: &CommandContext<'_>,
    workspace: &str,
    folder: &str,
    inputs: &[ResolvedInput],
    allow_partial: bool,
    creator: Option<&str>,
) -> Result<()> {
    use fastio_cli::api::upload::{
        BATCH_MAX_BODY_BYTES, BATCH_MAX_FILE_BYTES, BATCH_MAX_FILES, BatchUploadItem,
        validate_creator_tag, validate_relative_path,
    };

    // Fail fast on a bad --creator tag: the server would reject the whole
    // batch (HTTP 4xx) after the request body is uploaded.
    if let Some(tag) = creator {
        validate_creator_tag(tag).map_err(|e| anyhow::anyhow!("invalid --creator tag: {e}"))?;
    }

    // Validate relative_paths up-front so the user sees input errors without
    // a half-run batch.
    for inp in inputs {
        if let Some(rp) = &inp.relative_path {
            validate_relative_path(rp)
                .map_err(|e| anyhow::anyhow!("invalid relative_path for {}: {e}", inp.filename))?;
        }
    }

    let token_str = resolve_auth(ctx.profile_name, ctx.flag_token, ctx.config_dir)?;
    let client = ApiClient::new(ctx.api_base, Some(token_str.clone()))
        .context("failed to create API client")?;

    let total_count = inputs.len();
    let total_bytes: u64 = inputs.iter().map(|i| i.size).sum();

    if !ctx.output.quiet {
        eprintln!(
            "Uploading {total_count} file(s), {} total",
            format_bytes(total_bytes),
        );
    }

    // Split into large (> 4 MB, chunked pipeline) and small (batchable).
    let (large, small): (Vec<_>, Vec<_>) = inputs
        .iter()
        .cloned()
        .partition(|i| i.size > BATCH_MAX_FILE_BYTES);

    let mut run = BatchRun {
        succeeded: Vec::new(),
        errored: Vec::new(),
    };

    // Route oversize files through the existing chunked pipeline, one at a
    // time. Failures here don't block batches — they land in the errored
    // bucket alongside per-file batch errors.
    for inp in large {
        match upload_large_via_chunked(ctx, &client, &token_str, workspace, folder, &inp).await {
            Ok((upload_id, node_id)) => run.succeeded.push(BatchEntryOk {
                filename: inp.filename.clone(),
                relative_path: inp.relative_path.clone(),
                upload_id: Some(upload_id),
                node_id,
                size: inp.size,
                via: "chunked",
            }),
            Err(e) => {
                // Preserve the numeric API error code through the anyhow chain
                // so the aggregated summary's errored[].error_code is
                // meaningful to scripting callers, not silently `null`.
                let error_code = e.chain().find_map(|cause| {
                    cause
                        .downcast_ref::<fastio_cli::error::CliError>()
                        .and_then(|ce| match ce {
                            fastio_cli::error::CliError::Api(api) => Some(api.code),
                            _ => None,
                        })
                });
                run.errored.push(BatchEntryErr {
                    filename: inp.filename.clone(),
                    relative_path: inp.relative_path.clone(),
                    error_code,
                    error_message: format!("{e:#}"),
                    via: "chunked",
                });
            }
        }
    }

    // Pack small files into batches respecting the 200-file count limit and
    // the 100 MB total-body cap (minus 10% multipart-overhead headroom so the
    // server's post-parse check passes).
    let body_budget = BATCH_MAX_BODY_BYTES - BATCH_MAX_BODY_BYTES / 10;
    let sizes: Vec<u64> = small.iter().map(|i| i.size).collect();
    let groups = pack_batches(&sizes, BATCH_MAX_FILES, body_budget);
    let small_vec: Vec<ResolvedInput> = small;
    let mut batches: Vec<Vec<ResolvedInput>> = Vec::with_capacity(groups.len());
    for group in groups {
        let mut b = Vec::with_capacity(group.len());
        for idx in group {
            b.push(small_vec[idx].clone());
        }
        batches.push(b);
    }

    let total_batches = batches.len();
    for (batch_idx, batch) in batches.into_iter().enumerate() {
        // Build batch items. Defend against TOCTOU: the file's recorded size
        // came from a stat during tree-walk / resolution, but the file can
        // grow between stat and read. Failures here stay local to the file —
        // one unreadable file or one oversize file doesn't sink the whole
        // orchestration.
        let mut items: Vec<BatchUploadItem> = Vec::with_capacity(batch.len());
        let mut kept_inputs: Vec<ResolvedInput> = Vec::with_capacity(batch.len());
        let mut running_bytes: u64 = 0;
        for inp in &batch {
            let raw = match std::fs::read(&inp.absolute_path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    run.errored.push(BatchEntryErr {
                        filename: inp.filename.clone(),
                        relative_path: inp.relative_path.clone(),
                        error_code: None,
                        error_message: format!(
                            "failed to read {}: {e}",
                            inp.absolute_path.display(),
                        ),
                        via: "skipped",
                    });
                    continue;
                }
            };
            if raw.len() as u64 > BATCH_MAX_FILE_BYTES {
                run.errored.push(BatchEntryErr {
                    filename: inp.filename.clone(),
                    relative_path: inp.relative_path.clone(),
                    error_code: None,
                    error_message: format!(
                        "file grew past {} between scan and upload (now {} bytes)",
                        format_bytes(BATCH_MAX_FILE_BYTES),
                        raw.len(),
                    ),
                    via: "skipped",
                });
                continue;
            }
            // The batch was packed against walk-time sizes. If any file grew
            // between scan and read, the real batch body can overshoot the
            // 100 MB server cap. Re-check against the same headroom-adjusted
            // budget the packer used.
            let new_total = running_bytes.saturating_add(raw.len() as u64);
            if new_total > body_budget {
                run.errored.push(BatchEntryErr {
                    filename: inp.filename.clone(),
                    relative_path: inp.relative_path.clone(),
                    error_code: None,
                    error_message: format!(
                        "batch body grew past {} between scan and upload",
                        format_bytes(body_budget),
                    ),
                    via: "skipped",
                });
                continue;
            }
            running_bytes = new_total;
            items.push(batch_item(
                inp.filename.clone(),
                inp.relative_path.clone(),
                raw,
            ));
            kept_inputs.push(inp.clone());
        }

        if items.is_empty() {
            // Every file in this batch was filtered out (unreadable, grew
            // past the per-file cap, or blew the body budget).
            continue;
        }

        // Emit the per-batch progress line AFTER the filter so the user sees
        // the real submission size, not the stale walk-time sum. If any
        // filter fired above, it already printed its own error line.
        if !ctx.output.quiet {
            eprintln!(
                "Batch {}/{total_batches}: {} files, {}",
                batch_idx + 1,
                items.len(),
                format_bytes(running_bytes),
            );
        }

        let folder_opt = if folder.is_empty() {
            None
        } else {
            Some(folder)
        };
        let resp = fastio_cli::api::upload::upload_batch(
            &token_str,
            ctx.api_base,
            workspace,
            folder_opt,
            creator,
            &items,
        )
        .await
        .with_context(|| format!("batch {} failed", batch_idx + 1))?;

        // Pair server results back to submitted inputs by manifest index, not
        // by zip — guards against a response with reordered, missing, duplicated,
        // or extra entries. Any submitted input without a matching result is
        // reported as an error so the total count stays honest.
        if resp.results.len() != items.len() && !ctx.output.quiet {
            eprintln!(
                "{} Batch {}/{total_batches}: server returned {} results for {} submitted files",
                "warning:".yellow().bold(),
                batch_idx + 1,
                resp.results.len(),
                items.len(),
            );
        }
        let mut matched = vec![false; kept_inputs.len()];
        for entry in &resp.results {
            let idx = entry.index as usize;
            let Some(inp) = kept_inputs.get(idx) else {
                // Out-of-range index from the server. Record as an orphaned
                // error instead of a panic.
                run.errored.push(BatchEntryErr {
                    filename: entry.filename.clone(),
                    relative_path: None,
                    error_code: entry.error_code,
                    error_message: format!(
                        "server returned out-of-range result index {idx} for batch of {} files",
                        items.len(),
                    ),
                    via: "batch",
                });
                continue;
            };
            if matched[idx] {
                // Duplicate index from the server. Without this guard the same
                // file would be booked into both succeeded[] and errored[],
                // inflating count_total and tripping --allow-partial logic.
                run.errored.push(BatchEntryErr {
                    filename: entry.filename.clone(),
                    relative_path: inp.relative_path.clone(),
                    error_code: entry.error_code,
                    error_message: format!(
                        "server returned duplicate result for manifest index {idx}",
                    ),
                    via: "batch",
                });
                continue;
            }
            matched[idx] = true;
            if entry.status == "ok" {
                run.succeeded.push(BatchEntryOk {
                    filename: entry.filename.clone(),
                    relative_path: inp.relative_path.clone(),
                    upload_id: entry.upload_id.clone(),
                    // Flatten Option<Option<String>>: outer Some means the
                    // key was present; inner None means async-storage success.
                    node_id: entry.node_id.clone().and_then(|v| v),
                    size: inp.size,
                    via: "batch",
                });
            } else {
                run.errored.push(BatchEntryErr {
                    filename: entry.filename.clone(),
                    relative_path: inp.relative_path.clone(),
                    error_code: entry.error_code,
                    error_message: entry
                        .error_message
                        .clone()
                        .unwrap_or_else(|| "unknown per-file error".to_owned()),
                    via: "batch",
                });
            }
        }
        // Any input we submitted but the server didn't acknowledge must be
        // surfaced — the caller otherwise sees "all good" while a file was
        // silently dropped.
        for (i, inp) in kept_inputs.iter().enumerate() {
            if !matched[i] {
                run.errored.push(BatchEntryErr {
                    filename: inp.filename.clone(),
                    relative_path: inp.relative_path.clone(),
                    error_code: None,
                    error_message:
                        "server did not return a result for this file (batch response truncated?)"
                            .to_owned(),
                    via: "batch",
                });
            }
        }
    }

    // Render aggregated result to the user-selected output format.
    let succeeded: Vec<serde_json::Value> = run
        .succeeded
        .iter()
        .map(|s| {
            json!({
                "filename": s.filename,
                "relative_path": s.relative_path,
                "size": s.size,
                "upload_id": s.upload_id,
                // node_id is nullable on success — async-storage workspaces
                // assign it later; poll `/storage/{folder}/list/` or subscribe
                // to upload events if callers need the final id.
                "node_id": s.node_id,
                "via": s.via,
            })
        })
        .collect();
    let errored: Vec<serde_json::Value> = run
        .errored
        .iter()
        .map(|e| {
            json!({
                "filename": e.filename,
                "relative_path": e.relative_path,
                "error_code": e.error_code,
                "error_message": e.error_message,
                "via": e.via,
            })
        })
        .collect();

    let summary = json!({
        "count_total": total_count,
        "count_succeeded": run.succeeded.len(),
        "count_errored": run.errored.len(),
        "succeeded": succeeded,
        "errored": errored,
    });
    ctx.output.render(&summary)?;

    if !run.errored.is_empty() && !allow_partial {
        anyhow::bail!(
            "{} of {} file(s) failed (pass --allow-partial to exit 0 on partial success)",
            run.errored.len(),
            total_count,
        );
    }
    Ok(())
}

/// Upload a single > 4 MB file via the existing chunked pipeline, returning
/// `(upload_id, node_id)` on success. `node_id` may be `None` if the API
/// finalized asynchronously and did not report it.
async fn upload_large_via_chunked(
    ctx: &CommandContext<'_>,
    client: &ApiClient,
    token_str: &str,
    workspace: &str,
    folder: &str,
    inp: &ResolvedInput,
) -> Result<(String, Option<String>)> {
    if !ctx.output.quiet {
        eprintln!(
            "Large file (> 4 MB) → chunked: {} ({})",
            inp.filename,
            format_bytes(inp.size),
        );
    }

    // Resolved BEFORE the session exists, so an oversize file is refused without
    // leaving a dangling session behind.
    let plan = resolve_chunk_plan(client, workspace, folder, inp.size).await?;

    let session = fastio_cli::api::upload::create_upload_session(
        client,
        workspace,
        "workspace",
        folder,
        &inp.filename,
        inp.size,
    )
    .await
    .context("failed to create upload session")?;
    let upload_id = session
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("upload session did not return an ID"))?
        .to_owned();

    let pb = create_progress_bar(inp.size, ctx.output.quiet, ctx.output.no_color);
    let mut file_handle = std::fs::File::open(&inp.absolute_path)
        .with_context(|| format!("failed to open {}", inp.absolute_path.display()))?;
    send_chunks(
        &mut file_handle,
        inp.size,
        token_str,
        ctx.api_base,
        &upload_id,
        &pb,
        plan,
    )
    .await?;
    fastio_cli::api::upload::complete_upload(client, &upload_id)
        .await
        .context("failed to complete upload")?;
    poll_upload_completion(client, &upload_id, 60).await?;

    let details = fastio_cli::api::upload::get_upload_status(client, &upload_id)
        .await
        .ok();
    let node_id = details
        .as_ref()
        .and_then(|d| d.get("session"))
        .and_then(|s| s.get("new_file_id"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    Ok((upload_id, node_id))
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
pub(crate) async fn upload_unplaced(
    ctx: &CommandContext<'_>,
    client: &ApiClient,
    org_id: &str,
    path: &Path,
    filename: &str,
    file_size: u64,
) -> Result<String> {
    // The client's own credential, so the upload and the claim that follows
    // are made by the same identity. Borrowed only for the upload calls.
    let token_str = client
        .get_token()
        .ok_or_else(|| anyhow::anyhow!("authentication required to upload an attachment"))?;
    let target = api::upload::UploadTarget::Unplaced { org_id };

    if !ctx.output.quiet {
        eprintln!("Uploading {} ({})", filename, format_bytes(file_size));
    }

    let upload_id = if file_size <= api::upload::SINGLE_CALL_MAX_SIZE {
        let file_data =
            std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
        let resp = api::upload::single_call_upload_to(
            token_str,
            ctx.api_base,
            target,
            filename,
            file_data,
        )
        .await
        .context("upload failed")?;
        resp.get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| anyhow::anyhow!("the upload did not return a session ID"))?
            .to_owned()
    } else {
        let limits = api::upload::upload_limits(client, None, Some(org_id), None, None, None)
            .await
            .ok();
        let plan = plan_chunks(limits.as_ref(), file_size)?;
        let session = api::upload::create_upload_session_to(client, target, filename, file_size)
            .await
            .context("failed to create upload session")?;
        let upload_id = session
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("upload session did not return an ID"))?
            .to_owned();
        let pb = create_progress_bar(file_size, ctx.output.quiet, ctx.output.no_color);
        let mut file_handle = std::fs::File::open(path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        send_chunks(
            &mut file_handle,
            file_size,
            token_str,
            ctx.api_base,
            &upload_id,
            &pb,
            plan,
        )
        .await?;
        api::upload::complete_upload(client, &upload_id)
            .await
            .context("failed to complete upload")?;
        upload_id
    };

    poll_upload_completion(client, &upload_id, 60).await?;
    Ok(upload_id)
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

    let token_str = resolve_auth(ctx.profile_name, ctx.flag_token, ctx.config_dir)?;

    if !ctx.output.quiet {
        eprintln!("Uploading {} ({})", filename, format_bytes(file_size));
    }

    // Use single-call upload for small files (≤ 4 MB)
    if file_size <= api::upload::SINGLE_CALL_MAX_SIZE {
        let file_data = std::fs::read(path).context("failed to read file")?;
        let client = ApiClient::new(ctx.api_base, Some(token_str.clone()))
            .context("failed to create API client")?;

        let resp = api::upload::single_call_upload(
            &token_str,
            ctx.api_base,
            workspace,
            "workspace",
            folder,
            filename,
            file_data,
        )
        .await
        .context("single-call upload failed")?;

        let upload_id = resp
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();

        // The API may return new_file_id immediately or after brief processing.
        // Poll if not immediately available.
        let mut new_file_id = resp
            .get("new_file_id")
            .and_then(|v| v.as_str())
            .map(String::from);

        if new_file_id.is_none() && !upload_id.is_empty() {
            let final_status = poll_upload_completion(&client, &upload_id, 30).await?;
            if final_status == "stored" || final_status == "complete" {
                let details = api::upload::get_upload_status(&client, &upload_id)
                    .await
                    .ok();
                new_file_id = details
                    .as_ref()
                    .and_then(|d| d.get("session"))
                    .and_then(|s| s.get("new_file_id"))
                    .and_then(|v| v.as_str())
                    .map(String::from);
            }
        }

        let value = json!({
            "status": "uploaded",
            "filename": filename,
            "size": file_size,
            "size_human": format_bytes(file_size),
            "upload_id": if upload_id.is_empty() { None } else { Some(&upload_id) },
            "new_file_id": new_file_id.as_deref().unwrap_or("unknown"),
            "final_status": "stored",
        });
        ctx.output.render(&value)?;
        return Ok(());
    }

    // Multi-step chunked upload for larger files
    let client = ApiClient::new(ctx.api_base, Some(token_str.clone()))
        .context("failed to create API client")?;

    let plan = resolve_chunk_plan(&client, workspace, folder, file_size).await?;

    let session = api::upload::create_upload_session(
        &client,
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
    let mut file_handle = std::fs::File::open(path).context("failed to open file for reading")?;
    send_chunks(
        &mut file_handle,
        file_size,
        &token_str,
        ctx.api_base,
        &upload_id,
        &pb,
        plan,
    )
    .await?;

    api::upload::complete_upload(&client, &upload_id)
        .await
        .context("failed to complete upload")?;

    let final_status = poll_upload_completion(&client, &upload_id, 60).await?;

    let final_details = api::upload::get_upload_status(&client, &upload_id)
        .await
        .ok();
    let new_file_id = final_details
        .as_ref()
        .and_then(|d| d.get("session"))
        .and_then(|s| s.get("new_file_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    // `poll_upload_completion` returns ONLY "stored" or "complete" — every other
    // status either bails or times out — so this branch fires only on "complete",
    // which that fn already treats as terminal success. On a finished session the
    // DELETE reaps the session record and leaves the stored file alone (the web
    // client does the same on every successful upload), so this is session
    // reaping, not cancellation. Reads like data loss; is not.
    if final_status != "stored" {
        let _ = api::upload::cancel_upload(&client, &upload_id).await;
    }

    let value = json!({
        "status": "uploaded",
        "filename": filename,
        "size": file_size,
        "size_human": format_bytes(file_size),
        "upload_id": upload_id,
        "new_file_id": new_file_id,
        "final_status": final_status,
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
    let token_str = resolve_auth(ctx.profile_name, ctx.flag_token, ctx.config_dir)?;

    let content_bytes = content.as_bytes();
    let file_size = u64::try_from(content_bytes.len()).context("content size exceeds u64 range")?;

    if !ctx.output.quiet {
        eprintln!("Uploading text file {} ({})", name, format_bytes(file_size));
    }

    // Use single-call upload for small content (≤ 4 MB)
    if file_size <= api::upload::SINGLE_CALL_MAX_SIZE {
        let client = ApiClient::new(ctx.api_base, Some(token_str.clone()))
            .context("failed to create API client")?;

        let resp = api::upload::single_call_upload(
            &token_str,
            ctx.api_base,
            instance_id,
            profile_type,
            folder,
            name,
            content_bytes.to_vec(),
        )
        .await
        .context("single-call upload failed")?;

        let upload_id = resp
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();

        let mut new_file_id = resp
            .get("new_file_id")
            .and_then(|v| v.as_str())
            .map(String::from);

        if new_file_id.is_none() && !upload_id.is_empty() {
            let final_status = poll_upload_completion(&client, &upload_id, 30).await?;
            if final_status == "stored" || final_status == "complete" {
                let details = api::upload::get_upload_status(&client, &upload_id)
                    .await
                    .ok();
                new_file_id = details
                    .as_ref()
                    .and_then(|d| d.get("session"))
                    .and_then(|s| s.get("new_file_id"))
                    .and_then(|v| v.as_str())
                    .map(String::from);
            }
        }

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
    let client = ApiClient::new(ctx.api_base, Some(token_str.clone()))
        .context("failed to create API client")?;

    let session = api::upload::create_upload_session(
        &client,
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
    api::upload::upload_chunk(
        &token_str,
        ctx.api_base,
        &upload_id,
        1,
        content_bytes.to_vec(),
        &integrity,
    )
    .await
    .context("failed to upload content")?;

    api::upload::complete_upload(&client, &upload_id)
        .await
        .context("failed to complete upload")?;

    let final_status = poll_upload_completion(&client, &upload_id, 30).await?;

    // `poll_upload_completion` returns ONLY "stored" or "complete" — every other
    // status either bails or times out — so this branch fires only on "complete",
    // which that fn already treats as terminal success. On a finished session the
    // DELETE reaps the session record and leaves the stored file alone (the web
    // client does the same on every successful upload), so this is session
    // reaping, not cancellation. Reads like data loss; is not.
    if final_status != "stored" {
        let _ = api::upload::cancel_upload(&client, &upload_id).await;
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
    let token_str = resolve_auth(ctx.profile_name, ctx.flag_token, ctx.config_dir)?;
    let client = ApiClient::new(ctx.api_base, Some(token_str.clone()))
        .context("failed to create API client")?;

    if !ctx.output.quiet {
        eprintln!("Streaming upload {} ({})", filename, format_bytes(data_len));
    }

    let session = api::upload::create_stream_session(
        &client,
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
        &token_str,
        ctx.api_base,
        &upload_id,
        data_bytes,
        hash,
        hash_algo,
    )
    .await
    .context("failed to stream upload data");

    match result {
        Ok(_) => {
            spinner.finish_with_message(format!(
                "{} ({}) — complete",
                filename,
                format_bytes(data_len)
            ));
        }
        Err(e) => {
            spinner.finish_with_message("failed");
            let _ = api::upload::cancel_upload(&client, &upload_id).await;
            return Err(e);
        }
    }

    let final_details = api::upload::get_upload_status(&client, &upload_id)
        .await
        .ok();
    let final_status = final_details
        .as_ref()
        .and_then(|d| d.get("session"))
        .and_then(|s| s.get("status"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let new_file_id = final_details
        .as_ref()
        .and_then(|d| d.get("session"))
        .and_then(|s| s.get("new_file_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    let value = json!({
        "status": "uploaded",
        "mode": "stream",
        "filename": filename,
        "size": data_len,
        "size_human": format_bytes(data_len),
        "upload_id": upload_id,
        "new_file_id": new_file_id,
        "final_status": final_status,
    });
    ctx.output.render(&value)?;
    Ok(())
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
            .context("failed to stream upload data")?;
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
mod tests {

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
        let plan = super::plan_chunks(Some(&plan_limits()), ten_gb).expect("must be uploadable");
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
        let plan = super::plan_chunks(Some(&plan_limits()), 50 * 1024 * 1024).expect("ok");
        assert_eq!(plan.chunk_size, super::DEFAULT_CHUNK_SIZE);
    }

    /// A file over the plan's maximum is refused UP FRONT, not after uploading
    /// most of it — that is the difference this change is really about.
    #[test]
    fn an_oversize_file_is_refused_before_anything_is_uploaded() {
        let err = super::plan_chunks(Some(&plan_limits()), 50 * 1024 * 1024 * 1024)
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
            let plan = super::plan_chunks(limits.as_ref(), 100 * 1024 * 1024)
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
        let plan = super::plan_chunks(Some(&flat), ten_gb).expect("ok");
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

    use super::{ApiClient, ChunkPlan, ProgressBar, poll_upload_completion, send_chunks};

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
        let result = send_chunks(
            &mut handle,
            declared,
            "tok",
            &base,
            "sess",
            &ProgressBar::hidden(),
            ChunkPlan { chunk_size },
        )
        .await;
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

    #[tokio::test]
    async fn poll_treats_crc32c_assembly_failure_as_terminal() {
        let (base, log) = scripted_server(vec![(
            200,
            r#"{"result":"yes","session":{"status":"assembly_failed","file_crc32c":"7a3c19e4","integrity_failure":{"reason":"file_crc32c_mismatch","expected_crc32c":"7a3c19e4","computed_crc32c":"1c2f9a07","error_code":10778}}}"#,
        )])
        .await;
        let client = ApiClient::new(&base, Some("tok".to_owned())).expect("client");
        let err = poll_upload_completion(&client, "sess", 5)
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
        let client = ApiClient::new(&base, Some("tok".to_owned())).expect("client");
        let err = poll_upload_completion(&client, "sess", 1)
            .await
            .expect_err("a non-terminal status is not success");
        assert!(format!("{err:#}").contains("uploading"));
    }
}
