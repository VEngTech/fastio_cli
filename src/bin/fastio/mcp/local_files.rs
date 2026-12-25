//! Which local files MCP tools may read and write.
//!
//! A tool call names paths on behalf of a model, so they are limited to a few
//! directories, never reach a hidden file or folder, and never replace an
//! existing file. The working directory can be read but not written: a file
//! placed in a project can be run or loaded later by another program. CLI
//! commands do not use this module.

use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use fastio_cli::api::download::sanitize_filename;

/// Environment variable naming extra allowed directories (absolute paths,
/// separated like `PATH`).
pub const FILE_DIRS_ENV: &str = "FASTIO_MCP_FILE_DIRS";

/// Where a download goes when the call names no path, relative to the working
/// directory.
const DEFAULT_DOWNLOAD_DIR: &str = ".fastio/downloads";

/// Largest local image a tool may upload.
const MAX_IMAGE_BYTES: u64 = 25 * 1024 * 1024;

/// How many numbered names are tried when a default name is taken.
const MAX_NAME_ATTEMPTS: u32 = 1000;

/// A local image that passed every check.
#[derive(Debug)]
pub struct LocalImage {
    /// The file's own name.
    pub file_name: String,
    /// The file's content.
    pub bytes: Vec<u8>,
}

/// The directories MCP tools may use, resolved to their real paths.
pub struct LocalFiles {
    /// The working directory, which relative paths are resolved against.
    cwd: Option<PathBuf>,
    /// The default download directory, unless a symbolic link redirects it.
    download_dir: Option<PathBuf>,
    /// Every directory that may be read.
    read_roots: Vec<PathBuf>,
    /// Every directory that may be written.
    write_roots: Vec<PathBuf>,
}

impl LocalFiles {
    /// The policy for this process: its working directory, home, temp
    /// directory and [`FILE_DIRS_ENV`].
    pub fn from_env() -> Self {
        let extra: Vec<PathBuf> = std::env::var_os(FILE_DIRS_ENV)
            .map(|dirs| std::env::split_paths(&dirs).collect())
            .unwrap_or_default();
        Self::new(
            std::env::current_dir().ok().as_deref(),
            dirs::home_dir().as_deref(),
            &std::env::temp_dir(),
            &extra,
        )
    }

    /// The policy for the given directories. Ones that do not exist, and
    /// relative entries of `extra`, are left out.
    fn new(cwd: Option<&Path>, home: Option<&Path>, temp: &Path, extra: &[PathBuf]) -> Self {
        let real = |path: &Path| std::fs::canonicalize(path).ok();
        let cwd = cwd.and_then(real);
        let home = home.and_then(real);

        let mut read_roots = Vec::new();
        if let Some(dir) = &cwd {
            // The home directory, or a directory that contains it, is too broad.
            let too_broad =
                dir.parent().is_none() || home.as_ref().is_some_and(|home| home.starts_with(dir));
            if !too_broad {
                read_roots.push(dir.clone());
            }
        }
        let download_dir = cwd
            .as_ref()
            .map(|dir| dir.join(DEFAULT_DOWNLOAD_DIR))
            .filter(|dir| resolve(dir).as_ref() == Some(dir));
        let mut write_roots: Vec<PathBuf> = download_dir.iter().cloned().collect();
        write_roots.extend(home.and_then(|home| real(&home.join("Downloads"))));
        write_roots.extend(real(temp));
        write_roots.extend(
            extra
                .iter()
                .filter(|dir| dir.is_absolute())
                .filter_map(|dir| real(dir)),
        );
        read_roots.extend(write_roots.iter().cloned());
        Self {
            cwd,
            download_dir,
            read_roots,
            write_roots,
        }
    }

    /// Check a caller-given path to write to and return the real path to use.
    /// A bare file name goes to the default download directory, unless the
    /// working directory itself may be written.
    ///
    /// # Errors
    ///
    /// A message for the caller when the path is not allowed, its directory
    /// does not exist, or something is already there.
    pub fn output_path(&self, requested: &str) -> Result<PathBuf, String> {
        // `file_name` ignores a trailing separator.
        if requested.ends_with(std::path::is_separator) {
            return Err(format!(
                "{requested:?} names a directory; name a file inside it"
            ));
        }
        let mut path = self.absolute(requested)?;
        let mut default_dir = None;
        if let (Some(cwd), Some(dir)) = (&self.cwd, &self.download_dir)
            && path.parent() == Some(cwd)
            && Path::new(requested).is_relative()
            && !allows(&self.write_roots, cwd)
            && let Some(name) = path.file_name()
        {
            path = dir.join(name);
            default_dir = Some(dir);
        }
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(format!("{requested:?} does not name a file"));
        };
        // The last component is not resolved: a link there is refused below.
        let Some(parent) = resolve(parent) else {
            return Err(refusal(&self.write_roots, requested));
        };
        let target = parent.join(name);
        check(&self.write_roots, requested, &target)?;
        let name = name.to_string_lossy();
        let safe = sanitize_filename(&name);
        if safe != name {
            return Err(format!(
                "{requested:?} is not a safe file name; use a name such as {safe:?}"
            ));
        }
        if let Ok(found) = std::fs::symlink_metadata(&target) {
            return Err(if found.is_dir() {
                format!("{requested:?} is a directory; name a file inside it")
            } else if found.is_symlink() {
                format!("{requested:?} is a symbolic link; choose another name")
            } else {
                format!("{requested:?} already exists and is not replaced; choose another name")
            });
        }
        if let Some(dir) = default_dir {
            self.prepare_download_dir(dir)?;
        }
        if !parent.is_dir() {
            return Err(format!("the directory of {requested:?} does not exist"));
        }
        Ok(target)
    }

    /// A free path for `name` in the default download directory, which is
    /// created if needed. A taken name gets a number: `report (1).pdf`.
    ///
    /// # Errors
    ///
    /// A message for the caller when the directory cannot be used.
    pub fn default_output(&self, name: &str) -> Result<PathBuf, String> {
        let Some(dir) = &self.download_dir else {
            return Err(self.unusable("it is missing or behind a symbolic link"));
        };
        self.prepare_download_dir(dir)?;
        let name = &sanitize_filename(name);
        let as_path = Path::new(name);
        let stem = as_path.file_stem().unwrap_or_default().to_string_lossy();
        let extension = as_path
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy()))
            .unwrap_or_default();
        for n in 0..MAX_NAME_ATTEMPTS {
            let candidate = if n == 0 {
                dir.join(name)
            } else {
                dir.join(format!("{stem} ({n}){extension}"))
            };
            check(&self.write_roots, name, &candidate)?;
            if std::fs::symlink_metadata(&candidate).is_err() {
                return Ok(candidate);
            }
        }
        Err(self.unusable("too many files with this name"))
    }

    /// Create the default download directory if needed, and make sure no
    /// symbolic link redirects it.
    fn prepare_download_dir(&self, dir: &Path) -> Result<(), String> {
        super::tools::create_dir_all_private(dir).map_err(|e| self.unusable(&e.to_string()))?;
        if resolve(dir).as_deref() == Some(dir) {
            Ok(())
        } else {
            Err(self.unusable("it is behind a symbolic link"))
        }
    }

    /// The error for a default download directory that cannot be used.
    fn unusable(&self, why: &str) -> String {
        format!(
            "the default download directory {DEFAULT_DOWNLOAD_DIR} cannot be used ({why}); pass \
             an explicit output path. {}",
            allowed(&self.write_roots)
        )
    }

    /// Read a caller-given image: an allowed regular file, within the size
    /// limit, that starts with a PNG, JPEG, GIF or WebP signature.
    ///
    /// # Errors
    ///
    /// A message for the caller naming the check that failed.
    pub fn read_image(&self, requested: &str) -> Result<LocalImage, String> {
        let path = self.absolute(requested)?;
        let Some(path) = resolve(&path) else {
            return Err(refusal(&self.read_roots, requested));
        };
        check(&self.read_roots, requested, &path)?;
        let unreadable = |e: std::io::Error| format!("cannot read {requested:?}: {e}");
        // Checked before opening: opening a named pipe would block.
        let found = std::fs::metadata(&path).map_err(unreadable)?;
        if !found.is_file() {
            return Err(format!("{requested:?} is not a regular file"));
        }
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .map_err(unreadable)?
            .take(MAX_IMAGE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(unreadable)?;
        if bytes.len() as u64 > MAX_IMAGE_BYTES {
            return Err(format!(
                "{requested:?} is larger than {} MB",
                MAX_IMAGE_BYTES / (1024 * 1024)
            ));
        }
        if !is_image(&bytes) {
            return Err(format!(
                "{requested:?} is not a PNG, JPEG, GIF or WebP image; nothing was sent"
            ));
        }
        let file_name = path
            .file_name()
            .map_or_else(|| "asset".to_owned(), |n| n.to_string_lossy().into_owned());
        Ok(LocalImage { file_name, bytes })
    }

    /// `requested` as an absolute path.
    fn absolute(&self, requested: &str) -> Result<PathBuf, String> {
        if requested.trim().is_empty() || requested.contains('\0') {
            return Err("the path must be a non-empty file path without NUL bytes".to_owned());
        }
        let path = Path::new(requested);
        if path.is_absolute() {
            return Ok(path.to_owned());
        }
        self.cwd
            .as_ref()
            .map(|cwd| cwd.join(path))
            .ok_or_else(|| "a relative path needs a readable working directory".to_owned())
    }
}

/// Whether `real` is inside one of `roots` and not hidden below it.
fn allows(roots: &[PathBuf], real: &Path) -> bool {
    roots
        .iter()
        .filter_map(|root| real.strip_prefix(root).ok())
        .any(|below| !has_hidden_component(below))
}

/// Refuse a real path that `roots` do not allow.
fn check(roots: &[PathBuf], requested: &str, real: &Path) -> Result<(), String> {
    if allows(roots, real) {
        Ok(())
    } else {
        Err(refusal(roots, requested))
    }
}

/// The refusal for a path that `roots` do not allow.
fn refusal(roots: &[PathBuf], requested: &str) -> String {
    format!("{requested:?} is not allowed. {}", allowed(roots))
}

/// What is allowed, and how the person running the server can add to it.
fn allowed(roots: &[PathBuf]) -> String {
    let mut dirs: Vec<String> = Vec::new();
    for root in roots {
        let shown = root.display().to_string();
        if !dirs.contains(&shown) {
            dirs.push(shown);
        }
    }
    format!(
        "This file must be inside one of these directories, and not in a hidden file or folder: \
         {}. The person running this server can allow more with the {FILE_DIRS_ENV} environment \
         variable.",
        dirs.join(", ")
    )
}

/// `path` with symbolic links resolved on its deepest existing ancestor and
/// the missing rest appended. `None` when it cannot be resolved safely: a
/// dangling link, an unreadable directory, or `..` in the missing part.
fn resolve(path: &Path) -> Option<PathBuf> {
    let mut existing = path.to_path_buf();
    let mut missing = Vec::new();
    loop {
        match std::fs::canonicalize(&existing) {
            Ok(mut real) => {
                real.extend(missing.iter().rev());
                return Some(real);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && std::fs::symlink_metadata(&existing).is_err() =>
            {
                missing.push(existing.file_name()?.to_owned());
                if !existing.pop() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

/// Whether any component of `path` starts with a dot.
fn has_hidden_component(path: &Path) -> bool {
    path.components().any(|part| match part {
        Component::Normal(name) => name.as_encoded_bytes().first() == Some(&b'.'),
        Component::CurDir => false,
        _ => true,
    })
}

/// Whether `bytes` start like a PNG, JPEG, GIF or WebP image.
fn is_image(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(b"\xff\xd8\xff")
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || (bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"))
}

#[cfg(test)]
mod tests {
    use super::{FILE_DIRS_ENV, LocalFiles, MAX_IMAGE_BYTES};
    use std::path::{Path, PathBuf};

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest";

    /// A scratch tree removed on drop: `home/work` (the working directory),
    /// `home/Downloads`, `tmp`, `extra` and `outside`.
    struct Tree(PathBuf);

    impl Tree {
        fn new(tag: &str) -> Self {
            let base = std::env::temp_dir().join(format!("fastio-lf-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            for dir in ["home/work", "home/Downloads", "tmp", "extra", "outside"] {
                std::fs::create_dir_all(base.join(dir)).expect("create tree");
            }
            Self(std::fs::canonicalize(base).expect("real base"))
        }

        fn at(&self, rel: &str) -> PathBuf {
            self.0.join(rel)
        }

        fn policy_in(&self, cwd: &Path) -> LocalFiles {
            LocalFiles::new(
                Some(cwd),
                Some(&self.at("home")),
                &self.at("tmp"),
                &[self.at("extra"), PathBuf::from("relative"), PathBuf::new()],
            )
        }

        fn policy(&self) -> LocalFiles {
            self.policy_in(&self.at("home/work"))
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn text(path: &Path) -> &str {
        path.to_str().expect("utf-8 path")
    }

    #[test]
    fn writes_are_allowed_in_each_directory() {
        let tree = Tree::new("roots");
        let policy = tree.policy();
        assert_eq!(
            policy.output_path("report.pdf"),
            Ok(tree.at("home/work/.fastio/downloads/report.pdf")),
            "a bare name goes to the default download directory"
        );
        for rel in [
            "home/work/.fastio/downloads/a.pdf",
            "home/Downloads/a.pdf",
            "tmp/a.pdf",
            "extra/a.pdf",
        ] {
            let path = tree.at(rel);
            assert_eq!(policy.output_path(text(&path)), Ok(path.clone()), "{rel}");
        }
    }

    #[test]
    fn the_working_directory_is_written_only_when_listed() {
        let tree = Tree::new("project");
        std::fs::create_dir_all(tree.at("home/work/src")).expect("mkdir");
        let policy = tree.policy();
        for path in [
            "src/a.rs".to_owned(),
            "./src/a.rs".to_owned(),
            text(&tree.at("home/work/Makefile")).to_owned(),
        ] {
            let err = policy.output_path(&path).expect_err("project file");
            assert!(err.contains("not allowed"), "{path}: {err}");
        }

        let listed = LocalFiles::new(
            Some(&tree.at("home/work")),
            Some(&tree.at("home")),
            &tree.at("tmp"),
            &[tree.at("home/work")],
        );
        for path in ["a.pdf", "src/a.rs"] {
            assert_eq!(
                listed.output_path(path),
                Ok(tree.at("home/work").join(path))
            );
        }
    }

    #[test]
    fn unsafe_output_names_are_refused_with_a_safe_one() {
        let tree = Tree::new("unsafe");
        let policy = tree.policy();
        for name in [
            "a\u{202e}fdp.exe",
            "a\u{1b}[31m.pdf",
            "a.txt:stream",
            "NUL.txt",
        ] {
            let err = policy.output_path(name).expect_err("unsafe name");
            assert!(err.contains("not a safe file name"), "{name:?}: {err}");
        }
    }

    #[test]
    fn writes_elsewhere_are_refused_with_the_allowed_list() {
        let tree = Tree::new("outside");
        let policy = tree.policy();
        for path in [
            text(&tree.at("outside/a.pdf")).to_owned(),
            text(&tree.at("home/a.pdf")).to_owned(),
            "../a.pdf".to_owned(),
            "../../outside/a.pdf".to_owned(),
            "missing/../../../outside/a.pdf".to_owned(),
        ] {
            let err = policy.output_path(&path).expect_err("must be refused");
            assert!(err.contains("not allowed"), "{path}: {err}");
            assert!(err.contains(FILE_DIRS_ENV), "{path}: {err}");
            assert!(err.contains(text(&tree.at("extra"))), "{path}: {err}");
        }
    }

    #[test]
    fn home_and_its_parents_are_not_allowed_as_a_working_directory() {
        let tree = Tree::new("home");
        for cwd in [tree.at("home"), tree.at(""), PathBuf::from("/")] {
            let err = tree
                .policy_in(&cwd)
                .output_path(text(&tree.at("home/a.pdf")))
                .expect_err("too broad");
            assert!(err.contains("not allowed"), "{}: {err}", cwd.display());
        }
        // The default directory still works from the home directory.
        let path = tree
            .policy_in(&tree.at("home"))
            .default_output("a.pdf")
            .expect("default directory");
        assert_eq!(path, tree.at("home/.fastio/downloads/a.pdf"));
    }

    #[test]
    fn hidden_components_are_refused_except_the_default_directory() {
        let tree = Tree::new("hidden");
        std::fs::create_dir_all(tree.at("home/work/.git")).expect("mkdir");
        std::fs::create_dir_all(tree.at("home/work/.fastio/downloads/.x")).expect("mkdir");
        let policy = tree.policy();
        for path in [
            ".zshrc",
            ".git/config",
            ".fastio/a.pdf",
            ".fastio/downloads/.a",
            ".fastio/downloads/.x/a",
        ] {
            assert!(policy.output_path(path).is_err(), "{path}");
        }
        assert!(policy.output_path(".fastio/downloads/a.pdf").is_ok());
    }

    #[test]
    fn existing_targets_and_missing_directories_are_refused() {
        let tree = Tree::new("exists");
        std::fs::write(tree.at("tmp/a.txt"), "keep").expect("write");
        let policy = tree.policy();
        let err = policy
            .output_path(text(&tree.at("tmp/a.txt")))
            .expect_err("exists");
        assert!(err.contains("already exists"), "{err}");
        let err = policy
            .output_path(text(&tree.at("tmp/no-dir/a.txt")))
            .expect_err("no dir");
        assert!(err.contains("does not exist"), "{err}");
        let err = policy
            .output_path(text(&tree.at("tmp")))
            .expect_err("directory");
        assert!(err.contains("is a directory"), "{err}");
        for path in [
            format!("{}/", text(&tree.at("tmp/reports"))),
            "reports/".to_owned(),
        ] {
            let err = policy.output_path(&path).expect_err("ends in a separator");
            assert!(err.contains("names a directory"), "{path}: {err}");
        }
        for bad in ["", "  ", "a\0b"] {
            assert!(policy.output_path(bad).is_err(), "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_links_do_not_escape() {
        use std::os::unix::fs::symlink;
        let tree = Tree::new("links");
        std::fs::write(tree.at("outside/secret.png"), PNG).expect("write");
        symlink(tree.at("outside"), tree.at("tmp/dir")).expect("link");
        symlink(tree.at("outside/secret.png"), tree.at("tmp/link.png")).expect("link");
        symlink(tree.at("outside/new"), tree.at("tmp/dangling")).expect("link");
        symlink(tree.at("tmp/x"), tree.at("tmp/inside")).expect("link");
        let policy = tree.policy();
        let at = |rel: &str| text(&tree.at("tmp").join(rel)).to_owned();
        for path in ["dir/a.pdf", "dir/new/a.pdf", "dangling/a.pdf"] {
            let err = policy.output_path(&at(path)).expect_err("escape");
            assert!(err.contains("not allowed"), "{path}: {err}");
        }
        for path in ["link.png", "dangling", "inside"] {
            let err = policy.output_path(&at(path)).expect_err("link target");
            assert!(err.contains("symbolic link"), "{path}: {err}");
        }
        for path in ["link.png", "dir/secret.png"] {
            let err = policy.read_image(&at(path)).expect_err("escape");
            assert!(err.contains("not allowed"), "{path}: {err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_redirected_default_directory_is_not_used() {
        let tree = Tree::new("redirect");
        std::os::unix::fs::symlink(tree.at("outside"), tree.at("home/work/.fastio")).expect("link");
        let policy = tree.policy();
        let err = policy.default_output("a.pdf").expect_err("redirected");
        assert!(err.contains("symbolic link"), "{err}");
        assert!(!tree.at("outside/downloads").exists());
    }

    #[test]
    fn a_taken_default_name_gets_a_number() {
        let tree = Tree::new("names");
        let policy = tree.policy();
        let dir = tree.at("home/work/.fastio/downloads");
        for want in ["r.tar.gz", "r.tar (1).gz", "r.tar (2).gz"] {
            let path = policy.default_output("r.tar.gz").expect("free name");
            assert_eq!(path, dir.join(want));
            std::fs::write(&path, b"x").expect("write");
        }
        assert_eq!(policy.default_output("plain"), Ok(dir.join("plain")));
    }

    #[test]
    fn only_allowed_regular_images_are_read() {
        let tree = Tree::new("read");
        let policy = tree.policy();
        let work = tree.at("home/work");
        std::fs::write(work.join("a.png"), PNG).expect("write");
        std::fs::write(work.join("key.png"), "-----BEGIN KEY-----").expect("write");
        std::fs::write(work.join(".a.png"), PNG).expect("write");
        std::fs::write(tree.at("outside/a.png"), PNG).expect("write");
        std::fs::File::create(work.join("big.png"))
            .and_then(|f| f.set_len(MAX_IMAGE_BYTES + 1))
            .expect("sparse file");

        let image = policy.read_image("a.png").expect("an image");
        assert_eq!((image.file_name.as_str(), &*image.bytes), ("a.png", PNG));
        for (path, want) in [
            ("key.png", "not a PNG"),
            (".a.png", "not allowed"),
            ("../../outside/a.png", "not allowed"),
            ("big.png", "larger than"),
            ("missing.png", "cannot read"),
            (".fastio/downloads", "cannot read"),
        ] {
            let err = policy.read_image(path).expect_err(path);
            assert!(err.contains(want), "{path}: {err}");
        }
        let err = policy
            .read_image(text(&tree.at("extra")))
            .expect_err("directory");
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_named_pipe_is_refused_without_blocking() {
        let tree = Tree::new("fifo");
        let pipe = tree.at("tmp/pipe.png");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        if !made.is_ok_and(|s| s.success()) {
            return;
        }
        let err = tree.policy().read_image(text(&pipe)).expect_err("pipe");
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn image_signatures() {
        for ok in [
            PNG,
            b"\xff\xd8\xff\xe0",
            b"GIF89a..",
            b"GIF87a..",
            b"RIFF\0\0\0\0WEBPVP8 ",
        ] {
            assert!(super::is_image(ok), "{ok:?}");
        }
        for bad in [&b""[..], b"RIFF\0\0\0\0WAVE", b"<svg", b"%PDF-1.7"] {
            assert!(!super::is_image(bad), "{bad:?}");
        }
    }
}
