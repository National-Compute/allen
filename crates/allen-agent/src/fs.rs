//! Confined workspace filesystem operations with symlink rejection and atomic writes.
//!
//! [`WorkspaceFs`] builds on [`ConfinedFsWorkspace`] and `rustix::fs` (`openat`, `mkdirat`,
//! `renameat`, `O_NOFOLLOW`) on Unix to accept both relative paths and in-root absolute paths
//! while failing closed on `..` traversal, out-of-root paths, symlinks, NUL/binary bytes,
//! and oversized edits.

use allen_harness::skills::{
    ConfinedFsWorkspace, SkillRelPath, SkillWorkspace, SkillWorkspaceError,
};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

/// Default maximum bytes read from a single workspace file (`512 KiB`).
pub const DEFAULT_MAX_READ_BYTES: usize = 512 * 1024;

#[cfg(unix)]
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Error returned by [`WorkspaceFs`] path normalization, reads, edits, and atomic writes.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum WorkspaceFsError {
    /// Path was empty, contained NUL bytes, or used unsupported separators.
    #[error("invalid empty or illegal workspace path")]
    EmptyOrIllegalPath,
    /// Path attempted `..` parent-directory traversal.
    #[error("path traversal (`..`) is disallowed inside workspace paths")]
    PathTraversal,
    /// Absolute path resolved outside the workspace root.
    #[error("path `{path}` is outside the workspace root")]
    OutsideRoot {
        /// Rejected path string.
        path: String,
    },
    /// Target path pointed to the workspace root or a non-regular file (such as a directory).
    #[error("path is not a regular file")]
    NotAFile,
    /// Target path was not a directory.
    #[error("path is not a directory")]
    NotADirectory,
    /// Path encountered a symbolic link component or symlink leaf.
    #[error("symlinks are disallowed inside workspace paths")]
    SymlinkDisallowed,
    /// File contents or input text contained NUL bytes or invalid UTF-8.
    #[error("file contains NUL bytes or non-UTF-8 binary data")]
    BinaryOrInvalidUtf8,
    /// File exceeded the maximum byte cap required for safe full-file editing.
    #[error("file `{path}` exceeds maximum editable size ({max_bytes} bytes)")]
    FileTooLarge {
        /// Normalized relative path.
        path: String,
        /// Configured byte cap.
        max_bytes: usize,
    },
    /// `edit` received an empty `old_text` string.
    #[error("edit `old_text` must not be empty")]
    EmptyOldText,
    /// `edit` could not find `old_text` in the target file.
    #[error("`old_text` was not found in `{path}`")]
    EditNoMatch {
        /// Normalized relative path.
        path: String,
    },
    /// `edit` matched `old_text` multiple times and refused an ambiguous edit.
    #[error("`old_text` matched {count} times in `{path}`; provide more context to match uniquely")]
    EditAmbiguous {
        /// Normalized relative path.
        path: String,
        /// Number of occurrences found.
        count: usize,
    },
    /// Underlying workspace containment failure from `allen-harness`.
    #[error("{0}")]
    Workspace(#[from] SkillWorkspaceError),
    /// Operating-system I/O error.
    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// UTF-8 file payload returned by [`WorkspaceFs::read_text`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceRead {
    /// Normalized workspace-relative path.
    pub rel_path: SkillRelPath,
    /// Validated UTF-8 file contents (up to `max_read_bytes`).
    pub text: String,
    /// `true` when the file exceeded `max_read_bytes` and was truncated cleanly at a UTF-8 boundary.
    pub truncated: bool,
}

/// Summary returned by [`WorkspaceFs::edit_text_atomic`] after a unique replacement succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditOutcome {
    /// Normalized workspace-relative path that was edited.
    pub rel_path: SkillRelPath,
    /// 1-indexed first line affected by the replacement.
    pub start_line: usize,
    /// 1-indexed last line of the matched `old_text` span before replacement.
    pub old_end_line: usize,
    /// Number of lines in `new_text`.
    pub new_line_count: usize,
    /// Byte length of the updated file on disk.
    pub total_bytes: usize,
}

/// Kind of entry returned by [`WorkspaceFs::list_dir`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WorkspaceDirEntryKind {
    /// Subdirectory inside the listed directory.
    Dir,
    /// Regular file inside the listed directory.
    File,
}

/// One non-symlink entry returned by [`WorkspaceFs::list_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceDirEntry {
    /// Entry filename relative to the listed directory.
    pub name: String,
    /// Whether this entry is a regular file or directory.
    pub kind: WorkspaceDirEntryKind,
}

/// Result of [`WorkspaceFs::list_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceDirListing {
    /// Deterministically sorted non-symlink entries up to the requested limit.
    pub entries: Vec<WorkspaceDirEntry>,
    /// `true` when additional matching entries were omitted due to the entry limit.
    pub truncated: bool,
}

/// Configuration for [`WorkspaceFs::walk_files`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalkOptions {
    /// Whether dotfiles and dot-directories (other than `.git`, which is always skipped) are
    /// traversed and returned.
    pub include_hidden: bool,
    /// Whether root and nested `.gitignore` files filter matching paths during traversal.
    pub respect_gitignore: bool,
    /// Maximum number of regular files collected before stopping and marking `truncated = true`.
    pub max_files: usize,
    /// Maximum directory recursion depth relative to the walk root (`None` for unbounded, capped
    /// internally at 64 levels).
    pub max_depth: Option<usize>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            include_hidden: false,
            respect_gitignore: true,
            max_files: 5_000,
            max_depth: None,
        }
    }
}

/// Result of [`WorkspaceFs::walk_files`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceWalk {
    /// Deterministically sorted workspace-relative POSIX paths (`src/lib.rs`) for regular files.
    pub files: Vec<String>,
    /// `true` when traversal hit `max_files` and omitted additional matching files.
    pub truncated: bool,
}

/// Confined workspace filesystem supporting relative and in-root absolute paths with strict
/// symlink rejection and atomic writes.
///
/// # Examples
///
/// ```rust
/// use allen_agent::fs::WorkspaceFs;
///
/// let dir = tempfile::tempdir().unwrap();
/// let fs = WorkspaceFs::open(dir.path()).unwrap();
/// fs.write_text_atomic("src/hello.txt", "hello world\n").unwrap();
/// let abs = dir.path().join("src/hello.txt");
/// let read = fs.read_text(abs.to_str().unwrap()).unwrap();
/// assert_eq!(read.text, "hello world\n");
/// assert!(fs.read_text("../outside.txt").is_err());
/// ```
#[derive(Clone, Debug)]
pub struct WorkspaceFs {
    root: PathBuf,
    alias_root: Option<PathBuf>,
    confined: ConfinedFsWorkspace,
    #[cfg(unix)]
    root_fd: Arc<std::os::fd::OwnedFd>,
    max_read_bytes: usize,
}

impl WorkspaceFs {
    /// Opens `root` as a canonical, symlink-confined workspace filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] if `root` does not exist, is not a directory, or cannot
    /// be opened.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, WorkspaceFsError> {
        let raw_root = root.as_ref();
        let canon = std::fs::canonicalize(raw_root)?;
        let confined = ConfinedFsWorkspace::open(&canon)?;

        let alias_root = if raw_root.is_absolute() && !contains_parent_dir(raw_root) {
            let cleaned = clean_lexical_abs(raw_root);
            if cleaned != canon && std::fs::canonicalize(&cleaned).ok().as_ref() == Some(&canon) {
                Some(cleaned)
            } else {
                None
            }
        } else {
            None
        };

        #[cfg(unix)]
        let root_fd = {
            let fd = rustix::fs::open(
                &canon,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|e| {
                if e == rustix::io::Errno::NOTDIR {
                    WorkspaceFsError::NotAFile
                } else {
                    WorkspaceFsError::Io(std::io::Error::from(e))
                }
            })?;
            Arc::new(fd)
        };

        Ok(Self {
            root: canon,
            alias_root,
            confined,
            #[cfg(unix)]
            root_fd,
            max_read_bytes: DEFAULT_MAX_READ_BYTES,
        })
    }

    /// Overrides the maximum read byte cap applied by [`Self::read_text`] and
    /// [`Self::edit_text_atomic`].
    #[must_use]
    pub fn with_max_read_bytes(mut self, max_read_bytes: usize) -> Self {
        self.max_read_bytes = max_read_bytes.max(1);
        self
    }

    /// Returns the canonical workspace root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the configured read byte cap.
    #[must_use]
    pub const fn max_read_bytes(&self) -> usize {
        self.max_read_bytes
    }

    /// Normalizes a caller-supplied relative or in-root absolute file path into a
    /// [`SkillRelPath`], rejecting `..`, backslashes, NUL bytes, root `.`, and paths outside root.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] on empty, illegal, traversing, or out-of-root paths.
    pub fn resolve_file_path(&self, raw: &str) -> Result<SkillRelPath, WorkspaceFsError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\\') {
            return Err(WorkspaceFsError::EmptyOrIllegalPath);
        }

        let raw_path = Path::new(trimmed);
        if contains_parent_dir(raw_path) {
            return Err(WorkspaceFsError::PathTraversal);
        }

        let rel = if raw_path.is_absolute() {
            let stripped = raw_path
                .strip_prefix(&self.root)
                .ok()
                .or_else(|| {
                    self.alias_root
                        .as_ref()
                        .and_then(|alias| raw_path.strip_prefix(alias).ok())
                })
                .ok_or_else(|| WorkspaceFsError::OutsideRoot {
                    path: trimmed.to_owned(),
                })?;
            let rel_str = stripped
                .to_str()
                .ok_or(WorkspaceFsError::EmptyOrIllegalPath)?;
            if rel_str.is_empty() || rel_str == "." {
                return Err(WorkspaceFsError::NotAFile);
            }
            SkillRelPath::parse(rel_str)?
        } else {
            let bytes = trimmed.as_bytes();
            if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
                return Err(WorkspaceFsError::OutsideRoot {
                    path: trimmed.to_owned(),
                });
            }
            let parsed = SkillRelPath::parse(trimmed)?;
            if parsed.as_path() == Path::new(".") {
                return Err(WorkspaceFsError::NotAFile);
            }
            parsed
        };

        if rel.as_path().components().next().is_none() || rel.as_path() == Path::new(".") {
            return Err(WorkspaceFsError::NotAFile);
        }
        Ok(rel)
    }

    /// Normalizes a caller-supplied relative or in-root absolute directory path.
    ///
    /// Empty strings, `"."`, and the workspace root itself resolve to `Ok(None)`. Rejects `..`,
    /// backslashes, NUL bytes, and paths outside the workspace root.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] on illegal, traversing, or out-of-root paths.
    pub fn resolve_dir_path(&self, raw: &str) -> Result<Option<SkillRelPath>, WorkspaceFsError> {
        let trimmed = raw.trim();
        if trimmed.contains('\0') || trimmed.contains('\\') {
            return Err(WorkspaceFsError::EmptyOrIllegalPath);
        }
        if trimmed.is_empty() || trimmed == "." || trimmed == "./" {
            return Ok(None);
        }

        let raw_path = Path::new(trimmed);
        if contains_parent_dir(raw_path) {
            return Err(WorkspaceFsError::PathTraversal);
        }

        if raw_path.is_absolute() {
            let stripped = raw_path
                .strip_prefix(&self.root)
                .ok()
                .or_else(|| {
                    self.alias_root
                        .as_ref()
                        .and_then(|alias| raw_path.strip_prefix(alias).ok())
                })
                .ok_or_else(|| WorkspaceFsError::OutsideRoot {
                    path: trimmed.to_owned(),
                })?;
            let rel_str = stripped
                .to_str()
                .ok_or(WorkspaceFsError::EmptyOrIllegalPath)?;
            if rel_str.is_empty() || rel_str == "." {
                return Ok(None);
            }
            return Ok(Some(SkillRelPath::parse(rel_str)?));
        }

        let bytes = trimmed.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
            return Err(WorkspaceFsError::OutsideRoot {
                path: trimmed.to_owned(),
            });
        }
        let parsed = SkillRelPath::parse(trimmed)?;
        if parsed.as_path().components().next().is_none() || parsed.as_path() == Path::new(".") {
            return Ok(None);
        }
        Ok(Some(parsed))
    }

    /// Returns the lexical target path inside [`Self::root`] for a validated [`SkillRelPath`].
    #[must_use]
    pub fn target_display_path(&self, rel: &SkillRelPath) -> PathBuf {
        self.root.join(rel.as_path())
    }

    /// Returns the lexical target path inside [`Self::root`] for an optional directory path
    /// returned by [`Self::resolve_dir_path`].
    #[must_use]
    pub fn dir_display_path(&self, rel: Option<&SkillRelPath>) -> PathBuf {
        match rel {
            Some(r) => self.root.join(r.as_path()),
            None => self.root.clone(),
        }
    }

    /// Lists regular files and subdirectories directly inside `raw_path`, refusing symlink
    /// traversal on every path segment and skipping symlink entries.
    ///
    /// Pass `""` or `"."` to list the workspace root. Entries are sorted deterministically
    /// (directories first, then files, lexicographically within each kind).
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] on invalid/out-of-root paths, symlink traversal, missing
    /// directories, non-directory targets, or OS I/O errors.
    pub fn list_dir(
        &self,
        raw_path: &str,
        include_hidden: bool,
        limit: usize,
    ) -> Result<WorkspaceDirListing, WorkspaceFsError> {
        let rel = self.resolve_dir_path(raw_path)?;
        let cap = limit.max(1);
        let mut raw_entries = self.read_dir_entries_confined(rel.as_ref())?;
        raw_entries.retain(|e| {
            if e.name == ".git" {
                return false;
            }
            include_hidden || !e.name.starts_with('.')
        });
        raw_entries.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
        let truncated = raw_entries.len() > cap;
        raw_entries.truncate(cap);
        Ok(WorkspaceDirListing {
            entries: raw_entries,
            truncated,
        })
    }

    /// Recursively walks regular files under `raw_root` (pass `""` or `"."` for workspace root),
    /// rejecting symlink traversal, always skipping `.git/` and symlink entries, and optionally
    /// applying root and nested `.gitignore` rules.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] if `raw_root` is invalid, outside root, a symlink, missing,
    /// or not a directory.
    pub fn walk_files(
        &self,
        raw_root: &str,
        opts: WalkOptions,
    ) -> Result<WorkspaceWalk, WorkspaceFsError> {
        let start_rel = self.resolve_dir_path(raw_root)?;
        let max_files = opts.max_files.max(1);
        let max_depth = opts.max_depth.unwrap_or(64).min(64);

        // Validate that the starting directory itself exists and is a non-symlink directory.
        let _ = self.read_dir_entries_confined(start_rel.as_ref())?;

        let mut gitignore_stack: Vec<GitignoreScope> = Vec::new();
        if opts.respect_gitignore {
            self.load_ancestor_gitignores(start_rel.as_ref(), &mut gitignore_stack);
        }

        let start_prefix = start_rel.as_ref().map(rel_to_posix).unwrap_or_default();

        let mut files: Vec<String> = Vec::new();
        let mut truncated = false;
        self.walk_recursive(
            start_rel.as_ref(),
            &start_prefix,
            0,
            max_depth,
            max_files,
            opts,
            &mut gitignore_stack,
            &mut files,
            &mut truncated,
        );

        Ok(WorkspaceWalk { files, truncated })
    }

    fn load_ancestor_gitignores(
        &self,
        start_rel: Option<&SkillRelPath>,
        stack: &mut Vec<GitignoreScope>,
    ) {
        if let Some(scope) = self.read_gitignore_in("") {
            stack.push(scope);
        }
        let Some(rel) = start_rel else {
            return;
        };
        let mut prefix = String::new();
        for comp in rel.as_path().components() {
            if let Component::Normal(seg) = comp {
                let Some(seg_str) = seg.to_str() else {
                    continue;
                };
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg_str);
                if let Some(scope) = self.read_gitignore_in(&prefix) {
                    stack.push(scope);
                }
            }
        }
    }

    fn read_gitignore_in(&self, dir_posix: &str) -> Option<GitignoreScope> {
        let rel_str = if dir_posix.is_empty() {
            ".gitignore".to_owned()
        } else {
            format!("{dir_posix}/.gitignore")
        };
        let read = self.read_text(&rel_str).ok()?;
        let rules = parse_gitignore(&read.text);
        if rules.is_empty() {
            None
        } else {
            Some(GitignoreScope {
                base_dir: dir_posix.to_owned(),
                rules,
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_recursive(
        &self,
        cur_rel: Option<&SkillRelPath>,
        cur_posix: &str,
        depth: usize,
        max_depth: usize,
        max_files: usize,
        opts: WalkOptions,
        gitignore_stack: &mut Vec<GitignoreScope>,
        out: &mut Vec<String>,
        truncated: &mut bool,
    ) {
        if *truncated {
            return;
        }
        let Ok(mut entries) = self.read_dir_entries_confined(cur_rel) else {
            return;
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        // Load nested .gitignore for directories below start_rel (start_rel + ancestors were
        // already loaded before starting recursion).
        let pushed_ignore = if opts.respect_gitignore && depth > 0 {
            if let Some(scope) = self.read_gitignore_in(cur_posix) {
                gitignore_stack.push(scope);
                true
            } else {
                false
            }
        } else {
            false
        };

        for entry in entries {
            if *truncated {
                break;
            }
            if entry.name == ".git" {
                continue;
            }
            if !opts.include_hidden && entry.name.starts_with('.') {
                continue;
            }

            let child_posix = if cur_posix.is_empty() {
                entry.name.clone()
            } else {
                format!("{cur_posix}/{}", entry.name)
            };
            let is_dir = entry.kind == WorkspaceDirEntryKind::Dir;

            if opts.respect_gitignore && is_gitignored(gitignore_stack, &child_posix, is_dir) {
                continue;
            }

            if is_dir {
                if depth < max_depth
                    && let Ok(child_rel) = SkillRelPath::parse(&child_posix)
                {
                    self.walk_recursive(
                        Some(&child_rel),
                        &child_posix,
                        depth + 1,
                        max_depth,
                        max_files,
                        opts,
                        gitignore_stack,
                        out,
                        truncated,
                    );
                }
            } else if out.len() >= max_files {
                *truncated = true;
                break;
            } else {
                out.push(child_posix);
            }
        }

        if pushed_ignore {
            let _ = gitignore_stack.pop();
        }
    }

    fn read_dir_entries_confined(
        &self,
        rel: Option<&SkillRelPath>,
    ) -> Result<Vec<WorkspaceDirEntry>, WorkspaceFsError> {
        #[cfg(unix)]
        {
            self.read_dir_entries_unix(rel)
        }
        #[cfg(not(unix))]
        {
            self.read_dir_entries_non_unix(rel)
        }
    }

    #[cfg(unix)]
    fn read_dir_entries_unix(
        &self,
        rel: Option<&SkillRelPath>,
    ) -> Result<Vec<WorkspaceDirEntry>, WorkspaceFsError> {
        use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, openat, statat};

        let dir_fd = if let Some(r) = rel {
            let segments = collect_normal_segments(r)?;
            let mut owned: Option<std::os::fd::OwnedFd> = None;
            for seg in segments {
                let cur = owned.as_ref().unwrap_or(&self.root_fd);
                let next = openat(
                    cur,
                    seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| map_unix_open_dir_err(cur, seg, e))?;
                owned = Some(next);
            }
            match owned {
                Some(fd) => fd,
                None => openat(
                    &self.root_fd,
                    ".",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| WorkspaceFsError::Io(std::io::Error::from(e)))?,
            }
        } else {
            openat(
                &self.root_fd,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| WorkspaceFsError::Io(std::io::Error::from(e)))?
        };

        let dir =
            Dir::read_from(&dir_fd).map_err(|e| WorkspaceFsError::Io(std::io::Error::from(e)))?;
        let mut out = Vec::new();
        for entry in dir {
            let Ok(entry) = entry else {
                continue;
            };
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if name == "." || name == ".." {
                continue;
            }
            let Ok(st) = statat(&dir_fd, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            let kind = match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory => WorkspaceDirEntryKind::Dir,
                FileType::RegularFile => WorkspaceDirEntryKind::File,
                // Skip symlinks, FIFOs, sockets, and device nodes.
                _ => continue,
            };
            out.push(WorkspaceDirEntry {
                name: name.to_owned(),
                kind,
            });
        }
        Ok(out)
    }

    #[cfg(not(unix))]
    fn read_dir_entries_non_unix(
        &self,
        rel: Option<&SkillRelPath>,
    ) -> Result<Vec<WorkspaceDirEntry>, WorkspaceFsError> {
        let mut cur = self.root.clone();
        if let Some(r) = rel {
            for comp in r.as_path().components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(seg) => {
                        cur.push(seg);
                        let meta = std::fs::symlink_metadata(&cur)?;
                        if meta.file_type().is_symlink() {
                            return Err(WorkspaceFsError::SymlinkDisallowed);
                        }
                        if !meta.is_dir() {
                            return Err(WorkspaceFsError::NotADirectory);
                        }
                    }
                    _ => return Err(WorkspaceFsError::EmptyOrIllegalPath),
                }
            }
        }
        let canon = std::fs::canonicalize(&cur)?;
        if !canon.starts_with(&self.root) {
            return Err(WorkspaceFsError::OutsideRoot {
                path: cur.display().to_string(),
            });
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&canon)? {
            let Ok(entry) = entry else {
                continue;
            };
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let kind = if meta.is_dir() {
                WorkspaceDirEntryKind::Dir
            } else if meta.is_file() {
                WorkspaceDirEntryKind::File
            } else {
                continue;
            };
            out.push(WorkspaceDirEntry { name, kind });
        }
        Ok(out)
    }

    /// Reads a UTF-8 regular file inside the workspace root, refusing symlinks and NUL/binary
    /// contents and bounding reads to [`Self::max_read_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] when path validation fails, a symlink component is
    /// encountered, the file does not exist or is not a regular file, or the contents are
    /// binary / non-UTF-8.
    pub fn read_text(&self, raw_path: &str) -> Result<WorkspaceRead, WorkspaceFsError> {
        let rel = self.resolve_file_path(raw_path)?;
        let (mut bytes, truncated) = self
            .confined
            .read_file_capped(&rel, self.max_read_bytes)
            .map_err(map_skill_ws_error)?;

        if bytes.contains(&0) {
            return Err(WorkspaceFsError::BinaryOrInvalidUtf8);
        }

        let text = if truncated {
            match std::str::from_utf8(&bytes) {
                Ok(s) => s.to_owned(),
                Err(err) if err.error_len().is_none() => {
                    bytes.truncate(err.valid_up_to());
                    String::from_utf8(bytes).map_err(|_| WorkspaceFsError::BinaryOrInvalidUtf8)?
                }
                Err(_) => return Err(WorkspaceFsError::BinaryOrInvalidUtf8),
            }
        } else {
            String::from_utf8(bytes).map_err(|_| WorkspaceFsError::BinaryOrInvalidUtf8)?
        };

        Ok(WorkspaceRead {
            rel_path: rel,
            text,
            truncated,
        })
    }

    /// Atomically creates or overwrites a UTF-8 file inside the workspace root, creating
    /// missing parent directories inside the confined root while rejecting any symlink
    /// parent directory or symlink target file.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] on invalid paths, NUL bytes in `content`, symlinks,
    /// directory targets, or OS I/O errors.
    pub fn write_text_atomic(
        &self,
        raw_path: &str,
        content: &str,
    ) -> Result<SkillRelPath, WorkspaceFsError> {
        if content.as_bytes().contains(&0) {
            return Err(WorkspaceFsError::BinaryOrInvalidUtf8);
        }
        let rel = self.resolve_file_path(raw_path)?;
        self.write_rel_atomic(&rel, content.as_bytes())?;
        Ok(rel)
    }

    /// Performs an exact unique substring replacement on a workspace UTF-8 file and writes the
    /// result atomically.
    ///
    /// Fails closed when `old_text` is empty, missing, matches more than once, or when the
    /// file exceeds [`Self::max_read_bytes`], is binary, or traverses a symlink.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] if validation, read, match uniqueness, or atomic write fails.
    pub fn edit_text_atomic(
        &self,
        raw_path: &str,
        old_text: &str,
        new_text: &str,
    ) -> Result<EditOutcome, WorkspaceFsError> {
        if old_text.is_empty() {
            return Err(WorkspaceFsError::EmptyOldText);
        }
        if old_text.as_bytes().contains(&0) || new_text.as_bytes().contains(&0) {
            return Err(WorkspaceFsError::BinaryOrInvalidUtf8);
        }

        let read = self.read_text(raw_path)?;
        if read.truncated {
            return Err(WorkspaceFsError::FileTooLarge {
                path: read.rel_path.as_path().display().to_string(),
                max_bytes: self.max_read_bytes,
            });
        }

        let (effective_old, effective_new): (std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>) =
            if read.text.contains(old_text) {
                (
                    std::borrow::Cow::Borrowed(old_text),
                    std::borrow::Cow::Borrowed(new_text),
                )
            } else if read.text.contains("\r\n")
                && !old_text.contains("\r\n")
                && old_text.contains('\n')
            {
                // Preserve CRLF line endings when callers copy LF-normalized snippets from `read`.
                let crlf_old = old_text.replace('\n', "\r\n");
                let crlf_new = if new_text.contains("\r\n") {
                    new_text.to_owned()
                } else {
                    new_text.replace('\n', "\r\n")
                };
                (
                    std::borrow::Cow::Owned(crlf_old),
                    std::borrow::Cow::Owned(crlf_new),
                )
            } else {
                (
                    std::borrow::Cow::Borrowed(old_text),
                    std::borrow::Cow::Borrowed(new_text),
                )
            };

        let mut matches = read.text.match_indices(effective_old.as_ref());
        let Some((first_idx, _)) = matches.next() else {
            return Err(WorkspaceFsError::EditNoMatch {
                path: read.rel_path.as_path().display().to_string(),
            });
        };
        let extra_count = matches.count();
        if extra_count > 0 {
            return Err(WorkspaceFsError::EditAmbiguous {
                path: read.rel_path.as_path().display().to_string(),
                count: 1 + extra_count,
            });
        }

        let start_line = read.text[..first_idx]
            .bytes()
            .filter(|&b| b == b'\n')
            .count()
            + 1;
        let old_newlines = effective_old.bytes().filter(|&b| b == b'\n').count();
        let old_end_line = start_line + old_newlines;
        let new_line_count = if effective_new.is_empty() {
            0
        } else {
            effective_new.lines().count().max(1)
        };

        let mut updated =
            String::with_capacity(read.text.len() - effective_old.len() + effective_new.len());
        updated.push_str(&read.text[..first_idx]);
        updated.push_str(effective_new.as_ref());
        updated.push_str(&read.text[first_idx + effective_old.len()..]);

        self.write_rel_atomic(&read.rel_path, updated.as_bytes())?;

        Ok(EditOutcome {
            rel_path: read.rel_path,
            start_line,
            old_end_line,
            new_line_count,
            total_bytes: updated.len(),
        })
    }

    fn write_rel_atomic(&self, rel: &SkillRelPath, bytes: &[u8]) -> Result<(), WorkspaceFsError> {
        #[cfg(unix)]
        {
            self.write_rel_atomic_unix(rel, bytes)
        }
        #[cfg(not(unix))]
        {
            self.write_rel_atomic_non_unix(rel, bytes)
        }
    }

    #[cfg(unix)]
    fn write_rel_atomic_unix(
        &self,
        rel: &SkillRelPath,
        bytes: &[u8],
    ) -> Result<(), WorkspaceFsError> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags, mkdirat, openat, renameat, statat};

        let segments = collect_normal_segments(rel)?;
        let Some((leaf, parents)) = segments.split_last() else {
            return Err(WorkspaceFsError::NotAFile);
        };

        let dir_mode = Mode::RUSR
            | Mode::WUSR
            | Mode::XUSR
            | Mode::RGRP
            | Mode::XGRP
            | Mode::ROTH
            | Mode::XOTH;
        let mut owned_parent: Option<std::os::fd::OwnedFd> = None;
        for seg in parents {
            let cur = owned_parent.as_ref().unwrap_or(&self.root_fd);
            let next_fd = match openat(
                cur,
                *seg,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::NOENT) => {
                    match mkdirat(cur, *seg, dir_mode) {
                        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                        Err(e) => return Err(map_unix_dir_err(cur, seg, e)),
                    }
                    openat(
                        cur,
                        *seg,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| map_unix_dir_err(cur, seg, e))?
                }
                Err(e) => return Err(map_unix_dir_err(cur, seg, e)),
            };
            owned_parent = Some(next_fd);
        }

        let parent_fd = owned_parent.as_ref().unwrap_or(&self.root_fd);

        let target_mode = match statat(parent_fd, *leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                let ft = FileType::from_raw_mode(st.st_mode);
                if ft == FileType::Symlink {
                    return Err(WorkspaceFsError::SymlinkDisallowed);
                }
                if ft != FileType::RegularFile {
                    return Err(WorkspaceFsError::NotAFile);
                }
                let existing_mode =
                    Mode::from_raw_mode(st.st_mode) & (Mode::RWXU | Mode::RWXG | Mode::RWXO);
                if existing_mode.is_empty() {
                    Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH
                } else {
                    existing_mode
                }
            }
            Err(rustix::io::Errno::NOENT) => Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH,
            Err(e) => return Err(WorkspaceFsError::Io(std::io::Error::from(e))),
        };

        let mut tmp_name = String::new();
        let mut tmp_fd = None;
        for _ in 0..32 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            tmp_name = format!(".allen-tmp-{}-{seq}", std::process::id());
            match openat(
                parent_fd,
                &tmp_name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                target_mode,
            ) {
                Ok(fd) => {
                    tmp_fd = Some(fd);
                    break;
                }
                Err(rustix::io::Errno::EXIST) => continue,
                Err(e) => return Err(WorkspaceFsError::Io(std::io::Error::from(e))),
            }
        }
        let fd = tmp_fd.ok_or_else(|| {
            WorkspaceFsError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to allocate unique temporary file inside workspace",
            ))
        })?;

        struct TempCleanup<'a> {
            dir: &'a std::os::fd::OwnedFd,
            name: &'a str,
            armed: bool,
        }
        impl Drop for TempCleanup<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let _ = rustix::fs::unlinkat(self.dir, self.name, AtFlags::empty());
                }
            }
        }

        let mut cleanup = TempCleanup {
            dir: parent_fd,
            name: &tmp_name,
            armed: true,
        };

        let mut file = std::fs::File::from(fd);
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);

        // Re-check target right before rename so a concurrent symlink replacement fails closed.
        match statat(parent_fd, *leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
                return Err(WorkspaceFsError::SymlinkDisallowed);
            }
            Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
                return Err(WorkspaceFsError::NotAFile);
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(WorkspaceFsError::Io(std::io::Error::from(e))),
        }

        renameat(parent_fd, &tmp_name, parent_fd, *leaf)
            .map_err(|e| WorkspaceFsError::Io(std::io::Error::from(e)))?;
        cleanup.armed = false;
        Ok(())
    }

    #[cfg(not(unix))]
    fn write_rel_atomic_non_unix(
        &self,
        rel: &SkillRelPath,
        bytes: &[u8],
    ) -> Result<(), WorkspaceFsError> {
        let mut segments: Vec<&std::ffi::OsStr> = Vec::new();
        for comp in rel.as_path().components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => segments.push(seg),
                _ => return Err(WorkspaceFsError::EmptyOrIllegalPath),
            }
        }
        let Some((leaf, parents)) = segments.split_last() else {
            return Err(WorkspaceFsError::NotAFile);
        };

        let mut cur = self.root.clone();
        for seg in parents {
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(WorkspaceFsError::SymlinkDisallowed);
                    }
                    if !meta.is_dir() {
                        return Err(WorkspaceFsError::NotAFile);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir(&cur)?;
                }
                Err(e) => return Err(WorkspaceFsError::Io(e)),
            }
        }

        let canon_parent = std::fs::canonicalize(&cur)?;
        if !canon_parent.starts_with(&self.root) {
            return Err(WorkspaceFsError::OutsideRoot {
                path: cur.display().to_string(),
            });
        }
        let target = canon_parent.join(leaf);
        match std::fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(WorkspaceFsError::SymlinkDisallowed);
                }
                if !meta.is_file() {
                    return Err(WorkspaceFsError::NotAFile);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(WorkspaceFsError::Io(e)),
        }

        let mut tmp = tempfile::Builder::new()
            .prefix(".allen-tmp-")
            .tempfile_in(&canon_parent)?;
        tmp.as_file_mut().write_all(bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&target).map_err(|e| e.error)?;
        Ok(())
    }
}

fn contains_parent_dir(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn clean_lexical_abs(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

fn map_skill_ws_error(err: SkillWorkspaceError) -> WorkspaceFsError {
    let msg = err.to_string();
    if msg.contains("symlink") {
        WorkspaceFsError::SymlinkDisallowed
    } else if msg.contains("not a regular file") || msg.contains("not a directory") {
        WorkspaceFsError::NotAFile
    } else {
        WorkspaceFsError::Workspace(err)
    }
}

#[cfg(unix)]
fn collect_normal_segments(rel: &SkillRelPath) -> Result<Vec<&std::ffi::OsStr>, WorkspaceFsError> {
    let mut out = Vec::new();
    for comp in rel.as_path().components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            _ => return Err(WorkspaceFsError::EmptyOrIllegalPath),
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn map_unix_dir_err(
    parent_fd: &std::os::fd::OwnedFd,
    seg: &std::ffi::OsStr,
    err: rustix::io::Errno,
) -> WorkspaceFsError {
    if err == rustix::io::Errno::LOOP {
        return WorkspaceFsError::SymlinkDisallowed;
    }
    if err == rustix::io::Errno::NOTDIR {
        if let Ok(st) = rustix::fs::statat(parent_fd, seg, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            && rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Symlink
        {
            return WorkspaceFsError::SymlinkDisallowed;
        }
        return WorkspaceFsError::NotAFile;
    }
    WorkspaceFsError::Io(std::io::Error::from(err))
}

#[cfg(unix)]
fn map_unix_open_dir_err(
    parent_fd: &std::os::fd::OwnedFd,
    seg: &std::ffi::OsStr,
    err: rustix::io::Errno,
) -> WorkspaceFsError {
    if err == rustix::io::Errno::LOOP {
        return WorkspaceFsError::SymlinkDisallowed;
    }
    if err == rustix::io::Errno::NOTDIR {
        if let Ok(st) = rustix::fs::statat(parent_fd, seg, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            && rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Symlink
        {
            return WorkspaceFsError::SymlinkDisallowed;
        }
        return WorkspaceFsError::NotADirectory;
    }
    WorkspaceFsError::Io(std::io::Error::from(err))
}

fn rel_to_posix(rel: &SkillRelPath) -> String {
    let mut parts = Vec::new();
    for comp in rel.as_path().components() {
        if let Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

#[derive(Clone, Debug)]
struct GitignoreScope {
    base_dir: String,
    rules: Vec<GitignoreRule>,
}

#[derive(Clone, Debug)]
struct GitignoreRule {
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

fn parse_gitignore(content: &str) -> Vec<GitignoreRule> {
    let mut rules = Vec::new();
    for raw_line in content.lines() {
        let line = trim_trailing_unescaped_spaces(raw_line.trim_end_matches('\r'));
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (negated, rest) = if let Some(stripped) = line.strip_prefix('!') {
            (true, stripped)
        } else if let Some(stripped) = line
            .strip_prefix("\\#")
            .or_else(|| line.strip_prefix("\\!"))
        {
            // Keep escaped leading '#' or '!' literally.
            let literal = &line[1..];
            let _ = stripped;
            (false, literal)
        } else {
            (false, line)
        };
        if rest.is_empty() {
            continue;
        }
        let (dir_only, rest) = match rest.strip_suffix('/') {
            Some(stripped) => (true, stripped),
            None => (false, rest),
        };
        if rest.is_empty() {
            continue;
        }
        let (leading_slash, rest) = match rest.strip_prefix('/') {
            Some(stripped) => (true, stripped),
            None => (false, rest),
        };
        if rest.is_empty() {
            continue;
        }
        let anchored = leading_slash || rest.contains('/');
        rules.push(GitignoreRule {
            pattern: rest.to_owned(),
            negated,
            dir_only,
            anchored,
        });
    }
    rules
}

fn trim_trailing_unescaped_spaces(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        if end >= 2 && bytes[end - 2] == b'\\' {
            break;
        }
        end -= 1;
    }
    &s[..end]
}

fn is_gitignored(stack: &[GitignoreScope], rel_posix: &str, is_dir: bool) -> bool {
    let mut ignored = false;
    for scope in stack {
        let local = if scope.base_dir.is_empty() {
            rel_posix
        } else if let Some(rest) = rel_posix.strip_prefix(&scope.base_dir) {
            if let Some(after_slash) = rest.strip_prefix('/') {
                after_slash
            } else {
                continue;
            }
        } else {
            continue;
        };
        let basename = local.rsplit('/').next().unwrap_or(local);
        for rule in &scope.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let matched = if rule.anchored {
                path_glob_match(&rule.pattern, local)
            } else {
                segment_glob_match(&rule.pattern, basename) || path_glob_match(&rule.pattern, local)
            };
            if matched {
                ignored = !rule.negated;
            }
        }
    }
    ignored
}

/// Matches a workspace-relative POSIX path (`src/auth/mod.rs`) against a glob pattern supporting
/// `*` (within a single path segment), `?`, character classes (`[a-z]`, `[!0-9]`), and `**`
/// (zero or more path segments).
///
/// Patterns without `/` match either the file basename or the full relative path.
#[must_use]
pub fn path_glob_match(pattern: &str, path: &str) -> bool {
    let pat = pattern
        .trim()
        .trim_start_matches("./")
        .trim_start_matches('/');
    if pat.is_empty() {
        return false;
    }
    if !pat.contains('/') && !pat.contains("**") {
        let basename = path.rsplit('/').next().unwrap_or(path);
        return segment_glob_match(pat, basename) || segment_glob_match(pat, path);
    }
    let pat_segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
    let path_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    let (m, n) = (pat.len(), path.len());
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;
    for i in (0..m).rev() {
        if pat[i] == "**" {
            dp[i][n] = dp[i + 1][n];
        }
    }
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = if pat[i] == "**" {
                dp[i + 1][j] || dp[i][j + 1]
            } else {
                segment_glob_match(pat[i], path[j]) && dp[i + 1][j + 1]
            };
        }
    }
    dp[0][0]
}

/// Matches a single path segment (no `/`) against a glob pattern with `*`, `?`, and `[...]` classes.
#[must_use]
pub fn segment_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_chars_match(&p, &t)
}

fn glob_chars_match(p: &[char], t: &[char]) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(p, pi, t[ti]) {
                if matched {
                    pi = next_pi;
                    ti += 1;
                } else if let Some(sp) = star_pi {
                    pi = sp + 1;
                    star_ti += 1;
                    ti = star_ti;
                } else {
                    return false;
                }
            } else if p[pi] == t[ti] {
                pi += 1;
                ti += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut idx = start + 1;
    if idx >= p.len() {
        return None;
    }
    let negated = p[idx] == '!' || p[idx] == '^';
    if negated {
        idx += 1;
    }
    let mut matched = false;
    let mut first = true;
    while idx < p.len() {
        if p[idx] == ']' && !first {
            let result = if negated { !matched } else { matched };
            return Some((result, idx + 1));
        }
        first = false;
        if idx + 2 < p.len() && p[idx + 1] == '-' && p[idx + 2] != ']' {
            let lo = p[idx];
            let hi = p[idx + 2];
            if ch >= lo && ch <= hi {
                matched = true;
            }
            idx += 3;
        } else {
            if p[idx] == ch {
                matched = true;
            }
            idx += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_relative_and_in_root_absolute_paths_while_rejecting_escapes() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "top-secret").unwrap();

        let fs = WorkspaceFs::open(ws.path()).unwrap();
        fs.write_text_atomic("nested/hello.txt", "line1\nline2\n")
            .unwrap();

        let rel_read = fs.read_text("nested/hello.txt").unwrap();
        assert_eq!(rel_read.text, "line1\nline2\n");

        let abs_in = ws.path().join("nested/hello.txt");
        let abs_read = fs.read_text(abs_in.to_str().unwrap()).unwrap();
        assert_eq!(abs_read.text, "line1\nline2\n");

        let canon_in = fs.root().join("nested/hello.txt");
        assert!(fs.read_text(canon_in.to_str().unwrap()).is_ok());

        assert!(matches!(
            fs.read_text("../secret.txt"),
            Err(WorkspaceFsError::PathTraversal)
        ));
        assert!(matches!(
            fs.read_text("nested/../../secret.txt"),
            Err(WorkspaceFsError::PathTraversal)
        ));
        assert!(matches!(
            fs.read_text(outside.path().join("secret.txt").to_str().unwrap()),
            Err(WorkspaceFsError::OutsideRoot { .. })
        ));
        assert!(matches!(
            fs.write_text_atomic("../evil.txt", "nope"),
            Err(WorkspaceFsError::PathTraversal)
        ));
        assert!(matches!(
            fs.write_text_atomic(outside.path().join("evil.txt").to_str().unwrap(), "nope"),
            Err(WorkspaceFsError::OutsideRoot { .. })
        ));
        assert!(matches!(fs.read_text("."), Err(WorkspaceFsError::NotAFile)));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_file_and_symlink_parent_on_read_write_and_edit() {
        use std::os::unix::fs::symlink;

        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("secret.txt");
        std::fs::write(&outside_file, "secret-data\n").unwrap();

        symlink(&outside_file, ws.path().join("link_file.txt")).unwrap();
        symlink(outside.path(), ws.path().join("link_dir")).unwrap();

        let fs = WorkspaceFs::open(ws.path()).unwrap();

        assert!(matches!(
            fs.read_text("link_file.txt"),
            Err(WorkspaceFsError::SymlinkDisallowed)
        ));
        assert!(matches!(
            fs.write_text_atomic("link_file.txt", "overwrite"),
            Err(WorkspaceFsError::SymlinkDisallowed)
        ));
        assert!(matches!(
            fs.edit_text_atomic("link_file.txt", "secret", "hacked"),
            Err(WorkspaceFsError::SymlinkDisallowed)
        ));

        assert!(matches!(
            fs.read_text("link_dir/secret.txt"),
            Err(WorkspaceFsError::SymlinkDisallowed)
        ));
        assert!(matches!(
            fs.write_text_atomic("link_dir/new.txt", "escape"),
            Err(WorkspaceFsError::SymlinkDisallowed)
        ));
        assert!(matches!(
            fs.edit_text_atomic("link_dir/secret.txt", "secret", "hacked"),
            Err(WorkspaceFsError::SymlinkDisallowed)
        ));

        // Absolute path traversing through an in-workspace symlink must also fail closed.
        let abs_through_link = ws.path().join("link_dir/secret.txt");
        assert!(matches!(
            fs.read_text(abs_through_link.to_str().unwrap()),
            Err(WorkspaceFsError::SymlinkDisallowed)
        ));

        // Verify outside file remained untouched.
        assert_eq!(
            std::fs::read_to_string(&outside_file).unwrap(),
            "secret-data\n"
        );
    }

    #[test]
    fn rejects_nul_binary_and_ambiguous_or_missing_edits_without_mutating_file() {
        let ws = tempfile::tempdir().unwrap();
        let fs = WorkspaceFs::open(ws.path()).unwrap();

        std::fs::write(ws.path().join("bin.dat"), b"abc\0def").unwrap();
        assert!(matches!(
            fs.read_text("bin.dat"),
            Err(WorkspaceFsError::BinaryOrInvalidUtf8)
        ));
        assert!(matches!(
            fs.write_text_atomic("bad.txt", "hi\0there"),
            Err(WorkspaceFsError::BinaryOrInvalidUtf8)
        ));

        fs.write_text_atomic("code.rs", "fn a() {}\nfn a() {}\n")
            .unwrap();
        assert!(matches!(
            fs.edit_text_atomic("code.rs", "", "x"),
            Err(WorkspaceFsError::EmptyOldText)
        ));
        assert!(matches!(
            fs.edit_text_atomic("code.rs", "missing()", "x"),
            Err(WorkspaceFsError::EditNoMatch { .. })
        ));
        assert!(matches!(
            fs.edit_text_atomic("code.rs", "fn a() {}", "fn b() {}"),
            Err(WorkspaceFsError::EditAmbiguous { count: 2, .. })
        ));
        // File remained completely unmodified.
        assert_eq!(
            fs.read_text("code.rs").unwrap().text,
            "fn a() {}\nfn a() {}\n"
        );

        // Unique edit succeeds and reports line range.
        fs.write_text_atomic("unique.rs", "alpha\nbeta\ngamma\n")
            .unwrap();
        let outcome = fs
            .edit_text_atomic("unique.rs", "beta", "BETA\nBETA2")
            .unwrap();
        assert_eq!(outcome.start_line, 2);
        assert_eq!(outcome.old_end_line, 2);
        assert_eq!(outcome.new_line_count, 2);
        assert_eq!(
            fs.read_text("unique.rs").unwrap().text,
            "alpha\nBETA\nBETA2\ngamma\n"
        );
    }

    #[test]
    fn enforces_read_cap_with_utf8_boundary_and_blocks_oversized_edit() {
        let ws = tempfile::tempdir().unwrap();
        let fs = WorkspaceFs::open(ws.path())
            .unwrap()
            .with_max_read_bytes(10);
        // '🚀' is 4 bytes; "12345678🚀" is 12 bytes, so cap 10 splits '🚀'.
        fs.write_text_atomic("utf8.txt", "12345678🚀!").unwrap();
        let r = fs.read_text("utf8.txt").unwrap();
        assert!(r.truncated);
        assert_eq!(r.text, "12345678");
        assert!(matches!(
            fs.edit_text_atomic("utf8.txt", "1234", "abcd"),
            Err(WorkspaceFsError::FileTooLarge { .. })
        ));
    }

    #[test]
    fn list_dir_sorts_dirs_then_files_respects_hidden_and_truncates() {
        let ws = tempfile::tempdir().unwrap();
        let fs = WorkspaceFs::open(ws.path()).unwrap();
        fs.write_text_atomic("src/lib.rs", "pub fn a() {}\n")
            .unwrap();
        fs.write_text_atomic("Cargo.toml", "[package]\n").unwrap();
        fs.write_text_atomic(".env.example", "FOO=bar\n").unwrap();
        fs.write_text_atomic(".git/HEAD", "ref: refs/heads/main\n")
            .unwrap();

        let root_listing = fs.list_dir("", false, 50).unwrap();
        assert!(!root_listing.truncated);
        assert_eq!(
            root_listing.entries,
            vec![
                WorkspaceDirEntry {
                    name: "src".to_owned(),
                    kind: WorkspaceDirEntryKind::Dir,
                },
                WorkspaceDirEntry {
                    name: "Cargo.toml".to_owned(),
                    kind: WorkspaceDirEntryKind::File,
                },
            ]
        );

        let with_hidden = fs.list_dir(".", true, 50).unwrap();
        assert!(with_hidden.entries.iter().any(|e| e.name == ".env.example"));
        // .git is always skipped even when include_hidden=true.
        assert!(!with_hidden.entries.iter().any(|e| e.name == ".git"));

        let limited = fs.list_dir(".", false, 1).unwrap();
        assert!(limited.truncated);
        assert_eq!(limited.entries.len(), 1);
        assert_eq!(limited.entries[0].name, "src");

        // Non-directory fails closed.
        assert!(matches!(
            fs.list_dir("Cargo.toml", false, 10),
            Err(WorkspaceFsError::NotADirectory)
        ));
        assert!(matches!(
            fs.list_dir("../outside", false, 10),
            Err(WorkspaceFsError::PathTraversal)
        ));
    }

    #[test]
    fn walk_files_respects_root_and_nested_gitignore_and_caps() {
        let ws = tempfile::tempdir().unwrap();
        let fs = WorkspaceFs::open(ws.path()).unwrap();
        fs.write_text_atomic(".gitignore", "target/\n*.log\n!keep.log\n")
            .unwrap();
        fs.write_text_atomic("src/.gitignore", "generated.rs\n")
            .unwrap();
        fs.write_text_atomic("src/lib.rs", "pub fn ok() {}\n")
            .unwrap();
        fs.write_text_atomic("src/generated.rs", "// gen\n")
            .unwrap();
        fs.write_text_atomic("target/debug/bin", "skip\n").unwrap();
        fs.write_text_atomic("debug.log", "ignored\n").unwrap();
        fs.write_text_atomic("keep.log", "kept\n").unwrap();
        fs.write_text_atomic(".git/config", "[core]\n").unwrap();

        let walk = fs.walk_files(".", WalkOptions::default()).unwrap();
        assert!(!walk.truncated);
        assert_eq!(walk.files, vec!["keep.log", "src/lib.rs"]);

        let walk_all = fs
            .walk_files(
                ".",
                WalkOptions {
                    include_hidden: true,
                    respect_gitignore: false,
                    max_files: 100,
                    max_depth: None,
                },
            )
            .unwrap();
        assert!(walk_all.files.contains(&"target/debug/bin".to_owned()));
        assert!(walk_all.files.contains(&"src/generated.rs".to_owned()));
        assert!(!walk_all.files.iter().any(|f| f.starts_with(".git/")));

        let capped = fs
            .walk_files(
                ".",
                WalkOptions {
                    max_files: 1,
                    ..WalkOptions::default()
                },
            )
            .unwrap();
        assert!(capped.truncated);
        assert_eq!(capped.files.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn list_dir_and_walk_files_refuse_and_skip_symlinks() {
        use std::os::unix::fs::symlink;

        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "top-secret\n").unwrap();
        symlink(outside.path(), ws.path().join("escape_dir")).unwrap();
        symlink(
            outside.path().join("secret.txt"),
            ws.path().join("escape_file.txt"),
        )
        .unwrap();

        let fs = WorkspaceFs::open(ws.path()).unwrap();
        fs.write_text_atomic("safe.txt", "safe\n").unwrap();

        // Direct listing or walk targeting a symlink directory fails closed.
        assert!(matches!(
            fs.list_dir("escape_dir", true, 50),
            Err(WorkspaceFsError::SymlinkDisallowed)
        ));
        assert!(matches!(
            fs.walk_files("escape_dir", WalkOptions::default()),
            Err(WorkspaceFsError::SymlinkDisallowed)
        ));

        // Listing or walking root silently skips symlink entries and never descends into them.
        let listing = fs.list_dir(".", true, 50).unwrap();
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].name, "safe.txt");

        let walk = fs.walk_files(".", WalkOptions::default()).unwrap();
        assert_eq!(walk.files, vec!["safe.txt"]);
    }

    #[test]
    fn path_glob_match_handles_wildcards_double_star_and_char_classes() {
        assert!(path_glob_match("*.rs", "src/auth/mod.rs"));
        assert!(!path_glob_match("*.ts", "src/auth/mod.rs"));
        assert!(path_glob_match("src/**/*.rs", "src/auth/mod.rs"));
        assert!(path_glob_match("src/**/*.rs", "src/lib.rs"));
        assert!(!path_glob_match("src/**/*.rs", "tests/lib.rs"));
        assert!(path_glob_match("file[0-9].txt", "dir/file7.txt"));
        assert!(!path_glob_match("file[!0-9].txt", "dir/file7.txt"));
        assert!(path_glob_match("file[!0-9].txt", "dir/filea.txt"));
    }
}
