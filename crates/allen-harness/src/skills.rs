//! Profile instruction loading, recursive skill discovery, and the read-only `read_skill` tool.
//!
//! Loads base instruction settings from `<agent_dir>/settings.json`, discovers skills from
//! trusted profile directories (following curated symlinks while preventing cycles) and
//! workspace `.agents/skills/` directories (confined through [`SkillWorkspace`]), and exposes
//! [`ReadSkillTool`] so an agent reads `SKILL.md` and companion files safely inside each
//! skill directory.

use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_runtime::tools::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use thiserror::Error;
use tokio::sync::watch;

/// Validation or containment error returned by [`SkillRelPath`] and [`SkillWorkspace`].
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct SkillWorkspaceError(String);

impl SkillWorkspaceError {
    /// Constructs a [`SkillWorkspaceError`] with a human-readable diagnostic message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Single directory entry returned by [`SkillWorkspace::read_dir_entries`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillDirEntry {
    /// Validated UTF-8 file name within the scanned directory.
    pub name: String,
    /// `true` when the entry is a regular directory (never a symlink).
    pub is_dir: bool,
}

/// Validated relative path inside a workspace or skill directory (`..`, absolute paths,
/// backslashes, NUL bytes, and Windows drive prefixes rejected).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillRelPath(PathBuf);

impl SkillRelPath {
    /// Parses a caller-supplied relative path string into a [`SkillRelPath`].
    ///
    /// # Errors
    ///
    /// Returns [`SkillWorkspaceError`] when `raw` is empty, contains NUL or backslash bytes,
    /// begins with `/` or a Windows drive prefix, or contains `..` components.
    pub fn parse(raw: &str) -> Result<Self, SkillWorkspaceError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\\') {
            return Err(SkillWorkspaceError::new(
                "invalid empty or illegal skill path",
            ));
        }
        let bytes = trimmed.as_bytes();
        if (bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic())
            || trimmed.starts_with('/')
        {
            return Err(SkillWorkspaceError::new(
                "skill path must be relative to its root directory",
            ));
        }
        let mut normalized = PathBuf::new();
        for comp in Path::new(trimmed).components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => normalized.push(seg),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(SkillWorkspaceError::new(
                        "skill path cannot traverse above its root directory",
                    ));
                }
            }
        }
        if normalized.as_os_str().is_empty() {
            normalized.push(".");
        }
        Ok(Self(normalized))
    }

    /// Appends one validated child path segment to this relative path.
    ///
    /// # Errors
    ///
    /// Returns [`SkillWorkspaceError`] when `segment` is empty, `.` or `..`, or contains
    /// path separators or control characters.
    pub fn join_segment(&self, segment: &str) -> Result<Self, SkillWorkspaceError> {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.contains('/')
            || segment.contains('\\')
            || segment.contains('\0')
        {
            return Err(SkillWorkspaceError::new("invalid child path segment"));
        }
        let mut next = if self.0 == Path::new(".") {
            PathBuf::new()
        } else {
            self.0.clone()
        };
        next.push(segment);
        Ok(Self(next))
    }

    /// Returns the underlying validated relative [`Path`].
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Abstract read-only directory and file interface for confined workspace skill discovery.
pub trait SkillWorkspace: Send + Sync {
    /// Resolves and canonicalizes a non-symlinked directory at `rel` inside the workspace.
    ///
    /// # Errors
    ///
    /// Returns [`SkillWorkspaceError`] when `rel` traverses a symlink, escapes the workspace,
    /// or is not a directory.
    fn resolve_canonical_dir(&self, rel: &SkillRelPath) -> Result<PathBuf, SkillWorkspaceError>;

    /// Lists regular files and directories directly inside `rel` without following symlinks.
    ///
    /// # Errors
    ///
    /// Returns [`SkillWorkspaceError`] when `rel` cannot be opened or traverses a symlink.
    fn read_dir_entries(
        &self,
        rel: &SkillRelPath,
    ) -> Result<Vec<SkillDirEntry>, SkillWorkspaceError>;

    /// Reads at most `max_bytes` UTF-8 bytes from a regular file at `rel`, returning `(bytes, truncated)`.
    ///
    /// # Errors
    ///
    /// Returns [`SkillWorkspaceError`] when `rel` traverses a symlink, escapes the workspace,
    /// or is not a regular file.
    fn read_file_capped(
        &self,
        rel: &SkillRelPath,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, bool), SkillWorkspaceError>;
}

/// Kernel-enforced `#![forbid(unsafe_code)]` [`SkillWorkspace`] confining reads inside a
/// canonical root via `openat` + `O_NOFOLLOW` on Unix (and `std::fs::symlink_metadata` on
/// non-Unix targets).
#[derive(Clone, Debug)]
pub struct ConfinedFsWorkspace {
    root: PathBuf,
    #[cfg(unix)]
    root_fd: Arc<std::os::fd::OwnedFd>,
}

#[cfg(unix)]
fn map_unix_open_err(
    parent_fd: &std::os::fd::OwnedFd,
    seg: &std::ffi::OsStr,
    err: rustix::io::Errno,
) -> SkillWorkspaceError {
    if err == rustix::io::Errno::LOOP {
        return SkillWorkspaceError::new("symlinks are disallowed inside workspace skill paths");
    }
    if err == rustix::io::Errno::NOTDIR {
        if let Ok(st) = rustix::fs::statat(parent_fd, seg, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            && rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Symlink
        {
            return SkillWorkspaceError::new(
                "symlinks are disallowed inside workspace skill paths",
            );
        }
        return SkillWorkspaceError::new("path is not a directory");
    }
    SkillWorkspaceError::new(err.to_string())
}

#[cfg(unix)]
fn collect_normal_segments(
    rel: &SkillRelPath,
) -> Result<Vec<&std::ffi::OsStr>, SkillWorkspaceError> {
    let mut out = Vec::new();
    for comp in rel.as_path().components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            _ => return Err(SkillWorkspaceError::new("unsupported path component")),
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn open_dir_segments(
    root_fd: &std::os::fd::OwnedFd,
    segments: &[&std::ffi::OsStr],
) -> Result<std::os::fd::OwnedFd, SkillWorkspaceError> {
    use rustix::fs::{Mode, OFlags, openat};

    let mut owned: Option<std::os::fd::OwnedFd> = None;
    for seg in segments {
        let parent = owned.as_ref().unwrap_or(root_fd);
        owned = Some(
            openat(
                parent,
                *seg,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| map_unix_open_err(parent, seg, err))?,
        );
    }
    match owned {
        Some(fd) => Ok(fd),
        None => openat(
            root_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| SkillWorkspaceError::new(e.to_string())),
    }
}

impl ConfinedFsWorkspace {
    /// Pins `root` as a canonical directory for confined symlink-free reads.
    ///
    /// # Errors
    ///
    /// Returns [`SkillWorkspaceError`] if `root` does not exist or is not a directory.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, SkillWorkspaceError> {
        let canon = std::fs::canonicalize(root.as_ref())
            .map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
        #[cfg(unix)]
        {
            let fd = rustix::fs::open(
                &canon,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|e| {
                if e == rustix::io::Errno::NOTDIR {
                    SkillWorkspaceError::new("skill workspace root is not a directory")
                } else {
                    SkillWorkspaceError::new(e.to_string())
                }
            })?;
            Ok(Self {
                root: canon,
                root_fd: Arc::new(fd),
            })
        }
        #[cfg(not(unix))]
        {
            let meta =
                std::fs::metadata(&canon).map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
            if !meta.is_dir() {
                return Err(SkillWorkspaceError::new(
                    "skill workspace root is not a directory",
                ));
            }
            Ok(Self { root: canon })
        }
    }

    #[cfg(not(unix))]
    fn walk_no_symlink(
        &self,
        rel: &SkillRelPath,
        expect_dir: bool,
    ) -> Result<PathBuf, SkillWorkspaceError> {
        let mut cur = self.root.clone();
        let mut meta =
            std::fs::symlink_metadata(&cur).map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
        for comp in rel.as_path().components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    cur.push(seg);
                    meta = std::fs::symlink_metadata(&cur)
                        .map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
                    if meta.file_type().is_symlink() {
                        return Err(SkillWorkspaceError::new(
                            "symlinks are disallowed inside workspace skill paths",
                        ));
                    }
                }
                _ => {
                    return Err(SkillWorkspaceError::new("unsupported path component"));
                }
            }
        }
        if expect_dir && !meta.is_dir() {
            return Err(SkillWorkspaceError::new("path is not a directory"));
        }
        if !expect_dir && !meta.is_file() {
            return Err(SkillWorkspaceError::new("path is not a regular file"));
        }
        let canon =
            std::fs::canonicalize(&cur).map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
        if !canon.starts_with(&self.root) {
            return Err(SkillWorkspaceError::new(
                "resolved path escaped confined workspace root",
            ));
        }
        Ok(canon)
    }
}

impl SkillWorkspace for ConfinedFsWorkspace {
    fn resolve_canonical_dir(&self, rel: &SkillRelPath) -> Result<PathBuf, SkillWorkspaceError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;

            let segments = collect_normal_segments(rel)?;
            let dir_fd = open_dir_segments(&self.root_fd, &segments)?;
            let fd_stat =
                rustix::fs::fstat(&dir_fd).map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
            let mut cur = self.root.clone();
            for seg in &segments {
                cur.push(seg);
            }
            let canon =
                std::fs::canonicalize(&cur).map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
            if !canon.starts_with(&self.root) {
                return Err(SkillWorkspaceError::new(
                    "resolved path escaped confined workspace root",
                ));
            }
            let canon_meta =
                std::fs::metadata(&canon).map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
            if i128::from(canon_meta.dev()) != i128::from(fd_stat.st_dev)
                || i128::from(canon_meta.ino()) != i128::from(fd_stat.st_ino)
            {
                return Err(SkillWorkspaceError::new(
                    "resolved directory changed concurrently or escaped confined root",
                ));
            }
            Ok(canon)
        }
        #[cfg(not(unix))]
        {
            self.walk_no_symlink(rel, true)
        }
    }

    fn read_dir_entries(
        &self,
        rel: &SkillRelPath,
    ) -> Result<Vec<SkillDirEntry>, SkillWorkspaceError> {
        #[cfg(unix)]
        {
            let segments = collect_normal_segments(rel)?;
            let dir_fd = open_dir_segments(&self.root_fd, &segments)?;
            let dir = rustix::fs::Dir::read_from(&dir_fd)
                .map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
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
                let Ok(st) = rustix::fs::statat(
                    &dir_fd,
                    entry.file_name(),
                    rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                ) else {
                    continue;
                };
                let is_dir = rustix::fs::FileType::from_raw_mode(st.st_mode)
                    == rustix::fs::FileType::Directory;
                out.push(SkillDirEntry {
                    name: name.to_owned(),
                    is_dir,
                });
            }
            Ok(out)
        }
        #[cfg(not(unix))]
        {
            let dir = self.walk_no_symlink(rel, true)?;
            let entries =
                std::fs::read_dir(&dir).map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
            let mut out = Vec::new();
            for entry in entries.flatten() {
                let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                let is_dir = !meta.file_type().is_symlink() && meta.is_dir();
                if let Some(name) = entry.file_name().to_str() {
                    out.push(SkillDirEntry {
                        name: name.to_owned(),
                        is_dir,
                    });
                }
            }
            Ok(out)
        }
    }

    fn read_file_capped(
        &self,
        rel: &SkillRelPath,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, bool), SkillWorkspaceError> {
        #[cfg(unix)]
        let mut file = {
            let segments = collect_normal_segments(rel)?;
            let Some((leaf, parents)) = segments.split_last() else {
                return Err(SkillWorkspaceError::new("path is not a regular file"));
            };
            let parent_fd = open_dir_segments(&self.root_fd, parents)?;
            let file_fd = rustix::fs::openat(
                &parent_fd,
                *leaf,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|e| {
                if e == rustix::io::Errno::LOOP {
                    SkillWorkspaceError::new("symlinks are disallowed inside workspace skill paths")
                } else {
                    SkillWorkspaceError::new(e.to_string())
                }
            })?;
            let st =
                rustix::fs::fstat(&file_fd).map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
            if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile
            {
                return Err(SkillWorkspaceError::new("path is not a regular file"));
            }
            std::fs::File::from(file_fd)
        };
        #[cfg(not(unix))]
        let mut file = {
            let file_path = self.walk_no_symlink(rel, false)?;
            std::fs::File::open(&file_path).map_err(|e| SkillWorkspaceError::new(e.to_string()))?
        };
        let mut buf = Vec::new();
        file.by_ref()
            .take((max_bytes.saturating_add(1)) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| SkillWorkspaceError::new(e.to_string()))?;
        let truncated = buf.len() > max_bytes;
        if truncated {
            buf.truncate(max_bytes);
        }
        Ok((buf, truncated))
    }
}

/// Canonical tool name registered for reading discovered skill files.
pub const READ_SKILL_TOOL_NAME: &str = "read_skill";
/// Maximum number of bytes read from a profile or host `AGENTS.md` file (24 KiB).
pub const MAX_GLOBAL_AGENTS_MD_BYTES: usize = 24 * 1024;
/// Maximum number of bytes retained from `instructions.basePrompt` (32 KiB).
pub const MAX_BASE_PROMPT_BYTES: usize = 32 * 1024;
/// Maximum number of bytes inspected when parsing a skill's `SKILL.md` frontmatter (8 KiB).
pub const MAX_SKILL_FRONTMATTER_BYTES: usize = 8 * 1024;
/// Maximum number of bytes returned by one [`ReadSkillTool`] invocation (64 KiB).
pub const MAX_SKILL_READ_BYTES: usize = 64 * 1024;
const MAX_SKILL_SCAN_DEPTH: usize = 5;
const MAX_DISCOVERED_SKILLS: usize = 128;

/// Built-in read-only skill bundled directly into `allen-harness`.
///
/// Built-ins act as lowest-precedence defaults (`source = "builtin"`): any host,
/// organization, personal, project-repo, or workspace skill with the same `name` overrides
/// them, and listing `name` in `skills.disabled` hides them completely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinSkill {
    /// Canonical skill identifier.
    pub name: &'static str,
    /// Short summary listed under `# Available Skills`.
    pub description: &'static str,
    /// Full `SKILL.md` markdown content returned by [`ReadSkillTool`].
    pub markdown: &'static str,
}

/// Built-in skills compiled by default into `allen-harness` (empty in the client-agnostic crate;
/// host runtimes attach domain built-ins via [`collect_builtin_skills_from`] and
/// [`ReadSkillTool::with_builtin_skills`]).
pub static BUILTIN_SKILLS: &[BuiltinSkill] = &[];

/// Inserts all compiled [`BUILTIN_SKILLS`] into `out` at lowest precedence (`source = "builtin"`).
pub fn collect_builtin_skills(out: &mut BTreeMap<String, DiscoveredSkill>) {
    collect_builtin_skills_from(BUILTIN_SKILLS, out);
}

/// Formats a deterministic `# Available Skills` prompt section listing exact installed skill
/// names verbatim and prohibiting calls to `read_skill` for unlisted names.
///
/// Returns an empty string when `skills` is empty so callers omit both the catalog section and
/// `read_skill` tool guidance when zero skills are staged.
#[must_use]
pub fn format_available_skills_section(skills: &BTreeMap<String, DiscoveredSkill>) -> String {
    if skills.is_empty() {
        return String::new();
    }
    let names_list: String = skills
        .keys()
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = format!(
        "# Available Skills\n\nInstalled skills in this session (exact names): {names_list}.\nOnly call `read_skill` with one of the exact names listed above; never call `read_skill` on any unlisted name.\n\n"
    );
    for skill in skills.values() {
        use std::fmt::Write as _;
        match skill.description.as_deref() {
            Some(desc) => {
                let _ = writeln!(out, "- **{}**: {desc}", skill.name);
            }
            None => {
                let _ = writeln!(out, "- **{}**", skill.name);
            }
        }
    }
    out
}

/// Inserts caller-supplied `builtins` into `out` at lowest precedence (`source = "builtin"`).
pub fn collect_builtin_skills_from(
    builtins: &[BuiltinSkill],
    out: &mut BTreeMap<String, DiscoveredSkill>,
) {
    for skill in builtins {
        out.insert(
            skill.name.to_owned(),
            DiscoveredSkill {
                name: skill.name.to_owned(),
                description: Some(skill.description.to_owned()),
                root_dir: PathBuf::new(),
                source: "builtin",
            },
        );
    }
}

/// Resolved instruction and skill-inheritance settings loaded from `settings.json`.
///
/// Defaults inherit host `AGENTS.md` and host skills with an empty base prompt and no
/// disabled skills.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstructionsRuntimeSettings {
    /// Whether the session includes the host profile's `AGENTS.md` alongside profile instructions.
    pub inherit_host_agents_md: bool,
    /// Optional trimmed base prompt text capped at [`MAX_BASE_PROMPT_BYTES`].
    pub base_prompt: String,
    /// Whether the session scans the host profile's skills directory.
    pub inherit_host_skills: bool,
    /// Skill names excluded from discovery and prompt listing.
    pub disabled_skills: BTreeSet<String>,
}

impl Default for InstructionsRuntimeSettings {
    fn default() -> Self {
        Self {
            inherit_host_agents_md: true,
            base_prompt: String::new(),
            inherit_host_skills: true,
            disabled_skills: BTreeSet::new(),
        }
    }
}

/// Metadata for a single discovered skill directory containing `SKILL.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredSkill {
    /// Canonical skill name parsed from frontmatter or derived from the directory name.
    pub name: String,
    /// Short summary parsed from the YAML frontmatter `description` field, if present.
    pub description: Option<String>,
    /// Canonical directory containing `SKILL.md` and companion reference files.
    pub root_dir: PathBuf,
    /// Discovery origin label (such as `"host"`, `"org"`, `"user"`, or `"workspace"`).
    pub source: &'static str,
}

fn read_settings_json(dir: &Path) -> Option<Value> {
    let raw = std::fs::read_to_string(dir.join("settings.json")).ok()?;
    serde_json::from_str::<Value>(&raw).ok()
}

/// Loads `instructions.*` and `skills.*` settings from `<agent_dir>/settings.json`,
/// falling back to `<host_agent_dir>/settings.json` for omitted keys.
///
/// Missing or malformed settings files fall back to [`InstructionsRuntimeSettings::default`].
///
/// # Examples
///
/// ```rust
/// use allen_harness::skills::load_instructions_runtime_settings;
///
/// let dir = std::env::temp_dir().join(format!("allen-harness-doc-inst-{}", std::process::id()));
/// std::fs::create_dir_all(&dir).unwrap();
/// std::fs::write(
///     dir.join("settings.json"),
///     r#"{"instructions.inheritHostAgentsMd": false, "skills.disabled": ["legacy"]}"#,
/// )
/// .unwrap();
///
/// let settings = load_instructions_runtime_settings(&dir, None);
/// assert!(!settings.inherit_host_agents_md);
/// assert!(settings.disabled_skills.contains("legacy"));
///
/// let _ = std::fs::remove_dir_all(&dir);
/// ```
#[must_use]
pub fn load_instructions_runtime_settings(
    agent_dir: &Path,
    host_agent_dir: Option<&Path>,
) -> InstructionsRuntimeSettings {
    let mut out = InstructionsRuntimeSettings::default();
    let host_json = host_agent_dir
        .filter(|h| *h != agent_dir)
        .and_then(read_settings_json);
    let org_json = read_settings_json(agent_dir);

    let lookup = |key: &str| -> Option<&Value> {
        org_json
            .as_ref()
            .and_then(|v| v.get(key))
            .or_else(|| host_json.as_ref().and_then(|v| v.get(key)))
    };

    if let Some(b) = lookup("instructions.inheritHostAgentsMd").and_then(Value::as_bool) {
        out.inherit_host_agents_md = b;
    }
    if let Some(prompt) = lookup("instructions.basePrompt").and_then(Value::as_str) {
        let trimmed = prompt.trim();
        if !trimmed.is_empty() {
            allen_types::text::truncate_utf8_prefix(trimmed, MAX_BASE_PROMPT_BYTES)
                .0
                .clone_into(&mut out.base_prompt);
        }
    }
    if let Some(b) = lookup("skills.inheritHostSkills").and_then(Value::as_bool) {
        out.inherit_host_skills = b;
    }
    if let Some(arr) = lookup("skills.disabled").and_then(Value::as_array) {
        for item in arr {
            if let Some(name) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                out.disabled_skills.insert(name.to_owned());
            }
        }
    }
    out
}

/// Computes a metadata fingerprint over profile `settings.json` and `AGENTS.md` files so
/// idle runtimes recycle automatically when instructions or skill settings change on disk.
///
/// # Examples
///
/// ```rust
/// use allen_harness::skills::profile_prompt_fingerprint;
///
/// let dir = std::env::temp_dir().join(format!("allen-harness-doc-fp-{}", std::process::id()));
/// std::fs::create_dir_all(&dir).unwrap();
/// let before = profile_prompt_fingerprint(&dir, None);
/// std::fs::write(dir.join("AGENTS.md"), "Follow strict types.").unwrap();
/// let after = profile_prompt_fingerprint(&dir, None);
/// assert_ne!(before, after);
/// let _ = std::fs::remove_dir_all(&dir);
/// ```
#[must_use]
pub fn profile_prompt_fingerprint(agent_dir: &Path, host_agent_dir: Option<&Path>) -> u64 {
    let mut hasher = DefaultHasher::new();
    let mut hash_file = |path: PathBuf| {
        path.hash(&mut hasher);
        match std::fs::metadata(&path) {
            Ok(meta) => {
                meta.len().hash(&mut hasher);
                if let Ok(mtime) = meta.modified()
                    && let Ok(dur) = mtime.duration_since(UNIX_EPOCH)
                {
                    dur.as_nanos().hash(&mut hasher);
                }
            }
            Err(_) => {
                0u8.hash(&mut hasher);
            }
        }
    };
    hash_file(agent_dir.join("settings.json"));
    hash_file(agent_dir.join("AGENTS.md"));
    if let Some(host) = host_agent_dir.filter(|h| *h != agent_dir) {
        hash_file(host.join("settings.json"));
        hash_file(host.join("AGENTS.md"));
    }
    hasher.finish()
}

/// Reads a trusted host or profile file (following symlinks) with a strict `max_bytes` cap.
///
/// Returns `None` when the file cannot be opened, is not a regular file, or contains only
/// whitespace. Appends `\n\n[truncated]` when the file exceeds `max_bytes`.
///
/// # Examples
///
/// ```rust
/// use allen_harness::skills::read_trusted_file_capped_utf8;
///
/// let path = std::env::temp_dir().join(format!("allen-harness-doc-read-{}.md", std::process::id()));
/// std::fs::write(&path, "hello world").unwrap();
/// assert_eq!(read_trusted_file_capped_utf8(&path, 5).as_deref(), Some("hello\n\n[truncated]"));
/// let _ = std::fs::remove_file(&path);
/// ```
#[must_use]
pub fn read_trusted_file_capped_utf8(path: &Path, max_bytes: usize) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut buf = Vec::with_capacity(max_bytes.min(16 * 1024));
    file.take((max_bytes.saturating_add(1)) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() {
        return None;
    }
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
        trim_incomplete_utf8_tail(&mut buf);
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if truncated {
        text = format!("{trimmed}\n\n[truncated]");
    } else {
        text = trimmed.to_owned();
    }
    Some(text)
}

fn trim_incomplete_utf8_tail(buf: &mut Vec<u8>) {
    // Walk back over up to 3 trailing UTF-8 continuation bytes (10xx_xxxx) to find the last
    // leading byte and truncate it if its multi-byte sequence is incomplete.
    let len = buf.len();
    let mut lead_idx = len;
    let mut cont = 0usize;
    while lead_idx > 0 && cont < 3 && (buf[lead_idx - 1] & 0b1100_0000) == 0b1000_0000 {
        lead_idx -= 1;
        cont += 1;
    }
    if lead_idx == 0 {
        buf.clear();
        return;
    }
    let lead = buf[lead_idx - 1];
    let expected_len = if lead < 0x80 {
        1
    } else if (lead & 0b1110_0000) == 0b1100_0000 {
        2
    } else if (lead & 0b1111_0000) == 0b1110_0000 {
        3
    } else if (lead & 0b1111_1000) == 0b1111_0000 {
        4
    } else {
        return;
    };
    if len - (lead_idx - 1) < expected_len {
        buf.truncate(lead_idx - 1);
    }
}

fn unquote_frontmatter_value(raw: &str) -> &str {
    let v = raw.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        v[1..v.len() - 1].trim()
    } else {
        v
    }
}

/// Parses `name` and `description` from leading YAML frontmatter (`--- ... ---`) in `SKILL.md`.
///
/// Returns `(fallback_name, None)` when `content` has no closed frontmatter block or
/// omits both fields. Strips leading UTF-8 BOM, ignores nested indented keys, supports folded
/// (`>`) and literal (`|`) multiline `description` scalars, and strips matching outer quotes.
///
/// # Examples
///
/// ```rust
/// use allen_harness::skills::parse_skill_frontmatter;
///
/// let doc = "---\nname: rust\ndescription: \"Write safe Rust code\"\n---\n# Rust\n";
/// let (name, desc) = parse_skill_frontmatter("fallback", doc);
/// assert_eq!(name, "rust");
/// assert_eq!(desc.as_deref(), Some("Write safe Rust code"));
/// ```
#[must_use]
pub fn parse_skill_frontmatter(fallback_name: &str, content: &str) -> (String, Option<String>) {
    let mut name = fallback_name.to_owned();
    let mut description: Option<String> = None;
    let stripped = content.strip_prefix('\u{feff}').unwrap_or(content);
    let trimmed = stripped.trim_start();
    let mut lines = trimmed.lines();
    if lines.next().map(str::trim) == Some("---") {
        let mut fm_lines = Vec::new();
        let mut closed = false;
        for line in lines {
            if line.trim() == "---" {
                closed = true;
                break;
            }
            fm_lines.push(line);
        }
        if closed {
            let mut idx = 0;
            while idx < fm_lines.len() {
                let line = fm_lines[idx];
                idx += 1;
                // Ignore indented lines (nested YAML maps/lists) and blank/comment lines.
                if line.starts_with([' ', '\t'])
                    || line.trim().is_empty()
                    || line.trim_start().starts_with('#')
                {
                    continue;
                }
                let Some((k, raw_v)) = line.split_once(':') else {
                    continue;
                };
                let key = k.trim();
                let val_trimmed = raw_v.trim();
                if matches!(val_trimmed, ">" | ">-" | ">+" | "|" | "|-" | "|+") {
                    let fold = val_trimmed.starts_with('>');
                    let mut block_lines = Vec::new();
                    while idx < fm_lines.len() {
                        let next_line = fm_lines[idx];
                        if next_line.trim().is_empty() {
                            block_lines.push("");
                            idx += 1;
                        } else if next_line.starts_with([' ', '\t']) {
                            block_lines.push(next_line.trim());
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                    let joined = if fold {
                        block_lines
                            .into_iter()
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                            .join(" ")
                    } else {
                        block_lines.join("\n").trim().to_owned()
                    };
                    if !joined.is_empty() && key.eq_ignore_ascii_case("description") {
                        description = Some(joined);
                    }
                    continue;
                }
                let val = unquote_frontmatter_value(val_trimmed);
                if val.is_empty() {
                    continue;
                }
                if key.eq_ignore_ascii_case("name") {
                    val.clone_into(&mut name);
                } else if key.eq_ignore_ascii_case("description") {
                    description = Some(val.to_owned());
                }
            }
        }
    }
    (name, description)
}

/// Recursively scans a trusted profile skills directory, following curated symlinks while
/// preventing cycles.
///
/// Skips dot-directories and `node_modules`, stops descending once a directory holds
/// `SKILL.md`, and caps scan depth (5) and total discovered entries (128).
///
/// # Examples
///
/// ```rust
/// use allen_harness::skills::collect_skills_from_trusted_dir;
/// use std::collections::BTreeMap;
///
/// let root = std::env::temp_dir().join(format!("allen-harness-doc-skills-{}", std::process::id()));
/// let skill = root.join("rust");
/// std::fs::create_dir_all(&skill).unwrap();
/// std::fs::write(skill.join("SKILL.md"), "---\nname: rust\ndescription: Safe Rust\n---\n").unwrap();
///
/// let mut found = BTreeMap::new();
/// collect_skills_from_trusted_dir(&root, "host", &mut found);
/// assert_eq!(found["rust"].description.as_deref(), Some("Safe Rust"));
///
/// let _ = std::fs::remove_dir_all(&root);
/// ```
#[tracing::instrument(
    name = "allen_harness.collect_trusted_skills",
    skip_all,
    fields(source)
)]
pub fn collect_skills_from_trusted_dir(
    skills_dir: &Path,
    source: &'static str,
    out: &mut BTreeMap<String, DiscoveredSkill>,
) {
    let Ok(canonical_root) = std::fs::canonicalize(skills_dir) else {
        return;
    };
    if !canonical_root.is_dir() {
        return;
    }
    let mut visited = BTreeSet::new();
    scan_trusted_skill_dir(&canonical_root, source, 0, &mut visited, out);
}

fn scan_trusted_skill_dir(
    dir: &Path,
    source: &'static str,
    depth: usize,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut BTreeMap<String, DiscoveredSkill>,
) {
    if depth > MAX_SKILL_SCAN_DEPTH {
        return;
    }
    let Ok(canonical) = std::fs::canonicalize(dir) else {
        return;
    };
    if !canonical.is_dir() || !visited.insert(canonical.clone()) {
        return;
    }

    // If this directory itself is a skill (depth > 0), record it and do not descend inside it.
    if depth > 0 {
        let skill_md = canonical.join("SKILL.md");
        if skill_md.is_file() {
            if let Some(content) =
                read_trusted_file_capped_utf8(&skill_md, MAX_SKILL_FRONTMATTER_BYTES)
            {
                let fallback = canonical
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("skill");
                let (name, description) = parse_skill_frontmatter(fallback, &content);
                if out.len() < MAX_DISCOVERED_SKILLS || out.contains_key(&name) {
                    out.insert(
                        name.clone(),
                        DiscoveredSkill {
                            name,
                            description,
                            root_dir: canonical,
                            source,
                        },
                    );
                }
            }
            return;
        }
    }

    let Ok(entries) = std::fs::read_dir(&canonical) else {
        return;
    };
    let mut children = Vec::new();
    for entry in entries.flatten() {
        let raw_name = entry.file_name();
        let Some(name_str) = raw_name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') || name_str == "node_modules" {
            continue;
        }
        let path = entry.path();
        // Follow symlinks inside trusted profile skill directories.
        if path.is_dir() {
            children.push(path);
        }
    }
    children.sort();
    for child in children {
        scan_trusted_skill_dir(&child, source, depth + 1, visited, out);
    }
}

/// Scans workspace skill subdirectories (`<rel_skills_root>/*/SKILL.md`) strictly through
/// [`SkillWorkspace`], refusing symlinks and path escapes outside the workspace root.
///
/// # Examples
///
/// ```rust
/// use allen_harness::skills::{
///     ConfinedFsWorkspace, SkillRelPath, collect_workspace_skills_guarded,
/// };
/// use std::collections::BTreeMap;
///
/// let ws = std::env::temp_dir().join(format!("allen-harness-doc-ws-skills-{}", std::process::id()));
/// std::fs::create_dir_all(ws.join(".agents/skills/demo")).unwrap();
/// std::fs::write(ws.join(".agents/skills/demo/SKILL.md"), "---\nname: demo\n---\n# Demo\n").unwrap();
///
/// let workspace = ConfinedFsWorkspace::open(&ws).unwrap();
/// let rel = SkillRelPath::parse(".agents/skills").unwrap();
/// let mut found = BTreeMap::new();
/// collect_workspace_skills_guarded(&workspace, &rel, &mut found);
/// assert_eq!(found["demo"].source, "workspace");
///
/// let _ = std::fs::remove_dir_all(&ws);
/// ```
fn read_guarded_skill_entry(
    workspace: &dyn SkillWorkspace,
    rel_dir: &SkillRelPath,
    fallback_name: &str,
    source: &'static str,
    out: &mut BTreeMap<String, DiscoveredSkill>,
) -> bool {
    let Ok(canon) = workspace.resolve_canonical_dir(rel_dir) else {
        return false;
    };
    let Ok(rel_skill) = rel_dir.join_segment("SKILL.md") else {
        return false;
    };
    let Ok((buf, _)) = workspace.read_file_capped(&rel_skill, MAX_SKILL_FRONTMATTER_BYTES) else {
        return false;
    };
    let content = String::from_utf8_lossy(&buf);
    let (name, description) = parse_skill_frontmatter(fallback_name, &content);
    if out.len() < MAX_DISCOVERED_SKILLS || out.contains_key(&name) {
        out.insert(
            name.clone(),
            DiscoveredSkill {
                name,
                description,
                root_dir: canon,
                source,
            },
        );
    }
    true
}

fn collect_guarded_skill_children(
    workspace: &dyn SkillWorkspace,
    rel_root: &SkillRelPath,
    source: &'static str,
    out: &mut BTreeMap<String, DiscoveredSkill>,
) {
    let Ok(entries) = workspace.read_dir_entries(rel_root) else {
        return;
    };
    let mut names = Vec::new();
    for entry in entries {
        if !entry.is_dir {
            continue;
        }
        if !entry.name.starts_with('.') && entry.name != "node_modules" {
            names.push(entry.name);
        }
    }
    names.sort();
    for dir_name in names {
        let Ok(rel_dir) = rel_root.join_segment(&dir_name) else {
            continue;
        };
        let _ = read_guarded_skill_entry(workspace, &rel_dir, &dir_name, source, out);
    }
}

/// Safely collects skills under `rel_root` inside `workspace`, checking `<rel_root>/SKILL.md`
/// first and otherwise scanning direct child directories `<rel_root>/<name>/SKILL.md`.
pub fn collect_guarded_skill_root(
    workspace: &dyn SkillWorkspace,
    rel_root: &SkillRelPath,
    direct_fallback_name: Option<&str>,
    source: &'static str,
    out: &mut BTreeMap<String, DiscoveredSkill>,
) {
    let Ok(dir_path) = workspace.resolve_canonical_dir(rel_root) else {
        return;
    };
    let fallback = direct_fallback_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            dir_path
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("skill");
    if read_guarded_skill_entry(workspace, rel_root, fallback, source, out) {
        return;
    }
    collect_guarded_skill_children(workspace, rel_root, source, out);
}

/// Discovers direct child skill directories inside `rel_skills_root` strictly through
/// `workspace`, rejecting symlink escapes outside the workspace root.
#[tracing::instrument(name = "allen_harness.collect_workspace_skills", skip_all)]
pub fn collect_workspace_skills_guarded(
    workspace: &dyn SkillWorkspace,
    rel_skills_root: &SkillRelPath,
    out: &mut BTreeMap<String, DiscoveredSkill>,
) {
    collect_guarded_skill_children(workspace, rel_skills_root, "workspace", out);
}

/// Read-only tool that loads `SKILL.md` and companion reference files from discovered skills.
///
/// Opens each skill directory individually through [`ConfinedFsWorkspace`], blocking path
/// traversal and symlink escapes outside that skill's root. Host runtimes can attach
/// built-in fallback skills via [`Self::with_builtin_skills`] or exclude skills via
/// [`Self::with_disabled_skills`].
///
/// # Examples
///
/// ```rust
/// use allen_harness::skills::ReadSkillTool;
/// use allen_runtime::tools::Tool;
/// use serde_json::json;
/// use std::collections::BTreeMap;
/// use std::path::PathBuf;
///
/// let mut skills = BTreeMap::new();
/// skills.insert("rust".to_owned(), PathBuf::from("/tmp/rust-skill"));
/// let tool = ReadSkillTool::new(skills);
///
/// let action = tool.describe(&json!({ "name": "rust", "file": "guide.md" })).unwrap();
/// assert_eq!(action.targets(), &["skill:rust/guide.md".to_owned()]);
/// assert!(tool.describe(&json!({ "name": "rust", "file": "../escape.md" })).is_err());
/// ```
pub struct ReadSkillTool {
    skills: Arc<BTreeMap<String, PathBuf>>,
    builtins: Arc<BTreeMap<String, &'static BuiltinSkill>>,
    disabled: Arc<BTreeSet<String>>,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl ReadSkillTool {
    /// Creates a [`ReadSkillTool`] backed by a map from skill name to canonical skill directory,
    /// plus default compiled [`BUILTIN_SKILLS`] at lowest precedence.
    #[must_use]
    pub fn new(mut skills: BTreeMap<String, PathBuf>) -> Self {
        skills.retain(|_, dir| !dir.as_os_str().is_empty());
        let decl = ToolDeclaration {
            name: READ_SKILL_TOOL_NAME.to_owned(),
            description: "Read a skill's SKILL.md (or an optional relative reference file inside that skill's directory). Use this whenever a task matches a skill in the Available Skills list.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Exact skill name from Available Skills (for example, 'rust' or 'design-workflow')."
                    },
                    "file": {
                        "type": "string",
                        "description": "Optional relative path inside the skill directory (defaults to 'SKILL.md')."
                    }
                },
                "required": ["name"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = ToolIdentity {
            name: decl.name.clone(),
            implementation_id: "allen-harness::skills::read_skill".to_owned(),
            schema_sha256: decl.schema_sha256(),
        };
        let mut builtins = BTreeMap::new();
        for builtin in BUILTIN_SKILLS {
            if !skills.keys().any(|k| k.eq_ignore_ascii_case(builtin.name)) {
                builtins.insert(builtin.name.to_owned(), builtin);
            }
        }
        Self {
            skills: Arc::new(skills),
            builtins: Arc::new(builtins),
            disabled: Arc::new(BTreeSet::new()),
            decl,
            ident,
        }
    }

    /// Attaches caller-supplied built-in fallback skills at lowest precedence unless overridden
    /// on disk or listed in [`Self::with_disabled_skills`].
    #[must_use]
    pub fn with_builtin_skills(mut self, extra_builtins: &'static [BuiltinSkill]) -> Self {
        if !extra_builtins.is_empty() {
            let mut next_builtins = (*self.builtins).clone();
            for builtin in extra_builtins {
                let lower = builtin.name.to_ascii_lowercase();
                if !self
                    .skills
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case(builtin.name))
                    && !self.disabled.contains(&lower)
                {
                    next_builtins.insert(builtin.name.to_owned(), builtin);
                }
            }
            self.builtins = Arc::new(next_builtins);
        }
        self
    }

    /// Filters out any skills (both discovered directories and built-ins) listed in `disabled`
    /// using trimmed ASCII case-insensitive matching.
    #[must_use]
    pub fn with_disabled_skills(mut self, disabled: &BTreeSet<String>) -> Self {
        if !disabled.is_empty() {
            let mut next_disabled = (*self.disabled).clone();
            next_disabled.extend(
                disabled
                    .iter()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty()),
            );
            let mut next_skills = (*self.skills).clone();
            next_skills.retain(|name, _| !next_disabled.contains(&name.to_ascii_lowercase()));
            let mut next_builtins = (*self.builtins).clone();
            next_builtins.retain(|name, _| !next_disabled.contains(&name.to_ascii_lowercase()));
            self.disabled = Arc::new(next_disabled);
            self.skills = Arc::new(next_skills);
            self.builtins = Arc::new(next_builtins);
        }
        self
    }

    /// Returns `true` when no disk or built-in skills remain enabled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.skills.is_empty() && self.builtins.is_empty()
    }
}

fn parse_read_skill_args(
    args: &Value,
) -> Result<(String, String, SkillRelPath), ToolDescribeError> {
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ToolDescribeError::MissingArgument("name"))?
        .to_owned();
    let file = args
        .get("file")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("SKILL.md")
        .to_owned();
    let rel = SkillRelPath::parse(&file).map_err(|e| ToolDescribeError::InvalidArgument {
        name: "file",
        reason: format!("invalid skill file path '{file}': {e}"),
    })?;
    Ok((name, file, rel))
}

impl Tool for ReadSkillTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ReadFs
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    fn describe(&self, args: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let (name, _file, rel) = parse_read_skill_args(args)?;
        let normalized = rel.as_path().to_string_lossy();
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![format!("skill:{name}/{normalized}")],
            args,
        ))
    }

    fn execute(
        &self,
        args: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&args) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let skills = Arc::clone(&self.skills);
        let builtins = Arc::clone(&self.builtins);
        Box::pin(tracing::Instrument::instrument(
            async move {
                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }
                let (name, _rel_str, rel) = match parse_read_skill_args(&args) {
                    Ok(parsed) => parsed,
                    Err(e) => return ToolOutput::err(e.to_string()),
                };
                let normalized_rel = rel.as_path().to_string_lossy().into_owned();

                enum ResolvedSkill<'a> {
                    Disk(&'a str, &'a PathBuf),
                    Builtin(&'a str, &'a BuiltinSkill),
                }

                let resolved = if let Some(dir) = skills.get(&name) {
                    Ok(ResolvedSkill::Disk(&name, dir))
                } else if let Some(builtin) = builtins.get(&name) {
                    Ok(ResolvedSkill::Builtin(&name, builtin))
                } else {
                    // Unambiguous ASCII case-insensitive fallback across disk and built-in skills.
                    let mut matches: Vec<ResolvedSkill<'_>> = Vec::new();
                    for (k, dir) in skills.iter() {
                        if k.eq_ignore_ascii_case(&name) {
                            matches.push(ResolvedSkill::Disk(k.as_str(), dir));
                        }
                    }
                    for (k, builtin) in builtins.iter() {
                        if k.eq_ignore_ascii_case(&name)
                            && !matches.iter().any(|m| match m {
                                ResolvedSkill::Disk(dk, _) => *dk == k.as_str(),
                                ResolvedSkill::Builtin(bk, _) => *bk == k.as_str(),
                            })
                        {
                            matches.push(ResolvedSkill::Builtin(k.as_str(), builtin));
                        }
                    }
                    match matches.len() {
                        1 => Ok(matches.remove(0)),
                        0 => {
                            let mut known: Vec<&str> = skills
                                .keys()
                                .chain(builtins.keys())
                                .map(String::as_str)
                                .collect();
                            known.sort_unstable();
                            known.dedup();
                            Err(format!(
                                "unknown skill '{name}'. Available skills: {}",
                                known.join(", ")
                            ))
                        }
                        _ => {
                            let candidates: Vec<&str> = matches
                                .iter()
                                .map(|m| match m {
                                    ResolvedSkill::Disk(k, _) | ResolvedSkill::Builtin(k, _) => *k,
                                })
                                .collect();
                            Err(format!(
                                "ambiguous skill name '{name}'; specify exact case: {}",
                                candidates.join(", ")
                            ))
                        }
                    }
                };

                let skill_dir = match resolved {
                    Ok(ResolvedSkill::Disk(_, dir)) => dir,
                    Ok(ResolvedSkill::Builtin(canonical_name, builtin)) => {
                        if rel.as_path() == Path::new("SKILL.md") {
                            return ToolOutput::ok(builtin.markdown.to_owned(), false);
                        }
                        return ToolOutput::err(format!(
                            "could not read '{normalized_rel}' in skill '{canonical_name}': built-in skill only provides SKILL.md"
                        ));
                    }
                    Err(msg) => return ToolOutput::err(msg),
                };
                let workspace = match ConfinedFsWorkspace::open(skill_dir) {
                    Ok(w) => w,
                    Err(e) => {
                        return ToolOutput::err(format!(
                            "could not open skill directory for '{name}': {e}"
                        ));
                    }
                };
                let (mut buf, truncated) =
                    match workspace.read_file_capped(&rel, MAX_SKILL_READ_BYTES) {
                        Ok(data) => data,
                        Err(e) => {
                            return ToolOutput::err(format!(
                                "could not read '{normalized_rel}' in skill '{name}': {e}"
                            ));
                        }
                    };
                if truncated {
                    trim_incomplete_utf8_tail(&mut buf);
                }
                let mut text = String::from_utf8_lossy(&buf).into_owned();
                if truncated {
                    text.push_str("\n\n[truncated]");
                }
                ToolOutput::ok(text, truncated)
            },
            tracing::info_span!("allen_harness.read_skill"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_policy::policy::{Allowlist, ExecutionRole, PolicyCeiling, StaticPolicyGate};
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    fn scratch(label: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("allen-skill-tool-{label}-"))
            .tempdir()
            .unwrap()
    }

    fn make_gate() -> Arc<dyn PolicyGate> {
        let ceiling = PolicyCeiling::try_new(
            ExecutionRole::Worker,
            vec![EffectClass::ReadFs],
            Allowlist::Only(vec![READ_SKILL_TOOL_NAME.to_owned()]),
            Allowlist::Any,
            Allowlist::Any,
            None,
            0,
        )
        .unwrap();
        Arc::new(StaticPolicyGate::new(ceiling, 1))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn discovers_nested_symlinked_skills_and_read_skill_blocks_traversal() {
        let temp = scratch("nested");
        let root = temp.path();
        let logan = root.join("logan-skills");
        let rust_dir = logan.join("engineering-skills/rust");
        let nested_inside_skill = rust_dir.join("sub");
        std::fs::create_dir_all(&nested_inside_skill).unwrap();
        std::fs::write(
            rust_dir.join("SKILL.md"),
            "---\nname: rust\ndescription: Safe Rust guidelines\n---\n# Rust\nUse safe code.\n",
        )
        .unwrap();
        std::fs::write(rust_dir.join("guide.md"), "# Guide\nOwn values first.\n").unwrap();
        // A SKILL.md inside an already-found skill directory must NOT be discovered as a separate skill.
        std::fs::write(
            nested_inside_skill.join("SKILL.md"),
            "---\nname: inner\ndescription: Should be skipped\n---\n",
        )
        .unwrap();
        // Dot-dir and node_modules must be skipped.
        std::fs::create_dir_all(logan.join(".git/hooks/bad")).unwrap();
        std::fs::write(
            logan.join(".git/hooks/bad/SKILL.md"),
            "---\nname: bad\n---\n",
        )
        .unwrap();

        let profile_skills = root.join("profile/skills");
        std::fs::create_dir_all(&profile_skills).unwrap();
        symlink(&logan, profile_skills.join("logan-skills")).unwrap();

        let mut discovered = BTreeMap::new();
        collect_skills_from_trusted_dir(&profile_skills, "host", &mut discovered);
        assert_eq!(discovered.len(), 1, "discovered={discovered:?}");
        let rust_skill = discovered.get("rust").expect("rust skill");
        assert_eq!(
            rust_skill.description.as_deref(),
            Some("Safe Rust guidelines")
        );

        let mut map = BTreeMap::new();
        map.insert("rust".to_owned(), rust_skill.root_dir.clone());
        let tool = ReadSkillTool::new(map);
        let gate = make_gate();
        let (_tx, cancel) = watch::channel(false);

        // Read default SKILL.md
        let args = json!({ "name": "rust" });
        let permit = gate.authorize(&tool.describe(&args).unwrap()).unwrap();
        let out = tool
            .execute(args, permit, Arc::clone(&gate), cancel.clone())
            .await;
        match out {
            ToolOutput::Ok { text, .. } => assert!(text.contains("Use safe code.")),
            other => panic!("expected Ok output, got {other:?}"),
        }

        // Read companion guide.md
        let args = json!({ "name": "rust", "file": "guide.md" });
        let permit = gate.authorize(&tool.describe(&args).unwrap()).unwrap();
        let guide = tool
            .execute(args, permit, Arc::clone(&gate), cancel.clone())
            .await;
        match guide {
            ToolOutput::Ok { text, .. } => assert!(text.contains("Own values first.")),
            other => panic!("expected Ok output, got {other:?}"),
        }

        // Traversal outside skill directory MUST fail both describe() and execute()!
        let bad_args = json!({ "name": "rust", "file": "../escape.md" });
        assert!(tool.describe(&bad_args).is_err());
        let valid_permit = gate
            .authorize(&tool.describe(&json!({ "name": "rust" })).unwrap())
            .unwrap();
        let bad = tool
            .execute(bad_args, valid_permit, Arc::clone(&gate), cancel)
            .await;
        assert!(matches!(bad, ToolOutput::Err { .. }), "got {bad:?}");
    }

    #[cfg(unix)]
    #[test]
    fn workspace_skill_scan_rejects_symlinks_and_loads_regular_skills() {
        let temp = scratch("ws-guarded");
        let root = temp.path();
        let ws = root.join("workspace");
        let outside = root.join("outside-skill");
        std::fs::create_dir_all(ws.join(".agents/skills/local")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            ws.join(".agents/skills/local/SKILL.md"),
            "---\nname: local\ndescription: Workspace skill\n---\n# Local\n",
        )
        .unwrap();
        std::fs::write(
            outside.join("SKILL.md"),
            "---\nname: escaped\ndescription: Must not load\n---\n",
        )
        .unwrap();
        symlink(&outside, ws.join(".agents/skills/escaped")).unwrap();

        let workspace = ConfinedFsWorkspace::open(&ws).unwrap();
        let rel = SkillRelPath::parse(".agents/skills").unwrap();
        let mut found = BTreeMap::new();
        collect_workspace_skills_guarded(&workspace, &rel, &mut found);
        assert!(found.contains_key("local"));
        assert_eq!(found["local"].source, "workspace");
        assert!(
            !found.contains_key("escaped"),
            "workspace skill scan must not follow symlinks"
        );
    }

    #[test]
    fn loads_instruction_settings_with_host_fallback_and_fingerprints_changes() {
        let temp = scratch("settings");
        let root = temp.path();
        let host = root.join("host");
        let org = root.join("org");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::create_dir_all(&org).unwrap();
        std::fs::write(
            host.join("settings.json"),
            r#"{"instructions.basePrompt": "Host prompt", "skills.disabled": ["host-off"]}"#,
        )
        .unwrap();
        std::fs::write(
            org.join("settings.json"),
            r#"{"instructions.inheritHostAgentsMd": false}"#,
        )
        .unwrap();

        let loaded = load_instructions_runtime_settings(&org, Some(&host));
        assert!(!loaded.inherit_host_agents_md);
        assert!(loaded.inherit_host_skills);
        assert_eq!(loaded.base_prompt, "Host prompt");
        assert!(loaded.disabled_skills.contains("host-off"));

        let fp1 = profile_prompt_fingerprint(&org, Some(&host));
        std::fs::write(org.join("AGENTS.md"), "Org rules").unwrap();
        let fp2 = profile_prompt_fingerprint(&org, Some(&host));
        assert_ne!(fp1, fp2);
    }

    #[tokio::test]
    async fn custom_builtin_skills_load_and_respect_overrides_and_disabling() {
        static SAMPLE_BUILTINS: &[BuiltinSkill] = &[
            BuiltinSkill {
                name: "custom-lint",
                description: "Run repository lint checks.",
                markdown: "---\nname: custom-lint\ndescription: Run repository lint checks.\n---\n# Custom Lint\nRun fmt and clippy.\n",
            },
            BuiltinSkill {
                name: "custom-docs",
                description: "Check documentation links.",
                markdown: "---\nname: custom-docs\ndescription: Check documentation links.\n---\n# Custom Docs\nVerify rustdoc.\n",
            },
        ];

        let temp = scratch("custom-builtins");
        let root = temp.path();
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join(".agents/skills/custom-lint")).unwrap();
        std::fs::write(
            ws.join(".agents/skills/custom-lint/SKILL.md"),
            "---\nname: custom-lint\ndescription: Workspace lint override\n---\n# Workspace Lint\nUse repo override.\n",
        )
        .unwrap();

        let mut layered = BTreeMap::new();
        collect_builtin_skills_from(SAMPLE_BUILTINS, &mut layered);
        assert_eq!(layered["custom-lint"].source, "builtin");
        assert_eq!(layered["custom-docs"].source, "builtin");

        let workspace = ConfinedFsWorkspace::open(&ws).unwrap();
        let rel = SkillRelPath::parse(".agents/skills").unwrap();
        collect_workspace_skills_guarded(&workspace, &rel, &mut layered);
        assert_eq!(layered["custom-lint"].source, "workspace");

        let tool = ReadSkillTool::new(
            layered
                .into_iter()
                .map(|(name, skill)| (name, skill.root_dir))
                .collect(),
        )
        .with_builtin_skills(SAMPLE_BUILTINS);
        assert!(!tool.is_empty());
        let gate = make_gate();
        let (_tx, cancel) = watch::channel(false);

        let out_override = tool
            .execute(
                json!({ "name": "custom-lint" }),
                gate.authorize(&tool.describe(&json!({ "name": "custom-lint" })).unwrap())
                    .unwrap(),
                Arc::clone(&gate),
                cancel.clone(),
            )
            .await;
        assert!(out_override.text().contains("Workspace Lint"));

        let out_builtin = tool
            .execute(
                json!({ "name": "custom-docs" }),
                gate.authorize(&tool.describe(&json!({ "name": "custom-docs" })).unwrap())
                    .unwrap(),
                Arc::clone(&gate),
                cancel.clone(),
            )
            .await;
        assert!(out_builtin.text().contains("Verify rustdoc."));

        let companion_err = tool
            .execute(
                json!({ "name": "custom-docs", "file": "guide.md" }),
                gate.authorize(&tool.describe(&json!({ "name": "custom-docs" })).unwrap())
                    .unwrap(),
                Arc::clone(&gate),
                cancel,
            )
            .await;
        assert!(matches!(companion_err, ToolOutput::Err { .. }));

        let disabled: BTreeSet<String> = ["custom-docs".to_owned()].into_iter().collect();
        let mut only_builtin = BTreeMap::new();
        collect_builtin_skills_from(SAMPLE_BUILTINS, &mut only_builtin);
        let filtered = ReadSkillTool::new(
            only_builtin
                .into_iter()
                .map(|(name, skill)| (name, skill.root_dir))
                .collect(),
        )
        .with_builtin_skills(SAMPLE_BUILTINS)
        .with_disabled_skills(&disabled);
        let (_tx2, cancel2) = watch::channel(false);
        let disabled_out = filtered
            .execute(
                json!({ "name": "custom-docs" }),
                gate.authorize(
                    &filtered
                        .describe(&json!({ "name": "custom-docs" }))
                        .unwrap(),
                )
                .unwrap(),
                Arc::clone(&gate),
                cancel2.clone(),
            )
            .await;
        assert!(matches!(disabled_out, ToolOutput::Err { .. }));
        assert!(disabled_out.text().contains("unknown skill"));
        let enabled_out = filtered
            .execute(
                json!({ "name": "custom-lint" }),
                gate.authorize(
                    &filtered
                        .describe(&json!({ "name": "custom-lint" }))
                        .unwrap(),
                )
                .unwrap(),
                gate,
                cancel2,
            )
            .await;
        assert!(matches!(enabled_out, ToolOutput::Ok { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn guarded_skill_root_discovers_root_and_nested_skills_without_symlinks() {
        let temp = scratch("proj-repo-skills");
        let root = temp.path();
        let repo_root = root.join("repo");
        let outside = root.join("outside");
        std::fs::create_dir_all(repo_root.join(".agents/skills/nested")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            repo_root.join("SKILL.md"),
            "---\nname: repo-root\ndescription: Root repo skill\n---\n# Root\n",
        )
        .unwrap();
        std::fs::write(
            repo_root.join(".agents/skills/nested/SKILL.md"),
            "---\nname: nested\ndescription: Nested repo skill\n---\n# Nested\n",
        )
        .unwrap();
        std::fs::write(
            outside.join("SKILL.md"),
            "---\nname: escaped\ndescription: Escaped\n---\n",
        )
        .unwrap();
        symlink(&outside, repo_root.join(".agents/skills/escaped")).unwrap();

        let workspace = ConfinedFsWorkspace::open(&repo_root).unwrap();
        let mut found = BTreeMap::new();
        collect_guarded_skill_root(
            &workspace,
            &SkillRelPath::parse(".").unwrap(),
            Some("fallback"),
            "project",
            &mut found,
        );
        collect_guarded_skill_root(
            &workspace,
            &SkillRelPath::parse(".agents/skills").unwrap(),
            None,
            "project",
            &mut found,
        );
        assert!(found.contains_key("repo-root"));
        assert_eq!(found["repo-root"].source, "project");
        assert!(found.contains_key("nested"));
        assert!(!found.contains_key("escaped"));
    }

    #[cfg(unix)]
    #[test]
    fn confined_fs_workspace_rejects_internal_symlinks_and_omits_dot_entries() {
        let temp = scratch("internal-symlinks");
        let root = temp.path();
        std::fs::create_dir_all(root.join("real_dir")).unwrap();
        std::fs::write(root.join("real_dir/secret.txt"), "top-secret").unwrap();
        symlink(root.join("real_dir/secret.txt"), root.join("link.txt")).unwrap();
        symlink(root.join("real_dir"), root.join("link_dir")).unwrap();

        let ws = ConfinedFsWorkspace::open(root).unwrap();

        let err_file = ws
            .read_file_capped(&SkillRelPath::parse("link.txt").unwrap(), 1024)
            .unwrap_err();
        assert!(err_file.to_string().contains("symlinks"), "{err_file}");

        let err_dir = ws
            .resolve_canonical_dir(&SkillRelPath::parse("link_dir").unwrap())
            .unwrap_err();
        assert!(err_dir.to_string().contains("symlinks"), "{err_dir}");

        let err_nested = ws
            .read_file_capped(&SkillRelPath::parse("link_dir/secret.txt").unwrap(), 1024)
            .unwrap_err();
        assert!(err_nested.to_string().contains("symlinks"), "{err_nested}");

        let entries = ws
            .read_dir_entries(&SkillRelPath::parse(".").unwrap())
            .unwrap();
        assert!(!entries.iter().any(|e| e.name == "." || e.name == ".."));
        assert!(
            entries.iter().any(|e| e.name == "real_dir" && e.is_dir),
            "entries={entries:?}"
        );
        assert!(
            entries.iter().any(|e| e.name == "link_dir" && !e.is_dir),
            "symlinked dir must report is_dir=false: {entries:?}"
        );
    }

    #[test]
    fn format_available_skills_section_lists_exact_names_and_is_deterministic() {
        assert!(format_available_skills_section(&BTreeMap::new()).is_empty());

        let mut map = BTreeMap::new();
        map.insert(
            "rust".to_owned(),
            DiscoveredSkill {
                name: "rust".to_owned(),
                description: Some("Safe Rust".to_owned()),
                root_dir: PathBuf::from("/tmp/rust"),
                source: "host",
            },
        );
        map.insert(
            "python".to_owned(),
            DiscoveredSkill {
                name: "python".to_owned(),
                description: Some("Typed Python".to_owned()),
                root_dir: PathBuf::from("/tmp/python"),
                source: "host",
            },
        );
        let first = format_available_skills_section(&map);
        let second = format_available_skills_section(&map);
        assert_eq!(first, second);
        assert!(
            first.contains("Installed skills in this session (exact names): `python`, `rust`.")
        );
        assert!(first.contains("never call `read_skill` on any unlisted name"));
    }

    #[tokio::test]
    async fn skill_lookup_case_insensitive_ambiguity_builtin_dot_slash_and_frontmatter_edge_cases()
    {
        // 1. Frontmatter edge cases: BOM, ---- HR rejection, nested keys ignored, quoted inner
        //    whitespace trimmed, folded & literal multiline descriptions.
        let bom_doc = "\u{feff}---\nname: \" Spreadsheets \"\nmetadata:\n  name: wrong-nested\ndescription: >\n  Read and build\n  workbooks cleanly.\n---\n# Body\n";
        let (name, desc) = parse_skill_frontmatter("fallback", bom_doc);
        assert_eq!(name, "Spreadsheets");
        assert_eq!(desc.as_deref(), Some("Read and build workbooks cleanly."));

        let hr_doc = "----\nname: fake\n----\n# Not frontmatter\n";
        let (hr_name, hr_desc) = parse_skill_frontmatter("fallback", hr_doc);
        assert_eq!(hr_name, "fallback");
        assert_eq!(hr_desc, None);

        // 2. Unambiguous case-insensitive fallback, case-insensitive disabled filter, and
        //    ambiguous case collision fail-closed.
        let dir = scratch("case-insensitive");
        let sp_dir = dir.path().join("Spreadsheets");
        std::fs::create_dir_all(&sp_dir).unwrap();
        std::fs::write(sp_dir.join("SKILL.md"), "# Spreadsheets Guide\n").unwrap();

        let mut map = BTreeMap::new();
        map.insert("Spreadsheets".to_owned(), sp_dir.clone());
        let tool = ReadSkillTool::new(map);
        let gate = make_gate();
        let (_tx, cancel) = watch::channel(false);

        let args = json!({ "name": "spreadsheets", "file": "./SKILL.md" });
        let permit = gate.authorize(&tool.describe(&args).unwrap()).unwrap();
        let out = tool
            .execute(args, permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(
            !out.is_error(),
            "lowercase lookup must resolve Spreadsheets: {}",
            out.text()
        );
        assert!(out.text().contains("Spreadsheets Guide"));

        // Disabled skills match case-insensitively with surrounding whitespace trimmed.
        let disabled = BTreeSet::from([" spreadsheets ".to_owned()]);
        let filtered = tool.with_disabled_skills(&disabled);
        let args_dis = json!({ "name": "Spreadsheets" });
        let permit_dis = gate
            .authorize(&filtered.describe(&args_dis).unwrap())
            .unwrap();
        let out_dis = filtered
            .execute(args_dis, permit_dis, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(out_dis.is_error());

        // Ambiguous case collision fails closed and lists exact candidates.
        let lower_dir = dir.path().join("spreadsheets-lower");
        std::fs::create_dir_all(&lower_dir).unwrap();
        std::fs::write(lower_dir.join("SKILL.md"), "# Lower\n").unwrap();
        let mut ambig_map = BTreeMap::new();
        ambig_map.insert("Spreadsheets".to_owned(), sp_dir);
        ambig_map.insert("SPREADSHEETS".to_owned(), lower_dir);
        let ambig_tool = ReadSkillTool::new(ambig_map);
        let ambig_args = json!({ "name": "spreadsheets" });
        let ambig_permit = gate
            .authorize(&ambig_tool.describe(&ambig_args).unwrap())
            .unwrap();
        let ambig_out = ambig_tool
            .execute(ambig_args, ambig_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(ambig_out.is_error());
        assert!(ambig_out.text().contains("ambiguous skill name"));

        // Built-in skill accepts normalized `./SKILL.md`.
        static EXTRA: [BuiltinSkill; 1] = [BuiltinSkill {
            name: "DemoBuiltin",
            description: "demo",
            markdown: "# Demo Builtin Body",
        }];
        let builtin_tool = ReadSkillTool::new(BTreeMap::new()).with_builtin_skills(&EXTRA);
        let b_args = json!({ "name": "demobuiltin", "file": "./SKILL.md" });
        let b_desc = builtin_tool.describe(&b_args).unwrap();
        assert_eq!(b_desc.targets(), &["skill:demobuiltin/SKILL.md".to_owned()]);
        let b_permit = gate.authorize(&b_desc).unwrap();
        let b_out = builtin_tool.execute(b_args, b_permit, gate, cancel).await;
        assert!(
            !b_out.is_error(),
            "built-in ./SKILL.md must succeed: {}",
            b_out.text()
        );
        assert!(b_out.text().contains("Demo Builtin Body"));

        // 3. collect_guarded_skill_root stops descending once root SKILL.md is found.
        let root_ws = scratch("root-stop");
        std::fs::create_dir_all(root_ws.path().join("my-skill/examples/nested")).unwrap();
        std::fs::write(
            root_ws.path().join("my-skill/SKILL.md"),
            "---\nname: root-skill\n---\n# Root\n",
        )
        .unwrap();
        std::fs::write(
            root_ws.path().join("my-skill/examples/SKILL.md"),
            "---\nname: nested-example\n---\n# Example\n",
        )
        .unwrap();
        let confined = ConfinedFsWorkspace::open(root_ws.path()).unwrap();
        let mut found = BTreeMap::new();
        collect_guarded_skill_root(
            &confined,
            &SkillRelPath::parse("my-skill").unwrap(),
            None,
            "workspace",
            &mut found,
        );
        assert!(found.contains_key("root-skill"));
        assert!(!found.contains_key("nested-example"));

        // 4. UTF-8 mid-character truncation (including when len-4 lands mid-codepoint) never emits U+FFFD,
        //    and disk skills override built-in skills case-insensitively without false ambiguity.
        let utf8_file = dir.path().join("utf8.txt");
        std::fs::write(&utf8_file, "日本語").unwrap(); // 9 bytes
        let capped = read_trusted_file_capped_utf8(&utf8_file, 8).unwrap();
        assert!(capped.starts_with("日本"));
        assert!(!capped.contains('\u{fffd}'));

        let disk_override_dir = dir.path().join("DemoBuiltinDisk");
        std::fs::create_dir_all(&disk_override_dir).unwrap();
        std::fs::write(disk_override_dir.join("SKILL.md"), "# Disk Override Wins").unwrap();
        let mut override_map = BTreeMap::new();
        override_map.insert("DEMOBUILTIN".to_owned(), disk_override_dir);
        let override_tool = ReadSkillTool::new(override_map).with_builtin_skills(&EXTRA);
        let ov_gate = make_gate();
        let (_ov_tx, ov_cancel) = watch::channel(false);
        for query in ["DemoBuiltin", "demobuiltin", "DEMOBUILTIN"] {
            let ov_args = json!({ "name": query });
            let ov_permit = ov_gate
                .authorize(&override_tool.describe(&ov_args).unwrap())
                .unwrap();
            let ov_out = override_tool
                .execute(ov_args, ov_permit, Arc::clone(&ov_gate), ov_cancel.clone())
                .await;
            assert!(
                !ov_out.is_error(),
                "query {query} failed: {}",
                ov_out.text()
            );
            assert!(ov_out.text().contains("Disk Override Wins"));
        }
    }
}
