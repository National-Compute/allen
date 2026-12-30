//! Minimal Pi-style workspace tools (`read`, `write`, `edit`, `bash`, `ls`, `find`, `grep`).
//!
//! [`coding_tools`] exposes the full coding toolset confined to a workspace root:
//!
//! - [`ReadTool`] (`read`): UTF-8 file reading with 1-indexed `offset`/`limit` pagination and
//!   optional line-number prefixes.
//! - [`WriteTool`] (`write`): atomic UTF-8 file creation and replacement inside the root.
//! - [`EditTool`] (`edit`): exact unique substring replacement with line-numbered confirmation.
//! - [`allen_harness::process::BashTool`] (`bash`): workspace-confined, process-group-isolated
//!   shell execution via [`LocalProcessManager`].
//! - [`LsTool`] (`ls`): confined directory listing.
//! - [`FindTool`] (`find`): confined `.gitignore`-aware glob file search.
//! - [`GrepTool`] (`grep`): confined `.gitignore`-aware regex/literal content search.
//!
//! [`read_only_tools`] constructs [`ReadTool`], [`LsTool`], [`FindTool`], and [`GrepTool`] for
//! read-only inspection sessions.

use crate::fs::{
    WalkOptions, WorkspaceDirEntryKind, WorkspaceFs, WorkspaceFsError, path_glob_match,
};
use allen_harness::process::{BashTool, BashToolConfig, LocalProcessManager, ProcessManagerConfig};
use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_runtime::tools::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_types::text::truncate_utf8_prefix;
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use regex_lite::RegexBuilder;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::watch;

/// Canonical tool name for [`ReadTool`].
pub const READ_TOOL_NAME: &str = "read";
/// Canonical tool name for [`WriteTool`].
pub const WRITE_TOOL_NAME: &str = "write";
/// Canonical tool name for [`EditTool`].
pub const EDIT_TOOL_NAME: &str = "edit";
/// Canonical tool name for [`LsTool`].
pub const LS_TOOL_NAME: &str = "ls";
/// Canonical tool name for [`FindTool`].
pub const FIND_TOOL_NAME: &str = "find";
/// Canonical tool name for [`GrepTool`].
pub const GREP_TOOL_NAME: &str = "grep";

const DEFAULT_READ_LINE_LIMIT: usize = 2000;
const MAX_READ_OUTPUT_BYTES: usize = 50 * 1024;
const DEFAULT_LS_LIMIT: usize = 500;
const DEFAULT_FIND_LIMIT: usize = 500;
const DEFAULT_GREP_LIMIT: usize = 100;
const MAX_GREP_CONTEXT_LINES: usize = 10;
const MAX_GREP_LINE_CHARS: usize = 500;
const MAX_SEARCH_WALK_FILES: usize = 10_000;

fn make_identity(decl: &ToolDeclaration, impl_id: &str) -> ToolIdentity {
    ToolIdentity {
        name: decl.name.clone(),
        implementation_id: impl_id.to_owned(),
        schema_sha256: decl.schema_sha256(),
    }
}

fn require_str_arg<'a>(args: &'a Value, key: &'static str) -> Result<&'a str, ToolDescribeError> {
    match args.get(key) {
        None | Some(Value::Null) => Err(ToolDescribeError::MissingArgument(key)),
        Some(v) => v
            .as_str()
            .ok_or_else(|| ToolDescribeError::InvalidArgument {
                name: key,
                reason: "expected string".to_owned(),
            }),
    }
}

fn optional_positive_usize(
    args: &Value,
    key: &'static str,
) -> Result<Option<usize>, ToolDescribeError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| ToolDescribeError::InvalidArgument {
                    name: key,
                    reason: "expected positive integer".to_owned(),
                })?;
            if n == 0 {
                return Err(ToolDescribeError::InvalidArgument {
                    name: key,
                    reason: "must be >= 1".to_owned(),
                });
            }
            usize::try_from(n)
                .map(Some)
                .map_err(|_| ToolDescribeError::InvalidArgument {
                    name: key,
                    reason: "integer out of range".to_owned(),
                })
        }
    }
}

fn optional_str_arg<'a>(
    args: &'a Value,
    key: &'static str,
) -> Result<Option<&'a str>, ToolDescribeError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| ToolDescribeError::InvalidArgument {
                name: key,
                reason: "expected string".to_owned(),
            }),
    }
}

fn optional_bool_arg(args: &Value, key: &'static str) -> Result<Option<bool>, ToolDescribeError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| ToolDescribeError::InvalidArgument {
                name: key,
                reason: "expected boolean".to_owned(),
            }),
    }
}

fn optional_nonneg_usize(
    args: &Value,
    key: &'static str,
) -> Result<Option<usize>, ToolDescribeError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| ToolDescribeError::InvalidArgument {
                    name: key,
                    reason: "expected non-negative integer".to_owned(),
                })?;
            usize::try_from(n)
                .map(Some)
                .map_err(|_| ToolDescribeError::InvalidArgument {
                    name: key,
                    reason: "integer out of range".to_owned(),
                })
        }
    }
}

/// Workspace-confined UTF-8 file reading tool (`read`) with 1-indexed `offset` and `limit`
/// pagination and optional 1-based line-number prefixes.
pub struct ReadTool {
    fs: WorkspaceFs,
    decl: ToolDeclaration,
    ident: ToolIdentity,
    line_numbers: bool,
}

impl ReadTool {
    /// Opens `root` through [`WorkspaceFs::open`] and constructs a [`ReadTool`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] if `root` does not exist or is not a directory.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, WorkspaceFsError> {
        Ok(Self::with_fs(WorkspaceFs::open(root)?))
    }

    /// Constructs a [`ReadTool`] backed by an already-opened [`WorkspaceFs`].
    #[must_use]
    pub fn with_fs(fs: WorkspaceFs) -> Self {
        let decl = ToolDeclaration {
            name: READ_TOOL_NAME.to_owned(),
            description: "Read a UTF-8 text file inside the workspace root (relative or in-root absolute path). Output is bounded by line limit (default 2000) and byte cap (50 KiB); pass 1-indexed `offset` and `limit` to paginate.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the file to read (relative to workspace root or inside it)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional 1-indexed line number to start reading from."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional maximum number of lines to return."
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "allen-agent::tools::read");
        Self {
            fs,
            decl,
            ident,
            line_numbers: false,
        }
    }

    /// Enables or disables 1-based line number prefixes (`"{line:>width} │ {content}"`) on
    /// returned lines (disabled by default).
    #[must_use]
    pub const fn with_line_numbers(mut self, enabled: bool) -> Self {
        self.line_numbers = enabled;
        self
    }
}

impl Tool for ReadTool {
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

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let raw_path = require_str_arg(arguments, "path")?;
        let rel = self.fs.resolve_file_path(raw_path).map_err(|e| {
            ToolDescribeError::InvalidArgument {
                name: "path",
                reason: e.to_string(),
            }
        })?;
        let _ = optional_positive_usize(arguments, "offset")?;
        let _ = optional_positive_usize(arguments, "limit")?;
        let target = self
            .fs
            .target_display_path(&rel)
            .to_string_lossy()
            .into_owned();
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![target],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let fs = self.fs.clone();
        let line_numbers = self.line_numbers;
        Box::pin(tracing::Instrument::instrument(
            async move {
                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }
                let raw_path = arguments["path"].as_str().unwrap_or("").to_owned();
                let offset = optional_positive_usize(&arguments, "offset")
                    .ok()
                    .flatten()
                    .unwrap_or(1);
                let limit = optional_positive_usize(&arguments, "limit")
                    .ok()
                    .flatten()
                    .unwrap_or(DEFAULT_READ_LINE_LIMIT);

                let res = tokio::task::spawn_blocking(move || fs.read_text(&raw_path)).await;
                let read = match res {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => return ToolOutput::err(e.to_string()),
                    Err(e) => return ToolOutput::err(format!("read task failed: {e}")),
                };

                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }

                format_read_output(
                    &read.rel_path.as_path().display().to_string(),
                    &read.text,
                    read.truncated,
                    offset,
                    limit,
                    line_numbers,
                )
            },
            tracing::info_span!("allen_agent.read_tool"),
        ))
    }
}

fn format_read_output(
    display_path: &str,
    text: &str,
    bytes_capped: bool,
    offset: usize,
    limit: usize,
    line_numbers: bool,
) -> ToolOutput {
    if text.is_empty() {
        if offset > 1 {
            return ToolOutput::err(format!(
                "offset {offset} exceeds total lines (0) in {display_path}"
            ));
        }
        return ToolOutput::ok("(empty file)", bytes_capped);
    }

    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();
    if offset > total_lines {
        return ToolOutput::err(format!(
            "offset {offset} exceeds total lines ({total_lines}) in {display_path}"
        ));
    }

    let start_idx = offset - 1;
    let max_end = start_idx.saturating_add(limit).min(total_lines);
    let line_width = max_end.to_string().len();
    let mut out = String::new();
    let mut shown_end = start_idx;
    let mut byte_truncated = false;

    for (idx, line) in lines[start_idx..max_end].iter().enumerate() {
        let line_no = start_idx + idx + 1;
        let rendered_owned;
        let rendered: &str = if line_numbers {
            rendered_owned = format!("{line_no:>line_width$} │ {line}");
            &rendered_owned
        } else {
            line
        };
        let sep_len = usize::from(!out.is_empty());
        if out.len() + sep_len + rendered.len() > MAX_READ_OUTPUT_BYTES {
            if out.is_empty() {
                let (prefix, _) = truncate_utf8_prefix(rendered, MAX_READ_OUTPUT_BYTES);
                out.push_str(prefix);
                shown_end = line_no;
            }
            byte_truncated = true;
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(rendered);
        shown_end = line_no;
    }

    let has_more_lines = shown_end < total_lines;
    let truncated = has_more_lines || bytes_capped || byte_truncated;

    if truncated {
        let cap_note = if bytes_capped {
            " (read size cap reached)"
        } else if byte_truncated {
            " (output byte cap reached)"
        } else {
            ""
        };
        if has_more_lines {
            let next_offset = shown_end + 1;
            let _ = write!(
                out,
                "\n\n[Showing lines {offset}-{shown_end} of {total_lines}{cap_note}. Use offset={next_offset} to continue.]"
            );
        } else {
            let _ = write!(
                out,
                "\n\n[Showing lines {offset}-{shown_end} of {total_lines}{cap_note}.]"
            );
        }
    } else if offset > 1 {
        let _ = write!(
            out,
            "\n\n[Showing lines {offset}-{shown_end} of {total_lines}.]"
        );
    }

    ToolOutput::ok(out, truncated)
}

/// Workspace-confined atomic UTF-8 file creation and replacement tool (`write`).
pub struct WriteTool {
    fs: WorkspaceFs,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl WriteTool {
    /// Opens `root` through [`WorkspaceFs::open`] and constructs a [`WriteTool`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] if `root` does not exist or is not a directory.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, WorkspaceFsError> {
        Ok(Self::with_fs(WorkspaceFs::open(root)?))
    }

    /// Constructs a [`WriteTool`] backed by an already-opened [`WorkspaceFs`].
    #[must_use]
    pub fn with_fs(fs: WorkspaceFs) -> Self {
        let decl = ToolDeclaration {
            name: WRITE_TOOL_NAME.to_owned(),
            description: "Write UTF-8 text content atomically to a file inside the workspace root, creating missing parent directories inside the root. Overwrites existing regular files and rejects symlinks.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the file to write (relative to workspace root or inside it)."
                    },
                    "content": {
                        "type": "string",
                        "description": "Full UTF-8 content to write to the file."
                    }
                },
                "required": ["path", "content"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "allen-agent::tools::write");
        Self { fs, decl, ident }
    }
}

impl Tool for WriteTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::WriteFs
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Sequential
    }

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let raw_path = require_str_arg(arguments, "path")?;
        let rel = self.fs.resolve_file_path(raw_path).map_err(|e| {
            ToolDescribeError::InvalidArgument {
                name: "path",
                reason: e.to_string(),
            }
        })?;
        let content = require_str_arg(arguments, "content")?;
        if content.as_bytes().contains(&0) {
            return Err(ToolDescribeError::InvalidArgument {
                name: "content",
                reason: "content must not contain NUL bytes".to_owned(),
            });
        }
        let target = self
            .fs
            .target_display_path(&rel)
            .to_string_lossy()
            .into_owned();
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::WriteFs,
            vec![target],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let fs = self.fs.clone();
        Box::pin(tracing::Instrument::instrument(
            async move {
                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }
                let raw_path = arguments["path"].as_str().unwrap_or("").to_owned();
                let content = arguments["content"].as_str().unwrap_or("").to_owned();
                let byte_len = content.len();
                let line_count = content.lines().count();
                let res =
                    tokio::task::spawn_blocking(move || fs.write_text_atomic(&raw_path, &content))
                        .await;
                match res {
                    Ok(Ok(rel)) => ToolOutput::ok(
                        format!(
                            "Wrote {byte_len} bytes ({line_count} lines) to {}",
                            rel.as_path().display()
                        ),
                        false,
                    ),
                    Ok(Err(e)) => ToolOutput::err(e.to_string()),
                    Err(e) => ToolOutput::err(format!("write task failed: {e}")),
                }
            },
            tracing::info_span!("allen_agent.write_tool"),
        ))
    }
}

/// Workspace-confined exact unique substring replacement tool (`edit`).
pub struct EditTool {
    fs: WorkspaceFs,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl EditTool {
    /// Opens `root` through [`WorkspaceFs::open`] and constructs an [`EditTool`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] if `root` does not exist or is not a directory.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, WorkspaceFsError> {
        Ok(Self::with_fs(WorkspaceFs::open(root)?))
    }

    /// Constructs an [`EditTool`] backed by an already-opened [`WorkspaceFs`].
    #[must_use]
    pub fn with_fs(fs: WorkspaceFs) -> Self {
        let decl = ToolDeclaration {
            name: EDIT_TOOL_NAME.to_owned(),
            description: "Edit an existing UTF-8 file inside the workspace root using exact unique substring replacement (`old_text` -> `new_text`). Fails closed when `old_text` is empty, missing, or matches more than once.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the file to edit (relative to workspace root or inside it)."
                    },
                    "old_text": {
                        "type": "string",
                        "description": "Exact non-empty substring that matches uniquely in the target file."
                    },
                    "new_text": {
                        "type": "string",
                        "description": "Replacement UTF-8 text."
                    }
                },
                "required": ["path", "old_text", "new_text"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "allen-agent::tools::edit");
        Self { fs, decl, ident }
    }
}

impl Tool for EditTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::WriteFs
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Sequential
    }

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let raw_path = require_str_arg(arguments, "path")?;
        let rel = self.fs.resolve_file_path(raw_path).map_err(|e| {
            ToolDescribeError::InvalidArgument {
                name: "path",
                reason: e.to_string(),
            }
        })?;
        let old_text = require_str_arg(arguments, "old_text")?;
        if old_text.is_empty() {
            return Err(ToolDescribeError::InvalidArgument {
                name: "old_text",
                reason: "old_text must not be empty".to_owned(),
            });
        }
        if old_text.as_bytes().contains(&0) {
            return Err(ToolDescribeError::InvalidArgument {
                name: "old_text",
                reason: "old_text must not contain NUL bytes".to_owned(),
            });
        }
        let new_text = require_str_arg(arguments, "new_text")?;
        if new_text.as_bytes().contains(&0) {
            return Err(ToolDescribeError::InvalidArgument {
                name: "new_text",
                reason: "new_text must not contain NUL bytes".to_owned(),
            });
        }
        let target = self
            .fs
            .target_display_path(&rel)
            .to_string_lossy()
            .into_owned();
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::WriteFs,
            vec![target],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let fs = self.fs.clone();
        Box::pin(tracing::Instrument::instrument(
            async move {
                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }
                let raw_path = arguments["path"].as_str().unwrap_or("").to_owned();
                let old_text = arguments["old_text"].as_str().unwrap_or("").to_owned();
                let new_text = arguments["new_text"].as_str().unwrap_or("").to_owned();

                let res = tokio::task::spawn_blocking(move || {
                    fs.edit_text_atomic(&raw_path, &old_text, &new_text)
                })
                .await;
                match res {
                    Ok(Ok(outcome)) => ToolOutput::ok(
                        format!(
                            "Edited {} (lines {}-{}, {} line(s) inserted; {} bytes)",
                            outcome.rel_path.as_path().display(),
                            outcome.start_line,
                            outcome.old_end_line,
                            outcome.new_line_count,
                            outcome.total_bytes
                        ),
                        false,
                    ),
                    Ok(Err(e)) => ToolOutput::err(e.to_string()),
                    Err(e) => ToolOutput::err(format!("edit task failed: {e}")),
                }
            },
            tracing::info_span!("allen_agent.edit_tool"),
        ))
    }
}

/// Workspace-confined directory listing tool (`ls`).
pub struct LsTool {
    fs: WorkspaceFs,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl LsTool {
    /// Opens `root` through [`WorkspaceFs::open`] and constructs an [`LsTool`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] if `root` does not exist or is not a directory.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, WorkspaceFsError> {
        Ok(Self::with_fs(WorkspaceFs::open(root)?))
    }

    /// Constructs an [`LsTool`] backed by an already-opened [`WorkspaceFs`].
    #[must_use]
    pub fn with_fs(fs: WorkspaceFs) -> Self {
        let decl = ToolDeclaration {
            name: LS_TOOL_NAME.to_owned(),
            description: "List files and subdirectories inside a workspace directory (defaults to workspace root). Directories are suffixed with `/`; symlinks and `.git` are omitted.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Optional directory path relative to workspace root (defaults to `.`)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional maximum number of entries to return (default 500)."
                    },
                    "include_hidden": {
                        "type": "boolean",
                        "description": "Optional flag to include dotfiles (default false)."
                    }
                },
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "allen-agent::tools::ls");
        Self { fs, decl, ident }
    }
}

impl Tool for LsTool {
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

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let raw_path = optional_str_arg(arguments, "path")?.unwrap_or(".");
        let rel =
            self.fs
                .resolve_dir_path(raw_path)
                .map_err(|e| ToolDescribeError::InvalidArgument {
                    name: "path",
                    reason: e.to_string(),
                })?;
        let _ = optional_positive_usize(arguments, "limit")?;
        let _ = optional_bool_arg(arguments, "include_hidden")?;
        let target = self
            .fs
            .dir_display_path(rel.as_ref())
            .to_string_lossy()
            .into_owned();
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![target],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let fs = self.fs.clone();
        Box::pin(tracing::Instrument::instrument(
            async move {
                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }
                let raw_path = optional_str_arg(&arguments, "path")
                    .ok()
                    .flatten()
                    .unwrap_or(".")
                    .to_owned();
                let limit = optional_positive_usize(&arguments, "limit")
                    .ok()
                    .flatten()
                    .unwrap_or(DEFAULT_LS_LIMIT);
                let include_hidden = optional_bool_arg(&arguments, "include_hidden")
                    .ok()
                    .flatten()
                    .unwrap_or(false);

                let res = tokio::task::spawn_blocking(move || {
                    fs.list_dir(&raw_path, include_hidden, limit)
                })
                .await;
                let listing = match res {
                    Ok(Ok(l)) => l,
                    Ok(Err(e)) => return ToolOutput::err(e.to_string()),
                    Err(e) => return ToolOutput::err(format!("ls task failed: {e}")),
                };

                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }

                if listing.entries.is_empty() {
                    return ToolOutput::ok("(empty directory)", false);
                }

                let mut out = String::new();
                let mut byte_truncated = false;
                let mut shown = 0usize;
                for entry in &listing.entries {
                    let suffix = if entry.kind == WorkspaceDirEntryKind::Dir {
                        "/"
                    } else {
                        ""
                    };
                    let add_len = usize::from(!out.is_empty()) + entry.name.len() + suffix.len();
                    if out.len() + add_len > MAX_READ_OUTPUT_BYTES {
                        byte_truncated = true;
                        break;
                    }
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(&entry.name);
                    out.push_str(suffix);
                    shown += 1;
                }
                let truncated = listing.truncated || byte_truncated;
                if truncated {
                    let _ = write!(out, "\n\n[Showing {shown} entries; output truncated.]");
                }
                ToolOutput::ok(out, truncated)
            },
            tracing::info_span!("allen_agent.ls_tool"),
        ))
    }
}

/// Workspace-confined `.gitignore`-aware glob file finder (`find`).
pub struct FindTool {
    fs: WorkspaceFs,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl FindTool {
    /// Opens `root` through [`WorkspaceFs::open`] and constructs a [`FindTool`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] if `root` does not exist or is not a directory.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, WorkspaceFsError> {
        Ok(Self::with_fs(WorkspaceFs::open(root)?))
    }

    /// Constructs a [`FindTool`] backed by an already-opened [`WorkspaceFs`].
    #[must_use]
    pub fn with_fs(fs: WorkspaceFs) -> Self {
        let decl = ToolDeclaration {
            name: FIND_TOOL_NAME.to_owned(),
            description: "Find files inside the workspace matching a glob pattern (for example `*.rs`, `src/**/*.ts`, `Cargo.toml`). Respects `.gitignore` and skips `.git` and symlinks.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "Glob pattern matching file paths or basenames (`*`, `?`, `**`, `[a-z]`)."
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional subdirectory to search within (defaults to `.`)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional maximum number of matching paths to return (default 500)."
                    },
                    "include_hidden": {
                        "type": "boolean",
                        "description": "Optional flag to include dotfiles (default false)."
                    }
                },
                "required": ["pattern"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "allen-agent::tools::find");
        Self { fs, decl, ident }
    }
}

impl Tool for FindTool {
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

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let pattern = require_str_arg(arguments, "pattern")?;
        if pattern.trim().is_empty() {
            return Err(ToolDescribeError::InvalidArgument {
                name: "pattern",
                reason: "pattern must not be empty".to_owned(),
            });
        }
        let raw_path = optional_str_arg(arguments, "path")?.unwrap_or(".");
        let rel =
            self.fs
                .resolve_dir_path(raw_path)
                .map_err(|e| ToolDescribeError::InvalidArgument {
                    name: "path",
                    reason: e.to_string(),
                })?;
        let _ = optional_positive_usize(arguments, "limit")?;
        let _ = optional_bool_arg(arguments, "include_hidden")?;
        let target = self
            .fs
            .dir_display_path(rel.as_ref())
            .to_string_lossy()
            .into_owned();
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![target],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let fs = self.fs.clone();
        Box::pin(tracing::Instrument::instrument(
            async move {
                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }
                let pattern = arguments["pattern"].as_str().unwrap_or("").to_owned();
                let raw_path = optional_str_arg(&arguments, "path")
                    .ok()
                    .flatten()
                    .unwrap_or(".")
                    .to_owned();
                let limit = optional_positive_usize(&arguments, "limit")
                    .ok()
                    .flatten()
                    .unwrap_or(DEFAULT_FIND_LIMIT);
                let include_hidden = optional_bool_arg(&arguments, "include_hidden")
                    .ok()
                    .flatten()
                    .unwrap_or(false);

                let res = tokio::task::spawn_blocking(move || {
                    let walk = fs.walk_files(
                        &raw_path,
                        WalkOptions {
                            include_hidden,
                            respect_gitignore: true,
                            max_files: MAX_SEARCH_WALK_FILES,
                            max_depth: None,
                        },
                    )?;
                    let mut matches: Vec<String> = Vec::new();
                    let mut hit_limit = false;
                    for file in walk.files {
                        if path_glob_match(&pattern, &file) {
                            if matches.len() >= limit {
                                hit_limit = true;
                                break;
                            }
                            matches.push(file);
                        }
                    }
                    Ok::<_, WorkspaceFsError>((matches, hit_limit || walk.truncated))
                })
                .await;

                let (matches, walk_or_limit_truncated) = match res {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => return ToolOutput::err(e.to_string()),
                    Err(e) => return ToolOutput::err(format!("find task failed: {e}")),
                };

                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }

                if matches.is_empty() {
                    return ToolOutput::ok("No files matched.", false);
                }

                let mut out = String::new();
                let mut byte_truncated = false;
                let mut shown = 0usize;
                for path in &matches {
                    let add_len = usize::from(!out.is_empty()) + path.len();
                    if out.len() + add_len > MAX_READ_OUTPUT_BYTES {
                        byte_truncated = true;
                        break;
                    }
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(path);
                    shown += 1;
                }
                let truncated = walk_or_limit_truncated || byte_truncated;
                if truncated {
                    let _ = write!(
                        out,
                        "\n\n[Showing {shown} matching files; output truncated.]"
                    );
                }
                ToolOutput::ok(out, truncated)
            },
            tracing::info_span!("allen_agent.find_tool"),
        ))
    }
}

/// Workspace-confined `.gitignore`-aware regex and literal text search tool (`grep`).
pub struct GrepTool {
    fs: WorkspaceFs,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl GrepTool {
    /// Opens `root` through [`WorkspaceFs::open`] and constructs a [`GrepTool`].
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceFsError`] if `root` does not exist or is not a directory.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, WorkspaceFsError> {
        Ok(Self::with_fs(WorkspaceFs::open(root)?))
    }

    /// Constructs a [`GrepTool`] backed by an already-opened [`WorkspaceFs`].
    #[must_use]
    pub fn with_fs(fs: WorkspaceFs) -> Self {
        let decl = ToolDeclaration {
            name: GREP_TOOL_NAME.to_owned(),
            description: "Search UTF-8 file contents inside the workspace using a regular expression or literal substring. Respects `.gitignore`, skips binary files and symlinks, and caps output at 50 KiB.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "Regular expression (or literal text when `literal=true`) to search for."
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional directory or single file path inside the workspace (defaults to `.`)."
                    },
                    "glob": {
                        "type": "string",
                        "description": "Optional glob filter limiting searched files (for example `*.rs` or `src/**/*.ts`)."
                    },
                    "literal": {
                        "type": "boolean",
                        "description": "Treat `pattern` as a literal substring instead of a regex (default false)."
                    },
                    "case_insensitive": {
                        "type": "boolean",
                        "description": "Perform ASCII/Unicode case-insensitive matching (default false)."
                    },
                    "context_lines": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 10,
                        "description": "Optional number of context lines before and after each match (default 0, max 10)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional maximum number of matching lines to return (default 100)."
                    }
                },
                "required": ["pattern"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "allen-agent::tools::grep");
        Self { fs, decl, ident }
    }
}

impl Tool for GrepTool {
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

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let pattern = require_str_arg(arguments, "pattern")?;
        if pattern.is_empty() {
            return Err(ToolDescribeError::InvalidArgument {
                name: "pattern",
                reason: "pattern must not be empty".to_owned(),
            });
        }
        let raw_path = optional_str_arg(arguments, "path")?.unwrap_or(".");
        let rel =
            self.fs
                .resolve_dir_path(raw_path)
                .map_err(|e| ToolDescribeError::InvalidArgument {
                    name: "path",
                    reason: e.to_string(),
                })?;
        let _ = optional_str_arg(arguments, "glob")?;
        let _ = optional_bool_arg(arguments, "literal")?;
        let _ = optional_bool_arg(arguments, "case_insensitive")?;
        let _ = optional_nonneg_usize(arguments, "context_lines")?;
        let _ = optional_positive_usize(arguments, "limit")?;
        let target = self
            .fs
            .dir_display_path(rel.as_ref())
            .to_string_lossy()
            .into_owned();
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![target],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let fs = self.fs.clone();
        Box::pin(tracing::Instrument::instrument(
            async move {
                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }
                let raw_pattern = arguments["pattern"].as_str().unwrap_or("").to_owned();
                let raw_path = optional_str_arg(&arguments, "path")
                    .ok()
                    .flatten()
                    .unwrap_or(".")
                    .to_owned();
                let glob_filter = optional_str_arg(&arguments, "glob")
                    .ok()
                    .flatten()
                    .map(str::to_owned);
                let literal = optional_bool_arg(&arguments, "literal")
                    .ok()
                    .flatten()
                    .unwrap_or(false);
                let case_insensitive = optional_bool_arg(&arguments, "case_insensitive")
                    .ok()
                    .flatten()
                    .unwrap_or(false);
                let context_lines = optional_nonneg_usize(&arguments, "context_lines")
                    .ok()
                    .flatten()
                    .unwrap_or(0)
                    .min(MAX_GREP_CONTEXT_LINES);
                let limit = optional_positive_usize(&arguments, "limit")
                    .ok()
                    .flatten()
                    .unwrap_or(DEFAULT_GREP_LIMIT);

                let regex_src = if literal {
                    regex_lite::escape(&raw_pattern)
                } else {
                    raw_pattern
                };
                let regex = match RegexBuilder::new(&regex_src)
                    .case_insensitive(case_insensitive)
                    .size_limit(1 << 20)
                    .build()
                {
                    Ok(re) => re,
                    Err(err) => {
                        return ToolOutput::err(format!(
                            "invalid regex pattern: {err} (pass `literal: true` to search for exact text)"
                        ));
                    }
                };

                let cancel_inner = cancel.clone();
                let res = tokio::task::spawn_blocking(move || {
                    run_grep(
                        &fs,
                        &raw_path,
                        glob_filter.as_deref(),
                        &regex,
                        context_lines,
                        limit,
                        &cancel_inner,
                    )
                })
                .await;

                match res {
                    Ok(Ok(output)) => output,
                    Ok(Err(e)) => ToolOutput::err(e.to_string()),
                    Err(e) => ToolOutput::err(format!("grep task failed: {e}")),
                }
            },
            tracing::info_span!("allen_agent.grep_tool"),
        ))
    }
}

fn run_grep(
    fs: &WorkspaceFs,
    raw_path: &str,
    glob_filter: Option<&str>,
    regex: &regex_lite::Regex,
    context_lines: usize,
    limit: usize,
    cancel: &watch::Receiver<bool>,
) -> Result<ToolOutput, WorkspaceFsError> {
    let (candidate_files, walk_truncated) = match fs.walk_files(
        raw_path,
        WalkOptions {
            include_hidden: false,
            respect_gitignore: true,
            max_files: MAX_SEARCH_WALK_FILES,
            max_depth: None,
        },
    ) {
        Ok(walk) => (walk.files, walk.truncated),
        Err(WorkspaceFsError::NotADirectory) => {
            // Allow grepping a single regular file directly.
            let rel = fs.resolve_file_path(raw_path)?;
            (vec![rel.as_path().display().to_string()], false)
        }
        Err(err) => return Err(err),
    };

    let mut out = String::new();
    let mut matched_so_far = 0usize;
    let mut emitted_matches = 0usize;
    let mut hit_limit = false;
    let mut byte_truncated = false;
    let mut file_read_truncated = false;

    for file in candidate_files {
        if *cancel.borrow() {
            return Ok(ToolOutput::err("cancelled"));
        }
        if let Some(glob) = glob_filter
            && !path_glob_match(glob, &file)
        {
            continue;
        }
        let read = match fs.read_text(&file) {
            Ok(r) => r,
            // Skip binary/non-UTF-8/unreadable/symlink files silently during multi-file search.
            Err(_) => continue,
        };
        if read.truncated {
            file_read_truncated = true;
        }
        let lines: Vec<&str> = read.text.lines().collect();
        if lines.is_empty() {
            continue;
        }

        let mut matching_indices: Vec<usize> = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            if regex.is_match(line) {
                if matched_so_far >= limit {
                    hit_limit = true;
                    break;
                }
                matched_so_far += 1;
                matching_indices.push(idx);
            }
        }
        if matching_indices.is_empty() {
            if hit_limit {
                break;
            }
            continue;
        }

        let mut emit_lines: BTreeSet<usize> = BTreeSet::new();
        let match_set: BTreeSet<usize> = matching_indices.iter().copied().collect();
        for idx in matching_indices {
            let lo = idx.saturating_sub(context_lines);
            let hi = (idx + context_lines).min(lines.len() - 1);
            for li in lo..=hi {
                emit_lines.insert(li);
            }
        }

        for li in emit_lines {
            let is_match = match_set.contains(&li);
            let sep = if is_match { ':' } else { '-' };
            let snippet = truncate_chars(lines[li], MAX_GREP_LINE_CHARS);
            let rendered = format!("{file}:{}{sep}{snippet}", li + 1);
            let add_len = usize::from(!out.is_empty()) + rendered.len();
            if out.len() + add_len > MAX_READ_OUTPUT_BYTES {
                byte_truncated = true;
                break;
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&rendered);
            if is_match {
                emitted_matches += 1;
            }
        }

        if hit_limit || byte_truncated {
            break;
        }
    }

    if out.is_empty() {
        if file_read_truncated {
            return Ok(ToolOutput::ok(
                "No matches found within read size cap (one or more files were truncated).",
                true,
            ));
        }
        return Ok(ToolOutput::ok("No matches found.", false));
    }
    let truncated = walk_truncated || hit_limit || byte_truncated || file_read_truncated;
    if truncated {
        let _ = write!(
            out,
            "\n\n[Showing {emitted_matches} match(es); output truncated.]"
        );
    }
    Ok(ToolOutput::ok(out, truncated))
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut iter = s.chars();
    let taken: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{taken}…")
    } else {
        taken
    }
}

/// Builds the full workspace coding toolset (`read`, `write`, `edit`, `bash`, `ls`, `find`,
/// `grep`) confined to `root`.
///
/// The first four entries are always `[read, write, edit, bash]`.
///
/// # Errors
///
/// Returns [`WorkspaceFsError`] if `root` does not exist or is not a directory.
///
/// # Examples
///
/// ```rust
/// use allen_agent::tools::coding_tools;
///
/// let dir = tempfile::tempdir().unwrap();
/// let tools = coding_tools(dir.path()).unwrap();
/// let names: Vec<&str> = tools.iter().map(|t| t.declaration().name.as_str()).collect();
/// assert_eq!(names, vec!["read", "write", "edit", "bash", "ls", "find", "grep"]);
/// ```
pub fn coding_tools(root: impl AsRef<Path>) -> Result<Vec<Arc<dyn Tool>>, WorkspaceFsError> {
    coding_tools_with_line_numbers(root, false)
}

/// Builds the full workspace coding toolset (`read`, `write`, `edit`, `bash`, `ls`, `find`,
/// `grep`) confined to `root`, optionally enabling 1-based line numbers on [`ReadTool`].
///
/// # Errors
///
/// Returns [`WorkspaceFsError`] if `root` does not exist or is not a directory.
pub fn coding_tools_with_line_numbers(
    root: impl AsRef<Path>,
    line_numbers: bool,
) -> Result<Vec<Arc<dyn Tool>>, WorkspaceFsError> {
    let fs = WorkspaceFs::open(root)?;
    let pm = Arc::new(LocalProcessManager::open(
        fs.root(),
        ProcessManagerConfig::default(),
    )?);
    let bash = BashTool::new_with_manager(pm, BashToolConfig::production());
    Ok(vec![
        Arc::new(ReadTool::with_fs(fs.clone()).with_line_numbers(line_numbers)),
        Arc::new(WriteTool::with_fs(fs.clone())),
        Arc::new(EditTool::with_fs(fs.clone())),
        Arc::new(bash),
        Arc::new(LsTool::with_fs(fs.clone())),
        Arc::new(FindTool::with_fs(fs.clone())),
        Arc::new(GrepTool::with_fs(fs)),
    ])
}

/// Builds the read-only workspace inspection toolset (`read`, `ls`, `find`, `grep`) confined to
/// `root`.
///
/// # Errors
///
/// Returns [`WorkspaceFsError`] if `root` does not exist or is not a directory.
///
/// # Examples
///
/// ```rust
/// use allen_agent::tools::read_only_tools;
///
/// let dir = tempfile::tempdir().unwrap();
/// let tools = read_only_tools(dir.path()).unwrap();
/// let names: Vec<&str> = tools.iter().map(|t| t.declaration().name.as_str()).collect();
/// assert_eq!(names, vec!["read", "ls", "find", "grep"]);
/// ```
pub fn read_only_tools(root: impl AsRef<Path>) -> Result<Vec<Arc<dyn Tool>>, WorkspaceFsError> {
    read_only_tools_with_line_numbers(root, false)
}

/// Builds the read-only workspace inspection toolset (`read`, `ls`, `find`, `grep`) confined to
/// `root`, optionally enabling 1-based line numbers on [`ReadTool`].
///
/// # Errors
///
/// Returns [`WorkspaceFsError`] if `root` does not exist or is not a directory.
pub fn read_only_tools_with_line_numbers(
    root: impl AsRef<Path>,
    line_numbers: bool,
) -> Result<Vec<Arc<dyn Tool>>, WorkspaceFsError> {
    let fs = WorkspaceFs::open(root)?;
    Ok(vec![
        Arc::new(ReadTool::with_fs(fs.clone()).with_line_numbers(line_numbers)),
        Arc::new(LsTool::with_fs(fs.clone())),
        Arc::new(FindTool::with_fs(fs.clone())),
        Arc::new(GrepTool::with_fs(fs)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_policy::policy::{Allowlist, ExecutionRole, PolicyCeiling, StaticPolicyGate};

    fn worker_gate(root: &Path) -> Arc<dyn PolicyGate> {
        let canon = std::fs::canonicalize(root).unwrap();
        let ceiling = PolicyCeiling::try_new(
            ExecutionRole::Worker,
            vec![
                EffectClass::ReadFs,
                EffectClass::WriteFs,
                EffectClass::SpawnProcess,
            ],
            Allowlist::Any,
            Allowlist::Any,
            Allowlist::Only(vec![canon.to_string_lossy().into_owned()]),
            None,
            0,
        )
        .unwrap();
        Arc::new(StaticPolicyGate::new(ceiling, 1))
    }

    #[tokio::test]
    async fn coding_tools_execute_read_write_edit_and_bash_and_reject_bad_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let tools = coding_tools(dir.path()).unwrap();
        let read = &tools[0];
        let write = &tools[1];
        let edit = &tools[2];
        let bash = &tools[3];
        let gate = worker_gate(dir.path());
        let (_tx, cancel) = watch::channel(false);

        // Write multi-line file inside workspace.
        let content = (1..=10)
            .map(|i| format!("line-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let w_args = json!({ "path": "notes/sample.txt", "content": content });
        let w_permit = gate.authorize(&write.describe(&w_args).unwrap()).unwrap();
        let w_out = write
            .execute(w_args, w_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!w_out.is_error(), "write failed: {}", w_out.text());

        // Paginated read with offset + limit.
        let r_args = json!({ "path": "notes/sample.txt", "offset": 3, "limit": 2 });
        let r_permit = gate.authorize(&read.describe(&r_args).unwrap()).unwrap();
        let r_out = read
            .execute(r_args, r_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!r_out.is_error());
        assert!(r_out.truncated());
        assert!(r_out.text().contains("line-3\nline-4"));
        assert!(
            r_out
                .text()
                .contains("Showing lines 3-4 of 10. Use offset=5 to continue.")
        );

        // Edit uniquely with line-numbered confirmation.
        let e_args = json!({
            "path": "notes/sample.txt",
            "old_text": "line-4",
            "new_text": "line-4-updated"
        });
        let e_permit = gate.authorize(&edit.describe(&e_args).unwrap()).unwrap();
        let e_out = edit
            .execute(e_args, e_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!e_out.is_error(), "edit failed: {}", e_out.text());
        assert!(e_out.text().contains("lines 4-4"));

        // Edit fails closed on missing or duplicate matches.
        let e_missing = json!({
            "path": "notes/sample.txt",
            "old_text": "nope",
            "new_text": "x"
        });
        let em_permit = gate.authorize(&edit.describe(&e_missing).unwrap()).unwrap();
        let em_out = edit
            .execute(e_missing, em_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(em_out.is_error());

        // Bash executes in workspace root.
        let b_args = json!({ "command": "wc -l < notes/sample.txt" });
        let b_permit = gate.authorize(&bash.describe(&b_args).unwrap()).unwrap();
        let b_out = bash.execute(b_args, b_permit, gate, cancel).await;
        assert!(!b_out.is_error(), "bash failed: {}", b_out.text());
    }

    #[tokio::test]
    async fn read_only_tools_cover_line_numbers_ls_find_grep_and_invalid_regex() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src/auth")).unwrap();
        std::fs::write(dir.path().join(".gitignore"), "ignored/\n").unwrap();
        std::fs::create_dir_all(dir.path().join("ignored")).unwrap();
        std::fs::write(dir.path().join("ignored/secret.rs"), "fn token() {}\n").unwrap();
        std::fs::write(
            dir.path().join("src/auth/mod.rs"),
            "pub fn verify(token: &str) -> bool {\n    !token.is_empty()\n}\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("src/bin.dat"), b"token\0binary").unwrap();

        let tools = read_only_tools_with_line_numbers(dir.path(), true).unwrap();
        assert_eq!(tools.len(), 4);
        let read = &tools[0];
        let ls = &tools[1];
        let find = &tools[2];
        let grep = &tools[3];
        let gate = worker_gate(dir.path());
        let (_tx, cancel) = watch::channel(false);

        // Line-numbered read.
        let r_args = json!({ "path": "src/auth/mod.rs" });
        let r_permit = gate.authorize(&read.describe(&r_args).unwrap()).unwrap();
        let r_out = read
            .execute(r_args, r_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!r_out.is_error());
        assert!(r_out.text().contains("1 │ pub fn verify"));
        assert!(r_out.text().contains("2 │     !token.is_empty()"));

        // ls lists directories with trailing '/'.
        let ls_args = json!({ "path": "src" });
        let ls_permit = gate.authorize(&ls.describe(&ls_args).unwrap()).unwrap();
        let ls_out = ls
            .execute(ls_args, ls_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!ls_out.is_error());
        assert!(ls_out.text().contains("auth/"));
        assert!(ls_out.text().contains("bin.dat"));

        // find respects .gitignore and globs.
        let f_args = json!({ "pattern": "*.rs" });
        let f_permit = gate.authorize(&find.describe(&f_args).unwrap()).unwrap();
        let f_out = find
            .execute(f_args, f_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!f_out.is_error());
        assert_eq!(f_out.text().trim(), "src/auth/mod.rs");

        // grep searches regex with context, skips binary and gitignored files.
        let g_args = json!({
            "pattern": "token\\.is_empty",
            "context_lines": 1,
            "glob": "*.rs"
        });
        let g_permit = gate.authorize(&grep.describe(&g_args).unwrap()).unwrap();
        let g_out = grep
            .execute(g_args, g_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!g_out.is_error());
        assert!(
            g_out
                .text()
                .contains("src/auth/mod.rs:2:    !token.is_empty()")
        );
        assert!(g_out.text().contains("src/auth/mod.rs:1-pub fn verify"));
        assert!(!g_out.text().contains("ignored/secret.rs"));
        assert!(!g_out.text().contains("bin.dat"));

        // grep on bad regex returns helpful hint instead of panicking.
        let bad_args = json!({ "pattern": "[unclosed" });
        let bad_permit = gate.authorize(&grep.describe(&bad_args).unwrap()).unwrap();
        let bad_out = grep
            .execute(bad_args, bad_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(bad_out.is_error());
        assert!(bad_out.text().contains("literal: true"));

        // grep with literal=true handles regex metacharacters cleanly.
        let lit_args = json!({ "pattern": "!token.is_empty()", "literal": true });
        let lit_permit = gate.authorize(&grep.describe(&lit_args).unwrap()).unwrap();
        let lit_out = grep
            .execute(lit_args, lit_permit, Arc::clone(&gate), cancel)
            .await;
        assert!(!lit_out.is_error());
        assert!(lit_out.text().contains("src/auth/mod.rs:2:"));
    }

    #[test]
    fn ls_find_grep_describe_rejects_traversal_and_escape() {
        let dir = tempfile::tempdir().unwrap();
        let tools = read_only_tools(dir.path()).unwrap();
        for tool in &tools[1..4] {
            let args = if tool.declaration().name == "ls" {
                json!({ "path": "../outside" })
            } else {
                json!({ "pattern": "foo", "path": "../outside" })
            };
            assert!(
                tool.describe(&args).is_err(),
                "{} must reject parent traversal",
                tool.declaration().name
            );
        }
    }

    #[tokio::test]
    async fn write_edit_read_preserve_literal_dollar_digits_and_crlf_and_grep_flags_oversized_files()
     {
        let dir = tempfile::tempdir().unwrap();
        let tools = coding_tools(dir.path()).unwrap();
        let read = Arc::clone(&tools[0]);
        let write = Arc::clone(&tools[1]);
        let edit = Arc::clone(&tools[2]);
        let grep = Arc::clone(&tools[6]);

        let ceiling = PolicyCeiling::try_new(
            ExecutionRole::Worker,
            vec![EffectClass::ReadFs, EffectClass::WriteFs],
            Allowlist::Any,
            Allowlist::Any,
            Allowlist::Any,
            None,
            0,
        )
        .unwrap();
        let gate: Arc<dyn PolicyGate> = Arc::new(StaticPolicyGate::new(ceiling, 1));
        let (_tx, cancel) = watch::channel(false);

        // 1. Literal dollar-digit amounts ($82,000, $1, ${VAR}, $(cmd)) round-trip verbatim.
        let legal_md = "para. 7: An $82,000 invoice is outstanding.\npara. 11: $82,000 demanded; ref $1 and ${VAR} and $(id).\n";
        let w_args = json!({ "path": "assessment.md", "content": legal_md });
        let w_permit = gate.authorize(&write.describe(&w_args).unwrap()).unwrap();
        let w_out = write
            .execute(w_args, w_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!w_out.is_error());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("assessment.md")).unwrap(),
            legal_md
        );

        let e_args = json!({
            "path": "assessment.md",
            "old_text": "$82,000 demanded",
            "new_text": "$82,000.00 demanded ($0 paid)"
        });
        let e_permit = gate.authorize(&edit.describe(&e_args).unwrap()).unwrap();
        let e_out = edit
            .execute(e_args, e_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!e_out.is_error());
        let after_edit = std::fs::read_to_string(dir.path().join("assessment.md")).unwrap();
        assert!(after_edit.contains("An $82,000 invoice"));
        assert!(after_edit.contains("$82,000.00 demanded ($0 paid)"));
        assert!(!after_edit.contains("An ,000"));

        // 2. CRLF file read -> multi-line LF edit preserves CRLF endings cleanly.
        std::fs::write(
            dir.path().join("crlf.txt"),
            "line one\r\nline two $82,000\r\nline three\r\n",
        )
        .unwrap();
        let r_args = json!({ "path": "crlf.txt" });
        let r_permit = gate.authorize(&read.describe(&r_args).unwrap()).unwrap();
        let r_out = read
            .execute(r_args, r_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!r_out.is_error());
        assert!(r_out.text().contains("line one\nline two $82,000"));

        let ce_args = json!({
            "path": "crlf.txt",
            "old_text": "line one\nline two $82,000",
            "new_text": "line one updated\nline two $82,000 verified"
        });
        let ce_permit = gate.authorize(&edit.describe(&ce_args).unwrap()).unwrap();
        let ce_out = edit
            .execute(ce_args, ce_permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(
            !ce_out.is_error(),
            "CRLF edit should succeed: {}",
            ce_out.text()
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("crlf.txt")).unwrap(),
            "line one updated\r\nline two $82,000 verified\r\nline three\r\n"
        );

        // 3. Grep marks output truncated when a searched file exceeds read size cap (512 KiB).
        let big = format!("{}\nNEEDLE_PAST_CAP\n", "a".repeat(600 * 1024));
        std::fs::write(dir.path().join("huge.txt"), big).unwrap();
        let g_args = json!({ "pattern": "NEEDLE_PAST_CAP", "path": "huge.txt" });
        let g_permit = gate.authorize(&grep.describe(&g_args).unwrap()).unwrap();
        let g_out = grep.execute(g_args, g_permit, gate, cancel).await;
        assert!(!g_out.is_error());
        assert!(
            g_out.truncated(),
            "grep over >512 KiB file must report truncated=true"
        );
    }
}
