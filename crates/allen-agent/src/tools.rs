//! Minimal Pi-style workspace coding tools (`read`, `write`, `edit`, `bash`).
//!
//! [`coding_tools`] exposes the four standard tools confined to a workspace root:
//!
//! - [`ReadTool`] (`read`): UTF-8 file reading with 1-indexed `offset`/`limit` pagination.
//! - [`WriteTool`] (`write`): atomic UTF-8 file creation and replacement inside the root.
//! - [`EditTool`] (`edit`): exact unique substring replacement with line-numbered confirmation.
//! - [`allen_harness::process::BashTool`] (`bash`): workspace-confined, process-group-isolated
//!   shell execution via [`LocalProcessManager`].
//!
//! [`read_only_tools`] constructs [`ReadTool`] alone for read-only inspection sessions.

use crate::fs::{WorkspaceFs, WorkspaceFsError};
use allen_harness::process::{BashTool, BashToolConfig, LocalProcessManager, ProcessManagerConfig};
use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_runtime::tools::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_types::text::truncate_utf8_prefix;
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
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

const DEFAULT_READ_LINE_LIMIT: usize = 2000;
const MAX_READ_OUTPUT_BYTES: usize = 50 * 1024;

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

/// Workspace-confined UTF-8 file reading tool (`read`) with 1-indexed `offset` and `limit`
/// pagination.
pub struct ReadTool {
    fs: WorkspaceFs,
    decl: ToolDeclaration,
    ident: ToolIdentity,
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
        Self { fs, decl, ident }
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
    let mut out = String::new();
    let mut shown_end = start_idx;
    let mut byte_truncated = false;

    for (idx, line) in lines[start_idx..max_end].iter().enumerate() {
        let sep_len = usize::from(!out.is_empty());
        if out.len() + sep_len + line.len() > MAX_READ_OUTPUT_BYTES {
            if out.is_empty() {
                let (prefix, _) = truncate_utf8_prefix(line, MAX_READ_OUTPUT_BYTES);
                out.push_str(prefix);
                shown_end = start_idx + idx + 1;
            }
            byte_truncated = true;
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(line);
        shown_end = start_idx + idx + 1;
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

/// Builds the four Pi-style workspace coding tools (`read`, `write`, `edit`, `bash`) confined
/// to `root`.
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
/// assert_eq!(names, vec!["read", "write", "edit", "bash"]);
/// ```
pub fn coding_tools(root: impl AsRef<Path>) -> Result<Vec<Arc<dyn Tool>>, WorkspaceFsError> {
    let fs = WorkspaceFs::open(root)?;
    let pm = Arc::new(LocalProcessManager::open(
        fs.root(),
        ProcessManagerConfig::default(),
    )?);
    let bash = BashTool::new_with_manager(pm, BashToolConfig::production());
    Ok(vec![
        Arc::new(ReadTool::with_fs(fs.clone())),
        Arc::new(WriteTool::with_fs(fs.clone())),
        Arc::new(EditTool::with_fs(fs)),
        Arc::new(bash),
    ])
}

/// Builds the read-only workspace toolset (`read` only) confined to `root`.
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
/// assert_eq!(tools.len(), 1);
/// assert_eq!(tools[0].declaration().name, "read");
/// ```
pub fn read_only_tools(root: impl AsRef<Path>) -> Result<Vec<Arc<dyn Tool>>, WorkspaceFsError> {
    let fs = WorkspaceFs::open(root)?;
    Ok(vec![Arc::new(ReadTool::with_fs(fs))])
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
}
