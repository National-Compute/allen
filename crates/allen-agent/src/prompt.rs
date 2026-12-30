//! Cache-stable Pi-style system prompt assembly and confined workspace context loading.
//!
//! [`build_pi_system_prompt`] generates concise guidelines strictly scoped to the active tool
//! set so disabled tools are never advertised, optionally loads bounded workspace instructions
//! (`AGENTS.md`, falling back to `CLAUDE.md`), and includes the working directory without
//! wall-clock timestamps.

use allen_harness::skills::{ConfinedFsWorkspace, SkillRelPath, SkillWorkspace};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

/// Maximum bytes read from a workspace `AGENTS.md` or `CLAUDE.md` file (`24 KiB`).
pub const MAX_PROJECT_CONTEXT_BYTES: usize = 24 * 1024;

/// Bounded project context loaded from the workspace root (`AGENTS.md` or `CLAUDE.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectContextFile {
    /// Filename that supplied the context (`"AGENTS.md"` or `"CLAUDE.md"`).
    pub filename: &'static str,
    /// Trimmed UTF-8 instructions content (suffixed with `[truncated]` when capped).
    pub content: String,
}

/// Inputs for [`build_pi_system_prompt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PiPromptConfig<'a> {
    /// Working directory displayed to the model.
    pub working_dir: &'a Path,
    /// Exact names of tools registered for the session.
    pub active_tools: &'a [String],
    /// Optional workspace project context loaded from `AGENTS.md` or `CLAUDE.md`.
    pub project_context: Option<&'a ProjectContextFile>,
    /// Optional formatted `# Available Skills` section.
    pub skills_section: Option<&'a str>,
    /// Additional caller-supplied prompt sections appended after guidelines.
    pub addons: &'a [String],
    /// Optional custom base prompt replacing the default Pi-style preamble & guidelines.
    pub custom_base_prompt: Option<&'a str>,
}

impl Default for PiPromptConfig<'_> {
    fn default() -> Self {
        Self {
            working_dir: Path::new("."),
            active_tools: &[],
            project_context: None,
            skills_section: None,
            addons: &[],
            custom_base_prompt: None,
        }
    }
}

/// Safely loads `AGENTS.md` (falling back to `CLAUDE.md` when `AGENTS.md` is absent) from
/// `workspace_root` through [`ConfinedFsWorkspace`], rejecting symlinks and NUL bytes and
/// capping content to [`MAX_PROJECT_CONTEXT_BYTES`].
#[must_use]
pub fn load_workspace_project_context(workspace_root: &Path) -> Option<ProjectContextFile> {
    let ws = ConfinedFsWorkspace::open(workspace_root).ok()?;
    for filename in ["AGENTS.md", "CLAUDE.md"] {
        let Ok(rel) = SkillRelPath::parse(filename) else {
            continue;
        };
        let Ok((mut bytes, truncated)) = ws.read_file_capped(&rel, MAX_PROJECT_CONTEXT_BYTES)
        else {
            continue;
        };
        if bytes.contains(&0) {
            continue;
        }
        let text = if truncated {
            match std::str::from_utf8(&bytes) {
                Ok(s) => s.to_owned(),
                Err(err) if err.error_len().is_none() => {
                    bytes.truncate(err.valid_up_to());
                    String::from_utf8_lossy(&bytes).into_owned()
                }
                Err(_) => continue,
            }
        } else {
            match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(_) => continue,
            }
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let content = if truncated {
            format!("{trimmed}\n\n[truncated]")
        } else {
            trimmed.to_owned()
        };
        return Some(ProjectContextFile { filename, content });
    }
    None
}

/// Assembles a concise, deterministic, cache-stable Pi-style system prompt.
///
/// The prompt advertises only tools present in `cfg.active_tools`, omits any wall-clock
/// timestamps, includes `cfg.project_context` (`AGENTS.md` / `CLAUDE.md`) when supplied, and
/// appends any `cfg.skills_section` and `cfg.addons`.
///
/// # Examples
///
/// ```rust
/// use allen_agent::prompt::{PiPromptConfig, build_pi_system_prompt};
/// use std::path::Path;
///
/// let tools = vec!["read".to_owned()];
/// let prompt = build_pi_system_prompt(&PiPromptConfig {
///     working_dir: Path::new("/workspace/demo"),
///     active_tools: &tools,
///     ..Default::default()
/// });
/// assert!(prompt.contains("Available tools: read."));
/// assert!(!prompt.contains("bash"));
/// assert!(prompt.contains("Working directory: /workspace/demo"));
/// ```
#[must_use]
#[tracing::instrument(
    name = "allen_agent.build_pi_prompt",
    skip_all,
    fields(active_tools = cfg.active_tools.len(), has_context = cfg.project_context.is_some())
)]
pub fn build_pi_system_prompt(cfg: &PiPromptConfig<'_>) -> String {
    let active: BTreeSet<&str> = cfg.active_tools.iter().map(String::as_str).collect();
    let mut sections: Vec<String> = Vec::new();

    if let Some(custom) = cfg
        .custom_base_prompt
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        sections.push(custom.to_owned());
    } else {
        sections.push(
            "You are Allen, a focused software engineering agent operating inside a local workspace."
                .to_owned(),
        );

        let mut tool_lines: Vec<String> = Vec::new();
        if active.is_empty() {
            tool_lines.push("No tools are enabled in this session. Answer directly from the conversation without claiming to read files or run commands.".to_owned());
        } else {
            let names: Vec<&str> = active.iter().copied().collect();
            tool_lines.push(format!("Available tools: {}.", names.join(", ")));
            if active.contains("read") {
                tool_lines.push("- `read`: Inspect UTF-8 file contents (use `offset` and `limit` for large files).".to_owned());
            }
            if active.contains("ls") {
                tool_lines.push(
                    "- `ls`: List files and subdirectories in a workspace directory.".to_owned(),
                );
            }
            if active.contains("find") {
                tool_lines.push(
                    "- `find`: Locate workspace files matching a glob pattern (respects `.gitignore`)."
                        .to_owned(),
                );
            }
            if active.contains("grep") {
                tool_lines.push(
                    "- `grep`: Search workspace file contents with a regular expression or literal text."
                        .to_owned(),
                );
            }
            if active.contains("edit") {
                tool_lines.push(
                    "- `edit`: Replace an exact, unique `old_text` substring in an existing file."
                        .to_owned(),
                );
            }
            if active.contains("write") {
                tool_lines.push(
                    "- `write`: Create a new file or overwrite an entire file atomically."
                        .to_owned(),
                );
            }
            if active.contains("bash") {
                tool_lines.push("- `bash`: Run builds, tests, `rg`/`fd`, scripts, and git commands in the workspace.".to_owned());
            }
            if active.contains("git_read") {
                tool_lines.push("- `git_read`: Inspect repository status, history, branches, and diffs read-only.".to_owned());
            }
            if active.contains("github_read") {
                tool_lines.push(
                    "- `github_read`: Inspect live pull requests, issues, and checks read-only."
                        .to_owned(),
                );
            }
            if active.contains("github_write") {
                tool_lines.push(
                    "- `github_write`: Create or comment on GitHub issues and pull requests."
                        .to_owned(),
                );
            }
            if active.contains("read_skill") {
                tool_lines.push("- `read_skill`: Load an installed skill's `SKILL.md` by its exact name from Available Skills.".to_owned());
            }
            if active.contains("todo") {
                tool_lines.push(
                    "- `todo`: Maintain an ordered checklist for multi-step work.".to_owned(),
                );
            }
            if active.contains("ask") {
                tool_lines.push("- `ask`: Ask concise questions only when an important choice cannot be resolved from the workspace.".to_owned());
            }
            if active.contains("jobs") {
                tool_lines.push(
                    "- `jobs`: Wait on, inspect, send stdin to, or stop backgrounded commands."
                        .to_owned(),
                );
            }
            if active.contains("session_history") {
                tool_lines.push(
                    "- `session_history`: Search or read earlier entries and tool outputs from this session's durable active branch after compaction."
                        .to_owned(),
                );
            }
        }
        sections.push(format!("## Tools\n{}", tool_lines.join("\n")));

        let mut guidelines: Vec<&str> = Vec::new();
        if active.contains("read") {
            if active.contains("bash") {
                guidelines.push("- Prefer `read` over `cat`, `head`, or `tail` to inspect files.");
            } else {
                guidelines.push("- Inspect relevant files with `read` before describing them.");
            }
        }
        match (active.contains("edit"), active.contains("write")) {
            (true, true) => {
                if active.contains("read") {
                    guidelines.push("- Read a file before changing it; use `edit` for targeted unique matches and `write` only for new files or full rewrites.");
                } else {
                    guidelines.push("- Use `edit` for targeted unique matches and `write` for new files or full rewrites.");
                }
                if active.contains("bash") {
                    guidelines.push("- Prefer `edit` and `write` over shell redirection (`cat >`, `sed -i`) when changing workspace files.");
                }
            }
            (true, false) => {
                if active.contains("read") {
                    guidelines.push("- Read a file before changing it with `edit` using an exact, unique `old_text` match.");
                } else {
                    guidelines.push("- Use `edit` with an exact, unique `old_text` match.");
                }
                if active.contains("bash") {
                    guidelines.push("- Prefer `edit` over shell redirection (`sed -i`) when modifying workspace files.");
                }
            }
            (false, true) => {
                if active.contains("read") {
                    guidelines.push("- Read a file before overwriting it with `write`.");
                } else {
                    guidelines.push("- Use `write` to create or overwrite workspace files.");
                }
                if active.contains("bash") {
                    guidelines.push("- Prefer `write` over shell redirection (`cat >`, `echo >`) when creating workspace files.");
                }
            }
            (false, false) => {}
        }
        if active.contains("bash") {
            if active.contains("grep") || active.contains("find") {
                guidelines.push(
                    "- Prefer `find` and `grep` for searching files, and use `bash` for builds, tests, and git operations, then verify the actual outputs.",
                );
            } else {
                guidelines.push(
                    "- Use `bash` for builds, tests, `rg`/`fd`, and git operations, then verify the actual outputs.",
                );
            }
        }
        guidelines.push("- Report only exact file paths, symbol names, commands, and observed tool results without guessing.");
        sections.push(format!("## Guidelines\n{}", guidelines.join("\n")));
    }

    if let Some(ctx) = cfg.project_context {
        let mut block = String::new();
        let _ = write!(
            block,
            "## Project Context ({})\n{}",
            ctx.filename, ctx.content
        );
        sections.push(block);
    }

    if let Some(skills) = cfg.skills_section.map(str::trim).filter(|s| !s.is_empty()) {
        sections.push(skills.to_owned());
    }

    for addon in cfg.addons {
        let trimmed = addon.trim();
        if !trimmed.is_empty() {
            sections.push(trimmed.to_owned());
        }
    }

    sections.push(format!("Working directory: {}", cfg.working_dir.display()));
    sections.join("\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_strictly_omits_disabled_tools_and_stays_order_invariant() {
        let ro_tools = vec!["read".to_owned()];
        let ro_prompt = build_pi_system_prompt(&PiPromptConfig {
            working_dir: Path::new("/repo/app"),
            active_tools: &ro_tools,
            ..Default::default()
        });
        assert!(ro_prompt.contains("Available tools: read."));
        assert!(!ro_prompt.contains("bash"));
        assert!(!ro_prompt.contains("write"));
        assert!(!ro_prompt.contains("edit"));
        assert!(ro_prompt.contains("Working directory: /repo/app"));

        let order_a = vec![
            "write".to_owned(),
            "read".to_owned(),
            "bash".to_owned(),
            "edit".to_owned(),
        ];
        let mut order_b = order_a.clone();
        order_b.reverse();
        assert_eq!(
            build_pi_system_prompt(&PiPromptConfig {
                working_dir: Path::new("/repo/app"),
                active_tools: &order_a,
                ..Default::default()
            }),
            build_pi_system_prompt(&PiPromptConfig {
                working_dir: Path::new("/repo/app"),
                active_tools: &order_b,
                ..Default::default()
            })
        );
    }

    #[test]
    fn loads_agents_md_before_claude_md_and_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_workspace_project_context(dir.path()).is_none());

        std::fs::write(dir.path().join("CLAUDE.md"), "Claude instructions").unwrap();
        let ctx_claude = load_workspace_project_context(dir.path()).unwrap();
        assert_eq!(ctx_claude.filename, "CLAUDE.md");
        assert_eq!(ctx_claude.content, "Claude instructions");

        std::fs::write(dir.path().join("AGENTS.md"), "Agents instructions").unwrap();
        let ctx_agents = load_workspace_project_context(dir.path()).unwrap();
        assert_eq!(ctx_agents.filename, "AGENTS.md");
        assert_eq!(ctx_agents.content, "Agents instructions");
    }

    #[cfg(unix)]
    #[test]
    fn project_context_loader_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("outside.md");
        std::fs::write(&secret, "EXFILTRATED").unwrap();
        symlink(&secret, dir.path().join("AGENTS.md")).unwrap();

        assert!(load_workspace_project_context(dir.path()).is_none());
    }
}
