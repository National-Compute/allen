//! Read-only Git (`git_read`), read-only GitHub (`github_read`), and policy-gated GitHub
//! write (`github_write`) workspace tools.
//!
//! All CLI calls execute `git` and `gh` directly via [`tokio::process::Command`] without invoking a
//! shell, enforce fail-closed validation against option injection and path traversal (including
//! blocking `.git` path segments), sanitize any embedded credentials in output, cap responses at
//! [`MAX_TOOL_OUTPUT_BYTES`] (64 KiB) on valid UTF-8 boundaries, and bound execution with strict
//! timeouts and cancellation handling.
//!
//! # Security Invariants
//!
//! - **Zero shell execution:** Subprocesses are always spawned directly as `git` or `gh` with
//!   explicit argument vectors and explicit stdio (`Stdio::null()` for reads, piped stdin only
//!   for `--body-file -` payloads).
//! - **Public-repo write gate:** [`GithubWriteTool`] never spawns `gh` on public repositories
//!   (`is_public == true`); instead it fails closed unless a host [`PublicRepoWriteGate`] is
//!   configured and delegates approval handling to it.
//! - **No credential or `.git/config` exposure:** Never invokes `git config`, `git remote -v`,
//!   or `gh auth token`, rejects any path touching `.git` (ASCII case-insensitively), and strips
//!   embedded `userinfo@` credentials from any `http://` or `https://` URLs in command output.
//! - **Option-injection and path-traversal defense:** All user-supplied revisions, branches,
//!   labels, titles, and filter strings reject leading `-` and control characters; all path arguments
//!   reject absolute paths, `..`, backslashes, pathspec magic (`:`), and `.git` segments.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_runtime::tools::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::Command;
use tokio::sync::watch;

/// Canonical tool name registered for strictly read-only Git inspection.
pub const GIT_READ_TOOL_NAME: &str = "git_read";

/// Canonical tool name registered for strictly read-only GitHub CLI inspection.
pub const GITHUB_READ_TOOL_NAME: &str = "github_read";

/// Canonical tool name registered for GitHub issue/PR writes (`github_write`).
pub const GITHUB_WRITE_TOOL_NAME: &str = "github_write";

/// Maximum UTF-8 byte length returned by one `git_read`, `github_read`, or `github_write` invocation (64 KiB).
pub const MAX_TOOL_OUTPUT_BYTES: usize = 64 * 1024;

const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(8);
const GH_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_STDERR_BYTES: usize = 16 * 1024;
const MAX_REV_BYTES: usize = 256;
const MAX_FILTER_BYTES: usize = 256;
const MAX_PATH_BYTES: usize = 1024;
const MAX_TITLE_BYTES: usize = 300;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_LABEL_BYTES: usize = 64;
const MAX_LABELS: usize = 20;
const MAX_BLAME_LINE: u32 = 1_000_000;
const MAX_BLAME_SPAN: u32 = 400;

/// Supported strictly read-only actions for [`GitReadTool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum GitReadAction {
    /// Working tree branch and short status (`git status --short --branch`).
    Status,
    /// Commit history log (`git log`).
    Log,
    /// Commit metadata and diff (`git show`).
    Show,
    /// Working-tree or revision diff (`git diff`).
    Diff,
    /// Local and remote-tracking branches (`git branch -a -v --no-abbrev --sort=-committerdate`).
    Branch,
    /// Tags sorted by creator date (`git tag -l`).
    Tags,
    /// Line-by-line authorship (`git blame`).
    Blame,
    /// Contributor commit counts (`git shortlog -sn --no-merges`).
    Shortlog,
    /// Revision verification and SHA resolution (`git rev-parse --verify`).
    RevParse,
    /// Tree entries at a revision (`git ls-tree --name-only`).
    LsTree,
    /// Historical file contents (`git show <rev>:<path>`).
    ShowFile,
}

impl GitReadAction {
    /// Returns the wire-format `snake_case` action name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Supported strictly read-only actions for [`GithubReadTool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum GithubReadAction {
    /// Repository metadata (`gh repo view`).
    RepoInfo,
    /// Pull request list (`gh pr list`).
    PrList,
    /// Pull request details, commits, files, reviews, and checks (`gh pr view`).
    PrView,
    /// Pull request CI checks (`gh pr checks`).
    PrChecks,
    /// Recent GitHub Actions workflow runs (`gh run list`).
    CiRuns,
    /// Detailed jobs for one workflow run (`gh run view`).
    CiRunView,
    /// Repository releases (`gh release list`).
    Releases,
    /// Repository issue list (`gh issue list`).
    IssueList,
    /// Repository issue details (`gh issue view`).
    IssueView,
    /// Comments on a repository issue (`gh issue view <number> --json ... comments`).
    IssueComments,
}

impl GithubReadAction {
    /// Returns the wire-format `snake_case` action name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Supported write actions for [`GithubWriteTool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum GithubWriteAction {
    /// Create a new repository issue (`gh issue create`).
    IssueCreate,
    /// Edit an existing repository issue (`gh issue edit` / `close` / `reopen`).
    IssueEdit,
    /// Comment on an existing repository issue (`gh issue comment`).
    IssueComment,
    /// Comment on an existing pull request (`gh pr comment`).
    PrComment,
}

impl GithubWriteAction {
    /// Returns the wire-format `snake_case` action name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Lifecycle state supported when editing a GitHub issue via [`GithubWriteTool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum GithubWriteState {
    /// Reopen or keep the issue open.
    Open,
    /// Close the issue.
    Closed,
}

impl GithubWriteState {
    /// Returns the wire-format `snake_case` state name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Mounted repository metadata consumed by [`GithubWriteTool`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoWriteMeta {
    /// Canonical filesystem root path of the mounted repository.
    pub root: PathBuf,
    /// Opaque repository identifier (`"repo:..."`) when bound to a host repository record.
    pub repo_id: String,
    /// Human-readable repository display label.
    pub label: String,
    /// Whether this repository is public; public repositories require [`PublicRepoWriteGate`] approval.
    pub is_public: bool,
}

/// Pull request state filter accepted by [`GithubReadAction::PrList`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum GithubPrListState {
    /// Open pull requests.
    #[default]
    Open,
    /// Closed pull requests.
    Closed,
    /// Merged pull requests.
    Merged,
    /// All pull requests regardless of state.
    All,
}

impl GithubPrListState {
    fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGitReadArgs {
    action: GitReadAction,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    rev: Option<String>,
    #[serde(default)]
    ref_range: Option<String>,
    #[serde(default)]
    base: Option<String>,
    #[serde(default)]
    head: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    stat: Option<bool>,
    #[serde(default)]
    stat_only: Option<bool>,
    #[serde(default)]
    author: Option<String>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    grep: Option<String>,
    #[serde(default)]
    start_line: Option<u32>,
    #[serde(default)]
    end_line: Option<u32>,
}

#[derive(Debug)]
struct ValidatedGitReadCall {
    repo_slug: String,
    repo_path: PathBuf,
    action: GitReadAction,
    args: Vec<String>,
    line_cap: Option<usize>,
    line_cap_label: Option<&'static str>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGithubReadArgs {
    action: GithubReadAction,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    state: Option<GithubPrListState>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    number: Option<u64>,
    #[serde(default)]
    run_id: Option<u64>,
    #[serde(default)]
    branch: Option<String>,
}

#[derive(Debug)]
struct ValidatedGithubReadCall {
    repo_slug: String,
    repo_path: PathBuf,
    action: GithubReadAction,
    args: Vec<String>,
}

/// Strictly read-only Git repository and history inspection tool.
///
/// Maps mount slugs (for example `"."` in Code sessions or project repository mount slugs in
/// Chat sessions) to canonical repository root paths and executes a fixed allowlist of read-only
/// `git` subcommands directly without a shell.
///
/// # Examples
///
/// ```rust
/// use allen_harness::git_read::GitReadTool;
/// use allen_runtime::tools::Tool;
/// use serde_json::json;
/// use std::collections::BTreeMap;
/// use std::path::PathBuf;
///
/// let mut repos = BTreeMap::new();
/// repos.insert("app".to_owned(), PathBuf::from("/tmp/example-repo"));
/// let tool = GitReadTool::new(repos);
/// let action = tool.describe(&json!({ "action": "status" })).unwrap();
/// assert_eq!(action.targets(), &["git:app:status".to_owned()]);
/// assert!(tool.describe(&json!({ "action": "show", "rev": "--exec=evil" })).is_err());
/// ```
pub struct GitReadTool {
    repos: Arc<BTreeMap<String, PathBuf>>,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl GitReadTool {
    /// Creates a [`GitReadTool`] backed by `repos` (canonical repository roots keyed by mount slug).
    #[must_use]
    pub fn new(repos: BTreeMap<String, PathBuf>) -> Self {
        let decl = ToolDeclaration {
            name: GIT_READ_TOOL_NAME.to_owned(),
            description: "Strictly read-only Git and Git history inspection across mounted project Git repositories. Supports status, log, show, diff, branch, tags, blame, shortlog, rev_parse, ls_tree, and show_file without shell access or repository mutations.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "status",
                            "log",
                            "show",
                            "diff",
                            "branch",
                            "tags",
                            "blame",
                            "shortlog",
                            "rev_parse",
                            "ls_tree",
                            "show_file"
                        ],
                        "description": "Read-only Git operation to perform."
                    },
                    "repo": {
                        "type": "string",
                        "description": "Mounted repository slug. Optional when exactly one Git repository is mounted; required when multiple repositories are mounted."
                    },
                    "rev": {
                        "type": "string",
                        "description": "Commit SHA, branch, tag, or revision range (e.g. 'HEAD', 'main', 'HEAD~5..HEAD'). Required for 'show' and 'rev_parse'; optional for 'log', 'diff', 'blame', 'shortlog', 'ls_tree', and 'show_file'."
                    },
                    "ref_range": {
                        "type": "string",
                        "description": "Optional revision range alias for 'rev' on 'log' or 'shortlog'."
                    },
                    "base": {
                        "type": "string",
                        "description": "Base revision for 'diff' (combined with 'head' as base..head, or diffed against the working tree)."
                    },
                    "head": {
                        "type": "string",
                        "description": "Head revision for 'diff' (requires 'base')."
                    },
                    "path": {
                        "type": "string",
                        "description": "Repository-relative file or directory path (required for 'blame' and 'show_file'; optional filter for 'log', 'show', 'diff', 'shortlog', and 'ls_tree')."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 500,
                        "description": "Maximum entries to return ('log': 1..=100 default 20; 'tags': 1..=100 default 30; 'ls_tree': 1..=500 default 200)."
                    },
                    "stat": {
                        "type": "boolean",
                        "description": "Include per-commit --stat summaries in 'log'."
                    },
                    "stat_only": {
                        "type": "boolean",
                        "description": "Return only --stat summaries for 'show' or 'diff'."
                    },
                    "author": {
                        "type": "string",
                        "description": "Optional author filter for 'log'."
                    },
                    "since": {
                        "type": "string",
                        "description": "Optional date/time filter for 'log' (e.g. '2026-01-01' or '2 weeks ago')."
                    },
                    "grep": {
                        "type": "string",
                        "description": "Optional commit message filter for 'log'."
                    },
                    "start_line": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000000,
                        "description": "Optional 1-based inclusive start line for 'blame'."
                    },
                    "end_line": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000000,
                        "description": "Optional 1-based inclusive end line for 'blame' (at most 400 lines after start_line)."
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = ToolIdentity {
            name: decl.name.clone(),
            implementation_id: "allen-harness::git_read::git_read".to_owned(),
            schema_sha256: decl.schema_sha256(),
        };
        Self {
            repos: Arc::new(repos),
            decl,
            ident,
        }
    }

    /// Returns the mounted repository map keyed by mount slug.
    #[must_use]
    pub fn repos(&self) -> &BTreeMap<String, PathBuf> {
        &self.repos
    }

    fn parse_and_validate(&self, args: &Value) -> Result<ValidatedGitReadCall, ToolDescribeError> {
        if !args.is_object() {
            return Err(ToolDescribeError::InvalidArgument {
                name: "arguments",
                reason: "expected a JSON object".to_owned(),
            });
        }
        if args.get("action").is_none_or(Value::is_null) {
            return Err(ToolDescribeError::MissingArgument("action"));
        }
        let raw: RawGitReadArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolDescribeError::InvalidArguments(e.to_string()))?;

        let (repo_slug, repo_path) = resolve_repo(&self.repos, raw.repo.as_deref())?;

        // Validate every optional string field upfront regardless of action so option
        // injection or path traversal is always rejected fail-closed.
        let rev = match raw.rev.as_deref() {
            Some(v) => Some(validate_rev("rev", v)?),
            None => None,
        };
        let ref_range = match raw.ref_range.as_deref() {
            Some(v) => Some(validate_rev("ref_range", v)?),
            None => None,
        };
        let base = match raw.base.as_deref() {
            Some(v) => Some(validate_rev("base", v)?),
            None => None,
        };
        let head = match raw.head.as_deref() {
            Some(v) => Some(validate_rev("head", v)?),
            None => None,
        };
        let author = match raw.author.as_deref() {
            Some(v) => Some(validate_text_filter("author", v)?),
            None => None,
        };
        let since = match raw.since.as_deref() {
            Some(v) => Some(validate_text_filter("since", v)?),
            None => None,
        };
        let grep = match raw.grep.as_deref() {
            Some(v) => Some(validate_text_filter("grep", v)?),
            None => None,
        };
        let path = match raw.path.as_deref() {
            Some(v) => Some(validate_repo_path(
                "path",
                v,
                matches!(raw.action, GitReadAction::ShowFile | GitReadAction::Blame),
                raw.action == GitReadAction::ShowFile,
            )?),
            None => None,
        };

        let mut git_args: Vec<String> = Vec::new();
        let mut line_cap: Option<usize> = None;
        let mut line_cap_label: Option<&'static str> = None;

        match raw.action {
            GitReadAction::Status => {
                git_args.extend(["status".into(), "--short".into(), "--branch".into()]);
            }
            GitReadAction::Log => {
                if rev.is_some() && ref_range.is_some() {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "ref_range",
                        reason: "specify either 'rev' or 'ref_range', not both".to_owned(),
                    });
                }
                let limit = validate_limit("limit", raw.limit, 20, 1, 100)?;
                git_args.extend([
                    "log".into(),
                    "-n".into(),
                    limit.to_string(),
                    "--date=short".into(),
                    "--format=%H%x09%ad%x09%an%x09%s".into(),
                ]);
                if raw.stat.unwrap_or(false) {
                    git_args.push("--stat".into());
                }
                if let Some(a) = author {
                    git_args.push(format!("--author={a}"));
                }
                if let Some(s) = since {
                    git_args.push(format!("--since={s}"));
                }
                if let Some(g) = grep {
                    git_args.push(format!("--grep={g}"));
                }
                if let Some(r) = rev.or(ref_range) {
                    git_args.push(r);
                }
                if let Some(p) = path {
                    git_args.push("--".into());
                    git_args.push(p);
                }
            }
            GitReadAction::Show => {
                let target_rev = rev.ok_or(ToolDescribeError::MissingArgument("rev"))?;
                git_args.extend([
                    "show".into(),
                    "--no-ext-diff".into(),
                    "--no-textconv".into(),
                ]);
                if raw.stat_only.unwrap_or(false) {
                    git_args.push("--stat".into());
                }
                git_args.push(target_rev);
                if let Some(p) = path {
                    git_args.push("--".into());
                    git_args.push(p);
                }
            }
            GitReadAction::Diff => {
                if rev.is_some() && (base.is_some() || head.is_some()) {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "rev",
                        reason: "specify either 'rev' or 'base'/'head', not both".to_owned(),
                    });
                }
                if head.is_some() && base.is_none() {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "head",
                        reason: "'base' is required when 'head' is specified".to_owned(),
                    });
                }
                git_args.extend([
                    "diff".into(),
                    "--no-ext-diff".into(),
                    "--no-textconv".into(),
                ]);
                if raw.stat_only.unwrap_or(false) {
                    git_args.push("--stat".into());
                }
                match (base, head, rev) {
                    (Some(b), Some(h), None) => git_args.push(format!("{b}..{h}")),
                    (Some(b), None, None) => git_args.push(b),
                    (None, None, Some(r)) => git_args.push(r),
                    _ => {}
                }
                if let Some(p) = path {
                    git_args.push("--".into());
                    git_args.push(p);
                }
            }
            GitReadAction::Branch => {
                git_args.extend([
                    "branch".into(),
                    "-a".into(),
                    "-v".into(),
                    "--no-abbrev".into(),
                    "--sort=-committerdate".into(),
                ]);
            }
            GitReadAction::Tags => {
                let limit = validate_limit("limit", raw.limit, 30, 1, 100)?;
                git_args.extend([
                    "tag".into(),
                    "-l".into(),
                    "--sort=-creatordate".into(),
                    "--format=%(refname:short)%09%(creatordate:short)%09%(objectname:short)%09%(subject)".into(),
                ]);
                line_cap = Some(limit as usize);
                line_cap_label = Some("tags");
            }
            GitReadAction::Blame => {
                let target_path = path.ok_or(ToolDescribeError::MissingArgument("path"))?;
                let range = validate_blame_range(raw.start_line, raw.end_line)?;
                git_args.extend(["blame".into(), "--date=short".into()]);
                if let Some((start, end)) = range {
                    git_args.push("-L".into());
                    git_args.push(format!("{start},{end}"));
                }
                if let Some(r) = rev {
                    git_args.push(r);
                }
                git_args.push("--".into());
                git_args.push(target_path);
            }
            GitReadAction::Shortlog => {
                if rev.is_some() && ref_range.is_some() {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "ref_range",
                        reason: "specify either 'rev' or 'ref_range', not both".to_owned(),
                    });
                }
                // Pass an explicit revision (defaulting to HEAD) because `git shortlog`
                // reads commit logs from stdin when stdin is not a tty and no rev is given.
                let target_range = rev.or(ref_range).unwrap_or_else(|| "HEAD".to_owned());
                git_args.extend([
                    "shortlog".into(),
                    "-sn".into(),
                    "--no-merges".into(),
                    target_range,
                ]);
                if let Some(p) = path {
                    git_args.push("--".into());
                    git_args.push(p);
                }
            }
            GitReadAction::RevParse => {
                let target_rev = rev.ok_or(ToolDescribeError::MissingArgument("rev"))?;
                git_args.extend(["rev-parse".into(), "--verify".into(), target_rev]);
            }
            GitReadAction::LsTree => {
                let limit = validate_limit("limit", raw.limit, 200, 1, 500)?;
                let target_rev = rev.unwrap_or_else(|| "HEAD".to_owned());
                git_args.extend(["ls-tree".into(), "--name-only".into(), target_rev]);
                if let Some(p) = path {
                    git_args.push("--".into());
                    git_args.push(p);
                }
                line_cap = Some(limit as usize);
                line_cap_label = Some("entries");
            }
            GitReadAction::ShowFile => {
                let target_path = path.ok_or(ToolDescribeError::MissingArgument("path"))?;
                let target_rev = rev.unwrap_or_else(|| "HEAD".to_owned());
                if target_rev.contains("..") {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "rev",
                        reason: "'show_file' requires a single revision, not a range".to_owned(),
                    });
                }
                git_args.extend(["show".into(), format!("{target_rev}:{target_path}")]);
            }
        }

        Ok(ValidatedGitReadCall {
            repo_slug,
            repo_path,
            action: raw.action,
            args: git_args,
            line_cap,
            line_cap_label,
        })
    }
}

impl Tool for GitReadTool {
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
        let call = self.parse_and_validate(arguments)?;
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![format!("git:{}:{}", call.repo_slug, call.action.as_str())],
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
        let call = match self.parse_and_validate(&arguments) {
            Ok(c) => c,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        let action = ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![format!("git:{}:{}", call.repo_slug, call.action.as_str())],
            &arguments,
        );
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        Box::pin(async move {
            if *cancel.borrow() {
                return ToolOutput::err("cancelled");
            }
            let mut full_args = vec![
                "-c".to_owned(),
                "core.fsmonitor=false".to_owned(),
                "-c".to_owned(),
                "core.hooksPath=/dev/null".to_owned(),
                "-c".to_owned(),
                "diff.external=".to_owned(),
                "-c".to_owned(),
                "core.pager=cat".to_owned(),
                "-c".to_owned(),
                "protocol.ext.allow=never".to_owned(),
            ];
            full_args.extend(call.args);

            let envs = [
                ("GIT_TERMINAL_PROMPT", "0"),
                ("GIT_PAGER", "cat"),
                ("LC_ALL", "C"),
            ];
            let outcome = run_readonly_command(
                "git",
                &call.repo_path,
                &full_args,
                &envs,
                &[],
                GIT_COMMAND_TIMEOUT,
                cancel,
            )
            .await;

            match outcome {
                Err(msg) => ToolOutput::err(msg),
                Ok(res) => {
                    let stdout = sanitize_embedded_credentials(&res.stdout);
                    let stderr = sanitize_embedded_credentials(&res.stderr);
                    if !res.success {
                        let detail = if !stderr.trim().is_empty() {
                            stderr.trim().to_owned()
                        } else if !stdout.trim().is_empty() {
                            stdout.trim().to_owned()
                        } else {
                            "git exited with a non-zero status".to_owned()
                        };
                        let code_label = res
                            .exit_code
                            .map_or_else(|| "signal".to_owned(), |c| c.to_string());
                        return ToolOutput::err(format!(
                            "git {} failed (exit {code_label}): {detail}",
                            call.action.as_str()
                        ));
                    }
                    let (text, line_truncated) = if let Some(cap) = call.line_cap {
                        cap_output_lines(&stdout, cap, call.line_cap_label.unwrap_or("items"))
                    } else {
                        (stdout, false)
                    };
                    if text.trim().is_empty() {
                        return ToolOutput::ok("(no output)", false);
                    }
                    let (final_text, byte_truncated) =
                        cap_utf8_output(&text, MAX_TOOL_OUTPUT_BYTES, res.stdout_truncated);
                    ToolOutput::ok(final_text, line_truncated || byte_truncated)
                }
            }
        })
    }
}

/// Strictly read-only GitHub CLI inspection tool (`gh`).
///
/// Queries repository info, pull requests, PR checks, GitHub Actions workflow runs, and releases
/// for mounted project Git repositories using `gh` without mutating remote state or exposing
/// authentication tokens.
///
/// # Examples
///
/// ```rust
/// use allen_harness::git_read::GithubReadTool;
/// use allen_runtime::tools::Tool;
/// use serde_json::json;
/// use std::collections::BTreeMap;
/// use std::path::PathBuf;
///
/// let mut repos = BTreeMap::new();
/// repos.insert("app".to_owned(), PathBuf::from("/tmp/example-repo"));
/// let tool = GithubReadTool::new(repos);
/// let action = tool.describe(&json!({ "action": "pr_list" })).unwrap();
/// assert_eq!(action.targets(), &["github:app:pr_list".to_owned()]);
/// assert!(tool.describe(&json!({ "action": "pr_view", "number": 0 })).is_err());
/// ```
pub struct GithubReadTool {
    repos: Arc<BTreeMap<String, PathBuf>>,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl GithubReadTool {
    /// Creates a [`GithubReadTool`] backed by `repos` (canonical repository roots keyed by mount slug).
    ///
    /// When `repos` holds a single repository, the optional `repo` parameter is omitted from the
    /// advertised JSON schema to keep tool declarations compact while still accepting explicit
    /// single-repo targeting at runtime.
    #[must_use]
    pub fn new(repos: BTreeMap<String, PathBuf>) -> Self {
        let mut props = serde_json::Map::new();
        props.insert(
            "action".to_owned(),
            json!({
                "type": "string",
                "enum": [
                    "repo_info",
                    "pr_list",
                    "pr_view",
                    "pr_checks",
                    "ci_runs",
                    "ci_run_view",
                    "releases",
                    "issue_list",
                    "issue_view",
                    "issue_comments"
                ],
                "description": "Read-only GitHub query."
            }),
        );
        if repos.len() != 1 {
            props.insert(
                "repo".to_owned(),
                json!({
                    "type": "string",
                    "description": "Mounted repository slug."
                }),
            );
        }
        props.insert(
            "state".to_owned(),
            json!({
                "type": "string",
                "enum": ["open", "closed", "merged", "all"],
                "description": "Filter for pr_list/issue_list (default: open)."
            }),
        );
        props.insert(
            "limit".to_owned(),
            json!({
                "type": "integer",
                "minimum": 1,
                "maximum": 30,
                "description": "Max items (1-30)."
            }),
        );
        props.insert(
            "number".to_owned(),
            json!({
                "type": "integer",
                "minimum": 1,
                "description": "PR or issue number."
            }),
        );
        props.insert(
            "run_id".to_owned(),
            json!({
                "type": "integer",
                "minimum": 1,
                "description": "Workflow run ID (for ci_run_view)."
            }),
        );
        props.insert(
            "branch".to_owned(),
            json!({
                "type": "string",
                "description": "Branch filter (for ci_runs)."
            }),
        );
        let decl = ToolDeclaration {
            name: GITHUB_READ_TOOL_NAME.to_owned(),
            description: "Read-only GitHub inspection via `gh` (repo_info, pr_list/view/checks, ci_runs/view, releases, issue_list/view/comments).".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": props,
                "required": ["action"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = ToolIdentity {
            name: decl.name.clone(),
            implementation_id: "allen-harness::git_read::github_read".to_owned(),
            schema_sha256: decl.schema_sha256(),
        };
        Self {
            repos: Arc::new(repos),
            decl,
            ident,
        }
    }

    /// Returns the mounted repository map keyed by mount slug.
    #[must_use]
    pub fn repos(&self) -> &BTreeMap<String, PathBuf> {
        &self.repos
    }

    fn parse_and_validate(
        &self,
        args: &Value,
    ) -> Result<ValidatedGithubReadCall, ToolDescribeError> {
        if !args.is_object() {
            return Err(ToolDescribeError::InvalidArgument {
                name: "arguments",
                reason: "expected a JSON object".to_owned(),
            });
        }
        if args.get("action").is_none_or(Value::is_null) {
            return Err(ToolDescribeError::MissingArgument("action"));
        }
        let raw: RawGithubReadArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolDescribeError::InvalidArguments(e.to_string()))?;

        let (repo_slug, repo_path) = resolve_repo(&self.repos, raw.repo.as_deref())?;

        // Always validate branch upfront if supplied so option injection is rejected fail-closed.
        let branch = match raw.branch.as_deref() {
            Some(b) => Some(validate_branch("branch", b)?),
            None => None,
        };

        let mut gh_args: Vec<String> = Vec::new();
        match raw.action {
            GithubReadAction::RepoInfo => {
                gh_args.extend([
                    "repo".into(),
                    "view".into(),
                    "--json".into(),
                    "nameWithOwner,description,defaultBranchRef,visibility,isPrivate,updatedAt,pushedAt,url,stargazerCount,issues".into(),
                ]);
            }
            GithubReadAction::PrList => {
                let state = raw.state.unwrap_or_default();
                let limit = validate_limit("limit", raw.limit, 15, 1, 30)?;
                gh_args.extend([
                    "pr".into(),
                    "list".into(),
                    "--state".into(),
                    state.as_str().to_owned(),
                    "--limit".into(),
                    limit.to_string(),
                    "--json".into(),
                    "number,title,state,isDraft,author,headRefName,baseRefName,updatedAt,url,mergeStateStatus,reviewDecision,statusCheckRollup".into(),
                ]);
            }
            GithubReadAction::PrView => {
                let number = validate_positive_u64("number", raw.number)?;
                gh_args.extend([
                    "pr".into(),
                    "view".into(),
                    number.to_string(),
                    "--json".into(),
                    "number,title,body,state,isDraft,author,headRefName,baseRefName,commits,files,reviews,comments,statusCheckRollup,mergeStateStatus,url".into(),
                ]);
            }
            GithubReadAction::PrChecks => {
                let number = validate_positive_u64("number", raw.number)?;
                gh_args.extend([
                    "pr".into(),
                    "checks".into(),
                    number.to_string(),
                    "--json".into(),
                    "name,state,bucket,workflow,link,startedAt,completedAt".into(),
                ]);
            }
            GithubReadAction::CiRuns => {
                let limit = validate_limit("limit", raw.limit, 15, 1, 25)?;
                gh_args.extend([
                    "run".into(),
                    "list".into(),
                    "--limit".into(),
                    limit.to_string(),
                ]);
                if let Some(b) = branch {
                    gh_args.push("--branch".into());
                    gh_args.push(b);
                }
                gh_args.extend([
                    "--json".into(),
                    "databaseId,workflowName,displayTitle,status,conclusion,headBranch,headSha,event,createdAt,updatedAt,url".into(),
                ]);
            }
            GithubReadAction::CiRunView => {
                let run_id = validate_positive_u64("run_id", raw.run_id)?;
                gh_args.extend([
                    "run".into(),
                    "view".into(),
                    run_id.to_string(),
                    "--json".into(),
                    "databaseId,workflowName,displayTitle,status,conclusion,headBranch,headSha,jobs,url".into(),
                ]);
            }
            GithubReadAction::Releases => {
                let limit = validate_limit("limit", raw.limit, 10, 1, 15)?;
                gh_args.extend([
                    "release".into(),
                    "list".into(),
                    "--limit".into(),
                    limit.to_string(),
                    "--json".into(),
                    "tagName,name,isDraft,isPrerelease,publishedAt".into(),
                ]);
            }
            GithubReadAction::IssueList => {
                let state = raw.state.unwrap_or_default();
                if state == GithubPrListState::Merged {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "state",
                        reason: "'merged' is only valid for 'pr_list', not 'issue_list'".to_owned(),
                    });
                }
                let limit = validate_limit("limit", raw.limit, 15, 1, 30)?;
                gh_args.extend([
                    "issue".into(),
                    "list".into(),
                    "--state".into(),
                    state.as_str().to_owned(),
                    "--limit".into(),
                    limit.to_string(),
                    "--json".into(),
                    "number,title,state,author,labels,assignees,createdAt,updatedAt,url".into(),
                ]);
            }
            GithubReadAction::IssueView => {
                let number = validate_positive_u64("number", raw.number)?;
                gh_args.extend([
                    "issue".into(),
                    "view".into(),
                    number.to_string(),
                    "--json".into(),
                    "number,title,body,state,author,labels,assignees,milestone,comments,createdAt,updatedAt,url".into(),
                ]);
            }
            GithubReadAction::IssueComments => {
                let number = validate_positive_u64("number", raw.number)?;
                gh_args.extend([
                    "issue".into(),
                    "view".into(),
                    number.to_string(),
                    "--json".into(),
                    "number,title,state,url,comments".into(),
                ]);
            }
        }

        Ok(ValidatedGithubReadCall {
            repo_slug,
            repo_path,
            action: raw.action,
            args: gh_args,
        })
    }
}

impl Tool for GithubReadTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::NetworkRead
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let call = self.parse_and_validate(arguments)?;
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::NetworkRead,
            vec![format!(
                "github:{}:{}",
                call.repo_slug,
                call.action.as_str()
            )],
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
        let call = match self.parse_and_validate(&arguments) {
            Ok(c) => c,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        let action = ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::NetworkRead,
            vec![format!(
                "github:{}:{}",
                call.repo_slug,
                call.action.as_str()
            )],
            &arguments,
        );
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        Box::pin(async move {
            if *cancel.borrow() {
                return ToolOutput::err("cancelled");
            }
            let envs = [("GH_PROMPT_DISABLED", "1"), ("NO_COLOR", "1")];
            let outcome = run_readonly_command(
                "gh",
                &call.repo_path,
                &call.args,
                &envs,
                &["GH_DEBUG"],
                GH_COMMAND_TIMEOUT,
                cancel,
            )
            .await;

            match outcome {
                Err(msg) => ToolOutput::err(msg),
                Ok(res) => {
                    let stdout = sanitize_embedded_credentials(&res.stdout);
                    let stderr = sanitize_embedded_credentials(&res.stderr);
                    // `gh pr checks` returns exit code 1 (failed checks) or 8 (pending checks)
                    // while still writing the full structured JSON payload to stdout.
                    let trimmed_stdout = stdout.trim();
                    let pr_checks_has_json = call.action == GithubReadAction::PrChecks
                        && (trimmed_stdout.starts_with('[') || trimmed_stdout.starts_with('{'));
                    if !res.success && !pr_checks_has_json {
                        let detail = if !stderr.trim().is_empty() {
                            stderr.trim().to_owned()
                        } else if !trimmed_stdout.is_empty() {
                            trimmed_stdout.to_owned()
                        } else {
                            "gh exited with a non-zero status".to_owned()
                        };
                        let code_label = res
                            .exit_code
                            .map_or_else(|| "signal".to_owned(), |c| c.to_string());
                        return ToolOutput::err(format!(
                            "gh {} failed (exit {code_label}): {detail}",
                            call.action.as_str()
                        ));
                    }
                    if trimmed_stdout.is_empty() {
                        return ToolOutput::ok("(no output)", false);
                    }
                    let (final_text, truncated) =
                        cap_utf8_output(&stdout, MAX_TOOL_OUTPUT_BYTES, res.stdout_truncated);
                    ToolOutput::ok(final_text, truncated)
                }
            }
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGithubWriteArgs {
    action: GithubWriteAction,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    number: Option<u64>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    state: Option<GithubWriteState>,
    #[serde(default)]
    labels: Option<Vec<String>>,
}

#[derive(Debug)]
struct ValidatedGithubWriteCall {
    repo_slug: String,
    meta: RepoWriteMeta,
    action: GithubWriteAction,
    number: Option<u64>,
    title: Option<String>,
    body: Option<String>,
    state: Option<GithubWriteState>,
    labels: Option<Vec<String>>,
}

/// Request payload passed to [`PublicRepoWriteGate::request_approval`] when [`GithubWriteTool`]
/// targets a repository marked `is_public == true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicGithubWriteRequest {
    /// Host repository identifier from [`RepoWriteMeta::repo_id`].
    pub repo_id: String,
    /// Mounted repository mount slug.
    pub repo_slug: String,
    /// Human-readable repository label from [`RepoWriteMeta::label`].
    pub repo_label: String,
    /// Requested GitHub write operation.
    pub action: GithubWriteAction,
    /// Issue or pull request number when applicable.
    pub number: Option<u64>,
    /// Issue title when supplied.
    pub title: Option<String>,
    /// Markdown body when supplied.
    pub body: Option<String>,
    /// Target issue state when editing an issue.
    pub state: Option<GithubWriteState>,
    /// Label list when supplied.
    pub labels: Option<Vec<String>>,
}

/// Asynchronous approval gate invoked when [`GithubWriteTool`] targets a public repository.
pub trait PublicRepoWriteGate: Send + Sync {
    /// Queues or evaluates a public-repository GitHub write request and returns a [`ToolOutput`]
    /// describing the approval state or error.
    fn request_approval<'a>(&'a self, req: PublicGithubWriteRequest) -> BoxFuture<'a, ToolOutput>;
}

/// Policy-gated GitHub issue and pull request write tool (`github_write`).
///
/// - **Private repositories (`is_public == false`)**: executes `gh` directly (zero shell,
///   option-injection guards, `--body-file -` over piped stdin).
/// - **Public repositories (`is_public == true`)**: never invokes `gh` directly; delegates to the
///   host [`PublicRepoWriteGate`] (failing closed when absent).
pub struct GithubWriteTool {
    repos: Arc<BTreeMap<String, RepoWriteMeta>>,
    public_write_gate: Option<Arc<dyn PublicRepoWriteGate>>,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl GithubWriteTool {
    fn make_decl_and_ident(include_repo_param: bool) -> (ToolDeclaration, ToolIdentity) {
        let mut props = serde_json::Map::new();
        props.insert(
            "action".to_owned(),
            json!({
                "type": "string",
                "enum": ["issue_create", "issue_edit", "issue_comment", "pr_comment"],
                "description": "GitHub write operation."
            }),
        );
        if include_repo_param {
            props.insert(
                "repo".to_owned(),
                json!({
                    "type": "string",
                    "description": "Mounted repository slug."
                }),
            );
        }
        props.insert(
            "number".to_owned(),
            json!({
                "type": "integer",
                "minimum": 1,
                "description": "Issue or PR number (for edit/comment)."
            }),
        );
        props.insert(
            "title".to_owned(),
            json!({
                "type": "string",
                "description": "Issue title (for issue_create/issue_edit)."
            }),
        );
        props.insert(
            "body".to_owned(),
            json!({
                "type": "string",
                "description": "Markdown body."
            }),
        );
        props.insert(
            "state".to_owned(),
            json!({
                "type": "string",
                "enum": ["open", "closed"],
                "description": "Issue state (for issue_edit)."
            }),
        );
        props.insert(
            "labels".to_owned(),
            json!({
                "type": "array",
                "items": { "type": "string" },
                "maxItems": MAX_LABELS,
                "description": "Issue labels."
            }),
        );
        let decl = ToolDeclaration {
            name: GITHUB_WRITE_TOOL_NAME.to_owned(),
            description: "Create/edit GitHub issues or comment on issues/PRs via `gh` (direct on private repos; approval gate on public repos).".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": props,
                "required": ["action"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = ToolIdentity {
            name: decl.name.clone(),
            implementation_id: "allen-harness::git_read::github_write".to_owned(),
            schema_sha256: decl.schema_sha256(),
        };
        (decl, ident)
    }

    /// Creates a [`GithubWriteTool`] from mounted repository metadata without a public approval gate
    /// (public repositories will fail closed unless [`Self::new_with_public_write_gate`] supplies one).
    #[must_use]
    pub fn new(repos: BTreeMap<String, RepoWriteMeta>) -> Self {
        let (decl, ident) = Self::make_decl_and_ident(repos.len() != 1);
        Self {
            repos: Arc::new(repos),
            public_write_gate: None,
            decl,
            ident,
        }
    }

    /// Creates a [`GithubWriteTool`] wired with a [`PublicRepoWriteGate`] for public repositories.
    #[must_use]
    pub fn new_with_public_write_gate(
        repos: BTreeMap<String, RepoWriteMeta>,
        gate: Arc<dyn PublicRepoWriteGate>,
    ) -> Self {
        let (decl, ident) = Self::make_decl_and_ident(repos.len() != 1);
        Self {
            repos: Arc::new(repos),
            public_write_gate: Some(gate),
            decl,
            ident,
        }
    }

    /// Returns the mounted repository metadata keyed by mount slug.
    #[must_use]
    pub fn repos(&self) -> &BTreeMap<String, RepoWriteMeta> {
        &self.repos
    }

    fn parse_and_validate(
        &self,
        args: &Value,
    ) -> Result<ValidatedGithubWriteCall, ToolDescribeError> {
        if !args.is_object() {
            return Err(ToolDescribeError::InvalidArgument {
                name: "arguments",
                reason: "expected a JSON object".to_owned(),
            });
        }
        if args.get("action").is_none_or(Value::is_null) {
            return Err(ToolDescribeError::MissingArgument("action"));
        }
        let raw: RawGithubWriteArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolDescribeError::InvalidArguments(e.to_string()))?;

        let (repo_slug, meta) = resolve_repo(&self.repos, raw.repo.as_deref())?;

        let title = raw
            .title
            .as_deref()
            .map(|t| validate_github_title("title", t))
            .transpose()?;
        let body = raw
            .body
            .as_deref()
            .map(|b| validate_github_body("body", b))
            .transpose()?;
        let labels = raw
            .labels
            .as_deref()
            .map(|l| validate_github_labels("labels", l))
            .transpose()?;

        let number = match raw.action {
            GithubWriteAction::IssueCreate => {
                if raw.number.is_some() {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "number",
                        reason: "'number' is not accepted for 'issue_create'".to_owned(),
                    });
                }
                if title.is_none() {
                    return Err(ToolDescribeError::MissingArgument("title"));
                }
                if raw.state.is_some() {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "state",
                        reason: "'state' is only valid for 'issue_edit'".to_owned(),
                    });
                }
                None
            }
            GithubWriteAction::IssueEdit => {
                let n = validate_positive_u64("number", raw.number)?;
                let has_labels = labels.as_ref().is_some_and(|l| !l.is_empty());
                if title.is_none() && body.is_none() && raw.state.is_none() && !has_labels {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "arguments",
                        reason: "'issue_edit' requires at least one of 'title', 'body', 'state', or non-empty 'labels'"
                            .to_owned(),
                    });
                }
                Some(n)
            }
            GithubWriteAction::IssueComment | GithubWriteAction::PrComment => {
                let n = validate_positive_u64("number", raw.number)?;
                if title.is_some() || raw.state.is_some() || labels.is_some() {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "arguments",
                        reason: format!(
                            "'{}' only accepts 'repo', 'number', and 'body'",
                            raw.action.as_str()
                        ),
                    });
                }
                let Some(ref comment_body) = body else {
                    return Err(ToolDescribeError::MissingArgument("body"));
                };
                if comment_body.trim().is_empty() {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "body",
                        reason: "comment body must not be empty".to_owned(),
                    });
                }
                Some(n)
            }
        };

        Ok(ValidatedGithubWriteCall {
            repo_slug,
            meta,
            action: raw.action,
            number,
            title,
            body,
            state: raw.state,
            labels,
        })
    }
}

impl Tool for GithubWriteTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::NetworkWrite
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Sequential
    }

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let call = self.parse_and_validate(arguments)?;
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::NetworkWrite,
            vec![format!(
                "github:{}:{}",
                call.repo_slug,
                call.action.as_str()
            )],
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
        let call = match self.parse_and_validate(&arguments) {
            Ok(c) => c,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        let action = ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::NetworkWrite,
            vec![format!(
                "github:{}:{}",
                call.repo_slug,
                call.action.as_str()
            )],
            &arguments,
        );
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }

        let public_write_gate = self.public_write_gate.clone();

        Box::pin(async move {
            if *cancel.borrow() {
                return ToolOutput::err("cancelled");
            }
            if call.meta.is_public {
                let Some(write_gate) = public_write_gate else {
                    return ToolOutput::err(
                        "public repository github_write requires a configured public repository approval gate",
                    );
                };
                return write_gate
                    .request_approval(PublicGithubWriteRequest {
                        repo_id: call.meta.repo_id,
                        repo_slug: call.repo_slug,
                        repo_label: call.meta.label,
                        action: call.action,
                        number: call.number,
                        title: call.title,
                        body: call.body,
                        state: call.state,
                        labels: call.labels,
                    })
                    .await;
            }
            execute_private_github_write(call, cancel).await
        })
    }
}

#[tracing::instrument(name = "allen_harness.github_write", skip_all)]
async fn execute_private_github_write(
    call: ValidatedGithubWriteCall,
    cancel: watch::Receiver<bool>,
) -> ToolOutput {
    let envs = [("GH_PROMPT_DISABLED", "1"), ("NO_COLOR", "1")];
    let mut outputs: Vec<String> = Vec::new();
    let mut created_number: Option<u64> = call.number;
    let mut created_url: Option<String> = None;

    match call.action {
        GithubWriteAction::IssueCreate => {
            let mut args = vec!["issue".to_owned(), "create".to_owned()];
            if let Some(ref title) = call.title {
                args.push("--title".to_owned());
                args.push(title.clone());
            }
            args.push("--body-file".to_owned());
            args.push("-".to_owned());
            if let Some(ref labels) = call.labels {
                for lbl in labels {
                    args.push("--label".to_owned());
                    args.push(lbl.clone());
                }
            }
            let stdin_data = call.body.as_deref().unwrap_or("").as_bytes();
            let outcome = match run_command_with_stdin(
                "gh",
                &call.meta.root,
                &args,
                &envs,
                &["GH_DEBUG"],
                Some(stdin_data),
                GH_COMMAND_TIMEOUT,
                cancel,
            )
            .await
            {
                Ok(out) => out,
                Err(msg) => return ToolOutput::err(msg),
            };
            if let Err(err) = check_gh_outcome("issue_create", &outcome) {
                return ToolOutput::err(err);
            }
            let stdout = sanitize_embedded_credentials(outcome.stdout.trim());
            if !stdout.is_empty() {
                created_url = extract_https_url(&stdout);
                if let Some(ref url) = created_url {
                    created_number = extract_trailing_number(url);
                }
                outputs.push(stdout);
            }
        }
        GithubWriteAction::IssueEdit => {
            let number = call.number.unwrap_or(0);
            let has_edit_fields = call.title.is_some()
                || call.body.is_some()
                || call.labels.as_ref().is_some_and(|l| !l.is_empty());
            if has_edit_fields {
                let mut args = vec!["issue".to_owned(), "edit".to_owned(), number.to_string()];
                if let Some(ref title) = call.title {
                    args.push("--title".to_owned());
                    args.push(title.clone());
                }
                let stdin_slice = if call.body.is_some() {
                    args.push("--body-file".to_owned());
                    args.push("-".to_owned());
                    call.body.as_deref().map(str::as_bytes)
                } else {
                    None
                };
                if let Some(ref labels) = call.labels {
                    for lbl in labels {
                        args.push("--add-label".to_owned());
                        args.push(lbl.clone());
                    }
                }
                let outcome = match run_command_with_stdin(
                    "gh",
                    &call.meta.root,
                    &args,
                    &envs,
                    &["GH_DEBUG"],
                    stdin_slice,
                    GH_COMMAND_TIMEOUT,
                    cancel.clone(),
                )
                .await
                {
                    Ok(out) => out,
                    Err(msg) => return ToolOutput::err(msg),
                };
                if let Err(err) = check_gh_outcome("issue_edit", &outcome) {
                    return ToolOutput::err(err);
                }
                let stdout = sanitize_embedded_credentials(outcome.stdout.trim());
                if !stdout.is_empty() {
                    created_url = extract_https_url(&stdout);
                    outputs.push(stdout);
                }
            }
            if let Some(state) = call.state {
                let subcmd = match state {
                    GithubWriteState::Closed => "close",
                    GithubWriteState::Open => "reopen",
                };
                let args = vec!["issue".to_owned(), subcmd.to_owned(), number.to_string()];
                let outcome = match run_command_with_stdin(
                    "gh",
                    &call.meta.root,
                    &args,
                    &envs,
                    &["GH_DEBUG"],
                    None,
                    GH_COMMAND_TIMEOUT,
                    cancel,
                )
                .await
                {
                    Ok(out) => out,
                    Err(msg) => return ToolOutput::err(msg),
                };
                if let Err(err) = check_gh_outcome("issue_edit", &outcome) {
                    return ToolOutput::err(err);
                }
                let stdout = sanitize_embedded_credentials(outcome.stdout.trim());
                if !stdout.is_empty() {
                    outputs.push(stdout);
                }
            }
        }
        GithubWriteAction::IssueComment | GithubWriteAction::PrComment => {
            let number = call.number.unwrap_or(0);
            let resource = if matches!(call.action, GithubWriteAction::PrComment) {
                "pr"
            } else {
                "issue"
            };
            let args = vec![
                resource.to_owned(),
                "comment".to_owned(),
                number.to_string(),
                "--body-file".to_owned(),
                "-".to_owned(),
            ];
            let stdin_data = call.body.as_deref().unwrap_or("").as_bytes();
            let outcome = match run_command_with_stdin(
                "gh",
                &call.meta.root,
                &args,
                &envs,
                &["GH_DEBUG"],
                Some(stdin_data),
                GH_COMMAND_TIMEOUT,
                cancel,
            )
            .await
            {
                Ok(out) => out,
                Err(msg) => return ToolOutput::err(msg),
            };
            if let Err(err) = check_gh_outcome(call.action.as_str(), &outcome) {
                return ToolOutput::err(err);
            }
            let stdout = sanitize_embedded_credentials(outcome.stdout.trim());
            if !stdout.is_empty() {
                created_url = extract_https_url(&stdout);
                outputs.push(stdout);
            }
        }
    }

    let mut response = serde_json::Map::new();
    response.insert("status".to_owned(), json!("executed"));
    response.insert("is_public".to_owned(), json!(false));
    response.insert("action".to_owned(), json!(call.action.as_str()));
    response.insert("repo".to_owned(), json!(call.repo_slug));
    if let Some(n) = created_number {
        response.insert("number".to_owned(), json!(n));
    }
    if let Some(url) = created_url {
        response.insert("url".to_owned(), json!(url));
    }
    if !outputs.is_empty() {
        response.insert("output".to_owned(), json!(outputs.join("\n")));
    }
    let (final_text, truncated) = cap_utf8_output(
        &Value::Object(response).to_string(),
        MAX_TOOL_OUTPUT_BYTES,
        false,
    );
    ToolOutput::ok(final_text, truncated)
}

fn check_gh_outcome(action: &str, outcome: &CommandOutcome) -> Result<(), String> {
    if outcome.success {
        return Ok(());
    }
    let stderr = sanitize_embedded_credentials(outcome.stderr.trim());
    let stdout = sanitize_embedded_credentials(outcome.stdout.trim());
    let detail = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        "gh exited with a non-zero status".to_owned()
    };
    let code_label = outcome
        .exit_code
        .map_or_else(|| "signal".to_owned(), |c| c.to_string());
    Err(format!("gh {action} failed (exit {code_label}): {detail}"))
}

fn extract_https_url(text: &str) -> Option<String> {
    text.split_whitespace()
        .find(|token| token.starts_with("https://") || token.starts_with("http://"))
        .map(str::to_owned)
}

fn extract_trailing_number(url: &str) -> Option<u64> {
    url.trim_end_matches('/')
        .rsplit('/')
        .next()
        .and_then(|seg| seg.parse::<u64>().ok())
        .filter(|&n| n > 0)
}

fn resolve_repo<V: Clone>(
    repos: &BTreeMap<String, V>,
    requested: Option<&str>,
) -> Result<(String, V), ToolDescribeError> {
    if repos.is_empty() {
        return Err(ToolDescribeError::InvalidArgument {
            name: "repo",
            reason: "no Git repositories are mounted in this session".to_owned(),
        });
    }
    let available = repos.keys().cloned().collect::<Vec<_>>().join(", ");
    match requested {
        None => {
            if repos.len() == 1
                && let Some((slug, path)) = repos.iter().next()
            {
                return Ok((slug.clone(), path.clone()));
            }
            Err(ToolDescribeError::InvalidArgument {
                name: "repo",
                reason: format!(
                    "multiple Git repositories are mounted; specify 'repo' from: {available}"
                ),
            })
        }
        Some(raw_slug) => {
            let slug = raw_slug.trim();
            if slug.is_empty() || slug.chars().any(char::is_control) {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "repo",
                    reason: format!("invalid repository slug; available repositories: {available}"),
                });
            }
            repos
                .get(slug)
                .map(|path| (slug.to_owned(), path.clone()))
                .ok_or_else(|| ToolDescribeError::InvalidArgument {
                    name: "repo",
                    reason: format!(
                        "unknown repository '{slug}'; available repositories: {available}"
                    ),
                })
        }
    }
}

fn validate_rev(field: &'static str, raw: &str) -> Result<String, ToolDescribeError> {
    if raw.is_empty() || raw.len() > MAX_REV_BYTES {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: format!("must be 1..={MAX_REV_BYTES} bytes"),
        });
    }
    if raw.starts_with('-') {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "must not start with '-'".to_owned(),
        });
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_ascii_whitespace() || c == ':' || c == '\\')
    {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "must not contain whitespace, control characters, ':', or '\\'".to_owned(),
        });
    }
    Ok(raw.to_owned())
}

fn validate_branch(field: &'static str, raw: &str) -> Result<String, ToolDescribeError> {
    let validated = validate_rev(field, raw)?;
    if validated.contains("..") {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "branch name must not contain '..'".to_owned(),
        });
    }
    Ok(validated)
}

fn validate_text_filter(field: &'static str, raw: &str) -> Result<String, ToolDescribeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.len() > MAX_FILTER_BYTES {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: format!("must be 1..={MAX_FILTER_BYTES} non-whitespace bytes"),
        });
    }
    if raw.starts_with('-') || trimmed.starts_with('-') {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "must not start with '-'".to_owned(),
        });
    }
    if raw.chars().any(char::is_control) {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "must not contain control characters".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_repo_path(
    field: &'static str,
    raw: &str,
    require_file_path: bool,
    forbid_colon_anywhere: bool,
) -> Result<String, ToolDescribeError> {
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: format!("path must be 1..={MAX_PATH_BYTES} bytes"),
        });
    }
    if raw.chars().any(char::is_control) {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "path must not contain control characters".to_owned(),
        });
    }
    if raw.starts_with('/') || raw.contains('\\') {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "path must be repository-relative with forward slashes".to_owned(),
        });
    }
    if raw.starts_with(':') || (forbid_colon_anywhere && raw.contains(':')) {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "path must not contain ':'".to_owned(),
        });
    }
    if require_file_path && raw.ends_with('/') {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "path must refer to a file, not a trailing-slash directory".to_owned(),
        });
    }
    let normalized = raw.strip_suffix('/').unwrap_or(raw);
    if normalized.is_empty() {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "path must not be empty".to_owned(),
        });
    }
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ToolDescribeError::InvalidArgument {
                name: field,
                reason: "path must not contain empty, '.', or '..' segments".to_owned(),
            });
        }
        if segment.eq_ignore_ascii_case(".git") {
            return Err(ToolDescribeError::InvalidArgument {
                name: field,
                reason: "access to '.git' paths is forbidden".to_owned(),
            });
        }
    }
    Ok(normalized.to_owned())
}

fn validate_limit(
    field: &'static str,
    value: Option<u32>,
    default: u32,
    min: u32,
    max: u32,
) -> Result<u32, ToolDescribeError> {
    let resolved = value.unwrap_or(default);
    if resolved < min || resolved > max {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: format!("must be between {min} and {max}"),
        });
    }
    Ok(resolved)
}

fn validate_positive_u64(
    field: &'static str,
    value: Option<u64>,
) -> Result<u64, ToolDescribeError> {
    let Some(n) = value else {
        return Err(ToolDescribeError::MissingArgument(field));
    };
    if n == 0 {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "must be a positive integer (> 0)".to_owned(),
        });
    }
    Ok(n)
}

fn validate_github_title(field: &'static str, raw: &str) -> Result<String, ToolDescribeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TITLE_BYTES {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: format!("must be 1..={MAX_TITLE_BYTES} non-whitespace bytes"),
        });
    }
    if raw.starts_with('-') || trimmed.starts_with('-') {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "must not start with '-'".to_owned(),
        });
    }
    if raw.chars().any(char::is_control) {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "must not contain control characters".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_github_body(field: &'static str, raw: &str) -> Result<String, ToolDescribeError> {
    if raw.len() > MAX_BODY_BYTES {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: format!("must not exceed {MAX_BODY_BYTES} bytes"),
        });
    }
    if raw.contains('\0') {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: "must not contain NUL bytes".to_owned(),
        });
    }
    Ok(raw.to_owned())
}

fn validate_github_labels(
    field: &'static str,
    raw: &[String],
) -> Result<Vec<String>, ToolDescribeError> {
    if raw.len() > MAX_LABELS {
        return Err(ToolDescribeError::InvalidArgument {
            name: field,
            reason: format!("at most {MAX_LABELS} labels are allowed"),
        });
    }
    let mut out = Vec::with_capacity(raw.len());
    for lbl in raw {
        let trimmed = lbl.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_LABEL_BYTES {
            return Err(ToolDescribeError::InvalidArgument {
                name: field,
                reason: format!("each label must be 1..={MAX_LABEL_BYTES} bytes"),
            });
        }
        if lbl.starts_with('-') || trimmed.starts_with('-') {
            return Err(ToolDescribeError::InvalidArgument {
                name: field,
                reason: "labels must not start with '-'".to_owned(),
            });
        }
        if lbl.chars().any(char::is_control) {
            return Err(ToolDescribeError::InvalidArgument {
                name: field,
                reason: "labels must not contain control characters".to_owned(),
            });
        }
        out.push(trimmed.to_owned());
    }
    Ok(out)
}

fn validate_blame_range(
    start_line: Option<u32>,
    end_line: Option<u32>,
) -> Result<Option<(u32, u32)>, ToolDescribeError> {
    match (start_line, end_line) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(ToolDescribeError::InvalidArgument {
            name: "end_line",
            reason: "'start_line' is required when 'end_line' is provided".to_owned(),
        }),
        (Some(start), maybe_end) => {
            if !(1..=MAX_BLAME_LINE).contains(&start) {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "start_line",
                    reason: format!("must be between 1 and {MAX_BLAME_LINE}"),
                });
            }
            let end = maybe_end.unwrap_or_else(|| start.saturating_add(199).min(MAX_BLAME_LINE));
            if !(1..=MAX_BLAME_LINE).contains(&end) {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "end_line",
                    reason: format!("must be between 1 and {MAX_BLAME_LINE}"),
                });
            }
            if end < start {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "end_line",
                    reason: "'end_line' must be greater than or equal to 'start_line'".to_owned(),
                });
            }
            if end - start > MAX_BLAME_SPAN {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "end_line",
                    reason: format!("blame line span must not exceed {MAX_BLAME_SPAN} lines"),
                });
            }
            Ok(Some((start, end)))
        }
    }
}

/// Strips embedded `userinfo@` credentials from URLs (`http://`, `https://`, `ssh://`, `git://`,
/// matched ASCII case-insensitively) in `text`.
#[must_use]
pub fn sanitize_embedded_credentials(text: &str) -> String {
    const SCHEMES: &[&str] = &["http://", "https://", "ssh://", "git://"];
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while cursor < text.len() {
        let rest_lower = &lower[cursor..];
        let next = SCHEMES
            .iter()
            .filter_map(|scheme| rest_lower.find(scheme).map(|idx| (idx, scheme.len())))
            .min_by_key(|&(idx, _)| idx);
        let Some((rel_idx, scheme_len)) = next else {
            out.push_str(&text[cursor..]);
            break;
        };
        let scheme_start = cursor + rel_idx;
        let auth_start = scheme_start + scheme_len;
        out.push_str(&text[cursor..auth_start]);

        // Authority extends up to the first path/query/fragment/whitespace/delimiter character.
        let after_scheme = &text[auth_start..];
        let auth_len = after_scheme
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '>' | ')' | ']')
            })
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_len];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[redacted]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        cursor = auth_start + auth_len;
    }
    out
}

fn cap_output_lines(text: &str, max_lines: usize, label: &str) -> (String, bool) {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= max_lines {
        return (text.to_owned(), false);
    }
    let kept = lines[..max_lines].join("\n");
    (
        format!(
            "{kept}\n\n[showing first {max_lines} of {} {label}]",
            lines.len()
        ),
        true,
    )
}

fn cap_utf8_output(text: &str, max_bytes: usize, already_truncated: bool) -> (String, bool) {
    if text.len() <= max_bytes && !already_truncated {
        return (text.to_owned(), false);
    }
    const NOTICE: &str = "\n\n[output truncated at 64 KiB]";
    let budget = max_bytes.saturating_sub(NOTICE.len());
    let (slice, _) = allen_types::text::truncate_utf8_prefix(text, budget);
    let end = slice.len();
    let clean_end = slice
        .rfind('\n')
        .filter(|nl| end.saturating_sub(*nl) <= 256)
        .unwrap_or(end);
    (format!("{}{NOTICE}", &text[..clean_end]), true)
}

struct CommandOutcome {
    success: bool,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
}

async fn read_capped_and_drain<R: AsyncRead + Unpin>(
    mut reader: R,
    cap_bytes: usize,
) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if kept.len() < cap_bytes {
                    let remaining = cap_bytes - kept.len();
                    let take = n.min(remaining);
                    kept.extend_from_slice(&chunk[..take]);
                    if n > remaining {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    (kept, truncated)
}

#[tracing::instrument(name = "allen_harness.git_readonly_cmd", skip_all, fields(program))]
async fn run_readonly_command(
    program: &'static str,
    cwd: &Path,
    args: &[String],
    envs: &[(&str, &str)],
    env_removals: &[&str],
    timeout: Duration,
    cancel: watch::Receiver<bool>,
) -> Result<CommandOutcome, String> {
    run_command_with_stdin(
        program,
        cwd,
        args,
        envs,
        env_removals,
        None,
        timeout,
        cancel,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(
    name = "allen_harness.run_command",
    skip_all,
    fields(program, has_stdin = stdin_bytes.is_some())
)]
async fn run_command_with_stdin(
    program: &'static str,
    cwd: &Path,
    args: &[String],
    envs: &[(&str, &str)],
    env_removals: &[&str],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    mut cancel: watch::Receiver<bool>,
) -> Result<CommandOutcome, String> {
    let mut cmd = Command::new(program);
    cmd.current_dir(cwd)
        .args(args)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for key in env_removals {
        cmd.env_remove(key);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            match program {
                "gh" => "GitHub CLI ('gh') is not installed or not on PATH".to_owned(),
                "git" => "Git ('git') is not installed or not on PATH".to_owned(),
                other => format!("command '{other}' is not installed or not on PATH"),
            }
        } else {
            format!("failed to start '{program}': {err}")
        }
    })?;

    let stdin_pipe = child.stdin.take();
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("failed to capture stdout from '{program}'"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| format!("failed to capture stderr from '{program}'"))?;
    let payload = stdin_bytes.map(ToOwned::to_owned);

    let run_fut = async move {
        let write_fut = async {
            if let (Some(mut pipe), Some(bytes)) = (stdin_pipe, payload) {
                let _ = pipe.write_all(&bytes).await;
                let _ = pipe.shutdown().await;
            }
        };
        let ((), (stdout_bytes, stdout_truncated), (stderr_bytes, _), status) = tokio::join!(
            write_fut,
            read_capped_and_drain(stdout_pipe, MAX_TOOL_OUTPUT_BYTES + 1024),
            read_capped_and_drain(stderr_pipe, MAX_STDERR_BYTES),
            child.wait()
        );
        let status = status.map_err(|e| format!("failed waiting for '{program}': {e}"))?;
        Ok::<CommandOutcome, String>(CommandOutcome {
            success: status.success(),
            exit_code: status.code(),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
            stdout_truncated,
        })
    };

    tokio::select! {
        biased;
        _ = async {
            while !*cancel.borrow() {
                if cancel.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        } => Err("cancelled".to_owned()),
        timed = tokio::time::timeout(timeout, run_fut) => {
            match timed {
                Ok(res) => res,
                Err(_) => Err(format!(
                    "'{program}' timed out after {} seconds",
                    timeout.as_secs()
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_policy::policy::{Allowlist, ExecutionRole, PolicyCeiling, StaticPolicyGate};
    use std::fs;
    use std::process::Command as StdCommand;

    struct TempRepo {
        _temp: tempfile::TempDir,
        dir: PathBuf,
    }

    impl TempRepo {
        fn new(tag: &str) -> Self {
            let temp = tempfile::Builder::new()
                .prefix(&format!("allen-git-read-{tag}-"))
                .tempdir()
                .unwrap();
            let dir = temp.path().to_path_buf();
            let repo = Self { _temp: temp, dir };
            repo.git(&["init", "-b", "main"]);
            repo.git(&["config", "user.name", "Ada Lovelace"]);
            repo.git(&["config", "user.email", "ada@example.com"]);
            repo
        }

        fn git(&self, args: &[&str]) -> String {
            let out = StdCommand::new("git")
                .current_dir(&self.dir)
                .args(args)
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("LC_ALL", "C")
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        }

        fn write(&self, rel: &str, content: &str) {
            let path = self.dir.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, content).unwrap();
        }
    }

    fn make_gate(tool_names: &[&str]) -> Arc<dyn PolicyGate> {
        let ceiling = PolicyCeiling::try_new(
            ExecutionRole::Worker,
            vec![EffectClass::ReadFs, EffectClass::NetworkRead],
            Allowlist::Only(tool_names.iter().map(|s| (*s).to_owned()).collect()),
            Allowlist::Any,
            Allowlist::Any,
            None,
            0,
        )
        .unwrap();
        Arc::new(StaticPolicyGate::new(ceiling, 1))
    }

    async fn exec_tool(tool: &dyn Tool, gate: &Arc<dyn PolicyGate>, args: Value) -> ToolOutput {
        let action = match tool.describe(&args) {
            Ok(a) => a,
            Err(e) => return ToolOutput::err(e.to_string()),
        };
        let permit = gate.authorize(&action).expect("authorize action");
        let (_tx, rx) = watch::channel(false);
        tool.execute(args, permit, Arc::clone(gate), rx).await
    }

    fn seed_multi_commit_repo(tag: &str) -> TempRepo {
        let repo = TempRepo::new(tag);
        repo.write("README.md", "# Demo Repo\nLine two\nLine three\n");
        repo.write(
            "src/lib.rs",
            "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
        );
        repo.git(&["add", "."]);
        repo.git(&["commit", "-m", "Initial commit"]);
        repo.git(&["tag", "-a", "v0.1.0", "-m", "First release"]);

        repo.git(&["checkout", "-b", "feat/multiply"]);
        repo.write(
            "src/lib.rs",
            "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\npub fn mul(a: i32, b: i32) -> i32 {\n    a * b\n}\n",
        );
        repo.git(&["add", "src/lib.rs"]);
        repo.git(&[
            "-c",
            "user.name=Grace Hopper",
            "-c",
            "user.email=grace@example.com",
            "commit",
            "-m",
            "Add multiply helper",
        ]);
        repo.git(&["tag", "-a", "v0.2.0", "-m", "Second release"]);

        // Leave one modified tracked file and one untracked file for status/diff.
        repo.write("README.md", "# Demo Repo\nUpdated line two\nLine three\n");
        repo.write("notes.txt", "scratch\n");
        repo
    }

    #[tokio::test]
    async fn git_read_supports_all_readonly_actions_on_real_repo() {
        let repo = seed_multi_commit_repo("all-actions");
        let mut repos = BTreeMap::new();
        repos.insert("demo".to_owned(), repo.dir.clone());
        let tool = GitReadTool::new(repos);
        let gate = make_gate(&[GIT_READ_TOOL_NAME]);

        // 1. status (omitting `repo` defaults to single mounted repo)
        let status = exec_tool(&tool, &gate, json!({ "action": "status" })).await;
        assert!(!status.is_error(), "status failed: {}", status.text());
        assert!(status.text().contains("## feat/multiply"));
        assert!(status.text().contains("M README.md"));
        assert!(status.text().contains("?? notes.txt"));

        // 2. log with limit, author, path, stat
        let log_all = exec_tool(&tool, &gate, json!({ "action": "log", "limit": 5 })).await;
        assert!(!log_all.is_error(), "log failed: {}", log_all.text());
        assert!(log_all.text().contains("Add multiply helper"));
        assert!(log_all.text().contains("Initial commit"));

        let log_author = exec_tool(
            &tool,
            &gate,
            json!({
                "action": "log",
                "author": "Grace Hopper",
                "path": "src/lib.rs",
                "stat": true
            }),
        )
        .await;
        assert!(
            !log_author.is_error(),
            "log author failed: {}",
            log_author.text()
        );
        assert!(log_author.text().contains("Add multiply helper"));
        assert!(!log_author.text().contains("Initial commit"));
        assert!(log_author.text().contains("src/lib.rs"));

        // 3. show (full and stat_only)
        let show = exec_tool(
            &tool,
            &gate,
            json!({ "action": "show", "rev": "HEAD", "stat_only": true }),
        )
        .await;
        assert!(!show.is_error(), "show failed: {}", show.text());
        assert!(show.text().contains("Add multiply helper"));
        assert!(show.text().contains("src/lib.rs"));

        // 4. diff (working tree and base..head)
        let wt_diff = exec_tool(&tool, &gate, json!({ "action": "diff" })).await;
        assert!(!wt_diff.is_error(), "diff failed: {}", wt_diff.text());
        assert!(wt_diff.text().contains("Updated line two"));

        let range_diff = exec_tool(
            &tool,
            &gate,
            json!({
                "action": "diff",
                "base": "main",
                "head": "HEAD",
                "path": "src/lib.rs"
            }),
        )
        .await;
        assert!(
            !range_diff.is_error(),
            "range diff failed: {}",
            range_diff.text()
        );
        assert!(range_diff.text().contains("pub fn mul"));

        // 5. branch
        let branch = exec_tool(&tool, &gate, json!({ "action": "branch" })).await;
        assert!(!branch.is_error(), "branch failed: {}", branch.text());
        assert!(branch.text().contains("feat/multiply"));
        assert!(branch.text().contains("main"));

        // 6. tags (with limit = 1)
        let tags = exec_tool(&tool, &gate, json!({ "action": "tags", "limit": 1 })).await;
        assert!(!tags.is_error(), "tags failed: {}", tags.text());
        assert!(tags.text().contains("showing first 1 of 2 tags"));
        assert!(tags.truncated());

        // 7. blame with line bounds
        let blame = exec_tool(
            &tool,
            &gate,
            json!({
                "action": "blame",
                "path": "src/lib.rs",
                "start_line": 1,
                "end_line": 6
            }),
        )
        .await;
        assert!(!blame.is_error(), "blame failed: {}", blame.text());
        assert!(blame.text().contains("Ada Lovelace"));
        assert!(blame.text().contains("Grace Hopper"));

        // 8. shortlog (defaulting rev_range to HEAD with null stdin)
        let shortlog = exec_tool(&tool, &gate, json!({ "action": "shortlog" })).await;
        assert!(!shortlog.is_error(), "shortlog failed: {}", shortlog.text());
        assert!(shortlog.text().contains("Ada Lovelace"));
        assert!(shortlog.text().contains("Grace Hopper"));

        // 9. rev_parse
        let rev_parse = exec_tool(
            &tool,
            &gate,
            json!({ "action": "rev_parse", "rev": "HEAD" }),
        )
        .await;
        assert!(
            !rev_parse.is_error(),
            "rev_parse failed: {}",
            rev_parse.text()
        );
        assert_eq!(rev_parse.text().trim().len(), 40);

        // 10. ls_tree
        let ls_tree = exec_tool(
            &tool,
            &gate,
            json!({ "action": "ls_tree", "rev": "HEAD", "path": "src" }),
        )
        .await;
        assert!(!ls_tree.is_error(), "ls_tree failed: {}", ls_tree.text());
        assert!(ls_tree.text().contains("src"));

        // 11. show_file at historical commit
        let old_file = exec_tool(
            &tool,
            &gate,
            json!({ "action": "show_file", "rev": "main", "path": "src/lib.rs" }),
        )
        .await;
        assert!(
            !old_file.is_error(),
            "show_file failed: {}",
            old_file.text()
        );
        assert!(old_file.text().contains("pub fn add"));
        assert!(!old_file.text().contains("pub fn mul"));
    }

    #[tokio::test]
    async fn git_read_and_github_read_reject_adversarial_inputs() {
        let repo_a = seed_multi_commit_repo("adv-a");
        let repo_b = seed_multi_commit_repo("adv-b");
        let mut repos = BTreeMap::new();
        repos.insert("alpha".to_owned(), repo_a.dir.clone());
        repos.insert("beta".to_owned(), repo_b.dir.clone());

        let git_tool = GitReadTool::new(repos.clone());
        let gh_tool = GithubReadTool::new(repos);

        // Omitting `repo` when >1 repo is mounted returns helpful slug listing.
        let err = git_tool
            .describe(&json!({ "action": "status" }))
            .unwrap_err()
            .to_string();
        assert!(err.contains("alpha") && err.contains("beta"), "err: {err}");

        // Unknown repo slug rejected with available list.
        let err = git_tool
            .describe(&json!({ "action": "status", "repo": "unknown" }))
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown") && err.contains("alpha"));

        // Flag injection across rev, ref_range, base, head, author, since, grep.
        for payload in [
            json!({ "action": "show", "repo": "alpha", "rev": "--exec=touch /tmp/pwn" }),
            json!({ "action": "show", "repo": "alpha", "rev": "-p" }),
            json!({ "action": "show", "repo": "alpha", "rev": "--output=/tmp/x" }),
            json!({ "action": "log", "repo": "alpha", "ref_range": "--all" }),
            json!({ "action": "diff", "repo": "alpha", "base": "--no-index", "head": "HEAD" }),
            json!({ "action": "diff", "repo": "alpha", "base": "main", "head": "--output=/tmp/x" }),
            json!({ "action": "log", "repo": "alpha", "author": "--format=evil" }),
            json!({ "action": "log", "repo": "alpha", "author": "  -bad" }),
            json!({ "action": "log", "repo": "alpha", "since": "-1" }),
            json!({ "action": "log", "repo": "alpha", "grep": "--all-match" }),
            json!({ "action": "show", "repo": "alpha", "rev": "HEAD:.git/config" }),
            json!({ "action": "rev_parse", "repo": "alpha", "rev": "HEAD\n--flag" }),
            json!({ "action": "rev_parse", "repo": "alpha", "rev": "HEAD\0bad" }),
        ] {
            assert!(
                git_tool.describe(&payload).is_err(),
                "expected rejection for {payload}"
            );
        }

        // Path traversal and `.git` segment blocking (case-insensitive) across actions.
        for bad_path in [
            "../secret",
            "src/../../etc/passwd",
            "/etc/passwd",
            "\\windows\\system32",
            ".git",
            ".git/config",
            ".GIT/HEAD",
            "sub/.Git/config",
            ":(top)README.md",
            "src/lib.rs\0bad",
        ] {
            for action in ["log", "show_file", "blame", "diff"] {
                let mut obj = json!({ "action": action, "repo": "alpha", "path": bad_path });
                if action == "show_file" {
                    obj["rev"] = json!("HEAD");
                }
                assert!(
                    git_tool.describe(&obj).is_err(),
                    "expected path rejection for action={action} path={bad_path:?}"
                );
            }
        }

        // Blame line span caps and invalid bounds.
        assert!(
            git_tool
                .describe(&json!({
                    "action": "blame",
                    "repo": "alpha",
                    "path": "src/lib.rs",
                    "start_line": 1,
                    "end_line": 500
                }))
                .is_err()
        );
        assert!(
            git_tool
                .describe(&json!({
                    "action": "blame",
                    "repo": "alpha",
                    "path": "src/lib.rs",
                    "start_line": 10,
                    "end_line": 5
                }))
                .is_err()
        );
        assert!(
            git_tool
                .describe(&json!({
                    "action": "blame",
                    "repo": "alpha",
                    "path": "src/lib.rs",
                    "end_line": 10
                }))
                .is_err()
        );

        // Unknown / mutating actions rejected by serde enum.
        for mutating in ["commit", "push", "fetch", "checkout", "config", "remote"] {
            assert!(
                git_tool
                    .describe(&json!({ "action": mutating, "repo": "alpha" }))
                    .is_err()
            );
        }

        // GithubReadTool adversarial validation.
        assert!(
            gh_tool
                .describe(&json!({ "action": "pr_view", "repo": "alpha", "number": 0 }))
                .is_err()
        );
        assert!(
            gh_tool
                .describe(&json!({ "action": "pr_checks", "repo": "alpha", "number": 0 }))
                .is_err()
        );
        assert!(
            gh_tool
                .describe(&json!({ "action": "ci_run_view", "repo": "alpha", "run_id": 0 }))
                .is_err()
        );
        assert!(
            gh_tool
                .describe(&json!({ "action": "ci_runs", "repo": "alpha", "branch": "-bad" }))
                .is_err()
        );
        assert!(
            gh_tool
                .describe(&json!({ "action": "ci_runs", "repo": "alpha", "branch": "a..b" }))
                .is_err()
        );
        assert!(
            gh_tool
                .describe(&json!({ "action": "ci_runs", "repo": "alpha", "branch": "feat bad" }))
                .is_err()
        );
        assert!(
            gh_tool
                .describe(&json!({ "action": "pr_list", "repo": "unknown" }))
                .is_err()
        );
        assert!(
            gh_tool
                .describe(&json!({ "action": "pr_merge", "repo": "alpha", "number": 1 }))
                .is_err()
        );
    }

    #[test]
    fn sanitize_embedded_credentials_strips_userinfo_without_mangling_normal_text() {
        assert_eq!(
            sanitize_embedded_credentials(
                "origin https://x-access-token:ghs_secret123@github.com/acme/repo.git (fetch)"
            ),
            "origin https://[redacted]@github.com/acme/repo.git (fetch)"
        );
        assert_eq!(
            sanitize_embedded_credentials("http://ghp_onlytoken@example.com/path?a=1"),
            "http://[redacted]@example.com/path?a=1"
        );
        assert_eq!(
            sanitize_embedded_credentials("https://github.com/acme/repo and ada@example.com"),
            "https://github.com/acme/repo and ada@example.com"
        );
    }

    #[test]
    fn cap_utf8_output_truncates_on_char_boundary() {
        let multi = "é".repeat(40_000); // 80,000 bytes
        let (capped, truncated) = cap_utf8_output(&multi, MAX_TOOL_OUTPUT_BYTES, false);
        assert!(truncated);
        assert!(capped.len() <= MAX_TOOL_OUTPUT_BYTES);
        assert!(capped.ends_with("[output truncated at 64 KiB]"));
    }

    #[tokio::test]
    async fn git_read_and_github_read_enforce_permits_cancellation_and_clean_gh_errors() {
        let repo = seed_multi_commit_repo("permits-cancel");
        let mut repos = BTreeMap::new();
        repos.insert("demo".to_owned(), repo.dir.clone());
        let git_tool = GitReadTool::new(repos.clone());
        let gh_tool = GithubReadTool::new(repos);
        let gate = make_gate(&[GIT_READ_TOOL_NAME, GITHUB_READ_TOOL_NAME]);

        // Mismatched permit (minted for `status`, used to execute `branch`) must be rejected.
        let status_action = git_tool.describe(&json!({ "action": "status" })).unwrap();
        let status_permit = gate.authorize(&status_action).unwrap();
        let (_tx, cancel) = watch::channel(false);
        let denied = git_tool
            .execute(
                json!({ "action": "branch" }),
                status_permit,
                Arc::clone(&gate),
                cancel,
            )
            .await;
        assert!(denied.is_error());
        assert!(denied.text().contains("policy denied"), "{}", denied.text());

        // Pre-cancelled token must abort without spawning.
        let (tx, cancel_true) = watch::channel(true);
        let permit = gate.authorize(&status_action).unwrap();
        let cancelled = git_tool
            .execute(
                json!({ "action": "status" }),
                permit,
                Arc::clone(&gate),
                cancel_true,
            )
            .await;
        drop(tx);
        assert!(cancelled.is_error());
        assert_eq!(cancelled.text(), "cancelled");

        // GithubReadTool on a local-only repo (no GitHub remote or missing `gh`) returns a clean factual error.
        let gh_out = exec_tool(&gh_tool, &gate, json!({ "action": "repo_info" })).await;
        assert!(gh_out.is_error(), "expected error on local-only repo");
        assert!(!gh_out.text().trim().is_empty());
    }

    #[test]
    fn repo_info_uses_valid_gh_json_fields_and_git_diff_show_disable_textconv() {
        let mut repos = BTreeMap::new();
        repos.insert("demo".to_owned(), PathBuf::from("/tmp/demo-repo"));

        let gh_tool = GithubReadTool::new(repos.clone());
        let repo_info_call = gh_tool
            .parse_and_validate(&json!({ "action": "repo_info" }))
            .expect("repo_info args");
        let json_idx = repo_info_call
            .args
            .iter()
            .position(|arg| arg == "--json")
            .expect("--json flag");
        let fields = repo_info_call
            .args
            .get(json_idx + 1)
            .expect("json fields argument");
        let field_list: Vec<&str> = fields.split(',').collect();
        assert!(
            field_list.contains(&"issues"),
            "expected 'issues' in gh repo view fields: {fields}"
        );
        assert!(
            !field_list.contains(&"openIssuesCount"),
            "unexpected invalid field 'openIssuesCount' in gh repo view fields: {fields}"
        );

        let git_tool = GitReadTool::new(repos);
        let show_call = git_tool
            .parse_and_validate(&json!({ "action": "show", "rev": "HEAD" }))
            .expect("show args");
        assert!(show_call.args.contains(&"--no-ext-diff".to_owned()));
        assert!(show_call.args.contains(&"--no-textconv".to_owned()));

        let diff_call = git_tool
            .parse_and_validate(&json!({ "action": "diff" }))
            .expect("diff args");
        assert!(diff_call.args.contains(&"--no-ext-diff".to_owned()));
        assert!(diff_call.args.contains(&"--no-textconv".to_owned()));
    }

    fn make_write_gate(tool_names: &[&str]) -> Arc<dyn PolicyGate> {
        let ceiling = PolicyCeiling::try_new(
            ExecutionRole::Worker,
            vec![EffectClass::NetworkWrite],
            Allowlist::Only(tool_names.iter().map(|s| (*s).to_owned()).collect()),
            Allowlist::Any,
            Allowlist::Any,
            None,
            0,
        )
        .unwrap();
        Arc::new(StaticPolicyGate::new(ceiling, 1))
    }

    #[test]
    fn github_read_issues_and_github_write_validate_arguments_safely() {
        let mut read_repos = BTreeMap::new();
        read_repos.insert("alpha".to_owned(), PathBuf::from("/tmp/alpha"));
        let gh_read = GithubReadTool::new(read_repos);

        let issue_list = gh_read
            .parse_and_validate(
                &json!({ "action": "issue_list", "repo": "alpha", "state": "open", "limit": 10 }),
            )
            .expect("issue_list valid");
        assert_eq!(&issue_list.args[..2], &["issue", "list"]);

        let issue_view = gh_read
            .parse_and_validate(&json!({ "action": "issue_view", "repo": "alpha", "number": 42 }))
            .expect("issue_view valid");
        assert_eq!(&issue_view.args[..3], &["issue", "view", "42"]);

        let issue_comments = gh_read
            .parse_and_validate(
                &json!({ "action": "issue_comments", "repo": "alpha", "number": 42 }),
            )
            .expect("issue_comments valid");
        assert_eq!(&issue_comments.args[..3], &["issue", "view", "42"]);
        assert!(issue_comments.args.iter().any(|a| a.contains("comments")));
        assert!(
            gh_read
                .describe(&json!({ "action": "issue_view", "repo": "alpha", "number": 0 }))
                .is_err()
        );

        let mut write_repos = BTreeMap::new();
        write_repos.insert(
            "alpha".to_owned(),
            RepoWriteMeta {
                root: PathBuf::from("/tmp/alpha"),
                repo_id: "repo:alpha".to_owned(),
                label: "Alpha".to_owned(),
                is_public: false,
            },
        );
        let gh_write = GithubWriteTool::new(write_repos);

        assert!(
            gh_write
                .describe(&json!({ "action": "issue_create", "title": "-bad-flag", "body": "ok" }))
                .is_err()
        );
        assert!(
            gh_write
                .describe(&json!({ "action": "issue_comment", "number": 0, "body": "hi" }))
                .is_err()
        );
        assert!(
            gh_write
                .describe(&json!({ "action": "issue_comment", "number": 5, "body": "   " }))
                .is_err()
        );
        assert!(
            gh_write
                .describe(
                    &json!({ "action": "pr_comment", "number": 7, "title": "bad", "body": "ok" })
                )
                .is_err()
        );
        assert!(
            gh_write
                .describe(&json!({ "action": "issue_edit", "number": 3 }))
                .is_err()
        );
        assert!(
            gh_write
                .describe(&json!({
                    "action": "issue_edit",
                    "number": 3,
                    "state": "closed",
                    "labels": ["bug", "priority:high"]
                }))
                .is_ok()
        );
        assert!(
            gh_write
                .describe(&json!({ "action": "issue_edit", "number": 3, "labels": ["-bad"] }))
                .is_err()
        );
    }

    #[tokio::test]
    async fn github_write_public_repo_delegates_to_gate_and_fails_closed() {
        struct RecordingGate {
            requests: Arc<std::sync::Mutex<Vec<PublicGithubWriteRequest>>>,
        }

        impl PublicRepoWriteGate for RecordingGate {
            fn request_approval<'a>(
                &'a self,
                req: PublicGithubWriteRequest,
            ) -> BoxFuture<'a, ToolOutput> {
                self.requests.lock().unwrap().push(req.clone());
                Box::pin(async move {
                    ToolOutput::ok(
                        json!({
                            "status": "pending_human_approval",
                            "is_public": true,
                            "repo": req.repo_slug,
                            "action": req.action.as_str(),
                        })
                        .to_string(),
                        false,
                    )
                })
            }
        }

        let mut repos = BTreeMap::new();
        repos.insert(
            "oss".to_owned(),
            RepoWriteMeta {
                root: PathBuf::from("/nonexistent-oss-repo"),
                repo_id: "repo:oss1".to_owned(),
                label: "Public OSS".to_owned(),
                is_public: true,
            },
        );
        let gate = make_write_gate(&[GITHUB_WRITE_TOOL_NAME]);

        let unattached = GithubWriteTool::new(repos.clone());
        let denied_out = exec_tool(
            &unattached,
            &gate,
            json!({ "action": "issue_comment", "repo": "oss", "number": 12, "body": "Public reply" }),
        )
        .await;
        assert!(denied_out.is_error());
        assert!(denied_out.text().contains("approval gate"));

        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let write_gate = Arc::new(RecordingGate {
            requests: Arc::clone(&requests),
        });
        let gh_write = GithubWriteTool::new_with_public_write_gate(repos, write_gate);

        let out = exec_tool(
            &gh_write,
            &gate,
            json!({
                "action": "pr_comment",
                "repo": "oss",
                "number": 88,
                "body": "Looks solid once tests pass."
            }),
        )
        .await;
        assert!(!out.is_error(), "unexpected error: {}", out.text());
        assert!(out.text().contains("pending_human_approval"));

        let recorded = requests.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].repo_id, "repo:oss1");
        assert_eq!(recorded[0].repo_slug, "oss");
        assert_eq!(recorded[0].action, GithubWriteAction::PrComment);
        assert_eq!(recorded[0].number, Some(88));
        assert_eq!(
            recorded[0].body.as_deref(),
            Some("Looks solid once tests pass.")
        );
    }

    #[test]
    fn github_tools_omit_repo_property_in_single_repo_schema_and_include_for_multi_repo() {
        let mut single_read = BTreeMap::new();
        single_read.insert("alpha".to_owned(), PathBuf::from("/tmp/alpha"));
        let read_single = GithubReadTool::new(single_read.clone());
        let read_single_props = read_single.declaration().parameters["properties"]
            .as_object()
            .expect("properties object");
        assert!(
            !read_single_props.contains_key("repo"),
            "single-repo github_read should omit `repo` from schema"
        );
        // Explicit `repo` still validates at runtime for backwards compatibility.
        assert!(
            read_single
                .describe(&json!({ "action": "pr_list", "repo": "alpha" }))
                .is_ok()
        );

        let mut multi_read = single_read;
        multi_read.insert("beta".to_owned(), PathBuf::from("/tmp/beta"));
        let read_multi = GithubReadTool::new(multi_read);
        let read_multi_props = read_multi.declaration().parameters["properties"]
            .as_object()
            .expect("properties object");
        assert!(
            read_multi_props.contains_key("repo"),
            "multi-repo github_read should advertise `repo` in schema"
        );

        let mut single_write = BTreeMap::new();
        single_write.insert(
            "alpha".to_owned(),
            RepoWriteMeta {
                root: PathBuf::from("/tmp/alpha"),
                repo_id: "repo:alpha".to_owned(),
                label: "Alpha".to_owned(),
                is_public: false,
            },
        );
        let write_single = GithubWriteTool::new(single_write.clone());
        let write_single_props = write_single.declaration().parameters["properties"]
            .as_object()
            .expect("properties object");
        assert!(
            !write_single_props.contains_key("repo"),
            "single-repo github_write should omit `repo` from schema"
        );

        let mut multi_write = single_write;
        multi_write.insert(
            "beta".to_owned(),
            RepoWriteMeta {
                root: PathBuf::from("/tmp/beta"),
                repo_id: "repo:beta".to_owned(),
                label: "Beta".to_owned(),
                is_public: false,
            },
        );
        let write_multi = GithubWriteTool::new(multi_write);
        let write_multi_props = write_multi.declaration().parameters["properties"]
            .as_object()
            .expect("properties object");
        assert!(
            write_multi_props.contains_key("repo"),
            "multi-repo github_write should advertise `repo` in schema"
        );
    }

    #[test]
    fn sanitize_embedded_credentials_handles_case_insensitive_and_ssh_git_schemes() {
        let raw = "fetch HTTPS://alice:secret1@git.example.com/a.git HTTP://u:p2@host/b SSH://git:pw3@box/r GIT://x:pw4@h/z";
        let scrubbed = sanitize_embedded_credentials(raw);
        for leaked in ["secret1", "p2", "pw3", "pw4"] {
            assert!(!scrubbed.contains(leaked), "leaked {leaked}: {scrubbed}");
        }
        assert!(scrubbed.contains("HTTPS://[redacted]@git.example.com/a.git"));
        assert!(scrubbed.contains("SSH://[redacted]@box/r"));
        assert!(scrubbed.contains("GIT://[redacted]@h/z"));
    }
}
