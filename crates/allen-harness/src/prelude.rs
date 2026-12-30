//! Convenience re-exports for consumers wiring an `allen-runtime` session with standard
//! Allen harness primitives.
//!
//! Import `allen_harness::prelude::*` to bring prompt assembly, approval guards, skill
//! loading, dialog and checklist tools, profile pricing, and MCP discovery into scope.
//!
//! # Examples
//!
//! ```rust
//! use allen_harness::prelude::*;
//!
//! let prompt = build_stable_system_prompt(SessionMode::Code, false, &["read".to_owned()]);
//! assert!(prompt.contains("Available tools in this session: read."));
//! assert!(GuardApprovalHook::classify_risky_shell_command("cargo test").is_none());
//! ```

pub use crate::git_read::{
    GitReadTool, GithubReadTool, GithubWriteTool, PublicGithubWriteRequest, PublicRepoWriteGate,
    RepoWriteMeta,
};
pub use crate::mcp::{
    McpClientOptions, McpDiscoveryReport, McpToolFilter, McpToolNaming, McpTrustMode,
    discover_http_mcp_tools, load_profile_mcp_tools,
};
pub use crate::pricing::build_profile_pricing_catalog;
pub use crate::process::{
    BackgroundedJob, BashTool, BashToolConfig, CompletedJob, ExecExitStatus, JobCompletionEvent,
    JobState, JobStatusSnapshot, JobSummary, JobsTool, LocalProcessManager, ProcessManager,
    ProcessManagerConfig, ProcessManagerError, SendInputResult, StartJobOutcome, StartJobRequest,
    WaitOutcome, process_tools, process_tools_with_config, process_tools_with_manager,
};
pub use crate::prompt::{
    GuardApprovalHook, HarnessPreset, SessionMode, build_non_interactive_system_prompt,
    build_stable_system_prompt, build_stable_system_prompt_with_options,
};
pub use crate::skills::{
    ConfinedFsWorkspace, DiscoveredSkill, InstructionsRuntimeSettings, ReadSkillTool, SkillRelPath,
    SkillWorkspace, format_available_skills_section,
};
pub use crate::tools::{AskTool, TodoItem, TodoStatus, TodoTool};
pub use allen_runtime::{
    PrefixStabilityOptions, PrefixStabilitySummary, assert_prefix_stable,
    assert_prefix_stable_with_options, prefix_sha256,
};
