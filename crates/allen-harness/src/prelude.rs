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
pub use crate::mcp::load_profile_mcp_tools;
pub use crate::pricing::build_profile_pricing_catalog;
pub use crate::prompt::{
    GuardApprovalHook, SessionMode, build_stable_system_prompt,
    build_stable_system_prompt_with_options,
};
pub use crate::skills::{
    ConfinedFsWorkspace, DiscoveredSkill, InstructionsRuntimeSettings, ReadSkillTool, SkillRelPath,
    SkillWorkspace,
};
pub use crate::tools::{AskTool, TodoItem, TodoStatus, TodoTool};
