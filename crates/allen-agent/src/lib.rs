//! High-level, Pi-ergonomic Rust agent SDK built on `allen-runtime` and `allen-harness`.
//!
//! `allen-agent` owns Layer 4 of the workspace. It pairs `allen_runtime::SessionRuntime` with
//! `allen_harness::prompt::GuardApprovalHook`, `allen_harness::process::BashTool`, structured
//! output validation ([`JsonOutputCheck`]), and a workspace-confined filesystem toolset
//! (`read`, `write`, `edit`, `bash`, `ls`, `find`, `grep`) behind [`Agent::builder`].
//!
//! # Quick Start
//!
//! Offline deterministic smoke test using `allen_model::provider::ScriptedProvider`:
//!
//! ```rust
//! # tokio::runtime::Runtime::new().unwrap().block_on(async {
//! use allen_agent::prelude::*;
//! use allen_model::provider::{CompletionResponse, ScriptedProvider, StopReason as ModelStop};
//! use allen_types::money::TokenUsage;
//! use allen_types::session::ContentBlock;
//! use std::sync::Arc;
//!
//! let dir = tempfile::tempdir().unwrap();
//! let provider = Arc::new(ScriptedProvider::new());
//! provider.push_response(CompletionResponse {
//!     content: vec![ContentBlock::text("All checks passed.")],
//!     stop_reason: ModelStop::Stop,
//!     usage: TokenUsage::default(),
//!     reported_cost: None,
//!     answering_provider: Some("anthropic".to_owned()),
//!     model_id: "claude-sonnet-4-5".to_owned(),
//! });
//!
//! let agent = Agent::builder()
//!     .in_dir(dir.path())
//!     .with_model("anthropic/claude-sonnet-4-5")
//!     .with_provider(provider)
//!     .build()
//!     .unwrap();
//!
//! let out = agent.run("Say hello").await.unwrap();
//! assert_eq!(out.stop_reason, StopReason::Completed);
//! assert_eq!(out.text, "All checks passed.");
//! # });
//! ```
//!
//! Live multi-turn session using environment API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
//! `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, or `ALLEN_MODEL`):
//!
//! ```no_run
//! # async fn run() -> Result<(), allen_agent::AgentError> {
//! use allen_agent::prelude::*;
//!
//! let agent = Agent::builder()
//!     .in_dir(".")
//!     .with_model_from_env()
//!     .build()?;
//!
//! let mut session = agent.start().await?;
//! let first = session.send("Inspect the repository layout.").await?;
//! println!("{}", first.text);
//! session.close().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Feature Flags
//!
//! - **`coding-tools`** *(enabled by default)*: enables confined workspace tools (`fs` and `tools`:
//!   `read`, `write`, `edit`, `bash`, `ls`, `find`, `grep`). Default sessions use
//!   `allen_store::InMemoryStore` with zero SQLite dependencies.
//! - **`sqlite`**: enables `.with_sqlite(path)` on `AgentBuilder` backed by `allen_store_sqlite::SqliteAgentStore`.
//! - **`profiling`**: enables `allen_harness/profiling` subscriber initialization.
//! - **`tracy`**: enables `allen_harness/tracy` spans alongside `profiling`.
//!
//! # Approval Safety by Default
//!
//! Every session installs `allen_harness::prompt::GuardApprovalHook` by default so destructive
//! shell commands (`rm -rf`, force pushes, raw disk writes) and sensitive writes (`.env`,
//! `.ssh/`, `auth.json`, `.git/hooks/`) never execute silently:
//!
//! - With an inline `.on_approval(|req| ...)` callback, `AgentSession` dispatches your decision
//!   immediately and continues the turn.
//! - Without `.on_approval(...)` (unless `.allow_unguarded_effects()` is opted in for an isolated
//!   container), `Agent::run` and `AgentSession::send` pause cleanly and return
//!   [`StopReason::AwaitingApproval`] so you can call `session.approve(&id)` or
//!   `session.deny(&id, reason)`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod agent;
#[cfg(feature = "coding-tools")]
#[cfg_attr(docsrs, doc(cfg(feature = "coding-tools")))]
pub mod fs;
pub mod json_output;
pub mod prelude;
pub mod prompt;
pub mod queued_children;
#[cfg(feature = "coding-tools")]
#[cfg_attr(docsrs, doc(cfg(feature = "coding-tools")))]
pub mod tools;

pub use agent::{
    Agent, AgentBuilder, AgentError, AgentEvent, AgentOutput, AgentSession, ApprovalAction,
    GitRepos, PendingApproval, SessionControlHandle, StopReason, ToolCallRecord,
};
pub use allen_harness::mcp::{
    McpClientOptions, McpDiscoveryReport, McpToolFilter, McpToolNaming, McpTrustMode,
};
pub use allen_model::provider::{ProviderPolicy, RetryPolicy, Temperature};
pub use allen_runtime::{
    AnswerCheckVerdict, DecisionAnswer, DecisionError, DecisionOptions, DecisionQuestion,
    DecisionRequest, DecisionResult, FinalAnswerCheck, LoopGuardAction, SharedSpendLedger,
    SpendReservation, SpendReservationError, SteerInterruptPolicy, ToolFailureClass,
    ToolFailureSnapshot, ToolLoopGuardConfig, ToolLoopGuardContext, UsageMetricsSink,
};
#[cfg(feature = "coding-tools")]
#[cfg_attr(docsrs, doc(cfg(feature = "coding-tools")))]
pub use fs::{
    EditOutcome, WalkOptions, WorkspaceDirEntry, WorkspaceDirEntryKind, WorkspaceDirListing,
    WorkspaceFs, WorkspaceFsError, WorkspaceRead, WorkspaceWalk,
};
pub use json_output::{JsonOutputCheck, extract_json_object};
pub use prompt::{
    PiPromptConfig, ProjectContextFile, build_pi_system_prompt, load_workspace_project_context,
};
#[cfg(feature = "coding-tools")]
#[cfg_attr(docsrs, doc(cfg(feature = "coding-tools")))]
pub use tools::{
    EditTool, FindTool, GrepTool, LsTool, ReadTool, WriteTool, coding_tools,
    coding_tools_with_line_numbers, read_only_tools, read_only_tools_with_line_numbers,
};
