//! Convenient single-glob re-exports for building agents with `allen-agent`.
//!
//! ```rust
//! use allen_agent::prelude::*;
//! ```

pub use crate::agent::{
    Agent, AgentBuilder, AgentError, AgentEvent, AgentOutput, AgentSession, ApprovalAction,
    GitRepos, PendingApproval, StopReason, ToolCallRecord,
};
#[cfg(feature = "coding-tools")]
#[cfg_attr(docsrs, doc(cfg(feature = "coding-tools")))]
pub use crate::fs::{EditOutcome, WorkspaceFs, WorkspaceFsError, WorkspaceRead};
pub use crate::prompt::{
    PiPromptConfig, ProjectContextFile, build_pi_system_prompt, load_workspace_project_context,
};
#[cfg(feature = "coding-tools")]
#[cfg_attr(docsrs, doc(cfg(feature = "coding-tools")))]
pub use crate::tools::{EditTool, ReadTool, WriteTool, coding_tools, read_only_tools};

pub use allen_model::provider::{ModelProvider, ResidencyPolicy, SecretString, WireProtocol};
pub use allen_policy::spend::BudgetLimits;
pub use allen_runtime::tools::Tool;
pub use allen_runtime::{
    DecisionAnswer, DecisionError, DecisionOptions, DecisionQuestion, DecisionRequest,
    DecisionResult, SharedSpendLedger, UsageMetricsSink,
};
pub use allen_store::InMemoryStore;
#[cfg(feature = "sqlite")]
#[cfg_attr(docsrs, doc(cfg(feature = "sqlite")))]
pub use allen_store_sqlite::SqliteAgentStore;
pub use allen_types::ids::{SessionId, TenantId};
pub use allen_types::money::MicroUsd;
pub use allen_types::session::ThinkingLevel;
