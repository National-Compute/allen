//! Convenient single-glob re-exports for building agents with `allen-agent`.
//!
//! ```rust
//! use allen_agent::prelude::*;
//! ```

pub use crate::agent::{
    Agent, AgentBuilder, AgentError, AgentEvent, AgentOutput, AgentSession, ApprovalAction,
    GitRepos, PendingApproval, SessionControlHandle, StopReason, ToolCallRecord,
};
#[cfg(feature = "coding-tools")]
#[cfg_attr(docsrs, doc(cfg(feature = "coding-tools")))]
pub use crate::fs::{
    EditOutcome, WalkOptions, WorkspaceDirEntry, WorkspaceDirEntryKind, WorkspaceDirListing,
    WorkspaceFs, WorkspaceFsError, WorkspaceRead, WorkspaceWalk,
};
pub use crate::json_output::{JsonOutputCheck, extract_json_object};
pub use crate::prompt::{
    PiPromptConfig, ProjectContextFile, build_pi_system_prompt, load_workspace_project_context,
};
#[cfg(feature = "coding-tools")]
#[cfg_attr(docsrs, doc(cfg(feature = "coding-tools")))]
pub use crate::tools::{
    EditTool, FindTool, GrepTool, LsTool, ReadTool, WriteTool, coding_tools,
    coding_tools_with_line_numbers, read_only_tools, read_only_tools_with_line_numbers,
};
pub use allen_harness::mcp::{
    McpClientOptions, McpDiscoveryReport, McpToolFilter, McpToolNaming, McpTrustMode,
};

pub use allen_model::provider::{
    ModelProvider, ProviderPolicy, ResidencyPolicy, RetryPolicy, SecretString, Temperature,
    WireProtocol,
};
pub use allen_policy::spend::BudgetLimits;
pub use allen_runtime::tools::Tool;
pub use allen_runtime::{
    AnswerCheckVerdict, DecisionAnswer, DecisionError, DecisionOptions, DecisionQuestion,
    DecisionRequest, DecisionResult, FinalAnswerCheck, SharedSpendLedger, SpendReservation,
    SpendReservationError, UsageMetricsSink,
};
pub use allen_store::InMemoryStore;
#[cfg(feature = "sqlite")]
#[cfg_attr(docsrs, doc(cfg(feature = "sqlite")))]
pub use allen_store_sqlite::SqliteAgentStore;
pub use allen_types::ids::{SessionId, TenantId};
pub use allen_types::money::MicroUsd;
pub use allen_types::session::ThinkingLevel;
