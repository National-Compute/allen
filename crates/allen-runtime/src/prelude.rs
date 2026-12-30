//! Convenience re-exports of the primary `allen-runtime` types and traits.
//!
//! Import `use allen_runtime::prelude::*;` when wiring a [`SessionRuntime`], configuring
//! [`RuntimeOptions`], registering [`RuntimeHook`] middleware, or exporting ATIF trajectories.

pub use crate::atif::{AtifExportOptions, export_entries_to_atif_json};
pub use crate::compaction::{
    MAX_COMPACTION_BASE_SUMMARY_CHARS, MAX_PRIOR_COMPACTION_SUMMARY_CHARS, PrefixStabilityOptions,
    PrefixStabilitySummary, assert_prefix_stable, assert_prefix_stable_with_options,
    fold_compaction_summary, prefix_sha256,
};
pub use crate::decide::{
    DecisionAnswer, DecisionError, DecisionOptions, DecisionQuestion, DecisionRequest,
    DecisionResult, SharedSpendLedger, SpendReservation, SpendReservationError, decide,
};
pub use crate::events::{CollectingEventSink, EventSink, NoopEventSink, RunOutcome, RuntimeEvent};
pub use crate::history_tool::{SESSION_HISTORY_TOOL_NAME, SessionHistoryTool};
pub use crate::hooks::{
    AfterModelCallContext, AnswerCheckVerdict, CacheWarmHook, ChildOrchestrator,
    CompactionSummarizer, DeterministicCompactionSummarizer, EffectApprovalHook, FinalAnswerCheck,
    ModelCallContext, NoopChildOrchestrator, NoopUsageMetricsSink, OrchestratorError, RuntimeHook,
    ToolCallContext, ToolFailureSnapshot, ToolLoopGuardContext, ToolResultContext,
    UsageMetricSample, UsageMetricsSink,
};
pub use crate::loop_engine::{SessionRuntime, SessionRuntimeBuilder};
pub use crate::options::{
    CompactionConfig, IdleCacheWarm, LeaseHeartbeat, LeaseHeartbeatError, LoopGuardAction,
    PromptPrefix, RuntimeOptions, SteerInterruptPolicy, ToolFailureClass, ToolLoopGuardConfig,
};
pub use crate::tools::{
    ExecutionMode, StaticToolRegistry, Tool, ToolDescribeError, ToolOutput, ToolRegistry,
    ToolRegistryError, TypedTool, TypedToolAdapter,
};
pub use crate::turn_fsm::TurnStopReason;
pub use crate::web_tools::{WEB_TOOL_NAME, WebTool, is_web_search_configured};
