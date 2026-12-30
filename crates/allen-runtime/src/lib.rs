//! Durable, storage-agnostic agent session runtime for interactive command streams and
//! single-shot batch runs.
//!
//! `allen-runtime` owns Layer 3 of the Allen stack. It drives [`allen_types::lifecycle`] and
//! [`turn_fsm`] against any [`allen_store::AgentStore`],
//! [`allen_model::provider::ModelProvider`], [`allen_policy::policy::PolicyGate`], and
//! [`tools::ToolRegistry`]. Every durable state transition commits atomically
//! through [`allen_store::CommandStore::commit_step`], and ephemeral streaming deltas flow through
//! [`EventSink`]. The crate forbids `unsafe` code (`#![forbid(unsafe_code)]`), contains no SQL
//! drivers or UI code, and relies exclusively on caller-supplied ports.
//!
//! # Architecture
//!
//! [`SessionRuntime`] executes a leased session under a single [`allen_store::LeaseToken`]
//! acquired from an [`allen_store::AgentStore`]:
//!
//! - **Atomic step commits and optimistic concurrency:** Every user message, assistant turn,
//!   inference spend entry, tool effect claim or observation, compaction summary, branch switch,
//!   and command receipt commits in one [`allen_store::StepCommit`] fenced by the lease token and
//!   checked against [`allen_types::ids::SessionRevision`]. Replaying a settled
//!   [`allen_types::ids::CommandId`] emits its recorded receipt without re-running side effects.
//! - **Startup crash recovery and durable resumption:** Before admitting new commands,
//!   [`SessionRuntime::serve_session_with_outcome`] reconciles orphaned `Claimed` effects into
//!   `Unknown` via [`allen_types::journal::EffectEvent::RecoverCrash`] and pairs trailing
//!   unresolved `ToolCall` blocks with synthetic error `ToolResult` entries in one atomic
//!   recovery commit, while replaying durable model, thinking-level, and tool-allowlist entries
//!   from the active branch. For pull-queue worker takeover after a crash,
//!   [`SessionRuntime::resume_from_store`] fails closed while `Unknown` effects remain and then
//!   resumes the turn loop directly from committed branch state without duplicating `UserMessage`
//!   entries.
//! - **Live command routing (`Steer`, `FollowUp`, `PriorityStop`, `ClearQueue`):** While a model
//!   stream or tool batch runs, the runtime drains incoming
//!   [`allen_types::session::SessionCommand`] values. `PriorityStop` cancels the active stream and
//!   tools immediately. `Steer` skips unstarted tools and injects the message at the next tool
//!   boundary within the active turn. `FollowUp` queues a separate turn that runs after clean
//!   completion and settles as rejected if the active turn exits abnormally or is cancelled.
//!   `ClearQueue` rejects pending steers and follow-ups.
//! - **Composable middleware ([`RuntimeHook`]):** Register one or more [`RuntimeHook`]
//!   implementations via [`RuntimeOptions::with_runtime_hook`] to inspect or adjust outgoing
//!   [`allen_model::provider::CompletionRequest`]s ([`ModelCallContext`]), observe settled
//!   responses ([`AfterModelCallContext`]), observe tool invocations ([`ToolCallContext`]), and
//!   append durable guidance hints to tool outputs ([`ToolResultContext`]).
//! - **Mid-turn human approvals and structured dialogs:** Tools matching
//!   [`RuntimeOptions::require_approval_for_effects`] or [`EffectApprovalHook::requires_approval`]
//!   pause the session in `Running -> Waiting -> Running`, emit
//!   [`RuntimeEvent::ApprovalRequested`] bound to the action's SHA-256
//!   digest, and wait for a matching `DecideApproval` command. A tool named in
//!   [`RuntimeOptions::dialog_tool_name`] commits a `DialogPrompt` entry, emits
//!   [`RuntimeEvent::DialogRequested`], and resumes on a matching
//!   `AnswerDialog` command.
//! - **Automatic, manual, and overflow context compaction ([`compaction`]):** When
//!   [`CompactionConfig`] is set, prompt token usage at or above `threshold_bps` triggers
//!   non-destructive compaction that preserves `keep_recent_entries` without splitting
//!   `ToolCall`/`ToolResult` batches. A `ContextLengthExceeded` provider error triggers one
//!   full-branch overflow compaction retry. Prior compaction summaries fold forward so earlier
//!   facts stay intact.
//! - **Idle prompt-cache warming and lease heartbeats:** Configuring [`IdleCacheWarm`] alongside
//!   `CachePolicy::Enabled { warming: CacheWarmingMode::Idle, .. }` invokes [`CacheWarmHook`]
//!   while the session is idle. Configuring [`LeaseHeartbeat`] renews the session lease on a
//!   validated `0 < interval < ttl` cadence and cancels active work immediately on
//!   [`allen_store::StoreError::StaleFence`].
//! - **Spend limits, external soft-stop, retries, and repeated-tool-failure hints:** Inference
//!   spend settles through [`allen_types::money::PricingCatalog`] and evaluates
//!   [`allen_policy::spend::BudgetLimits`] on every assistant turn, triggering a final synthesis
//!   turn on soft-stop reserve or [`RuntimeOptions::external_soft_stop`], or stopping on hard
//!   cost, token, turn, wall-clock, or upstream `BudgetExhausted` (HTTP 402) limits. Transient
//!   rate-limit and upstream errors retry with bounded exponential backoff. Consecutive identical
//!   failing tool calls (2+) or consecutive tool errors (3+) append a recovery hint to the durable
//!   `ToolResult` output.
//! - **Harbor ATIF-v1.8 export ([`atif`]):** [`atif::export_entries_to_atif_json`] converts
//!   durable [`allen_types::session::SessionEntry`] branches into schema-valid ATIF-v1.8 JSON
//!   trajectories and scrubs API keys and bearer tokens via [`atif::redact_json_secrets`].
//! - **SSRF-hardened web tools ([`web_tools`]):** Native Rust [`web_tools::WebFetchTool`] and
//!   [`web_tools::WebSearchTool`] built on [`allen_http`] and [`tools::Tool`].
//! - **Policy-gated tool traits ([`tools`]):** [`tools::Tool`], [`tools::TypedTool`],
//!   [`tools::TypedToolAdapter`], [`tools::ToolRegistry`], and [`tools::StaticToolRegistry`].
//!
//! # Cargo Features
//!
//! - `default`: Enables no optional features; builds the core headless runtime, [`tools`],
//!   [`atif`], and [`web_tools`]. Hosts attach optional usage telemetry via
//!   [`RuntimeOptions::usage_metrics_sink`] (`UsageMetricsSink`) with
//!   [`RuntimeOptions::telemetry_project_id`], [`RuntimeOptions::telemetry_user_id`],
//!   [`RuntimeOptions::telemetry_role`], and [`RuntimeOptions::telemetry_source_kind`].
//! - `profiling`: Enables `tracing-subscriber` setup in `profiling::init_profiling` (`ProfilingConfig`, `ProfilingError`).
//! - `schemars`: Enables `tools::json_schema_for` using `schemars::JsonSchema`.
//! - `tracy`: Enables `profiling` plus `tracing-tracy` support in [`profiling`] and `allen-http/tracy`.
//!
//! # Quick Start
//!
//! ```rust
//! use allen_model::provider::{CompletionResponse, ScriptedProvider, StopReason, WireProtocol};
//! use allen_policy::policy::{
//!     ActionDescriptor, Allowlist, EffectClass, ExecutionRole, PolicyCeiling, StaticPolicyGate,
//! };
//! use allen_policy::spend::BudgetLimits;
//! use allen_runtime::prelude::*;
//! use allen_store::{InMemoryStore, LeaseStore, OwnerId, SessionStore};
//! use allen_types::ids::{SessionId, TenantId};
//! use allen_types::money::{MicroUsd, TokenUsage};
//! use allen_types::session::{ContentBlock, ThinkingLevel};
//! use std::num::NonZeroU64;
//! use std::sync::Arc;
//! use std::time::Duration;
//! use tokio::sync::watch;
//!
//! struct GateShellWrites;
//!
//! impl EffectApprovalHook for GateShellWrites {
//!     fn requires_approval(&self, action: &ActionDescriptor) -> Option<String> {
//!         (action.effect() == EffectClass::SpawnProcess)
//!             .then(|| format!("Approve process execution for `{}`", action.tool().name))
//!     }
//! }
//!
//! # tokio::runtime::Runtime::new().unwrap().block_on(async {
//! let store = Arc::new(InMemoryStore::new());
//! let tenant = TenantId::try_new("org:demo").unwrap();
//! let session = SessionId::try_new("sess:1").unwrap();
//! let owner = OwnerId::try_new("worker-1").unwrap();
//! store.create_session(&tenant, &session, None).await.unwrap();
//! let lease = store
//!     .acquire_session_lease(&tenant, &session, &owner, Duration::from_secs(30))
//!     .await
//!     .unwrap();
//!
//! let provider = Arc::new(ScriptedProvider::new());
//! provider.push_response(CompletionResponse {
//!     content: vec![ContentBlock::text("All checks green.")],
//!     stop_reason: StopReason::Stop,
//!     usage: TokenUsage::default(),
//!     reported_cost: None,
//!     answering_provider: Some("anthropic".into()),
//!     model_id: "claude-sonnet-4-5".into(),
//! });
//!
//! let ceiling = PolicyCeiling::try_new(
//!     ExecutionRole::Auditor,
//!     vec![EffectClass::ReadFs],
//!     Allowlist::deny_all(),
//!     Allowlist::Any,
//!     Allowlist::deny_all(),
//!     None,
//!     0,
//! )
//! .unwrap();
//! let gate = Arc::new(StaticPolicyGate::new(ceiling, 1));
//! let tools = Arc::new(StaticToolRegistry::try_new(vec![]).unwrap());
//!
//! let runtime = SessionRuntime::builder(store, provider, gate, tools).build();
//!
//! let options = RuntimeOptions::new("claude-sonnet-4-5", WireProtocol::AnthropicMessages)
//!     .with_thinking(ThinkingLevel::Low)
//!     .with_limits(BudgetLimits {
//!         hard_cost_cap: Some(MicroUsd::from_usd(1.0).unwrap()),
//!         ..BudgetLimits::default()
//!     })
//!     .with_compaction(
//!         CompactionConfig::new(NonZeroU64::new(128_000).unwrap()).with_reserve_tokens(16_000),
//!     )
//!     .with_approval_hook(Arc::new(GateShellWrites));
//!
//! let (_tx, cancel) = watch::channel(false);
//! let out = runtime
//!     .run_once(
//!         lease,
//!         PromptPrefix::stable_only("You are a concise auditor."),
//!         vec![ContentBlock::text("Verify status")],
//!         options,
//!         cancel,
//!     )
//!     .await
//!     .unwrap();
//! assert_eq!(out.stop_reason, TurnStopReason::Completed);
//! # });
//! ```
//!
//! # Module Guide
//!
//! | Module | Contents |
//! | --- | --- |
//! | [`loop_engine`] | [`SessionRuntime`], [`SessionRuntimeBuilder`], turn execution, tool batching, and startup crash recovery. |
//! | [`mod@decide`] | Out-of-band typed structured decisions ([`decide()`], [`DecisionRequest`], [`DecisionQuestion`], [`DecisionAnswer`], [`DecisionResult`], [`DecisionOptions`], [`DecisionError`], [`SharedSpendLedger`]). |
//! | [`options`] | [`RuntimeOptions`], [`PromptPrefix`], [`CompactionConfig`], [`LeaseHeartbeat`], [`LeaseHeartbeatError`], and [`IdleCacheWarm`]. |
//! | [`hooks`] | [`RuntimeHook`], [`UsageMetricsSink`], [`UsageMetricSample`], [`NoopUsageMetricsSink`], [`ModelCallContext`], [`AfterModelCallContext`], [`ToolCallContext`], [`ToolResultContext`], [`CompactionSummarizer`], [`DeterministicCompactionSummarizer`], [`CacheWarmHook`], [`EffectApprovalHook`], [`FinalAnswerCheck`], [`AnswerCheckVerdict`], [`ChildOrchestrator`], [`NoopChildOrchestrator`], and [`OrchestratorError`]. |
//! | [`tools`] | [`Tool`], [`TypedTool`], [`TypedToolAdapter`], [`ToolRegistry`], [`StaticToolRegistry`], [`ExecutionMode`], [`ToolOutput`], [`ToolDescribeError`], and [`ToolRegistryError`]. |
//! | [`events`] | [`RuntimeEvent`], [`EventSink`], [`NoopEventSink`], [`CollectingEventSink`], and [`RunOutcome`]. |
//! | [`turn_fsm`] | Deterministic turn-step decision engine (`TurnStepInput`, `TurnDecision`, `TurnStopReason`, `decide_next_step`). |
//! | [`compaction`] | Non-destructive branch compaction and provider message-boundary projection. |
//! | [`atif`] | Harbor ATIF-v1.8 JSON trajectory export ([`atif::export_entries_to_atif_json`], [`atif::AtifExportOptions`]) and secret scrubbing ([`atif::redact_secret_tokens`], [`atif::redact_json_secrets`]). |
//! | [`prelude`] | Single-glob re-exports of the primary runtime types, hooks, and ATIF exporter. |
//! | [`profiling`] | Optional `tracing-subscriber` (`profiling`) + opt-in `tracy` initialization and frame marks. |
//! | [`web_tools`] | SSRF-hardened [`web_tools::WebFetchTool`], [`web_tools::WebSearchTool`], and [`web_tools::html_to_readable_text`]. |
//!
//! All core runtime types are also re-exported at the crate root (`allen_runtime::*`).
//!
//! # Durability and Security Invariants
//!
//! - **Single-writer fencing:** Every store write passes the session [`allen_store::LeaseToken`].
//!   If another worker takes the lease, `commit_step` or [`LeaseHeartbeat`] observes
//!   [`allen_store::StoreError::StaleFence`] and stops execution without committing split-brain
//!   state.
//! - **Tool-call pairing:** Every durable `AssistantTurn` containing `ToolCall` blocks is paired
//!   with durable `ToolResult` entries—even on steer skip, approval denial, cancellation, stop
//!   limits, or crash recovery—and message projection never emits an unpaired `ToolResult`.
//! - **Policy before dispatch:** Every tool call is described via `Tool::describe`, authorized via
//!   [`allen_policy::policy::PolicyGate::authorize`], optionally approved by a human binding the
//!   exact `action_sha256`, and recorded as a durable `Claimed` effect before `Tool::execute`
//!   runs.
//! - **No raw secret exposure:** Web tool credentials use
//!   [`allen_model::provider::SecretString`] and [`web_tools::CustomHeaderAuth`], which reject
//!   CRLF/NUL header injection and redact keys from `Debug` output. ATIF exports scrub known API
//!   key prefixes and bearer tokens through [`atif::redact_json_secrets`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod atif;
pub mod compaction;
pub mod decide;
pub mod events;
pub mod history_tool;
pub mod hooks;
pub mod loop_engine;
pub mod options;
pub mod prelude;
pub mod profiling;
pub mod tools;
pub mod turn_fsm;
pub mod web_tools;

pub use compaction::{
    MAX_COMPACTION_BASE_SUMMARY_CHARS, MAX_PRIOR_COMPACTION_SUMMARY_CHARS, PrefixStabilityOptions,
    PrefixStabilitySummary, assert_prefix_stable, assert_prefix_stable_with_options,
    fold_compaction_summary, prefix_sha256,
};
pub use decide::{
    DecisionAnswer, DecisionError, DecisionOptions, DecisionQuestion, DecisionRequest,
    DecisionResult, SharedSpendLedger, SpendReservation, SpendReservationError, decide,
};
pub use events::{CollectingEventSink, EventSink, NoopEventSink, RunOutcome, RuntimeEvent};
pub use history_tool::{SESSION_HISTORY_TOOL_NAME, SessionHistoryTool};
pub use hooks::{
    AfterModelCallContext, AnswerCheckVerdict, CacheWarmHook, ChildOrchestrator,
    CompactionSummarizer, DeterministicCompactionSummarizer, EffectApprovalHook, FinalAnswerCheck,
    ModelCallContext, NoopChildOrchestrator, NoopUsageMetricsSink, OrchestratorError, RuntimeHook,
    ToolCallContext, ToolFailureSnapshot, ToolLoopGuardContext, ToolResultContext,
    UsageMetricSample, UsageMetricsSink,
};
pub use loop_engine::{SessionRuntime, SessionRuntimeBuilder};
pub use options::{
    CompactionConfig, IdleCacheWarm, LeaseHeartbeat, LeaseHeartbeatError, LoopGuardAction,
    PromptPrefix, RuntimeOptions, SteerInterruptPolicy, ToolFailureClass, ToolLoopGuardConfig,
};
pub use tools::{
    ExecutionMode, StaticToolRegistry, Tool, ToolDescribeError, ToolOutput, ToolRegistry,
    ToolRegistryError, TypedTool, TypedToolAdapter,
};
pub use turn_fsm::TurnStopReason;

#[cfg(test)]
mod tests;
