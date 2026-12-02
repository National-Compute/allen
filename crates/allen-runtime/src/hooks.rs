//! Extension hooks, composable middleware, approval callbacks, and child-session orchestration.
//!
//! Callers customize [`SessionRuntime`](crate::SessionRuntime) behavior through focused traits:
//!
//! - [`RuntimeHook`]: Composable middleware invoked around every model call and tool invocation,
//!   attached via [`RuntimeOptions::with_runtime_hook`](crate::RuntimeOptions::with_runtime_hook).
//! - [`CompactionSummarizer`] and [`DeterministicCompactionSummarizer`]: Summarization backends
//!   for automatic, manual, and overflow context compaction.
//! - [`EffectApprovalHook`]: Fine-grained mid-turn human approval gate evaluated after policy
//!   authorization.
//! - [`FinalAnswerCheck`] and [`AnswerCheckVerdict`]: Post-turn validation on tool-free responses.
//! - [`CacheWarmHook`]: Periodic prompt-cache warming while a session is idle.
//! - [`ChildOrchestrator`], [`NoopChildOrchestrator`], and [`OrchestratorError`]: Multi-agent
//!   sub-session delegation and approval relay.

use allen_model::provider::{CompletionRequest, CompletionResponse};
use allen_policy::policy::{ActionDescriptor, PolicyCeiling, PolicyError};
use allen_types::ids::SessionId;
use allen_types::money::{CostBasis, MicroUsd, TokenUsage};
use allen_types::session::{ContentBlock, SessionEntry, SessionEntryPayload};
use futures_util::future::BoxFuture;
use std::fmt;

/// Mutable context passed to [`RuntimeHook::on_before_model_call`] before dispatching a
/// [`CompletionRequest`] to the model provider.
pub struct ModelCallContext<'a> {
    /// Session identifier executing the turn.
    pub session_id: &'a SessionId,
    /// 1-based assistant turn index within the current submitted user turn.
    pub turn: u32,
    /// Mutable provider request about to be streamed.
    pub request: &'a mut CompletionRequest,
}

/// Read-only context passed to [`RuntimeHook::on_after_model_call`] after a model response
/// finishes and its spend settles.
pub struct AfterModelCallContext<'a> {
    /// Session identifier executing the turn.
    pub session_id: &'a SessionId,
    /// 1-based assistant turn index matching [`ModelCallContext::turn`].
    pub turn: u32,
    /// Completed model response returned by the provider.
    pub response: &'a CompletionResponse,
    /// Settled monetary cost of this turn in exact integer [`MicroUsd`].
    pub cost: MicroUsd,
    /// Wall-clock duration of the model turn in milliseconds.
    pub duration_ms: u64,
}

/// Read-only context passed to [`RuntimeHook::on_before_tool_call`] immediately before a tool
/// invocation runs.
pub struct ToolCallContext<'a> {
    /// Session identifier executing the tool call.
    pub session_id: &'a SessionId,
    /// Provider-assigned tool call identifier.
    pub call_id: &'a str,
    /// Registered tool name being invoked.
    pub tool_name: &'a str,
    /// JSON arguments supplied by the model for the tool call.
    pub arguments: &'a serde_json::Value,
}

/// Mutable context passed to [`RuntimeHook::on_after_tool_call`] before committing a durable
/// `ToolResult` entry.
///
/// Hooks may inspect the outcome or append guidance hints to [`Self::output_text`] (directly or
/// via [`Self::append_hint`]) so the model receives the augmented output on the next turn.
pub struct ToolResultContext<'a> {
    /// Session identifier executing the tool call.
    pub session_id: &'a SessionId,
    /// Provider-assigned tool call identifier.
    pub call_id: &'a str,
    /// Registered tool name that ran.
    pub tool_name: &'a str,
    /// JSON arguments supplied by the model for the tool call.
    pub arguments: &'a serde_json::Value,
    /// Mutable tool output text that will be committed to durable storage and shown to the model.
    pub output_text: &'a mut String,
    /// `true` when the tool exited with an error.
    pub is_error: bool,
    /// `true` when the tool output was truncated to respect size limits.
    pub truncated: bool,
}

impl ToolResultContext<'_> {
    /// Appends a non-empty guidance `hint` to [`Self::output_text`], inserting a leading newline
    /// when `output_text` is non-empty and does not already end with one.
    pub fn append_hint(&mut self, hint: &str) {
        if hint.is_empty() {
            return;
        }
        if !self.output_text.is_empty() && !self.output_text.ends_with('\n') {
            self.output_text.push('\n');
        }
        self.output_text.push_str(hint);
    }
}

/// Composable middleware trait invoked around model calls and tool executions inside
/// [`SessionRuntime`](crate::SessionRuntime).
///
/// Register one or more hooks through
/// [`RuntimeOptions::with_runtime_hook`](crate::RuntimeOptions::with_runtime_hook). Hooks execute
/// in registration order at four points in each turn:
///
/// 1. [`Self::on_before_model_call`] right before streaming a [`CompletionRequest`].
/// 2. [`Self::on_after_model_call`] right after settling the [`CompletionResponse`].
/// 3. [`Self::on_before_tool_call`] right before executing each tool call.
/// 4. [`Self::on_after_tool_call`] right before committing each non-skipped `ToolResult`.
///
/// Every method defaults to a no-op so implementations only override the stages they need.
///
/// # Examples
///
/// ```rust
/// use allen_runtime::{RuntimeHook, ToolResultContext};
///
/// struct GuidanceHook;
///
/// impl RuntimeHook for GuidanceHook {
///     fn on_after_tool_call(&self, ctx: &mut ToolResultContext<'_>) {
///         if ctx.is_error {
///             ctx.append_hint("[hint: verify arguments before retrying]");
///         }
///     }
/// }
/// ```
pub trait RuntimeHook: Send + Sync {
    /// Inspects or modifies `ctx.request` before [`SessionRuntime`](crate::SessionRuntime)
    /// opens the model stream.
    fn on_before_model_call(&self, _ctx: &mut ModelCallContext<'_>) {}

    /// Observes a completed model response together with its settled cost and duration.
    fn on_after_model_call(&self, _ctx: &AfterModelCallContext<'_>) {}

    /// Observes a tool call immediately before tool dispatch.
    fn on_before_tool_call(&self, _ctx: &ToolCallContext<'_>) {}

    /// Observes or augments a tool result before [`SessionRuntime`](crate::SessionRuntime)
    /// persists the durable `ToolResult` entry.
    fn on_after_tool_call(&self, _ctx: &mut ToolResultContext<'_>) {}
}

/// Asynchronous summarizer invoked during automatic, manual, or overflow context compaction.
///
/// Implement this trait to replace [`DeterministicCompactionSummarizer`] with a model-backed
/// or domain-specific summary generator via
/// [`CompactionConfig::with_summarizer`](crate::CompactionConfig::with_summarizer).
pub trait CompactionSummarizer: Send + Sync {
    /// Summarizes the oldest uncompacted `entries` that are about to be folded into a
    /// [`SessionEntryPayload::CompactionSummary`].
    ///
    /// The returned text replaces `entries` in future model prompts while the original entries
    /// remain intact in durable storage.
    fn summarize<'a>(&'a self, entries: &'a [SessionEntry]) -> BoxFuture<'a, String>;
}

/// Deterministic offline [`CompactionSummarizer`] used when
/// [`CompactionConfig::summarizer`](crate::CompactionConfig::summarizer) is `None`.
///
/// Produces a compact transcript header (`[compacted N earlier entries]`) followed by clipped
/// 120-character excerpts of user and assistant text blocks plus `tool(<name>): ok|error`
/// lines for tool results. Requires no network calls or model tokens.
pub struct DeterministicCompactionSummarizer;

impl CompactionSummarizer for DeterministicCompactionSummarizer {
    fn summarize<'a>(&'a self, entries: &'a [SessionEntry]) -> BoxFuture<'a, String> {
        let mut lines = Vec::new();
        for entry in entries {
            match &entry.payload {
                SessionEntryPayload::UserMessage { blocks, .. } => {
                    let text: String = blocks
                        .iter()
                        .filter_map(|b| match b {
                            ContentBlock::Text { text } => Some(text.as_str()),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    let clipped: String = text.chars().take(120).collect();
                    lines.push(format!("user: {clipped}"));
                }
                SessionEntryPayload::AssistantTurn { blocks, .. } => {
                    let text: String = blocks
                        .iter()
                        .filter_map(|b| match b {
                            ContentBlock::Text { text } => Some(text.as_str()),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    let clipped: String = text.chars().take(120).collect();
                    if !clipped.is_empty() {
                        lines.push(format!("assistant: {clipped}"));
                    }
                }
                SessionEntryPayload::ToolResult {
                    tool_name,
                    is_error,
                    ..
                } => {
                    lines.push(format!(
                        "tool({tool_name}): {}",
                        if *is_error { "error" } else { "ok" }
                    ));
                }
                _ => {}
            }
        }
        let summary = format!(
            "[compacted {} earlier entries]\n{}",
            entries.len(),
            lines.join("\n")
        );
        Box::pin(async move { summary })
    }
}

/// Callback invoked while a session sits idle and its provider prompt cache should be warmed.
///
/// Attach an implementation through [`IdleCacheWarm`](crate::IdleCacheWarm) and
/// [`RuntimeOptions::with_idle_cache_warm`](crate::RuntimeOptions::with_idle_cache_warm)
/// alongside `CachePolicy::Enabled { warming: CacheWarmingMode::Idle, .. }`.
pub trait CacheWarmHook: Send + Sync {
    /// Refreshes the prompt cache for `session_id` and `model_id` after the runtime detects an
    /// idle warming interval via [`allen_model::transports::evaluate_cache_warm`].
    fn on_warm<'a>(&'a self, session_id: &'a SessionId, model_id: &'a str) -> BoxFuture<'a, ()>;
}

/// Per-action approval hook evaluated after
/// [`allen_policy::policy::PolicyGate::authorize`] approves a tool call.
///
/// [`SessionRuntime`](crate::SessionRuntime) checks
/// [`RuntimeOptions::require_approval_for_effects`](crate::RuntimeOptions::require_approval_for_effects)
/// first; if the action's effect class is not in that list, it calls [`Self::requires_approval`].
/// Returning `Some(summary)` transitions the session into `TurnState::Waiting`, emits
/// [`crate::events::RuntimeEvent::ApprovalRequested`] bound to `action.action_sha256()`,
/// and blocks tool dispatch until a matching `SessionCommandBody::DecideApproval` arrives or
/// the turn is cancelled. Returning `None` permits automatic execution.
///
/// # Examples
///
/// ```rust
/// use allen_policy::policy::{ActionDescriptor, EffectClass, ToolIdentity};
/// use allen_runtime::EffectApprovalHook;
/// use serde_json::json;
///
/// struct ApproveProductionDeletes;
///
/// impl EffectApprovalHook for ApproveProductionDeletes {
///     fn requires_approval(&self, action: &ActionDescriptor) -> Option<String> {
///         if action.effect() == EffectClass::WriteFs
///             && action.targets().iter().any(|t| t.starts_with("/prod/"))
///         {
///             Some(format!("Approve write to {:?}", action.targets()))
///         } else {
///             None
///         }
///     }
/// }
///
/// let hook = ApproveProductionDeletes;
/// let tool = ToolIdentity {
///     name: "write_file".into(),
///     implementation_id: "fs::write".into(),
///     schema_sha256: "0".repeat(64),
/// };
/// let action = ActionDescriptor::new(
///     tool,
///     EffectClass::WriteFs,
///     vec!["/prod/config.toml".into()],
///     &json!({"path": "/prod/config.toml"}),
/// );
/// assert!(hook.requires_approval(&action).is_some());
/// ```
pub trait EffectApprovalHook: Send + Sync {
    /// Inspects an authorized `action` and returns `Some(summary)` to require mid-turn human
    /// approval or `None` to dispatch the tool automatically.
    fn requires_approval(&self, action: &ActionDescriptor) -> Option<String>;

    /// Context-aware approval check informed whether untrusted external input has entered
    /// this session (`tainted_by_untrusted_input == true`).
    ///
    /// The default implementation delegates to [`Self::requires_approval`]. Regardless of the
    /// hook's return value, [`SessionRuntime`](crate::SessionRuntime) independently forces
    /// human approval for [`EffectClass::NetworkWrite`](allen_policy::policy::EffectClass::NetworkWrite)
    /// once tainted.
    fn requires_approval_with_context(
        &self,
        action: &ActionDescriptor,
        _tainted_by_untrusted_input: bool,
    ) -> Option<String> {
        self.requires_approval(action)
    }
}

/// Result returned by [`FinalAnswerCheck::check`] after an assistant turn with no tool calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnswerCheckVerdict {
    /// Accept the assistant response and allow the turn to complete normally.
    Complete,
    /// Reject the assistant response as incomplete and append this follow-up user prompt for
    /// another model turn (subject to `max_turns` and budget limits).
    RetryWithPrompt(String),
}

/// Hook evaluated whenever an assistant turn finishes without tool calls to validate the
/// final response before the runtime finishes the turn.
///
/// Install via [`SessionRuntimeBuilder::with_final_check`](crate::SessionRuntimeBuilder::with_final_check)
/// to enforce structured output schemas, required citations, or domain invariants.
pub trait FinalAnswerCheck: Send + Sync {
    /// Inspects `last_response` and returns [`AnswerCheckVerdict::Complete`] to accept it or
    /// [`AnswerCheckVerdict::RetryWithPrompt`] to append a corrective user prompt and continue.
    fn check(&self, last_response: &CompletionResponse) -> AnswerCheckVerdict;
}

/// Typed error returned by [`ChildOrchestrator`] delegation and approval-relay operations.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrchestratorError {
    /// Child delegation is not enabled in this runtime (returned by [`NoopChildOrchestrator`]).
    Disabled,
    /// Delegated child ceiling or action violated policy rules.
    PolicyDenied(PolicyError),
    /// Referenced child session does not exist or is unknown to the orchestrator.
    ChildNotFound(SessionId),
    /// Orchestrator failed to allocate or start the child session.
    SpawnFailed(String),
    /// Orchestrator failed to relay a parent approval decision to the child session.
    RelayFailed(String),
}

impl fmt::Display for OrchestratorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("child delegation disabled in this runtime"),
            Self::PolicyDenied(err) => write!(f, "child delegation policy denied: {err}"),
            Self::ChildNotFound(id) => write!(f, "child session not found: {id}"),
            Self::SpawnFailed(msg) => write!(f, "failed to spawn child session: {msg}"),
            Self::RelayFailed(msg) => write!(f, "failed to relay child approval: {msg}"),
        }
    }
}

impl std::error::Error for OrchestratorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PolicyDenied(err) => Some(err),
            Self::Disabled
            | Self::ChildNotFound(_)
            | Self::SpawnFailed(_)
            | Self::RelayFailed(_) => None,
        }
    }
}

impl From<PolicyError> for OrchestratorError {
    fn from(err: PolicyError) -> Self {
        Self::PolicyDenied(err)
    }
}

/// Port for spawning policy-bounded child sessions and relaying parent human approvals.
///
/// Single-agent runtimes use [`NoopChildOrchestrator`] (the default on
/// [`SessionRuntimeBuilder`](crate::SessionRuntimeBuilder)). Multi-agent hosts attach an
/// implementation via
/// [`SessionRuntimeBuilder::with_children`](crate::SessionRuntimeBuilder::with_children) and
/// expose it to tools via [`SessionRuntime::children`](crate::SessionRuntime::children).
pub trait ChildOrchestrator: Send + Sync {
    /// Spawns a child session under `parent_session_id` constrained by `ceiling` with initial
    /// `prompt`, returning the new child [`SessionId`].
    ///
    /// # Errors
    ///
    /// Returns [`OrchestratorError::Disabled`] when delegation is off,
    /// [`OrchestratorError::PolicyDenied`] if `ceiling` exceeds parent bounds, or
    /// [`OrchestratorError::SpawnFailed`] if creation fails.
    fn spawn_child<'a>(
        &'a self,
        parent_session_id: &'a SessionId,
        ceiling: PolicyCeiling,
        prompt: String,
    ) -> BoxFuture<'a, Result<SessionId, OrchestratorError>>;

    /// Relays a parent approval decision for `action_sha256` to `child_session_id`, returning
    /// `true` if approved or `false` if denied.
    ///
    /// # Errors
    ///
    /// Returns [`OrchestratorError::ChildNotFound`] if `child_session_id` is unknown or
    /// [`OrchestratorError::RelayFailed`] if delivery fails.
    fn relay_approval<'a>(
        &'a self,
        child_session_id: &'a SessionId,
        action_sha256: &'a str,
    ) -> BoxFuture<'a, Result<bool, OrchestratorError>>;
}

/// Per-turn usage telemetry snapshot passed to [`UsageMetricsSink::record_usage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsageMetricSample<'a> {
    /// Tenant scope identifier associated with the active session lease.
    pub tenant_scope: &'a str,
    /// Optional project identifier attached via [`RuntimeOptions::telemetry_project_id`](crate::RuntimeOptions::telemetry_project_id).
    pub project_id: Option<&'a str>,
    /// Optional user identifier attached via [`RuntimeOptions::telemetry_user_id`](crate::RuntimeOptions::telemetry_user_id).
    pub user_id: Option<&'a str>,
    /// Usage source label attached via [`RuntimeOptions::telemetry_source_kind`](crate::RuntimeOptions::telemetry_source_kind).
    pub source_kind: &'a str,
    /// Answering provider slug, or `"unknown"` when the provider call failed before attribution.
    pub provider: &'a str,
    /// Model identifier reported by the response or configured on the session.
    pub model_id: &'a str,
    /// Execution role label attached via [`RuntimeOptions::telemetry_role`](crate::RuntimeOptions::telemetry_role).
    pub role: &'a str,
    /// Token counters reported for this model turn.
    pub usage: TokenUsage,
    /// Settled or worst-case turn cost in micro-USD.
    pub cost: MicroUsd,
    /// Attribution basis describing how [`Self::cost`] was computed.
    pub basis: CostBasis,
    /// Wall-clock duration of the model call in milliseconds.
    pub duration_ms: u64,
    /// `true` when the provider returned a completion response; `false` on provider error.
    pub succeeded: bool,
}

/// Host sink receiving per-turn model usage and latency samples from `SessionRuntime`.
pub trait UsageMetricsSink: Send + Sync {
    /// Records one completed or failed model call `sample` emitted under metric `scope`.
    fn record_usage(&self, scope: &'static str, sample: &UsageMetricSample<'_>);
}

/// Default [`UsageMetricsSink`] that discards all usage metric samples.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopUsageMetricsSink;

impl UsageMetricsSink for NoopUsageMetricsSink {
    fn record_usage(&self, _scope: &'static str, _sample: &UsageMetricSample<'_>) {}
}

/// Default [`ChildOrchestrator`] that refuses child spawns with [`OrchestratorError::Disabled`]
/// and returns `Ok(false)` on approval relays.
pub struct NoopChildOrchestrator;

impl ChildOrchestrator for NoopChildOrchestrator {
    fn spawn_child<'a>(
        &'a self,
        _parent_session_id: &'a SessionId,
        _ceiling: PolicyCeiling,
        _prompt: String,
    ) -> BoxFuture<'a, Result<SessionId, OrchestratorError>> {
        Box::pin(async { Err(OrchestratorError::Disabled) })
    }

    fn relay_approval<'a>(
        &'a self,
        _child_session_id: &'a SessionId,
        _action_sha256: &'a str,
    ) -> BoxFuture<'a, Result<bool, OrchestratorError>> {
        Box::pin(async { Ok(false) })
    }
}
