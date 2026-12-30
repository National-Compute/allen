//! Per-session configuration types for prompts, compaction, lease heartbeats, cache warming,
//! approvals, hooks, and telemetry labels.

use crate::hooks::{
    CacheWarmHook, CompactionSummarizer, EffectApprovalHook, RuntimeHook, UsageMetricsSink,
};
use allen_model::provider::{
    Message, PositiveDuration, ProviderPolicy, Role, Temperature, WireProtocol,
};
use allen_policy::policy::EffectClass;
use allen_policy::spend::BudgetLimits;
use allen_types::money::{BasisPoints, BillingClass, PricingCatalog, StaticPricingCatalog};
use allen_types::session::{ContentBlock, ThinkingLevel};
use std::fmt;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::watch;

/// System prompt split into a cacheable stable prefix and an optional dynamic suffix.
///
/// [`SessionRuntime`](crate::SessionRuntime) emits [`PromptPrefix::stable`] as the first `System`
/// message and [`PromptPrefix::dynamic`] (when non-empty) as a second `System` message so
/// provider prompt caches stay warm across turns while per-turn context varies cleanly.
///
/// # Examples
///
/// ```rust
/// use allen_runtime::PromptPrefix;
///
/// let stable = PromptPrefix::stable_only("You review Rust pull requests for safety.");
/// assert!(stable.dynamic.is_none());
///
/// let with_context = PromptPrefix {
///     stable: "You review Rust pull requests for safety.".to_owned(),
///     dynamic: Some("Current branch: main; target crate: allen-runtime.".to_owned()),
/// };
/// assert!(with_context.dynamic.is_some());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptPrefix {
    /// Cacheable system instructions placed in the first `System` message when non-empty.
    pub stable: String,
    /// Optional turn-varying context placed in a second `System` message when `Some` and non-empty.
    pub dynamic: Option<String>,
}

impl PromptPrefix {
    /// Creates a [`PromptPrefix`] with only a stable system prompt and no dynamic suffix.
    #[must_use]
    pub fn stable_only(stable: impl Into<String>) -> Self {
        Self {
            stable: stable.into(),
            dynamic: None,
        }
    }

    pub(crate) fn system_messages(&self) -> Vec<Message> {
        let mut msgs = Vec::with_capacity(2);
        if !self.stable.is_empty() {
            msgs.push(Message {
                role: Role::System,
                content: vec![ContentBlock::text(self.stable.clone())],
            });
        }
        if let Some(ref dyn_ctx) = self.dynamic
            && !dyn_ctx.is_empty()
        {
            msgs.push(Message {
                role: Role::System,
                content: vec![ContentBlock::text(dyn_ctx.clone())],
            });
        }
        msgs
    }
}

/// Validated settings for automatic and manual context compaction.
///
/// Grouping `context_window_tokens` ([`NonZeroU64`]) with `threshold_bps` ([`BasisPoints`])
/// prevents zero context windows or out-of-range percentage thresholds. When prompt tokens
/// (`input_tokens + cache_read_tokens + cache_write_tokens`) reach
/// `context_window_tokens * threshold_bps / 10_000`, [`SessionRuntime`](crate::SessionRuntime)
/// appends a non-destructive
/// [`allen_types::session::SessionEntryPayload::CompactionSummary`] without splitting an
/// `AssistantTurn`'s `ToolCall` blocks from their `ToolResult` entries.
///
/// # Examples
///
/// ```rust
/// use allen_runtime::{CompactionConfig, DeterministicCompactionSummarizer};
/// use allen_types::money::BasisPoints;
/// use std::num::NonZeroU64;
/// use std::sync::Arc;
///
/// let config = CompactionConfig::new(NonZeroU64::new(200_000).unwrap())
///     .with_reserve_tokens(20_000)
///     .with_keep_recent_entries(4)
///     .with_summarizer(Arc::new(DeterministicCompactionSummarizer));
///
/// assert_eq!(config.threshold_bps, BasisPoints::try_new(9_000).unwrap());
/// assert_eq!(config.keep_recent_entries, 4);
/// ```
#[derive(Clone)]
pub struct CompactionConfig {
    /// Model context window size in tokens used to compute the auto-compaction trigger.
    pub context_window_tokens: NonZeroU64,
    /// Fraction of [`Self::context_window_tokens`] (in basis points, `0..=10_000`) at which
    /// automatic compaction triggers. Defaults to `8_000` (80%).
    pub threshold_bps: BasisPoints,
    /// Minimum number of trailing uncompacted branch entries preserved verbatim during
    /// automatic and manual compaction. Defaults to `2`.
    pub keep_recent_entries: usize,
    /// Optional custom summarizer; when `None`, the runtime uses
    /// [`crate::DeterministicCompactionSummarizer`].
    pub summarizer: Option<Arc<dyn CompactionSummarizer>>,
}

impl CompactionConfig {
    /// Creates a compaction configuration for `context_window_tokens` with an 80% (`8_000` bps)
    /// threshold, preserving the 2 most recent entries verbatim and using
    /// [`crate::DeterministicCompactionSummarizer`].
    #[must_use]
    pub fn new(context_window_tokens: NonZeroU64) -> Self {
        Self {
            context_window_tokens,
            threshold_bps: BasisPoints::try_new(8_000).unwrap_or(BasisPoints::DEFAULT_SOFT_STOP),
            keep_recent_entries: 2,
            summarizer: None,
        }
    }

    /// Sets [`Self::threshold_bps`] directly to control the prompt-token auto-compaction trigger.
    #[must_use]
    pub const fn with_threshold_bps(mut self, threshold_bps: BasisPoints) -> Self {
        self.threshold_bps = threshold_bps;
        self
    }

    /// Derives [`Self::threshold_bps`] from a reserved-token headroom budget so compaction
    /// triggers when input tokens reach `context_window_tokens - reserve_tokens`, clamped to
    /// `1_000..=9_500` basis points (10%–95%).
    #[must_use]
    pub fn with_reserve_tokens(mut self, reserve_tokens: u64) -> Self {
        let window = self.context_window_tokens.get();
        let effective_limit = window.saturating_sub(reserve_tokens);
        let raw_bps = u128::from(effective_limit)
            .saturating_mul(10_000)
            .checked_div(u128::from(window))
            .unwrap_or(8_000);
        let clamped = u16::try_from(raw_bps.clamp(1_000, 9_500)).unwrap_or(8_000);
        self.threshold_bps =
            BasisPoints::try_new(clamped).unwrap_or(BasisPoints::DEFAULT_SOFT_STOP);
        self
    }

    /// Sets [`Self::keep_recent_entries`], the count of trailing uncompacted entries kept
    /// verbatim during automatic and manual compaction.
    #[must_use]
    pub const fn with_keep_recent_entries(mut self, keep_recent_entries: usize) -> Self {
        self.keep_recent_entries = keep_recent_entries;
        self
    }

    /// Installs a custom [`CompactionSummarizer`] used instead of
    /// [`crate::DeterministicCompactionSummarizer`].
    #[must_use]
    pub fn with_summarizer(mut self, summarizer: Arc<dyn CompactionSummarizer>) -> Self {
        self.summarizer = Some(summarizer);
        self
    }
}

impl fmt::Debug for CompactionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompactionConfig")
            .field("context_window_tokens", &self.context_window_tokens)
            .field("threshold_bps", &self.threshold_bps)
            .field("keep_recent_entries", &self.keep_recent_entries)
            .field("has_custom_summarizer", &self.summarizer.is_some())
            .finish()
    }
}

/// Error returned when [`LeaseHeartbeat::try_new`] receives an invalid renewal cadence.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum LeaseHeartbeatError {
    /// Renewal interval is greater than or equal to the lease TTL, so a renewal would fire
    /// after or at lease expiration.
    #[error(
        "lease heartbeat interval ({:?}) must be strictly less than lease TTL ({:?})",
        .interval.get(),
        .ttl.get()
    )]
    IntervalNotLessThanTtl {
        /// Requested background renewal interval.
        interval: PositiveDuration,
        /// Requested lease time-to-live passed to [`allen_store::LeaseStore::renew_lease`].
        ttl: PositiveDuration,
    },
}

/// Validated background lease-renewal cadence enforcing `0 < interval < ttl`.
///
/// When attached to [`RuntimeOptions::lease_heartbeat`],
/// [`SessionRuntime`](crate::SessionRuntime) spawns a scoped renewal task that calls
/// [`allen_store::LeaseStore::renew_lease`] every `interval` with duration `ttl`. If renewal
/// returns [`allen_store::StoreError::StaleFence`], the runtime cancels active model streams
/// and tool execution immediately. The task aborts automatically when the session loop exits.
///
/// # Examples
///
/// ```rust
/// use allen_model::provider::PositiveDuration;
/// use allen_runtime::{LeaseHeartbeat, LeaseHeartbeatError};
/// use std::num::NonZeroU64;
///
/// let interval = PositiveDuration::from_secs(NonZeroU64::new(10).unwrap());
/// let ttl = PositiveDuration::from_secs(NonZeroU64::new(30).unwrap());
/// let hb = LeaseHeartbeat::try_new(interval, ttl).unwrap();
/// assert_eq!(hb.interval(), interval);
/// assert_eq!(hb.ttl(), ttl);
///
/// assert!(matches!(
///     LeaseHeartbeat::try_new(ttl, interval),
///     Err(LeaseHeartbeatError::IntervalNotLessThanTtl { .. })
/// ));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseHeartbeat {
    interval: PositiveDuration,
    ttl: PositiveDuration,
}

impl LeaseHeartbeat {
    /// Constructs a validated [`LeaseHeartbeat`] requiring `interval < ttl`.
    ///
    /// # Errors
    ///
    /// Returns [`LeaseHeartbeatError::IntervalNotLessThanTtl`] when `interval.get() >= ttl.get()`.
    pub fn try_new(
        interval: PositiveDuration,
        ttl: PositiveDuration,
    ) -> Result<Self, LeaseHeartbeatError> {
        if interval.get() >= ttl.get() {
            return Err(LeaseHeartbeatError::IntervalNotLessThanTtl { interval, ttl });
        }
        Ok(Self { interval, ttl })
    }

    /// Returns the background renewal interval.
    #[must_use]
    pub const fn interval(self) -> PositiveDuration {
        self.interval
    }

    /// Returns the lease time-to-live requested on each renewal.
    #[must_use]
    pub const fn ttl(self) -> PositiveDuration {
        self.ttl
    }
}

/// Semantic category assigned to a failing tool result by [`SessionRuntime`](crate::SessionRuntime)
/// when evaluating repeated-failure guidance and [`ToolLoopGuardConfig`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolFailureClass {
    /// Tool failed because of a hard permission, sandbox, credential, workspace-confinement, or
    /// policy boundary (for example `EPERM`, `EACCES`, `policy denied`, or `outside workspace`).
    PermissionOrBoundary,
    /// Tool failed because a referenced file, directory, path, or executable did not exist.
    NotFound,
    /// Tool failed because supplied arguments or schema inputs were malformed or incomplete.
    InvalidInput,
    /// General runtime, network, or command failure outside the specific classes above.
    Other,
}

/// Action taken by [`SessionRuntime`](crate::SessionRuntime) when [`ToolLoopGuardConfig`] trips.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LoopGuardAction {
    /// Emit failure-class-accurate hints without stopping or short-circuiting the turn.
    HintOnly,
    /// Stop executing further tools and grant one bounded tool-less final synthesis turn
    /// (`TurnStopReason::CompletedAfterFinalTurn`) summarizing what succeeded and what is blocked.
    #[default]
    SoftStopForFinalTurn,
    /// Terminate the active turn immediately with `TurnStopReason::Cancelled`.
    CancelTurn,
}

/// Sliding-window loop-breaker configuration for repeated tool and boundary failures.
///
/// Tracks exact duplicate failing calls, consecutive tool errors, and sliding-window counts of
/// [`ToolFailureClass::PermissionOrBoundary`] denials and same-`(tool, class)` failures across
/// varied arguments and interleaved zero-exit reconnaissance probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolLoopGuardConfig {
    /// Number of most recent non-skipped tool results retained in the sliding failure window.
    /// Values below `1` are clamped to `1`. Defaults to `16`.
    pub window_size: usize,
    /// Maximum [`ToolFailureClass::PermissionOrBoundary`] denials permitted within
    /// [`Self::window_size`] before triggering [`Self::action`]. Defaults to `Some(4)`.
    pub max_boundary_denials: Option<u32>,
    /// Maximum failures of the same `(tool_name, ToolFailureClass)` permitted within
    /// [`Self::window_size`] (even across varied arguments) before triggering [`Self::action`].
    /// Defaults to `Some(6)`.
    pub max_same_tool_class_failures: Option<u32>,
    /// Maximum consecutive tool errors of any class before triggering [`Self::action`].
    /// Defaults to `Some(8)`.
    pub max_consecutive_errors: Option<u32>,
    /// Action taken when any enabled threshold is reached. Defaults to
    /// [`LoopGuardAction::SoftStopForFinalTurn`].
    pub action: LoopGuardAction,
}

impl Default for ToolLoopGuardConfig {
    fn default() -> Self {
        Self {
            window_size: 16,
            max_boundary_denials: Some(4),
            max_same_tool_class_failures: Some(6),
            max_consecutive_errors: Some(8),
            action: LoopGuardAction::SoftStopForFinalTurn,
        }
    }
}

impl ToolLoopGuardConfig {
    /// Returns a hint-only configuration that still classifies boundary/class failures and emits
    /// accurate non-probing guidance without automatically stopping the turn.
    #[must_use]
    pub const fn hint_only() -> Self {
        Self {
            window_size: 16,
            max_boundary_denials: None,
            max_same_tool_class_failures: None,
            max_consecutive_errors: None,
            action: LoopGuardAction::HintOnly,
        }
    }

    /// Sets [`Self::window_size`].
    #[must_use]
    pub const fn with_window_size(mut self, window_size: usize) -> Self {
        self.window_size = window_size;
        self
    }

    /// Sets [`Self::max_boundary_denials`].
    #[must_use]
    pub const fn with_max_boundary_denials(mut self, max: Option<u32>) -> Self {
        self.max_boundary_denials = max;
        self
    }

    /// Sets [`Self::max_same_tool_class_failures`].
    #[must_use]
    pub const fn with_max_same_tool_class_failures(mut self, max: Option<u32>) -> Self {
        self.max_same_tool_class_failures = max;
        self
    }

    /// Sets [`Self::max_consecutive_errors`].
    #[must_use]
    pub const fn with_max_consecutive_errors(mut self, max: Option<u32>) -> Self {
        self.max_consecutive_errors = max;
        self
    }

    /// Sets [`Self::action`].
    #[must_use]
    pub const fn with_action(mut self, action: LoopGuardAction) -> Self {
        self.action = action;
        self
    }
}

/// Controls how [`SessionRuntime`](crate::SessionRuntime) reacts when an `InputBehavior::Steer`
/// command arrives while a model response is actively streaming.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SteerInterruptPolicy {
    /// Let the current model stream settle, skip any unstarted tool calls in its batch, and
    /// inject the pending steer message before the next model call.
    #[default]
    AtToolBoundary,
    /// Abort the in-flight model stream immediately when a steer arrives, discard the uncommitted
    /// partial response (emitting [`crate::events::RuntimeEvent::StreamReset`]), flush the steer
    /// message to durable storage, and begin the redirected model call right away.
    AbortModelStream,
}

/// Configuration for periodic idle prompt-cache warming.
///
/// Takes effect only when [`RuntimeOptions::provider_policy`] sets
/// `CachePolicy::Enabled { warming: CacheWarmingMode::Idle, .. }` and the session is in
/// `SessionLifecycleState::Ready(TurnState::Idle)`.
#[derive(Clone)]
pub struct IdleCacheWarm {
    /// Interval between idle-time checks against [`allen_model::transports::evaluate_cache_warm`].
    pub poll_interval: PositiveDuration,
    /// Callback executed when `evaluate_cache_warm` returns `CacheWarmDecision::WarmNow`.
    pub hook: Arc<dyn CacheWarmHook>,
}

impl IdleCacheWarm {
    /// Creates an [`IdleCacheWarm`] configuration polling at `poll_interval` and invoking `hook`.
    #[must_use]
    pub fn new(poll_interval: PositiveDuration, hook: Arc<dyn CacheWarmHook>) -> Self {
        Self {
            poll_interval,
            hook,
        }
    }
}

impl fmt::Debug for IdleCacheWarm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdleCacheWarm")
            .field("poll_interval", &self.poll_interval)
            .finish_non_exhaustive()
    }
}

/// Per-session execution, budget, retry, compaction, approval, middleware, and telemetry
/// configuration passed to [`SessionRuntime::serve_session`](crate::SessionRuntime::serve_session),
/// [`SessionRuntime::serve_session_with_outcome`](crate::SessionRuntime::serve_session_with_outcome),
/// and [`SessionRuntime::run_once`](crate::SessionRuntime::run_once).
///
/// Construct with [`RuntimeOptions::new`] and refine via `with_*` builder methods. Durable
/// `ModelChange` and `ThinkingChange` entries already present on the session branch override
/// [`Self::model_id`] and [`Self::thinking_level`] on startup so restarted workers resume the
/// session's committed configuration.
///
/// # Examples
///
/// ```rust
/// use allen_model::provider::{PositiveDuration, WireProtocol};
/// use allen_policy::policy::EffectClass;
/// use allen_policy::spend::BudgetLimits;
/// use allen_runtime::{CompactionConfig, RuntimeOptions};
/// use allen_types::money::MicroUsd;
/// use allen_types::session::ThinkingLevel;
/// use std::num::{NonZeroU32, NonZeroU64};
///
/// let opts = RuntimeOptions::new("claude-sonnet-4-5", WireProtocol::AnthropicMessages)
///     .with_thinking(ThinkingLevel::Medium)
///     .with_max_turns(NonZeroU32::new(16).unwrap())
///     .with_limits(BudgetLimits {
///         hard_cost_cap: Some(MicroUsd::from_usd(2.50).unwrap()),
///         ..BudgetLimits::default()
///     })
///     .with_compaction(CompactionConfig::new(NonZeroU64::new(200_000).unwrap()))
///     .with_require_approval_for_effects(vec![EffectClass::SpawnProcess])
///     .with_max_provider_retries(3)
///     .with_retry_base_backoff(PositiveDuration::from_millis(NonZeroU64::new(500).unwrap()));
///
/// assert_eq!(opts.model_id, "claude-sonnet-4-5");
/// assert_eq!(opts.thinking_level, ThinkingLevel::Medium);
/// assert_eq!(opts.max_turns.get(), 16);
/// assert_eq!(opts.max_provider_retries, 3);
/// ```
#[derive(Clone)]
pub struct RuntimeOptions {
    /// Initial model identifier sent on [`allen_model::provider::CompletionRequest`]s.
    /// Overridden on startup if the session branch already contains a `ModelChange` entry, or
    /// live via `ControlAction::SetModel`.
    pub model_id: String,
    /// Wire protocol adapter expected by the configured [`allen_model::provider::ModelProvider`].
    pub protocol: WireProtocol,
    /// Initial reasoning effort sent on [`allen_model::provider::CompletionRequest`]s. Defaults
    /// to [`ThinkingLevel::Off`]; overridden by durable `ThinkingChange` entries or
    /// `ControlAction::SetThinking`.
    pub thinking_level: ThinkingLevel,
    /// Optional upper bound on generated output tokens forwarded onto every
    /// [`allen_model::provider::CompletionRequest`].
    pub max_output_tokens: Option<NonZeroU32>,
    /// Optional validated sampling temperature forwarded onto every
    /// [`allen_model::provider::CompletionRequest`].
    pub temperature: Option<Temperature>,
    /// Optional structured output format specification forwarded onto every
    /// [`allen_model::provider::CompletionRequest`].
    pub response_format: Option<serde_json::Value>,
    /// Provider retry, caching, and routing policy copied onto each
    /// [`allen_model::provider::CompletionRequest`].
    pub provider_policy: ProviderPolicy,
    /// Spend, token, and wall-clock limits evaluated on every turn via
    /// [`allen_policy::spend::BudgetSnapshot`].
    pub limits: BudgetLimits,
    /// Optional shared spend ledger combining out-of-band [`decide()`](crate::decide()) usage with
    /// in-band session turns against [`Self::limits`].
    pub external_spend: Option<Arc<crate::decide::SharedSpendLedger>>,
    /// Billing classification recorded on every committed [`allen_store::NewSpendEntry`].
    /// Defaults to [`BillingClass::Billable`].
    pub billing_class: BillingClass,
    /// Pricing table used to settle model token usage into [`allen_types::money::MicroUsd`]
    /// spend entries. Defaults to [`StaticPricingCatalog::new`].
    pub pricing: Arc<dyn PricingCatalog>,
    /// Maximum assistant turns allowed within a single submitted user turn. Defaults to `32`.
    pub max_turns: NonZeroU32,
    /// Maximum automatic restarts when the first assistant turn returns a blank response.
    /// Defaults to `2`.
    pub max_blank_first_restarts: u8,
    /// Optional synthesis prompt appended as a synthetic `User` message when soft-stop budget
    /// reserve or [`Self::external_soft_stop`] triggers a final no-tool synthesis turn.
    pub final_turn_prompt: Option<String>,
    /// Optional external soft-stop watch channel.
    ///
    /// When the channel holds `true` while [`crate::turn_fsm::FinalTurnState::Available`],
    /// [`SessionRuntime`](crate::SessionRuntime) treats `SpendVerdict::Allow` as
    /// `SpendVerdict::SoftStopForFinalTurn` so the run finishes with one bounded tool-less
    /// synthesis turn (`TurnStopReason::CompletedAfterFinalTurn`). Hard cancellation, hard
    /// budget caps, and wall-clock limits still take higher precedence.
    pub external_soft_stop: Option<watch::Receiver<bool>>,
    /// Maximum retries on `TransientRateLimit` and `TransientUpstream` provider errors.
    /// Defaults to `4`.
    pub max_provider_retries: u8,
    /// Base backoff duration for transient provider retries (doubled per attempt with bounded
    /// jitter, capped at 30 s and by remaining wall-clock budget). Defaults to 1,000 ms.
    pub retry_base_backoff: PositiveDuration,
    /// Optional automatic context compaction configuration. When `None`, threshold-based
    /// compaction is disabled while manual `/compact` and overflow recovery remain available.
    pub compaction: Option<CompactionConfig>,
    /// Effect classes that require explicit mid-turn human approval (`Running -> Waiting -> Running`)
    /// before tool dispatch.
    pub require_approval_for_effects: Vec<EffectClass>,
    /// Optional per-action approval hook consulted when the tool's effect class is not already
    /// listed in [`Self::require_approval_for_effects`].
    pub approval_hook: Option<Arc<dyn EffectApprovalHook>>,
    /// When `true`, marks the session tainted by untrusted external input at startup so every
    /// [`EffectClass::NetworkWrite`] requires mid-turn human approval monotonically.
    pub initially_tainted: bool,
    /// Optional registered tool name handled as a structured human dialog
    /// (`Running -> Waiting -> Running`) rather than dispatched through `Tool::execute`.
    pub dialog_tool_name: Option<String>,
    /// Optional background lease-renewal heartbeat that cancels active turns immediately on
    /// [`allen_store::StoreError::StaleFence`].
    pub lease_heartbeat: Option<LeaseHeartbeat>,
    /// Optional idle cache-warming configuration activated when [`Self::provider_policy`] sets
    /// `CachePolicy::Enabled { warming: CacheWarmingMode::Idle, .. }`.
    pub idle_cache_warm: Option<IdleCacheWarm>,
    /// Ordered composable [`RuntimeHook`] middleware invoked around model calls and tool
    /// executions.
    pub runtime_hooks: Vec<Arc<dyn RuntimeHook>>,
    /// Optional host sink receiving per-turn usage metric samples after each model call.
    pub usage_metrics_sink: Option<Arc<dyn UsageMetricsSink>>,
    /// Optional project identifier attached to [`UsageMetricSample`](crate::UsageMetricSample)
    /// emissions when [`Self::usage_metrics_sink`] is configured.
    pub telemetry_project_id: Option<String>,
    /// Optional user identifier attached to [`UsageMetricSample`](crate::UsageMetricSample)
    /// emissions when [`Self::usage_metrics_sink`] is configured.
    pub telemetry_user_id: Option<String>,
    /// Execution role label attached to [`UsageMetricSample`](crate::UsageMetricSample)
    /// emissions when [`Self::usage_metrics_sink`] is configured. Defaults to `"worker"`.
    pub telemetry_role: String,
    /// Usage source label attached to [`UsageMetricSample`](crate::UsageMetricSample)
    /// emissions when [`Self::usage_metrics_sink`] is configured. Defaults to `"session_runtime"`.
    pub telemetry_source_kind: String,
    /// Sliding-window loop-breaker configuration for repeated tool and boundary failures.
    pub tool_loop_guard: ToolLoopGuardConfig,
    /// Policy controlling whether a mid-turn `Steer` waits for the current model stream to settle
    /// or aborts it immediately for faster redirection on slow providers.
    pub steer_interrupt_policy: SteerInterruptPolicy,
}

impl RuntimeOptions {
    /// Creates [`RuntimeOptions`] for `model_id` and `protocol` with conservative defaults:
    /// `ThinkingLevel::Off`, `BillingClass::Billable`, `max_turns = 32`,
    /// `max_blank_first_restarts = 2`, `max_provider_retries = 4`, `retry_base_backoff = 1000 ms`,
    /// no automatic compaction, no mid-turn approvals, no runtime hooks, and `"worker"` /
    /// `"session_runtime"` telemetry labels.
    #[must_use]
    pub fn new(model_id: impl Into<String>, protocol: WireProtocol) -> Self {
        Self {
            model_id: model_id.into(),
            protocol,
            thinking_level: ThinkingLevel::Off,
            max_output_tokens: None,
            temperature: None,
            response_format: None,
            provider_policy: ProviderPolicy::default(),
            limits: BudgetLimits::default(),
            external_spend: None,
            billing_class: BillingClass::Billable,
            pricing: Arc::new(StaticPricingCatalog::new()),
            max_turns: NonZeroU32::MIN.saturating_add(31),
            max_blank_first_restarts: 2,
            final_turn_prompt: None,
            external_soft_stop: None,
            max_provider_retries: 4,
            retry_base_backoff: PositiveDuration::from_millis(NonZeroU64::MIN.saturating_add(999)),
            compaction: None,
            require_approval_for_effects: Vec::new(),
            approval_hook: None,
            initially_tainted: false,
            dialog_tool_name: None,
            lease_heartbeat: None,
            idle_cache_warm: None,
            runtime_hooks: Vec::new(),
            usage_metrics_sink: None,
            telemetry_project_id: None,
            telemetry_user_id: None,
            telemetry_role: "worker".to_owned(),
            telemetry_source_kind: "session_runtime".to_owned(),
            tool_loop_guard: ToolLoopGuardConfig::default(),
            steer_interrupt_policy: SteerInterruptPolicy::default(),
        }
    }

    /// Sets [`Self::thinking_level`] for model requests.
    #[must_use]
    pub const fn with_thinking(mut self, level: ThinkingLevel) -> Self {
        self.thinking_level = level;
        self
    }

    /// Sets [`Self::max_output_tokens`] forwarded onto every
    /// [`allen_model::provider::CompletionRequest`].
    #[must_use]
    pub const fn with_max_output_tokens(mut self, max_output_tokens: NonZeroU32) -> Self {
        self.max_output_tokens = Some(max_output_tokens);
        self
    }

    /// Sets [`Self::temperature`] forwarded onto every
    /// [`allen_model::provider::CompletionRequest`].
    #[must_use]
    pub const fn with_temperature(mut self, temperature: Temperature) -> Self {
        self.temperature = Some(temperature);
        self
    }

    /// Sets [`Self::response_format`] forwarded onto every
    /// [`allen_model::provider::CompletionRequest`].
    #[must_use]
    pub fn with_response_format(mut self, response_format: serde_json::Value) -> Self {
        self.response_format = Some(response_format);
        self
    }

    /// Sets [`Self::provider_policy`] copied onto every
    /// [`allen_model::provider::CompletionRequest`].
    #[must_use]
    pub fn with_provider_policy(mut self, policy: ProviderPolicy) -> Self {
        self.provider_policy = policy;
        self
    }

    /// Sets [`Self::limits`] enforced on cost, token usage, and wall-clock duration.
    #[must_use]
    pub const fn with_limits(mut self, limits: BudgetLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Attaches [`Self::external_spend`] so out-of-band [`decide()`](crate::decide()) charges
    /// count against [`Self::limits`] alongside in-band session turns.
    #[must_use]
    pub fn with_external_spend(mut self, ledger: Arc<crate::decide::SharedSpendLedger>) -> Self {
        self.external_spend = Some(ledger);
        self
    }

    /// Sets [`Self::billing_class`] recorded on committed spend entries.
    #[must_use]
    pub const fn with_billing_class(mut self, billing_class: BillingClass) -> Self {
        self.billing_class = billing_class;
        self
    }

    /// Sets [`Self::pricing`] used to settle token usage into [`allen_types::money::MicroUsd`].
    #[must_use]
    pub fn with_pricing(mut self, pricing: Arc<dyn PricingCatalog>) -> Self {
        self.pricing = pricing;
        self
    }

    /// Sets [`Self::max_turns`], capping assistant turns per submitted user turn.
    #[must_use]
    pub const fn with_max_turns(mut self, max_turns: NonZeroU32) -> Self {
        self.max_turns = max_turns;
        self
    }

    /// Sets [`Self::max_blank_first_restarts`] for retrying empty initial assistant replies.
    #[must_use]
    pub const fn with_max_blank_first_restarts(mut self, max: u8) -> Self {
        self.max_blank_first_restarts = max;
        self
    }

    /// Sets [`Self::final_turn_prompt`] injected on a soft-stop final synthesis turn.
    #[must_use]
    pub fn with_final_turn_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.final_turn_prompt = Some(prompt.into());
        self
    }

    /// Installs [`Self::external_soft_stop`] so an external supervisor can request a bounded
    /// tool-less final synthesis turn without hard-cancelling the run.
    #[must_use]
    pub fn with_external_soft_stop(mut self, rx: watch::Receiver<bool>) -> Self {
        self.external_soft_stop = Some(rx);
        self
    }

    /// Sets [`Self::max_provider_retries`] for transient rate-limit and upstream errors.
    #[must_use]
    pub const fn with_max_provider_retries(mut self, retries: u8) -> Self {
        self.max_provider_retries = retries;
        self
    }

    /// Sets [`Self::retry_base_backoff`] for exponential transient retry backoff.
    #[must_use]
    pub const fn with_retry_base_backoff(mut self, backoff: PositiveDuration) -> Self {
        self.retry_base_backoff = backoff;
        self
    }

    /// Enables threshold-based automatic context compaction using `compaction`.
    #[must_use]
    pub fn with_compaction(mut self, compaction: CompactionConfig) -> Self {
        self.compaction = Some(compaction);
        self
    }

    /// Sets [`Self::require_approval_for_effects`], gating those [`EffectClass`]es behind
    /// mid-turn human approval.
    #[must_use]
    pub fn with_require_approval_for_effects(mut self, effects: Vec<EffectClass>) -> Self {
        self.require_approval_for_effects = effects;
        self
    }

    /// Installs [`Self::approval_hook`] for fine-grained per-action human approval checks.
    #[must_use]
    pub fn with_approval_hook(mut self, hook: Arc<dyn EffectApprovalHook>) -> Self {
        self.approval_hook = Some(hook);
        self
    }

    /// Sets [`Self::initially_tainted`], monotonically requiring human approval for all
    /// [`EffectClass::NetworkWrite`] actions in this session.
    #[must_use]
    pub const fn with_initially_tainted(mut self, tainted: bool) -> Self {
        self.initially_tainted = tainted;
        self
    }

    /// Sets [`Self::dialog_tool_name`], routing calls to that registered tool through a
    /// structured `DialogPrompt` / `AnswerDialog` human pause.
    #[must_use]
    pub fn with_dialog_tool_name(mut self, name: impl Into<String>) -> Self {
        self.dialog_tool_name = Some(name.into());
        self
    }

    /// Installs [`Self::lease_heartbeat`] to renew the session lease in the background.
    #[must_use]
    pub const fn with_lease_heartbeat(mut self, heartbeat: LeaseHeartbeat) -> Self {
        self.lease_heartbeat = Some(heartbeat);
        self
    }

    /// Installs [`Self::idle_cache_warm`] to invoke [`CacheWarmHook`] while idle.
    #[must_use]
    pub fn with_idle_cache_warm(mut self, warm: IdleCacheWarm) -> Self {
        self.idle_cache_warm = Some(warm);
        self
    }

    /// Appends a composable [`RuntimeHook`] to [`Self::runtime_hooks`].
    ///
    /// Hooks execute in registration order around model calls and tool invocations.
    #[must_use]
    pub fn with_runtime_hook(mut self, hook: Arc<dyn RuntimeHook>) -> Self {
        self.runtime_hooks.push(hook);
        self
    }

    /// Configures [`Self::usage_metrics_sink`] to receive per-turn model usage metric samples.
    #[must_use]
    pub fn with_usage_metrics_sink(mut self, sink: Arc<dyn UsageMetricsSink>) -> Self {
        self.usage_metrics_sink = Some(sink);
        self
    }

    /// Sets [`Self::telemetry_project_id`] attached to emitted usage metric samples.
    #[must_use]
    pub fn with_telemetry_project_id(mut self, project_id: impl Into<String>) -> Self {
        self.telemetry_project_id = Some(project_id.into());
        self
    }

    /// Sets [`Self::telemetry_user_id`] attached to emitted usage metric samples.
    #[must_use]
    pub fn with_telemetry_user_id(mut self, user_id: impl Into<String>) -> Self {
        self.telemetry_user_id = Some(user_id.into());
        self
    }

    /// Sets [`Self::telemetry_role`] attached to emitted usage metric samples.
    #[must_use]
    pub fn with_telemetry_role(mut self, role: impl Into<String>) -> Self {
        self.telemetry_role = role.into();
        self
    }

    /// Sets [`Self::telemetry_source_kind`] attached to emitted usage metric samples.
    #[must_use]
    pub fn with_telemetry_source_kind(mut self, source_kind: impl Into<String>) -> Self {
        self.telemetry_source_kind = source_kind.into();
        self
    }

    /// Configures [`Self::tool_loop_guard`] for boundary-denial and repeated-failure protection.
    #[must_use]
    pub const fn with_tool_loop_guard(mut self, guard: ToolLoopGuardConfig) -> Self {
        self.tool_loop_guard = guard;
        self
    }

    /// Sets [`Self::steer_interrupt_policy`] controlling mid-stream steer responsiveness.
    #[must_use]
    pub const fn with_steer_interrupt_policy(mut self, policy: SteerInterruptPolicy) -> Self {
        self.steer_interrupt_policy = policy;
        self
    }
}
