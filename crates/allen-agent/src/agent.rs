//! Fluent high-level [`Agent`], [`AgentBuilder`], and [`AgentSession`] wrappers built on
//! [`allen_runtime::SessionRuntime`] and [`allen_harness`].

use crate::json_output::JsonOutputCheck;
use crate::prompt::{PiPromptConfig, build_pi_system_prompt, load_workspace_project_context};
#[cfg(feature = "coding-tools")]
use crate::tools::{coding_tools_with_line_numbers, read_only_tools_with_line_numbers};
use allen_credentials::{LayeredCredentialProvider, ProviderKey, default_env_vars};
use allen_harness::git_read::GitReadTool;
use allen_harness::mcp::{McpClientOptions, discover_http_mcp_tools, load_profile_mcp_tools};
use allen_harness::pricing::{build_profile_pricing_catalog, catalog_cost_to_model_pricing};
use allen_harness::prompt::GuardApprovalHook;
use allen_harness::skills::{
    DiscoveredSkill, ReadSkillTool, collect_skills_from_trusted_dir,
    format_available_skills_section,
};
use allen_harness::tools::{AskTool, TodoItem, TodoTool};
use allen_model::catalog::{
    NativeProviderId, all_builtin_fallback_models, builtin_fallback_models,
};
use allen_model::provider::{
    CredentialProvider, HttpUrl, ModelProvider, ProviderPolicy, ResidencyPolicy, RetryPolicy,
    SecretString, Temperature, WireProtocol,
};
use allen_model::transports::{MultiProtocolHttpProvider, RetryingModelProvider};
use allen_policy::policy::{
    ActionDescriptor, Allowlist, EffectClass, ExecutionRole, PolicyCeiling, PolicyError,
    PolicyGate, StaticPolicyGate,
};
use allen_policy::spend::BudgetLimits;
use allen_runtime::tools::{StaticToolRegistry, Tool, ToolRegistryError};
use allen_runtime::{
    AfterModelCallContext, CompactionConfig, DecisionError, DecisionOptions, DecisionQuestion,
    DecisionRequest, DecisionResult, EffectApprovalHook, EventSink, FinalAnswerCheck,
    LeaseHeartbeat, PromptPrefix, RunOutcome, RuntimeEvent, RuntimeHook, RuntimeOptions,
    SessionRuntime, SharedSpendLedger, SteerInterruptPolicy, ToolLoopGuardConfig,
    ToolResultContext, TurnStopReason, UsageMetricsSink, decide as runtime_decide,
};
use allen_store::{AgentStore, InMemoryStore, LeaseStore, OwnerId, SessionStore, StoreError};
#[cfg(feature = "sqlite")]
use allen_store_sqlite::{SqliteAgentStore, SqliteStoreConfig};
use allen_types::ids::{CommandId, InvalidIdError, SessionId, SessionRevision, TenantId};
use allen_types::lifecycle::CommandSettlement;
use allen_types::money::{MicroUsd, PricingCatalog, StaticPricingCatalog, TokenUsage};
use allen_types::residency::{ProviderRegistry, ResidencyError, normalize_provider_identity};
use allen_types::session::{
    ApprovalBinding, ContentBlock, InputBehavior, SessionCommand, SessionCommandBody, ThinkingLevel,
};
use futures_util::future::BoxFuture;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{OnceCell, mpsc, watch};
use tokio::task::JoinHandle;

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_unique_suffix() -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{}:{nanos}:{seq}", std::process::id())
}

/// Typed error returned by [`AgentBuilder::build`], [`Agent`], and [`AgentSession`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum AgentError {
    /// Builder or runtime configuration was invalid or incomplete.
    #[error("invalid agent configuration: {0}")]
    InvalidConfiguration(String),
    /// Workspace filesystem setup or tool construction failed.
    #[error("workspace error: {0}")]
    Workspace(String),
    /// Policy ceiling construction or authorization failed.
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),
    /// Underlying session persistence operation failed.
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    /// Identifier validation failed.
    #[error("invalid identifier: {0}")]
    InvalidId(#[from] InvalidIdError),
    /// Monetary spend or budget parameter validation failed.
    #[error("spend error: {0}")]
    Spend(#[from] allen_types::money::SpendError),
    /// Duplicate or invalid tool registration.
    #[error("tool registry error: {0}")]
    ToolRegistry(#[from] ToolRegistryError),
    /// Sending a new prompt was rejected because a human approval decision is still pending.
    #[error(
        "cannot send new prompt while approval `{approval_id}` is pending; call approve() or deny() first"
    )]
    ApprovalPending {
        /// Pending approval identifier awaiting decision.
        approval_id: String,
    },
    /// Caller attempted to approve or deny an unknown or expired approval identifier.
    #[error("no pending approval matching `{0}`")]
    ApprovalNotFound(String),
    /// Session was already closed or its runtime channel shut down.
    #[error("agent session is closed")]
    SessionClosed,
    /// Background runtime actor failed or panicked.
    #[error("session runtime task failed: {0}")]
    RuntimeTask(String),
    /// Out-of-band typed decision evaluation failed.
    #[error("decision failed: {0}")]
    Decision(#[from] DecisionError),
}

#[cfg(feature = "coding-tools")]
impl From<crate::fs::WorkspaceFsError> for AgentError {
    fn from(err: crate::fs::WorkspaceFsError) -> Self {
        Self::Workspace(err.to_string())
    }
}

/// Decision returned by an inline `.on_approval(...)` handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalAction {
    /// Approve the pending action so execution proceeds.
    Approve,
    /// Deny the pending action with an optional rationale shown to the session log.
    Deny {
        /// Optional human-readable denial reason.
        reason: Option<String>,
    },
}

impl ApprovalAction {
    /// Constructs [`ApprovalAction::Approve`].
    #[must_use]
    pub const fn approve() -> Self {
        Self::Approve
    }

    /// Constructs [`ApprovalAction::Deny`] with a reason string.
    #[must_use]
    pub fn deny(reason: impl Into<String>) -> Self {
        Self::Deny {
            reason: Some(reason.into()),
        }
    }
}

impl From<bool> for ApprovalAction {
    fn from(approved: bool) -> Self {
        if approved {
            Self::Approve
        } else {
            Self::Deny { reason: None }
        }
    }
}

/// Details of a guard-flagged tool call paused awaiting caller approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PendingApproval {
    /// Unique approval prompt identifier passed to [`AgentSession::approve`] or
    /// [`AgentSession::deny`].
    pub approval_id: String,
    /// Name of the tool requesting execution (for example `"bash"`, `"write"`, or `"edit"`).
    pub tool_name: String,
    /// Human-readable reason the guard flagged this call.
    pub summary: String,
    /// Target commands or paths bound to this approval.
    pub targets: Vec<String>,
    /// Cryptographic SHA-256 digest binding the exact tool action.
    pub action_sha256: String,
    /// Durable session revision at which the pause occurred.
    pub request_revision: SessionRevision,
    /// JSON arguments passed by the model for this tool call.
    pub arguments: serde_json::Value,
}

/// Reason a prompt execution stopped or paused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StopReason {
    /// Assistant produced a complete answer.
    Completed,
    /// Assistant produced a final synthesis answer after hitting a soft budget stop.
    CompletedAfterFinalTurn,
    /// Execution paused on a guard-flagged effect; call [`AgentSession::approve`] or
    /// [`AgentSession::deny`] with [`PendingApproval::approval_id`] to resume.
    AwaitingApproval(PendingApproval),
    /// Run reached a hard cost or token limit.
    HardBudgetLimit,
    /// Run exceeded its wall-clock time budget.
    WallClockLimit,
    /// Run reached `max_turns` before completing.
    MaxTurns,
    /// Model provider failed with an unrecoverable error.
    ProviderFatalError {
        /// Optional sanitized provider diagnostic message.
        message: Option<String>,
    },
    /// Run was cancelled.
    Cancelled,
}

/// Summary of one executed (or guard-denied) tool invocation during a prompt run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ToolCallRecord {
    /// Provider-assigned call identifier.
    pub call_id: String,
    /// Registered tool name.
    pub tool_name: String,
    /// JSON arguments supplied for the call.
    pub arguments: serde_json::Value,
    /// Rendered UTF-8 output returned to the model.
    pub output_text: String,
    /// `true` when the tool exited with an error or was denied.
    pub is_error: bool,
}

/// Result returned by [`Agent::run`], [`AgentSession::send`], [`AgentSession::approve`], and
/// [`AgentSession::deny`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AgentOutput {
    /// Assistant response text accumulated for the completed (or paused) turn.
    pub text: String,
    /// Number of assistant model turns completed during this submission.
    pub turns: u32,
    /// Ordered tool calls observed during this submission.
    pub tool_calls: Vec<ToolCallRecord>,
    /// Cumulative token usage across model calls in this submission.
    pub usage: TokenUsage,
    /// Cumulative settled cost in exact integer [`MicroUsd`] for this submission.
    pub cost: MicroUsd,
    /// Terminal or paused stop reason.
    pub stop_reason: StopReason,
    /// Session identifier owning this run.
    pub session_id: SessionId,
}

/// Live streaming event emitted to callbacks registered via [`AgentBuilder::on_event`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AgentEvent {
    /// Incremental assistant text fragment.
    TextDelta {
        /// Text delta to append.
        delta: String,
    },
    /// Incremental extended-thinking fragment.
    ThinkingDelta {
        /// Reasoning delta to append.
        delta: String,
    },
    /// Transient retry reset; callers should discard partial buffered text for the aborted stream.
    StreamReset,
    /// A tool call is starting execution.
    ToolStarted {
        /// Provider call identifier.
        call_id: String,
        /// Registered tool name.
        tool_name: String,
        /// JSON arguments passed to the tool.
        input: serde_json::Value,
    },
    /// A tool call completed or failed.
    ToolFinished {
        /// Provider call identifier.
        call_id: String,
        /// Registered tool name.
        tool_name: String,
        /// `true` if the tool returned an error.
        is_error: bool,
        /// Rendered tool output text.
        output_text: String,
    },
    /// Guard approval pause requested.
    ApprovalRequested(PendingApproval),
    /// One assistant turn finished and settled spend.
    TurnCompleted {
        /// 1-based assistant turn index.
        turn: u32,
        /// Cumulative session cost so far.
        cost: MicroUsd,
        /// Cumulative session tokens so far.
        tokens: u64,
    },
    /// Sanitized provider error encountered.
    ProviderError {
        /// Sanitized error message.
        message: String,
    },
    /// Prompt execution finished or parked for approval.
    RunCompleted {
        /// Final or paused stop reason.
        stop_reason: StopReason,
        /// Assistant turns completed.
        turns: u32,
        /// Cost incurred.
        cost: MicroUsd,
    },
}

/// Target repositories mounted into [`AgentBuilder::with_git_read_tool`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum GitRepos {
    /// Mount the agent's workspace root as `"."`.
    #[default]
    Workspace,
    /// Mount one explicit repository directory as `"."`.
    Single(PathBuf),
    /// Mount multiple repositories keyed by slug.
    Named(BTreeMap<String, PathBuf>),
}

impl From<PathBuf> for GitRepos {
    fn from(path: PathBuf) -> Self {
        Self::Single(path)
    }
}

impl From<&Path> for GitRepos {
    fn from(path: &Path) -> Self {
        Self::Single(path.to_path_buf())
    }
}

impl From<&str> for GitRepos {
    fn from(path: &str) -> Self {
        Self::Single(PathBuf::from(path))
    }
}

impl From<BTreeMap<String, PathBuf>> for GitRepos {
    fn from(map: BTreeMap<String, PathBuf>) -> Self {
        Self::Named(map)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CodingToolPreset {
    None,
    #[cfg(feature = "coding-tools")]
    Full,
    #[cfg(feature = "coding-tools")]
    ReadOnly,
}

type ApprovalHandlerFn = Arc<dyn Fn(&PendingApproval) -> ApprovalAction + Send + Sync>;
type EventCallbackFn = Arc<dyn Fn(AgentEvent) + Send + Sync>;

type StoreInitFn<S> = Arc<dyn Fn() -> BoxFuture<'static, Result<Arc<S>, AgentError>> + Send + Sync>;

enum StoreSource<S: AgentStore> {
    Ready(Arc<S>),
    Lazy {
        cell: Arc<OnceCell<Arc<S>>>,
        init: StoreInitFn<S>,
    },
}

impl<S: AgentStore> Clone for StoreSource<S> {
    fn clone(&self) -> Self {
        match self {
            Self::Ready(s) => Self::Ready(Arc::clone(s)),
            Self::Lazy { cell, init } => Self::Lazy {
                cell: Arc::clone(cell),
                init: Arc::clone(init),
            },
        }
    }
}

impl<S: AgentStore> StoreSource<S> {
    async fn get_or_init(&self) -> Result<Arc<S>, AgentError> {
        match self {
            Self::Ready(s) => Ok(Arc::clone(s)),
            Self::Lazy { cell, init } => {
                let store = cell.get_or_try_init(|| (init)()).await?;
                Ok(Arc::clone(store))
            }
        }
    }
}

/// Fluent builder constructing an [`Agent`].
pub struct AgentBuilder<S: AgentStore = InMemoryStore> {
    dir: Option<PathBuf>,
    coding_preset: CodingToolPreset,
    #[cfg(feature = "coding-tools")]
    line_numbered_reads: bool,
    extra_tools: Vec<Arc<dyn Tool>>,
    custom_system_prompt: Option<String>,
    prompt_addons: Vec<String>,
    project_context: Option<bool>,
    model_spec: Option<String>,
    model_from_env: bool,
    base_url: Option<String>,
    wire_protocol: Option<WireProtocol>,
    api_key: Option<SecretString>,
    credentials: Option<Arc<dyn CredentialProvider>>,
    provider: Option<Arc<dyn ModelProvider>>,
    profile_dir: Option<PathBuf>,
    store: StoreSource<S>,
    policy_gate: Option<Arc<dyn PolicyGate>>,
    max_turns: u32,
    limits: BudgetLimits,
    thinking_level: ThinkingLevel,
    temperature: Option<Temperature>,
    max_output_tokens: Option<NonZeroU32>,
    residency: ResidencyPolicy,
    provider_policy: Option<ProviderPolicy>,
    pricing: Option<Arc<dyn PricingCatalog>>,
    retry_policy: Option<RetryPolicy>,
    final_check: Option<Arc<dyn FinalAnswerCheck>>,
    shared_spend_ledger: Option<Arc<SharedSpendLedger>>,
    soft_stop_ratio: Option<f32>,
    lease_heartbeat: Option<LeaseHeartbeat>,
    final_turn_prompt: Option<String>,
    skills_dirs: Vec<PathBuf>,
    todo_tool: bool,
    ask_tool: bool,
    history_tool: bool,
    git_read_repos: Option<GitRepos>,
    mcp_profile: Option<(PathBuf, Option<String>)>,
    http_mcp_servers: Vec<(String, String, BTreeMap<String, String>, McpClientOptions)>,
    allow_unguarded_effects: bool,
    approval_handler: Option<ApprovalHandlerFn>,
    event_callback: Option<EventCallbackFn>,
    runtime_hooks: Vec<Arc<dyn RuntimeHook>>,
    usage_metrics_sink: Option<Arc<dyn UsageMetricsSink>>,
    compaction: Option<CompactionConfig>,
    tool_loop_guard: Option<ToolLoopGuardConfig>,
    steer_interrupt_policy: Option<SteerInterruptPolicy>,
    session_id: Option<SessionId>,
    tenant_id: Option<TenantId>,
}

impl Default for AgentBuilder<InMemoryStore> {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentBuilder<InMemoryStore> {
    /// Creates a new [`AgentBuilder`] backed by [`InMemoryStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            dir: None,
            coding_preset: CodingToolPreset::None,
            #[cfg(feature = "coding-tools")]
            line_numbered_reads: false,
            extra_tools: Vec::new(),
            custom_system_prompt: None,
            prompt_addons: Vec::new(),
            project_context: None,
            model_spec: None,
            model_from_env: false,
            base_url: None,
            wire_protocol: None,
            api_key: None,
            credentials: None,
            provider: None,
            profile_dir: None,
            store: StoreSource::Ready(Arc::new(InMemoryStore::new())),
            policy_gate: None,
            max_turns: 32,
            limits: BudgetLimits::default(),
            thinking_level: ThinkingLevel::Off,
            temperature: None,
            max_output_tokens: None,
            residency: ResidencyPolicy::default(),
            provider_policy: None,
            pricing: None,
            retry_policy: None,
            final_check: None,
            shared_spend_ledger: None,
            soft_stop_ratio: None,
            lease_heartbeat: None,
            final_turn_prompt: None,
            skills_dirs: Vec::new(),
            todo_tool: false,
            ask_tool: false,
            history_tool: false,
            git_read_repos: None,
            mcp_profile: None,
            http_mcp_servers: Vec::new(),
            allow_unguarded_effects: false,
            approval_handler: None,
            event_callback: None,
            runtime_hooks: Vec::new(),
            usage_metrics_sink: None,
            compaction: None,
            tool_loop_guard: None,
            steer_interrupt_policy: None,
            session_id: None,
            tenant_id: None,
        }
    }
}

impl<S: AgentStore + 'static> AgentBuilder<S> {
    /// Sets the workspace root directory used by tools and project context discovery.
    #[must_use]
    pub fn in_dir(mut self, path: impl AsRef<Path>) -> Self {
        self.dir = Some(path.as_ref().to_path_buf());
        self
    }

    /// Enables the workspace coding toolset (`read`, `write`, `edit`, `bash`, `ls`, `find`,
    /// `grep`) confined to the workspace directory, and defaults project context (`AGENTS.md` /
    /// `CLAUDE.md`) loading to `true` unless overridden with [`Self::with_project_context`].
    #[cfg(feature = "coding-tools")]
    #[cfg_attr(docsrs, doc(cfg(feature = "coding-tools")))]
    #[must_use]
    pub fn with_coding_tools(mut self) -> Self {
        self.coding_preset = CodingToolPreset::Full;
        self
    }

    /// Enables read-only workspace inspection tools (`read`, `ls`, `find`, `grep`).
    #[cfg(feature = "coding-tools")]
    #[cfg_attr(docsrs, doc(cfg(feature = "coding-tools")))]
    #[must_use]
    pub fn with_read_only_tools(mut self) -> Self {
        self.coding_preset = CodingToolPreset::ReadOnly;
        self
    }

    /// Enables or disables 1-based line-number prefixes on the built-in [`crate::tools::ReadTool`]
    /// constructed by [`Self::with_coding_tools`] or [`Self::with_read_only_tools`].
    #[cfg(feature = "coding-tools")]
    #[cfg_attr(docsrs, doc(cfg(feature = "coding-tools")))]
    #[must_use]
    pub const fn with_line_numbered_reads(mut self, enabled: bool) -> Self {
        self.line_numbered_reads = enabled;
        self
    }

    /// Registers an additional custom [`Tool`].
    #[must_use]
    pub fn with_tool(mut self, tool: Arc<dyn Tool>) -> Self {
        self.extra_tools.push(tool);
        self
    }

    /// Replaces the default Pi-style system prompt preamble and guidelines with a custom base
    /// prompt string.
    #[must_use]
    pub fn with_system_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.custom_system_prompt = Some(prompt.into());
        self
    }

    /// Appends an extra instruction section to the assembled system prompt.
    #[must_use]
    pub fn with_prompt_addon(mut self, addon: impl Into<String>) -> Self {
        self.prompt_addons.push(addon.into());
        self
    }

    /// Enables or disables loading `AGENTS.md` (falling back to `CLAUDE.md`) from the
    /// workspace root into the system prompt.
    #[must_use]
    pub fn with_project_context(mut self, enabled: bool) -> Self {
        self.project_context = Some(enabled);
        self
    }

    /// Sets the target model specification (for example `"anthropic/claude-sonnet-4-5"`,
    /// `"openai/gpt-5"`, `"google/gemini-2.5-pro"`, or `"openrouter/anthropic/claude-sonnet-4.5"`).
    #[must_use]
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model_spec = Some(model.into());
        self
    }

    /// Resolves the model from `ALLEN_MODEL` or configured provider API key environment
    /// variables (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`,
    /// `OPENROUTER_API_KEY`, `OPENAI_CODEX_ACCESS_TOKEN`).
    #[must_use]
    pub fn with_model_from_env(mut self) -> Self {
        self.model_from_env = true;
        self
    }

    /// Overrides the HTTP base URL used by the default live [`MultiProtocolHttpProvider`].
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Overrides the [`WireProtocol`] inferred from the model specification.
    #[must_use]
    pub fn with_wire_protocol(mut self, protocol: WireProtocol) -> Self {
        self.wire_protocol = Some(protocol);
        self
    }

    /// Supplies an explicit API key [`SecretString`] for live provider calls.
    #[must_use]
    pub fn with_api_key(mut self, api_key: SecretString) -> Self {
        self.api_key = Some(api_key);
        self
    }

    /// Supplies a custom [`CredentialProvider`] for live provider calls.
    #[must_use]
    pub fn with_credentials(mut self, credentials: Arc<dyn CredentialProvider>) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Supplies an explicit [`ModelProvider`] (such as [`allen_model::provider::ScriptedProvider`]
    /// for offline tests or a custom gateway adapter).
    #[must_use]
    pub fn with_provider(mut self, provider: Arc<dyn ModelProvider>) -> Self {
        self.provider = Some(provider);
        self
    }

    /// Configures a profile directory containing optional `auth.json` and pricing catalogs.
    #[must_use]
    pub fn with_profile_dir(mut self, path: impl AsRef<Path>) -> Self {
        self.profile_dir = Some(path.as_ref().to_path_buf());
        self
    }

    /// Replaces the backing [`AgentStore`] implementation.
    #[must_use]
    pub fn with_store<S2: AgentStore + 'static>(self, store: Arc<S2>) -> AgentBuilder<S2> {
        AgentBuilder {
            dir: self.dir,
            coding_preset: self.coding_preset,
            #[cfg(feature = "coding-tools")]
            line_numbered_reads: self.line_numbered_reads,
            extra_tools: self.extra_tools,
            custom_system_prompt: self.custom_system_prompt,
            prompt_addons: self.prompt_addons,
            project_context: self.project_context,
            model_spec: self.model_spec,
            model_from_env: self.model_from_env,
            base_url: self.base_url,
            wire_protocol: self.wire_protocol,
            api_key: self.api_key,
            credentials: self.credentials,
            provider: self.provider,
            profile_dir: self.profile_dir,
            store: StoreSource::Ready(store),
            policy_gate: self.policy_gate,
            max_turns: self.max_turns,
            limits: self.limits,
            thinking_level: self.thinking_level,
            temperature: self.temperature,
            max_output_tokens: self.max_output_tokens,
            residency: self.residency,
            provider_policy: self.provider_policy,
            pricing: self.pricing,
            retry_policy: self.retry_policy,
            final_check: self.final_check,
            shared_spend_ledger: self.shared_spend_ledger,
            soft_stop_ratio: self.soft_stop_ratio,
            lease_heartbeat: self.lease_heartbeat,
            final_turn_prompt: self.final_turn_prompt,
            skills_dirs: self.skills_dirs,
            todo_tool: self.todo_tool,
            ask_tool: self.ask_tool,
            history_tool: self.history_tool,
            git_read_repos: self.git_read_repos,
            mcp_profile: self.mcp_profile,
            http_mcp_servers: self.http_mcp_servers,
            allow_unguarded_effects: self.allow_unguarded_effects,
            approval_handler: self.approval_handler,
            event_callback: self.event_callback,
            runtime_hooks: self.runtime_hooks,
            usage_metrics_sink: self.usage_metrics_sink,
            compaction: self.compaction,
            tool_loop_guard: self.tool_loop_guard,
            steer_interrupt_policy: self.steer_interrupt_policy,
            session_id: self.session_id,
            tenant_id: self.tenant_id,
        }
    }

    /// Switches persistence to a durable [`SqliteAgentStore`] at `path` (migrated lazily on
    /// [`Agent::start`] / [`Agent::run`]).
    #[cfg(feature = "sqlite")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sqlite")))]
    #[must_use]
    pub fn with_sqlite(self, path: impl Into<PathBuf>) -> AgentBuilder<SqliteAgentStore> {
        let db_path = path.into();
        let init: StoreInitFn<SqliteAgentStore> = Arc::new(move || {
            let p = db_path.clone();
            Box::pin(async move {
                let cfg = SqliteStoreConfig::try_new(p)?;
                let store = SqliteAgentStore::connect_and_migrate(cfg).await?;
                Ok(Arc::new(store))
            })
        });
        AgentBuilder {
            dir: self.dir,
            coding_preset: self.coding_preset,
            #[cfg(feature = "coding-tools")]
            line_numbered_reads: self.line_numbered_reads,
            extra_tools: self.extra_tools,
            custom_system_prompt: self.custom_system_prompt,
            prompt_addons: self.prompt_addons,
            project_context: self.project_context,
            model_spec: self.model_spec,
            model_from_env: self.model_from_env,
            base_url: self.base_url,
            wire_protocol: self.wire_protocol,
            api_key: self.api_key,
            credentials: self.credentials,
            provider: self.provider,
            profile_dir: self.profile_dir,
            store: StoreSource::Lazy {
                cell: Arc::new(OnceCell::new()),
                init,
            },
            policy_gate: self.policy_gate,
            max_turns: self.max_turns,
            limits: self.limits,
            thinking_level: self.thinking_level,
            temperature: self.temperature,
            max_output_tokens: self.max_output_tokens,
            residency: self.residency,
            provider_policy: self.provider_policy,
            pricing: self.pricing,
            retry_policy: self.retry_policy,
            final_check: self.final_check,
            shared_spend_ledger: self.shared_spend_ledger,
            soft_stop_ratio: self.soft_stop_ratio,
            lease_heartbeat: self.lease_heartbeat,
            final_turn_prompt: self.final_turn_prompt,
            skills_dirs: self.skills_dirs,
            todo_tool: self.todo_tool,
            ask_tool: self.ask_tool,
            history_tool: self.history_tool,
            git_read_repos: self.git_read_repos,
            mcp_profile: self.mcp_profile,
            http_mcp_servers: self.http_mcp_servers,
            allow_unguarded_effects: self.allow_unguarded_effects,
            approval_handler: self.approval_handler,
            event_callback: self.event_callback,
            runtime_hooks: self.runtime_hooks,
            usage_metrics_sink: self.usage_metrics_sink,
            compaction: self.compaction,
            tool_loop_guard: self.tool_loop_guard,
            steer_interrupt_policy: self.steer_interrupt_policy,
            session_id: self.session_id,
            tenant_id: self.tenant_id,
        }
    }

    /// Overrides the auto-derived [`StaticPolicyGate`] with a custom [`PolicyGate`].
    #[must_use]
    pub fn with_policy_gate(mut self, gate: Arc<dyn PolicyGate>) -> Self {
        self.policy_gate = Some(gate);
        self
    }

    /// Sets the maximum assistant turns per submitted prompt (defaults to `32`).
    #[must_use]
    pub const fn with_max_turns(mut self, max_turns: u32) -> Self {
        self.max_turns = max_turns;
        self
    }

    /// Sets the hard monetary spend cap in integer [`MicroUsd`].
    #[must_use]
    pub const fn with_max_spend(mut self, max_spend: MicroUsd) -> Self {
        self.limits.hard_cost_cap = Some(max_spend);
        self
    }

    /// Replaces the full [`BudgetLimits`] enforced by the runtime.
    #[must_use]
    pub const fn with_limits(mut self, limits: BudgetLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets the [`ThinkingLevel`] forwarded on model requests.
    #[must_use]
    pub const fn with_thinking(mut self, level: ThinkingLevel) -> Self {
        self.thinking_level = level;
        self
    }

    /// Sets the sampling [`Temperature`] forwarded on every model request.
    #[must_use]
    pub const fn with_temperature(mut self, temperature: Temperature) -> Self {
        self.temperature = Some(temperature);
        self
    }

    /// Sets the maximum output token limit forwarded on every model request.
    #[must_use]
    pub const fn with_max_output_tokens(mut self, max_output_tokens: NonZeroU32) -> Self {
        self.max_output_tokens = Some(max_output_tokens);
        self
    }

    /// Configures the model [`ResidencyPolicy`].
    #[must_use]
    pub fn with_residency(mut self, residency: ResidencyPolicy) -> Self {
        self.residency = residency;
        self
    }

    /// Configures the full [`ProviderPolicy`] (zero-data-retention, service tier, provider
    /// routing order, cache policy, and residency).
    ///
    /// A stricter [`ResidencyPolicy`] supplied via [`Self::with_residency`] is never downgraded
    /// by this method; conflicting enforced residency regions or widening allowlists fail closed
    /// in [`Self::build`].
    #[must_use]
    pub fn with_provider_policy(mut self, policy: ProviderPolicy) -> Self {
        self.provider_policy = Some(policy);
        self
    }

    /// Overrides the [`PricingCatalog`] used to settle token usage into integer [`MicroUsd`].
    #[must_use]
    pub fn with_pricing(mut self, pricing: Arc<dyn PricingCatalog>) -> Self {
        self.pricing = Some(pricing);
        self
    }

    /// Configures transient provider retry behavior uniformly across session turns and
    /// out-of-band [`Agent::decide`] / [`AgentSession::decide`] calls.
    #[must_use]
    pub const fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = Some(policy);
        self
    }

    /// Installs a [`FinalAnswerCheck`] validating final assistant answers before a turn finishes.
    #[must_use]
    pub fn with_final_check(mut self, check: Arc<dyn FinalAnswerCheck>) -> Self {
        self.final_check = Some(check);
        self
    }

    /// Convenience wrapper around [`Self::with_final_check`] installing a [`JsonOutputCheck`].
    #[must_use]
    pub fn with_json_output_check(mut self, check: JsonOutputCheck) -> Self {
        self.final_check = Some(Arc::new(check));
        self
    }

    /// Attaches a shared [`SharedSpendLedger`] across sessions and out-of-band `decide()` calls
    /// so multiple agents can share one atomic spend budget.
    #[must_use]
    pub fn with_shared_spend_ledger(mut self, ledger: Arc<SharedSpendLedger>) -> Self {
        self.shared_spend_ledger = Some(ledger);
        self
    }

    /// Configures a wall-clock soft-stop ratio (clamped to `0.50..=0.95`) that triggers a
    /// tool-less final synthesis turn when `limits.max_wall_clock` is set.
    ///
    /// Non-finite values (`NaN`, `±inf`) disable the timer.
    #[must_use]
    pub fn with_soft_stop_ratio(mut self, ratio: f32) -> Self {
        self.soft_stop_ratio = ratio.is_finite().then(|| ratio.clamp(0.50, 0.95));
        self
    }

    /// Keep an opt-in long-lived parent session lease renewed, including idle
    /// periods. The runtime cancels on stale fence rather than stealing a
    /// lease. Ordinary short-lived sessions keep their existing default.
    pub fn with_lease_heartbeat(mut self, heartbeat: LeaseHeartbeat) -> Self {
        self.lease_heartbeat = Some(heartbeat);
        self
    }

    /// Sets the prompt injected when a soft budget or wall-clock soft-stop triggers a final
    /// tool-less synthesis turn.
    #[must_use]
    pub fn with_final_turn_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.final_turn_prompt = Some(prompt.into());
        self
    }

    /// Scans `dir` for `SKILL.md` skills and registers [`ReadSkillTool`] when at least one skill
    /// is discovered.
    #[must_use]
    pub fn with_skills(mut self, dir: impl AsRef<Path>) -> Self {
        self.skills_dirs.push(dir.as_ref().to_path_buf());
        self
    }

    /// Registers [`TodoTool`] (`todo`) for structured checklist tracking.
    #[must_use]
    pub const fn with_todo_tool(mut self) -> Self {
        self.todo_tool = true;
        self
    }

    /// Registers [`AskTool`] (`ask`) for structured question validation.
    #[must_use]
    pub const fn with_ask_tool(mut self) -> Self {
        self.ask_tool = true;
        self
    }

    /// Registers [`allen_runtime::SessionHistoryTool`] (`session_history`) scoped strictly to
    /// this session's `(tenant_id, session_id)` active durable branch so earlier turns and tool
    /// outputs remain retrievable after context compaction.
    #[must_use]
    pub const fn with_history_tool(mut self) -> Self {
        self.history_tool = true;
        self
    }

    /// Registers [`GitReadTool`] (`git_read`) over `repos`.
    #[must_use]
    pub fn with_git_read_tool(mut self, repos: impl Into<GitRepos>) -> Self {
        self.git_read_repos = Some(repos.into());
        self
    }

    /// Loads MCP tools from `<agent_dir>/mcp.json` (and optional `<agent_dir>/users/<user_id>/mcp.json`)
    /// when starting a session.
    #[must_use]
    pub fn with_mcp_from_profile(
        mut self,
        agent_dir: impl AsRef<Path>,
        user_id: Option<&str>,
    ) -> Self {
        self.mcp_profile = Some((agent_dir.as_ref().to_path_buf(), user_id.map(str::to_owned)));
        self
    }

    /// Registers a programmatic HTTP/SSE MCP server discovered via
    /// [`allen_harness::mcp::discover_http_mcp_tools`] when starting a session.
    ///
    /// Unlike file-based `mcp.json` loading, discovery failure on an explicitly registered
    /// programmatic server fails closed in [`Agent::start`] rather than silently dropping tools.
    #[must_use]
    pub fn with_http_mcp_server(
        mut self,
        server_key: impl Into<String>,
        url: impl Into<String>,
        headers: BTreeMap<String, String>,
        options: McpClientOptions,
    ) -> Self {
        self.http_mcp_servers
            .push((server_key.into(), url.into(), headers, options));
        self
    }

    /// Configures [`ToolLoopGuardConfig`] for boundary-denial and repeated-failure protection.
    #[must_use]
    pub const fn with_tool_loop_guard(mut self, guard: ToolLoopGuardConfig) -> Self {
        self.tool_loop_guard = Some(guard);
        self
    }

    /// Configures [`SteerInterruptPolicy`] controlling how active model streams react to
    /// mid-turn [`SessionControlHandle::steer`] messages.
    #[must_use]
    pub const fn with_steer_interrupt_policy(mut self, policy: SteerInterruptPolicy) -> Self {
        self.steer_interrupt_policy = Some(policy);
        self
    }

    /// Installs an inline approval handler invoked whenever [`GuardApprovalHook`] flags a tool call.
    #[must_use]
    pub fn on_approval<F, R>(mut self, handler: F) -> Self
    where
        F: Fn(&PendingApproval) -> R + Send + Sync + 'static,
        R: Into<ApprovalAction>,
    {
        self.approval_handler = Some(Arc::new(move |req| handler(req).into()));
        self
    }

    /// Disables [`GuardApprovalHook`] for isolated sandboxes and containers where destructive
    /// shell commands and secret-file writes should run without approval pauses.
    #[must_use]
    pub const fn allow_unguarded_effects(mut self) -> Self {
        self.allow_unguarded_effects = true;
        self
    }

    /// Registers a callback receiving live [`AgentEvent`] notifications during execution.
    #[must_use]
    pub fn on_event<F>(mut self, callback: F) -> Self
    where
        F: Fn(AgentEvent) + Send + Sync + 'static,
    {
        self.event_callback = Some(Arc::new(callback));
        self
    }

    /// Appends a [`RuntimeHook`] middleware to the underlying [`SessionRuntime`].
    #[must_use]
    pub fn with_runtime_hook(mut self, hook: Arc<dyn RuntimeHook>) -> Self {
        self.runtime_hooks.push(hook);
        self
    }

    /// Configures a [`UsageMetricsSink`] receiving per-turn and out-of-band `decide()` telemetry.
    #[must_use]
    pub fn with_usage_metrics_sink(mut self, sink: Arc<dyn UsageMetricsSink>) -> Self {
        self.usage_metrics_sink = Some(sink);
        self
    }

    /// Enables automatic context compaction with `config`.
    #[must_use]
    pub fn with_compaction(mut self, config: CompactionConfig) -> Self {
        self.compaction = Some(config);
        self
    }

    /// Pins an explicit [`SessionId`] (useful for resuming durable SQLite sessions across restarts).
    #[must_use]
    pub fn with_session_id(mut self, session_id: SessionId) -> Self {
        self.session_id = Some(session_id);
        self
    }

    /// Pins an explicit [`TenantId`] (defaults to `"local"`).
    #[must_use]
    pub fn with_tenant_id(mut self, tenant_id: TenantId) -> Self {
        self.tenant_id = Some(tenant_id);
        self
    }

    /// Validates configuration and constructs an [`Agent`].
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] when the workspace directory cannot be resolved, `max_turns` is
    /// zero, no model or provider was configured, credentials/URLs are invalid, or tool
    /// registration fails.
    pub fn build(self) -> Result<Agent<S>, AgentError> {
        let raw_dir = match self.dir {
            Some(d) => d,
            None => std::env::current_dir().map_err(|e| AgentError::Workspace(e.to_string()))?,
        };
        let working_dir =
            std::fs::canonicalize(&raw_dir).map_err(|e| AgentError::Workspace(e.to_string()))?;

        let max_turns = NonZeroU32::new(self.max_turns)
            .ok_or_else(|| AgentError::InvalidConfiguration("max_turns must be >= 1".to_owned()))?;

        let (model_id, protocol, raw_provider) = resolve_provider_and_model(
            self.model_spec.as_deref(),
            self.model_from_env,
            self.base_url.as_deref(),
            self.wire_protocol,
            self.api_key,
            self.credentials,
            self.provider,
            self.profile_dir.as_deref(),
        )?;
        let provider: Arc<dyn ModelProvider> = match self.retry_policy {
            Some(policy) => Arc::new(RetryingModelProvider::from_arc(raw_provider, policy)),
            None => raw_provider,
        };

        let merged_provider_policy = merge_provider_policy(self.provider_policy, &self.residency)?;

        let mut base_tools: Vec<Arc<dyn Tool>> = match self.coding_preset {
            CodingToolPreset::None => Vec::new(),
            #[cfg(feature = "coding-tools")]
            CodingToolPreset::Full => {
                coding_tools_with_line_numbers(&working_dir, self.line_numbered_reads)?
            }
            #[cfg(feature = "coding-tools")]
            CodingToolPreset::ReadOnly => {
                read_only_tools_with_line_numbers(&working_dir, self.line_numbered_reads)?
            }
        };

        let mut skills_section = None;
        if !self.skills_dirs.is_empty() {
            let mut discovered: BTreeMap<String, DiscoveredSkill> = BTreeMap::new();
            for dir in &self.skills_dirs {
                collect_skills_from_trusted_dir(dir, "profile", &mut discovered);
            }
            if !discovered.is_empty() {
                skills_section = Some(format_available_skills_section(&discovered));
                let skill_dirs: BTreeMap<String, PathBuf> = discovered
                    .into_iter()
                    .map(|(name, sk)| (name, sk.root_dir))
                    .collect();
                base_tools.push(Arc::new(ReadSkillTool::new(skill_dirs)));
            }
        }

        let todo_state = if self.todo_tool {
            let state = Arc::new(Mutex::new(Vec::new()));
            base_tools.push(Arc::new(TodoTool::new(Arc::clone(&state))));
            Some(state)
        } else {
            None
        };

        if self.ask_tool {
            base_tools.push(Arc::new(AskTool::new()));
        }

        if let Some(repos) = self.git_read_repos {
            let map = match repos {
                GitRepos::Workspace => BTreeMap::from([(".".to_owned(), working_dir.clone())]),
                GitRepos::Single(p) => {
                    let resolved = std::fs::canonicalize(&p).unwrap_or(p);
                    BTreeMap::from([(".".to_owned(), resolved)])
                }
                GitRepos::Named(m) => m,
            };
            base_tools.push(Arc::new(GitReadTool::new(map)));
        }

        base_tools.extend(self.extra_tools);

        // Validate duplicate static tool names upfront.
        let _ = StaticToolRegistry::try_new(base_tools.clone())?;

        #[cfg(feature = "coding-tools")]
        let default_project_ctx = matches!(self.coding_preset, CodingToolPreset::Full);
        #[cfg(not(feature = "coding-tools"))]
        let default_project_ctx = false;

        let load_project_ctx = self.project_context.unwrap_or(default_project_ctx);
        let project_context = if load_project_ctx {
            load_workspace_project_context(&working_dir)
        } else {
            None
        };

        let pricing = self
            .pricing
            .unwrap_or_else(|| build_pricing_catalog(self.profile_dir.as_deref()));
        let tenant_id = match self.tenant_id {
            Some(t) => t,
            None => TenantId::try_new("local")?,
        };

        let mut static_tool_names: Vec<String> = base_tools
            .iter()
            .map(|t| t.declaration().name.clone())
            .collect();
        if self.history_tool {
            static_tool_names.push(allen_runtime::SESSION_HISTORY_TOOL_NAME.to_owned());
        }
        let system_prompt = build_pi_system_prompt(&PiPromptConfig {
            working_dir: &working_dir,
            active_tools: &static_tool_names,
            project_context: project_context.as_ref(),
            skills_section: skills_section.as_deref(),
            addons: &self.prompt_addons,
            custom_base_prompt: self.custom_system_prompt.as_deref(),
        });

        Ok(Agent {
            working_dir,
            base_tools,
            history_tool: self.history_tool,
            custom_system_prompt: self.custom_system_prompt,
            prompt_addons: self.prompt_addons,
            project_context,
            skills_section,
            system_prompt,
            model_id,
            protocol,
            provider,
            store: self.store,
            policy_gate: self.policy_gate,
            max_turns,
            limits: self.limits,
            thinking_level: self.thinking_level,
            temperature: self.temperature,
            max_output_tokens: self.max_output_tokens,
            provider_policy: merged_provider_policy,
            pricing,
            has_explicit_retry_policy: self.retry_policy.is_some(),
            final_check: self.final_check,
            shared_spend_ledger: self.shared_spend_ledger,
            soft_stop_ratio: self.soft_stop_ratio,
            lease_heartbeat: self.lease_heartbeat,
            final_turn_prompt: self.final_turn_prompt,
            mcp_profile: self.mcp_profile,
            http_mcp_servers: self.http_mcp_servers,
            allow_unguarded_effects: self.allow_unguarded_effects,
            approval_handler: self.approval_handler,
            event_callback: self.event_callback,
            runtime_hooks: self.runtime_hooks,
            usage_metrics_sink: self.usage_metrics_sink,
            compaction: self.compaction,
            tool_loop_guard: self.tool_loop_guard,
            steer_interrupt_policy: self.steer_interrupt_policy,
            session_id: self.session_id,
            tenant_id,
            todo_state,
        })
    }
}

/// Configured agent blueprint ready to run single-shot prompts ([`Agent::run`]) or start
/// multi-turn interactive sessions ([`Agent::start`]).
pub struct Agent<S: AgentStore = InMemoryStore> {
    working_dir: PathBuf,
    base_tools: Vec<Arc<dyn Tool>>,
    history_tool: bool,
    custom_system_prompt: Option<String>,
    prompt_addons: Vec<String>,
    project_context: Option<crate::prompt::ProjectContextFile>,
    skills_section: Option<String>,
    system_prompt: String,
    model_id: String,
    protocol: WireProtocol,
    provider: Arc<dyn ModelProvider>,
    store: StoreSource<S>,
    policy_gate: Option<Arc<dyn PolicyGate>>,
    max_turns: NonZeroU32,
    limits: BudgetLimits,
    thinking_level: ThinkingLevel,
    temperature: Option<Temperature>,
    max_output_tokens: Option<NonZeroU32>,
    provider_policy: ProviderPolicy,
    pricing: Arc<dyn PricingCatalog>,
    has_explicit_retry_policy: bool,
    final_check: Option<Arc<dyn FinalAnswerCheck>>,
    shared_spend_ledger: Option<Arc<SharedSpendLedger>>,
    soft_stop_ratio: Option<f32>,
    lease_heartbeat: Option<LeaseHeartbeat>,
    final_turn_prompt: Option<String>,
    mcp_profile: Option<(PathBuf, Option<String>)>,
    http_mcp_servers: Vec<(String, String, BTreeMap<String, String>, McpClientOptions)>,
    allow_unguarded_effects: bool,
    approval_handler: Option<ApprovalHandlerFn>,
    event_callback: Option<EventCallbackFn>,
    runtime_hooks: Vec<Arc<dyn RuntimeHook>>,
    usage_metrics_sink: Option<Arc<dyn UsageMetricsSink>>,
    compaction: Option<CompactionConfig>,
    tool_loop_guard: Option<ToolLoopGuardConfig>,
    steer_interrupt_policy: Option<SteerInterruptPolicy>,
    session_id: Option<SessionId>,
    tenant_id: TenantId,
    todo_state: Option<Arc<Mutex<Vec<TodoItem>>>>,
}

impl Agent<InMemoryStore> {
    /// Starts constructing an [`Agent`] with [`AgentBuilder::new`].
    #[must_use]
    pub fn builder() -> AgentBuilder<InMemoryStore> {
        AgentBuilder::new()
    }
}

impl<S: AgentStore + 'static> Agent<S> {
    /// Returns the assembled Pi-style system prompt for this agent's statically registered tools.
    #[must_use]
    pub fn system_prompt(&self) -> &str {
        &self.system_prompt
    }

    /// Returns the canonical workspace root directory.
    #[must_use]
    pub fn working_dir(&self) -> &Path {
        &self.working_dir
    }

    /// Returns the resolved model identifier.
    #[must_use]
    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    /// Returns the resolved [`WireProtocol`] for this agent.
    #[must_use]
    pub const fn protocol(&self) -> WireProtocol {
        self.protocol
    }

    /// Evaluates an out-of-band typed decision request directly against this agent's model
    /// provider without starting a session or reading/writing [`AgentStore`].
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::Decision`] on invalid question maps, budget cap refusal,
    /// residency refusal, provider failure, or malformed structured output.
    pub async fn decide<Q, K>(
        &self,
        context: impl Into<String>,
        questions: Q,
    ) -> Result<DecisionResult, AgentError>
    where
        Q: IntoIterator<Item = (K, DecisionQuestion)>,
        K: Into<String>,
    {
        let map = build_question_map(questions)?;
        let req = DecisionRequest::new(context, &self.model_id, self.protocol).with_questions(map);
        self.decide_request(req).await
    }

    /// Evaluates an explicit [`DecisionRequest`] out-of-band against this agent's model
    /// provider, pricing catalog, budget limits, and residency policy.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::Decision`] if validation, residency, budget, provider, or output
    /// schema checks fail.
    pub async fn decide_request(
        &self,
        request: DecisionRequest,
    ) -> Result<DecisionResult, AgentError> {
        let mut opts = DecisionOptions::new()
            .with_limits(self.limits)
            .with_pricing(Arc::clone(&self.pricing))
            .with_telemetry_tenant_scope(self.tenant_id.as_str());
        if let Some(ref ledger) = self.shared_spend_ledger {
            opts = opts.with_spend_ledger(Arc::clone(ledger));
        }
        if let Some(ref sink) = self.usage_metrics_sink {
            opts = opts.with_usage_metrics_sink(Arc::clone(sink));
        }
        execute_out_of_band_decide(self.provider.as_ref(), request, &self.provider_policy, opts)
            .await
    }

    /// Returns the current todo checklist snapshot when [`AgentBuilder::with_todo_tool`] was
    /// enabled.
    #[must_use]
    pub fn todos(&self) -> Option<Vec<TodoItem>> {
        self.todo_state
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }

    /// Starts a live multi-turn [`AgentSession`] backed by this agent's configuration and store.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if initializing the store, building the tool registry or policy
    /// gate, acquiring the session lease, or opening the session fails.
    pub async fn start(&self) -> Result<AgentSession<S>, AgentError> {
        let store = self.store.get_or_init().await?;

        let session_id = match self.session_id {
            Some(ref id) => id.clone(),
            None => SessionId::try_new(format!("sess:{}", next_unique_suffix()))?,
        };
        let owner_id = OwnerId::try_new(format!("allen-agent:{}", next_unique_suffix()))?;

        let mut tools = self.base_tools.clone();
        if self.history_tool {
            tools.push(Arc::new(allen_runtime::SessionHistoryTool::new(
                Arc::clone(&store),
                self.tenant_id.clone(),
                session_id.clone(),
            )));
        }
        if let Some((ref agent_dir, ref user_id)) = self.mcp_profile {
            let loaded = load_profile_mcp_tools(agent_dir, user_id.as_deref()).await;
            for warning in loaded.warnings {
                tracing::warn!(%warning, "MCP discovery warning");
            }
            tools.extend(loaded.tools);
        }
        for (server_key, url, headers, mcp_opts) in &self.http_mcp_servers {
            let report = discover_http_mcp_tools(
                server_key.clone(),
                url.clone(),
                headers.clone(),
                mcp_opts.clone(),
            )
            .await
            .map_err(|err| {
                AgentError::InvalidConfiguration(format!(
                    "programmatic HTTP MCP server '{server_key}' discovery failed: {err}"
                ))
            })?;
            for warning in report.warnings {
                tracing::warn!(%server_key, %warning, "MCP discovery warning");
            }
            tools.extend(report.tools);
        }

        let tool_names: Vec<String> = tools.iter().map(|t| t.declaration().name.clone()).collect();
        let prompt = if self.mcp_profile.is_some() || !self.http_mcp_servers.is_empty() {
            build_pi_system_prompt(&PiPromptConfig {
                working_dir: &self.working_dir,
                active_tools: &tool_names,
                project_context: self.project_context.as_ref(),
                skills_section: self.skills_section.as_deref(),
                addons: &self.prompt_addons,
                custom_base_prompt: self.custom_system_prompt.as_deref(),
            })
        } else {
            self.system_prompt.clone()
        };

        let gate: Arc<dyn PolicyGate> = match self.policy_gate {
            Some(ref g) => Arc::clone(g),
            None => Arc::new(build_default_policy_gate(
                &self.working_dir,
                &tools,
                self.limits.hard_cost_cap,
            )?),
        };
        let tool_registry = Arc::new(StaticToolRegistry::try_new(tools)?);

        match store
            .create_session(&self.tenant_id, &session_id, None)
            .await
        {
            Ok(_) | Err(StoreError::DuplicateIdempotencyKey(_)) => {}
            Err(err) => return Err(err.into()),
        }
        let lease = store
            .acquire_session_lease(
                &self.tenant_id,
                &session_id,
                &owner_id,
                self.lease_heartbeat
                    .map_or(Duration::from_secs(3600), |h| h.ttl().get()),
            )
            .await?;

        let tracker = Arc::new(Mutex::new(TurnTracker::default()));
        let (raw_event_tx, raw_event_rx) = mpsc::unbounded_channel();
        let event_sink = Arc::new(AgentEventSink { tx: raw_event_tx });
        let tracker_hook = Arc::new(AgentTelemetryHook {
            tracker: Arc::clone(&tracker),
        });
        let approval_hook = Arc::new(AgentApprovalHook {
            guard: (!self.allow_unguarded_effects).then_some(GuardApprovalHook),
            tracker: Arc::clone(&tracker),
        });

        let spend_ledger = self
            .shared_spend_ledger
            .as_ref()
            .map_or_else(|| Arc::new(SharedSpendLedger::new()), Arc::clone);

        let mut options = RuntimeOptions::new(self.model_id.clone(), self.protocol)
            .with_thinking(self.thinking_level)
            .with_provider_policy(self.provider_policy.clone())
            .with_limits(self.limits)
            .with_external_spend(Arc::clone(&spend_ledger))
            .with_pricing(Arc::clone(&self.pricing))
            .with_max_turns(self.max_turns)
            .with_approval_hook(approval_hook)
            .with_runtime_hook(tracker_hook);

        if let Some(heartbeat) = self.lease_heartbeat {
            options = options.with_lease_heartbeat(heartbeat);
        }
        if let Some(temp) = self.temperature {
            options = options.with_temperature(temp);
        }
        if let Some(max_tok) = self.max_output_tokens {
            options = options.with_max_output_tokens(max_tok);
        }
        if self.has_explicit_retry_policy {
            options = options.with_max_provider_retries(0);
        }
        if let Some(ref prompt) = self.final_turn_prompt {
            options = options.with_final_turn_prompt(prompt.clone());
        }
        let soft_stop_tx = if self.soft_stop_ratio.is_some() && self.limits.max_wall_clock.is_some()
        {
            let (tx, rx) = watch::channel(false);
            options = options.with_external_soft_stop(rx);
            Some(tx)
        } else {
            None
        };

        if let Some(ref sink) = self.usage_metrics_sink {
            options = options.with_usage_metrics_sink(Arc::clone(sink));
        }
        if let Some(ref comp) = self.compaction {
            options = options.with_compaction(comp.clone());
        }
        if let Some(guard) = self.tool_loop_guard {
            options = options.with_tool_loop_guard(guard);
        }
        if let Some(policy) = self.steer_interrupt_policy {
            options = options.with_steer_interrupt_policy(policy);
        }
        for hook in &self.runtime_hooks {
            options = options.with_runtime_hook(Arc::clone(hook));
        }

        let mut runtime_builder = SessionRuntime::builder(
            store.clone(),
            Arc::clone(&self.provider),
            gate,
            tool_registry,
        )
        .with_events(event_sink);
        if let Some(ref check) = self.final_check {
            runtime_builder = runtime_builder.with_final_check(Arc::clone(check));
        }
        let runtime = runtime_builder.build();

        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let prefix = PromptPrefix::stable_only(prompt);

        let task = tokio::spawn(async move {
            runtime
                .serve_session_with_outcome(lease, prefix, options, cmd_rx, cancel_rx)
                .await
        });

        let mut session = AgentSession {
            session_id,
            cmd_tx,
            cancel_tx,
            event_rx: raw_event_rx,
            tracker,
            approval_handler: self.approval_handler.clone(),
            event_callback: self.event_callback.clone(),
            pending_approval: None,
            task: Some(task),
            soft_stop_tx,
            soft_stop_ratio: self.soft_stop_ratio,
            soft_stop_timer: None,
            closed: false,
            spend_ledger,
            provider: Arc::clone(&self.provider),
            model_id: self.model_id.clone(),
            protocol: self.protocol,
            provider_policy: self.provider_policy.clone(),
            pricing: Arc::clone(&self.pricing),
            limits: self.limits,
            tenant_id: self.tenant_id.clone(),
            usage_metrics_sink: self.usage_metrics_sink.clone(),
            todo_state: self.todo_state.clone(),
            wake_store: store.clone(),
            child_wake_in_flight: false,
            _store: std::marker::PhantomData,
        };

        // Open the session so it transitions to Ready(Idle) before returning.
        let open_id = CommandId::try_new(format!("open:{}", next_unique_suffix()))?;
        session
            .cmd_tx
            .send(SessionCommand {
                command_id: open_id.clone(),
                expected_revision: None,
                origin: None,
                body: SessionCommandBody::OpenAndConfigure {
                    controls: Vec::new(),
                },
            })
            .await
            .map_err(|_| AgentError::SessionClosed)?;
        session.wait_for_command_settlement(&open_id).await?;

        Ok(session)
    }

    /// Executes a single-shot prompt and returns the resulting [`AgentOutput`].
    ///
    /// If [`GuardApprovalHook`] pauses an effect and no [`AgentBuilder::on_approval`] handler was
    /// registered, `run` returns `AgentOutput` with [`StopReason::AwaitingApproval`] cleanly
    /// without executing the gated effect.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if session startup, persistence, or command dispatch fails.
    pub async fn run(&self, prompt: impl Into<String>) -> Result<AgentOutput, AgentError> {
        let mut session = self.start().await?;
        let output = session.send(prompt).await?;
        // Always close the single-shot session (including after AwaitingApproval pauses) so
        // store leases are released cleanly rather than stranded until TTL expiry.
        session.close().await?;
        Ok(output)
    }
}

/// Active multi-turn session handle returned by [`Agent::start`].
pub struct AgentSession<S: AgentStore = InMemoryStore> {
    session_id: SessionId,
    cmd_tx: mpsc::Sender<SessionCommand>,
    cancel_tx: watch::Sender<bool>,
    event_rx: mpsc::UnboundedReceiver<RuntimeEvent>,
    tracker: Arc<Mutex<TurnTracker>>,
    approval_handler: Option<ApprovalHandlerFn>,
    event_callback: Option<EventCallbackFn>,
    pending_approval: Option<PendingApprovalState>,
    task: Option<JoinHandle<Result<Option<RunOutcome>, StoreError>>>,
    soft_stop_tx: Option<watch::Sender<bool>>,
    soft_stop_ratio: Option<f32>,
    soft_stop_timer: Option<JoinHandle<()>>,
    closed: bool,
    spend_ledger: Arc<SharedSpendLedger>,
    provider: Arc<dyn ModelProvider>,
    model_id: String,
    protocol: WireProtocol,
    provider_policy: ProviderPolicy,
    pricing: Arc<dyn PricingCatalog>,
    limits: BudgetLimits,
    tenant_id: TenantId,
    usage_metrics_sink: Option<Arc<dyn UsageMetricsSink>>,
    todo_state: Option<Arc<Mutex<Vec<TodoItem>>>>,
    wake_store: Arc<dyn AgentStore>,
    child_wake_in_flight: bool,
    _store: std::marker::PhantomData<fn() -> S>,
}

struct PendingApprovalState {
    binding: ApprovalBinding,
    public: PendingApproval,
    submit_cmd_id: CommandId,
}

impl<S: AgentStore> Drop for AgentSession<S> {
    fn drop(&mut self) {
        if let Some(timer) = self.soft_stop_timer.take() {
            timer.abort();
        }
        let _ = self.cancel_tx.send(true);
    }
}

/// Cloneable, thread-safe control handle for steering or interrupting an active [`AgentSession`]
/// concurrently while [`AgentSession::send`] is running.
#[derive(Clone)]
pub struct SessionControlHandle {
    session_id: SessionId,
    tenant_id: TenantId,
    wake_store: Arc<dyn AgentStore>,
    cmd_tx: mpsc::Sender<SessionCommand>,
    cancel_tx: watch::Sender<bool>,
}

impl SessionControlHandle {
    /// Returns the [`SessionId`] controlled by this handle.
    #[must_use]
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Injects a mid-turn [`InputBehavior::Steer`] message into the active turn.
    ///
    /// Depending on [`SteerInterruptPolicy`], the runtime skips remaining unstarted tool calls
    /// (or aborts the in-flight model stream immediately) and redirects the session with `prompt`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::SessionClosed`] if the session has already ended.
    pub async fn steer(&self, prompt: impl Into<String>) -> Result<(), AgentError> {
        let cmd_id = CommandId::try_new(format!("steer:{}", next_unique_suffix()))?;
        self.cmd_tx
            .send(SessionCommand {
                command_id: cmd_id,
                expected_revision: None,
                origin: None,
                body: SessionCommandBody::Submit {
                    behavior: InputBehavior::Steer,
                    blocks: vec![ContentBlock::text(prompt.into())],
                },
            })
            .await
            .map_err(|_| AgentError::SessionClosed)
    }

    /// Queues an [`InputBehavior::FollowUp`] message to execute after the active turn settles.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::SessionClosed`] if the session has already ended.
    pub async fn follow_up(&self, prompt: impl Into<String>) -> Result<(), AgentError> {
        let cmd_id = CommandId::try_new(format!("followup:{}", next_unique_suffix()))?;
        self.cmd_tx
            .send(SessionCommand {
                command_id: cmd_id,
                expected_revision: None,
                origin: None,
                body: SessionCommandBody::Submit {
                    behavior: InputBehavior::FollowUp,
                    blocks: vec![ContentBlock::text(prompt.into())],
                },
            })
            .await
            .map_err(|_| AgentError::SessionClosed)
    }

    /// Sends a one-use, host-reserved child wake through this existing parent
    /// lease, preserving exact peer origin and deterministic command ID.
    /// This is a control-channel primitive, not an idle-session driver.
    /// Hosts must use the awaited AgentSession method for idle automatic wakes
    /// so events and tracker state are drained before a subsequent human turn.
    /// # Errors
    /// Rejects a different parent session or closed runtime channel.
    pub(crate) async fn deliver_child_wake(
        &self,
        wake: crate::queued_children::ChildWake,
    ) -> Result<CommandId, AgentError> {
        if wake.parent != self.session_id
            || wake.tenant != self.tenant_id
            || !Arc::ptr_eq(&wake.store, &self.wake_store)
        {
            return Err(AgentError::InvalidConfiguration(
                "child wake targets a different parent session".into(),
            ));
        }
        wake.verify_pending().await?;
        let id = wake.command.command_id.clone();
        self.cmd_tx
            .send(wake.command)
            .await
            .map_err(|_| AgentError::SessionClosed)?;
        Ok(id)
    }

    /// Signals cancellation (`PriorityStop` + cancel watch) to stop the active turn immediately.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::SessionClosed`] if the session has already ended.
    pub fn interrupt(&self) -> Result<(), AgentError> {
        let _ = self.cancel_tx.send(true);
        let cmd_id = CommandId::try_new(format!("stop:{}", next_unique_suffix()))?;
        match self.cmd_tx.try_send(SessionCommand {
            command_id: cmd_id,
            expected_revision: None,
            origin: None,
            body: SessionCommandBody::PriorityStop {
                reason: Some("interrupted via SessionControlHandle".to_owned()),
            },
        }) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(AgentError::SessionClosed),
        }
    }
}

impl<S: AgentStore + 'static> AgentSession<S> {
    /// Returns a cloneable [`SessionControlHandle`] that can steer, queue follow-ups on, or
    /// interrupt this session concurrently while [`Self::send`] is running.
    #[must_use]
    pub fn control_handle(&self) -> SessionControlHandle {
        SessionControlHandle {
            session_id: self.session_id.clone(),
            tenant_id: self.tenant_id.clone(),
            wake_store: self.wake_store.clone(),
            cmd_tx: self.cmd_tx.clone(),
            cancel_tx: self.cancel_tx.clone(),
        }
    }

    /// Returns the [`SessionId`] bound to this session.
    #[must_use]
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Returns the cumulative settled cost across completed submissions and out-of-band
    /// [`Self::decide`] calls in this session.
    #[must_use]
    pub fn total_cost(&self) -> MicroUsd {
        self.spend_ledger.totals().0
    }

    /// Returns plaintext extended-thinking blocks captured during the most recent submission.
    #[must_use]
    pub fn last_thinking(&self) -> Vec<String> {
        self.tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .thinking_blocks
            .clone()
    }

    /// Evaluates an out-of-band typed decision request directly against this session's
    /// model provider without reading/writing [`AgentStore`] or mutating conversation history.
    ///
    /// Works even when the session is idle, and tracks settled spend against the session's
    /// cumulative [`BudgetLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::SessionClosed`] if already closed, or [`AgentError::Decision`] on
    /// invalid requests, budget refusal, residency refusal, provider errors, or invalid output.
    pub async fn decide<Q, K>(
        &self,
        context: impl Into<String>,
        questions: Q,
    ) -> Result<DecisionResult, AgentError>
    where
        Q: IntoIterator<Item = (K, DecisionQuestion)>,
        K: Into<String>,
    {
        let map = build_question_map(questions)?;
        let req = DecisionRequest::new(context, &self.model_id, self.protocol).with_questions(map);
        self.decide_request(req).await
    }

    /// Evaluates an explicit [`DecisionRequest`] out-of-band without reading/writing
    /// [`AgentStore`] or mutating conversation history.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::SessionClosed`] if closed, or [`AgentError::Decision`] on invalid
    /// requests, budget refusal, residency refusal, provider failure, or non-conforming output.
    pub async fn decide_request(
        &self,
        request: DecisionRequest,
    ) -> Result<DecisionResult, AgentError> {
        if self.closed {
            return Err(AgentError::SessionClosed);
        }
        let mut opts = DecisionOptions::new()
            .with_limits(self.limits)
            .with_pricing(Arc::clone(&self.pricing))
            .with_spend_ledger(Arc::clone(&self.spend_ledger))
            .with_telemetry_tenant_scope(self.tenant_id.as_str());
        if let Some(ref sink) = self.usage_metrics_sink {
            opts = opts.with_usage_metrics_sink(Arc::clone(sink));
        }

        execute_out_of_band_decide(self.provider.as_ref(), request, &self.provider_policy, opts)
            .await
    }

    /// Returns the currently paused approval request, if any.
    #[must_use]
    pub fn pending_approval(&self) -> Option<&PendingApproval> {
        self.pending_approval.as_ref().map(|p| &p.public)
    }

    /// Returns the current todo checklist snapshot when [`AgentBuilder::with_todo_tool`] was
    /// enabled.
    #[must_use]
    pub fn todos(&self) -> Option<Vec<TodoItem>> {
        self.todo_state
            .as_ref()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }

    /// Sends a user prompt into the session and runs until completion, budget/turn limit, error,
    /// or a guard approval pause ([`StopReason::AwaitingApproval`]).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::ApprovalPending`] if a previous pause has not yet been resolved via
    /// [`Self::approve`] or [`Self::deny`], [`AgentError::SessionClosed`] if already closed, or
    /// store/runtime errors.
    pub async fn send(&mut self, prompt: impl Into<String>) -> Result<AgentOutput, AgentError> {
        if self.closed {
            return Err(AgentError::SessionClosed);
        }
        if self.child_wake_in_flight {
            return Err(AgentError::InvalidConfiguration("child wake drive interrupted; close and reconcile its native receipt before continuing".into()));
        }
        if let Some(ref pending) = self.pending_approval {
            return Err(AgentError::ApprovalPending {
                approval_id: pending.public.approval_id.clone(),
            });
        }

        self.tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reset_for_submission();
        self.arm_soft_stop_timer();

        let submit_cmd_id = CommandId::try_new(format!("submit:{}", next_unique_suffix()))?;
        self.cmd_tx
            .send(SessionCommand {
                command_id: submit_cmd_id.clone(),
                expected_revision: None,
                origin: None,
                body: SessionCommandBody::Submit {
                    behavior: InputBehavior::Start,
                    blocks: vec![ContentBlock::text(prompt.into())],
                },
            })
            .await
            .map_err(|_| AgentError::SessionClosed)?;

        let result = self.drive_turn(&submit_cmd_id).await;
        if !matches!(
            result.as_ref().map(|o| &o.stop_reason),
            Ok(StopReason::AwaitingApproval(_))
        ) {
            self.disarm_soft_stop_timer();
        }
        result
    }

    /// Deliver an exact reserved child wake to an idle conversational parent
    /// and drive its native turn to settlement before accepting another prompt.
    /// Serialize this operation with human sends in the host's parent actor.
    /// A returned approval pause or error is not a successful wake receipt.
    /// # Errors
    /// Rejects closed/paused sessions, foreign wake identity, or runtime errors.
    pub async fn deliver_child_wake_and_wait(
        &mut self,
        wake: crate::queued_children::ChildWake,
    ) -> Result<(CommandId, AgentOutput), AgentError> {
        if self.closed {
            return Err(AgentError::SessionClosed);
        }
        if self.child_wake_in_flight {
            return Err(AgentError::InvalidConfiguration("child wake drive interrupted; close and reconcile its native receipt before continuing".into()));
        }
        if let Some(ref pending) = self.pending_approval {
            return Err(AgentError::ApprovalPending {
                approval_id: pending.public.approval_id.clone(),
            });
        }
        // Scope validation precedes tracker changes or notification.
        if wake.parent != self.session_id
            || wake.tenant != self.tenant_id
            || !Arc::ptr_eq(&wake.store, &self.wake_store)
        {
            return Err(AgentError::InvalidConfiguration(
                "child wake targets a different parent session".into(),
            ));
        }
        self.tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reset_for_submission();
        self.arm_soft_stop_timer();
        self.child_wake_in_flight = true;
        let id = match self.control_handle().deliver_child_wake(wake).await {
            Ok(id) => id,
            Err(e) => {
                self.disarm_soft_stop_timer();
                return Err(e);
            }
        };
        let result = self.drive_turn(&id).await;
        if !matches!(
            result.as_ref().map(|o| &o.stop_reason),
            Ok(StopReason::AwaitingApproval(_))
        ) {
            self.disarm_soft_stop_timer();
        }
        self.child_wake_in_flight = result.is_err();
        result.map(|output| (id, output))
    }

    fn arm_soft_stop_timer(&mut self) {
        self.disarm_soft_stop_timer();
        let (Some(tx), Some(ratio), Some(limit)) = (
            self.soft_stop_tx.as_ref(),
            self.soft_stop_ratio,
            self.limits.max_wall_clock,
        ) else {
            return;
        };
        let _ = tx.send(false);
        let delay = limit.mul_f32(ratio);
        let tx = tx.clone();
        self.soft_stop_timer = Some(tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = tx.send(true);
        }));
    }

    fn disarm_soft_stop_timer(&mut self) {
        if let Some(timer) = self.soft_stop_timer.take() {
            timer.abort();
        }
    }

    /// Approves a paused action identified by `approval_id` and resumes the active turn.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::ApprovalNotFound`] if no pending approval matches `approval_id`, or
    /// runtime/store errors.
    pub async fn approve(&mut self, approval_id: &str) -> Result<AgentOutput, AgentError> {
        self.decide_pending(approval_id, true, None).await
    }

    /// Denies a paused action identified by `approval_id` (refusing execution of that tool call)
    /// and resumes the active turn so the model observes the denial.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::ApprovalNotFound`] if no pending approval matches `approval_id`, or
    /// runtime/store errors.
    pub async fn deny(
        &mut self,
        approval_id: &str,
        reason: impl Into<String>,
    ) -> Result<AgentOutput, AgentError> {
        let reason_str = reason.into();
        let note = (!reason_str.trim().is_empty()).then_some(reason_str);
        self.decide_pending(approval_id, false, note).await
    }

    async fn decide_pending(
        &mut self,
        approval_id: &str,
        approved: bool,
        note: Option<String>,
    ) -> Result<AgentOutput, AgentError> {
        if self.closed {
            return Err(AgentError::SessionClosed);
        }
        let Some(pending) = self.pending_approval.take() else {
            return Err(AgentError::ApprovalNotFound(approval_id.to_owned()));
        };
        if pending.public.approval_id != approval_id {
            self.pending_approval = Some(pending);
            return Err(AgentError::ApprovalNotFound(approval_id.to_owned()));
        }

        let cmd_id = CommandId::try_new(format!("appr-dec:{}", next_unique_suffix()))?;
        self.cmd_tx
            .send(SessionCommand {
                command_id: cmd_id,
                expected_revision: None,
                origin: None,
                body: SessionCommandBody::DecideApproval {
                    binding: pending.binding,
                    actor_id: "user".to_owned(),
                    approved,
                    note,
                },
            })
            .await
            .map_err(|_| AgentError::SessionClosed)?;

        let result = self.drive_turn(&pending.submit_cmd_id).await;
        if !matches!(
            result.as_ref().map(|o| &o.stop_reason),
            Ok(StopReason::AwaitingApproval(_))
        ) {
            self.disarm_soft_stop_timer();
        }
        result
    }

    /// Closes the session cleanly, finalizing the store run and awaiting background task shutdown.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if the underlying runtime task exited with an error.
    pub async fn close(mut self) -> Result<(), AgentError> {
        self.close_inner().await
    }

    async fn close_inner(&mut self) -> Result<(), AgentError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        self.disarm_soft_stop_timer();
        if self.pending_approval.is_some() {
            let _ = self.cancel_tx.send(true);
            self.pending_approval = None;
        }
        let close_id = CommandId::try_new(format!("close:{}", next_unique_suffix()))?;
        let _ = self
            .cmd_tx
            .send(SessionCommand {
                command_id: close_id,
                expected_revision: None,
                origin: None,
                body: SessionCommandBody::Close,
            })
            .await;
        if let Some(handle) = self.task.take() {
            match handle.await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(store_err)) => Err(AgentError::Store(store_err)),
                Err(join_err) => Err(AgentError::RuntimeTask(join_err.to_string())),
            }
        } else {
            Ok(())
        }
    }

    async fn wait_for_command_settlement(&mut self, target: &CommandId) -> Result<(), AgentError> {
        while let Some(ev) = self.event_rx.recv().await {
            if let RuntimeEvent::CommandSettled {
                command_id,
                settlement,
                ..
            } = ev
                && &command_id == target
            {
                if settlement == CommandSettlement::Rejected {
                    return Err(AgentError::RuntimeTask(
                        "session open command was rejected".to_owned(),
                    ));
                }
                return Ok(());
            }
        }
        self.await_task_failure().await
    }

    async fn drive_turn(&mut self, submit_cmd_id: &CommandId) -> Result<AgentOutput, AgentError> {
        let mut saw_running = false;
        while let Some(ev) = self.event_rx.recv().await {
            match ev {
                RuntimeEvent::LifecycleChanged { state, .. } => {
                    if matches!(
                        state,
                        allen_types::lifecycle::SessionLifecycleState::Ready(
                            allen_types::lifecycle::TurnState::Running
                        )
                    ) {
                        saw_running = true;
                    }
                }
                RuntimeEvent::CommandSettled {
                    command_id,
                    settlement,
                    ..
                } => {
                    if &command_id == submit_cmd_id
                        && settlement == CommandSettlement::Rejected
                        && !saw_running
                    {
                        return Err(AgentError::RuntimeTask(
                            "submitted prompt was rejected by session".to_owned(),
                        ));
                    }
                }
                RuntimeEvent::TextDelta { delta } => {
                    self.emit_event(AgentEvent::TextDelta { delta });
                }
                RuntimeEvent::ThinkingDelta { delta } => {
                    self.emit_event(AgentEvent::ThinkingDelta { delta });
                }
                RuntimeEvent::StreamReset => {
                    self.emit_event(AgentEvent::StreamReset);
                }
                RuntimeEvent::ToolStarted {
                    call_id,
                    tool_name,
                    input,
                } => {
                    self.emit_event(AgentEvent::ToolStarted {
                        call_id,
                        tool_name,
                        input,
                    });
                }
                RuntimeEvent::ToolFinished {
                    call_id,
                    tool_name,
                    is_error,
                    output_text,
                } => {
                    self.emit_event(AgentEvent::ToolFinished {
                        call_id,
                        tool_name,
                        is_error,
                        output_text,
                    });
                }
                RuntimeEvent::ProviderError { message } => {
                    self.tracker
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .last_provider_error = Some(message.clone());
                    self.emit_event(AgentEvent::ProviderError { message });
                }
                RuntimeEvent::TurnCompleted { turn, budget } => {
                    self.emit_event(AgentEvent::TurnCompleted {
                        turn,
                        cost: budget.committed_cost,
                        tokens: budget.committed_tokens,
                    });
                }
                RuntimeEvent::ApprovalRequested { binding, summary } => {
                    let pending = self.build_pending_approval(&binding, summary);
                    self.emit_event(AgentEvent::ApprovalRequested(pending.clone()));

                    if let Some(ref handler) = self.approval_handler {
                        let handler = Arc::clone(handler);
                        let pending_arg = pending.clone();
                        let decision = tokio::task::spawn_blocking(move || handler(&pending_arg))
                            .await
                            .map_err(|e| AgentError::RuntimeTask(e.to_string()))?;
                        let (approved, note) = match decision {
                            ApprovalAction::Approve => (true, None),
                            ApprovalAction::Deny { reason } => (false, reason),
                        };
                        let cmd_id =
                            CommandId::try_new(format!("appr-dec:{}", next_unique_suffix()))?;
                        self.cmd_tx
                            .send(SessionCommand {
                                command_id: cmd_id,
                                expected_revision: None,
                                origin: None,
                                body: SessionCommandBody::DecideApproval {
                                    binding,
                                    actor_id: "handler".to_owned(),
                                    approved,
                                    note,
                                },
                            })
                            .await
                            .map_err(|_| AgentError::SessionClosed)?;
                    } else {
                        self.pending_approval = Some(PendingApprovalState {
                            binding,
                            public: pending.clone(),
                            submit_cmd_id: submit_cmd_id.clone(),
                        });
                        let out = self.snapshot_output(StopReason::AwaitingApproval(pending), None);
                        return Ok(out);
                    }
                }
                RuntimeEvent::RunCompleted {
                    stop_reason, turns, ..
                } => {
                    let last_err = self
                        .tracker
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .last_provider_error
                        .take();
                    let mapped_stop = map_stop_reason(stop_reason, last_err);
                    let out = self.snapshot_output(mapped_stop.clone(), Some(turns));
                    self.emit_event(AgentEvent::RunCompleted {
                        stop_reason: mapped_stop,
                        turns: out.turns,
                        cost: out.cost,
                    });
                    return Ok(out);
                }
                RuntimeEvent::DialogRequested { .. } | RuntimeEvent::BudgetUpdated { .. } => {}
            }
        }
        self.await_task_failure().await
    }

    async fn await_task_failure<T>(&mut self) -> Result<T, AgentError> {
        self.closed = true;
        if let Some(handle) = self.task.take() {
            match handle.await {
                Ok(Ok(_)) => Err(AgentError::SessionClosed),
                Ok(Err(store_err)) => Err(AgentError::Store(store_err)),
                Err(join_err) => Err(AgentError::RuntimeTask(join_err.to_string())),
            }
        } else {
            Err(AgentError::SessionClosed)
        }
    }

    fn emit_event(&self, event: AgentEvent) {
        if let Some(ref cb) = self.event_callback {
            cb(event);
        }
    }

    fn build_pending_approval(
        &self,
        binding: &ApprovalBinding,
        summary: String,
    ) -> PendingApproval {
        let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        let meta = tracker.pending_approval_meta.remove(&binding.action_sha256);
        let (tool_name, targets, exact_args) = meta.map_or_else(
            || ("unknown".to_owned(), Vec::new(), None),
            |m| (m.tool_name, m.targets, m.arguments),
        );
        let arguments = exact_args
            .or_else(|| tracker.take_matching_tool_args(&tool_name))
            .unwrap_or(serde_json::Value::Null);
        PendingApproval {
            approval_id: binding.approval_id.clone(),
            tool_name,
            summary,
            targets,
            action_sha256: binding.action_sha256.clone(),
            request_revision: binding.request_revision,
            arguments,
        }
    }

    fn snapshot_output(&self, stop_reason: StopReason, explicit_turns: Option<u32>) -> AgentOutput {
        let tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        AgentOutput {
            text: tracker.last_text.clone(),
            turns: explicit_turns.unwrap_or(tracker.turns),
            tool_calls: tracker.tool_calls.clone(),
            usage: tracker.usage,
            cost: tracker.cost,
            stop_reason,
            session_id: self.session_id.clone(),
        }
    }
}

#[derive(Clone, Debug)]
struct PendingActionMeta {
    tool_name: String,
    targets: Vec<String>,
    arguments: Option<serde_json::Value>,
}

#[derive(Default)]
struct TurnTracker {
    last_text: String,
    thinking_blocks: Vec<String>,
    turns: u32,
    tool_calls: Vec<ToolCallRecord>,
    tool_args_by_call_id: HashMap<String, serde_json::Value>,
    pending_tool_inputs: Vec<(String, serde_json::Value)>,
    usage: TokenUsage,
    cost: MicroUsd,
    last_provider_error: Option<String>,
    pending_approval_meta: HashMap<String, PendingActionMeta>,
}

impl TurnTracker {
    fn reset_for_submission(&mut self) {
        self.last_text.clear();
        self.thinking_blocks.clear();
        self.turns = 0;
        self.tool_calls.clear();
        self.tool_args_by_call_id.clear();
        self.pending_tool_inputs.clear();
        self.usage = TokenUsage::default();
        self.cost = MicroUsd::ZERO;
        self.last_provider_error = None;
        self.pending_approval_meta.clear();
    }

    fn take_matching_tool_args(&mut self, tool_name: &str) -> Option<serde_json::Value> {
        self.pending_tool_inputs
            .iter()
            .position(|(name, _)| name == tool_name)
            .map(|idx| self.pending_tool_inputs.remove(idx).1)
    }
}

struct AgentEventSink {
    tx: mpsc::UnboundedSender<RuntimeEvent>,
}

impl EventSink for AgentEventSink {
    fn emit(&self, event: RuntimeEvent) {
        let _ = self.tx.send(event);
    }
}

struct AgentTelemetryHook {
    tracker: Arc<Mutex<TurnTracker>>,
}

impl RuntimeHook for AgentTelemetryHook {
    fn on_after_model_call(&self, ctx: &AfterModelCallContext<'_>) {
        let mut t = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        t.turns = t.turns.saturating_add(1);
        t.cost = t.cost.saturating_add(ctx.cost);
        t.usage.input_tokens = t
            .usage
            .input_tokens
            .saturating_add(ctx.response.usage.input_tokens);
        t.usage.output_tokens = t
            .usage
            .output_tokens
            .saturating_add(ctx.response.usage.output_tokens);
        t.usage.cache_read_tokens = t
            .usage
            .cache_read_tokens
            .saturating_add(ctx.response.usage.cache_read_tokens);
        t.usage.cache_write_tokens = t
            .usage
            .cache_write_tokens
            .saturating_add(ctx.response.usage.cache_write_tokens);
        t.last_text = ctx.response.text();
        t.pending_tool_inputs.clear();
        for block in &ctx.response.content {
            match block {
                ContentBlock::Thinking {
                    thinking,
                    redacted: false,
                    ..
                } if !thinking.is_empty() => {
                    t.thinking_blocks.push(thinking.clone());
                }
                ContentBlock::ToolCall {
                    id,
                    name,
                    arguments,
                } => {
                    t.tool_args_by_call_id.insert(id.clone(), arguments.clone());
                    t.pending_tool_inputs
                        .push((name.clone(), arguments.clone()));
                }
                _ => {}
            }
        }
    }

    fn on_after_tool_call(&self, ctx: &mut ToolResultContext<'_>) {
        let mut t = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        let arguments = t
            .tool_args_by_call_id
            .get(ctx.call_id)
            .cloned()
            .unwrap_or_else(|| ctx.arguments.clone());
        t.tool_calls.push(ToolCallRecord {
            call_id: ctx.call_id.to_owned(),
            tool_name: ctx.tool_name.to_owned(),
            arguments,
            output_text: ctx.output_text.clone(),
            is_error: ctx.is_error,
        });
    }
}

struct AgentApprovalHook {
    guard: Option<GuardApprovalHook>,
    tracker: Arc<Mutex<TurnTracker>>,
}

impl EffectApprovalHook for AgentApprovalHook {
    fn requires_approval(&self, action: &ActionDescriptor) -> Option<String> {
        self.requires_approval_with_context(action, false)
    }

    fn requires_approval_with_context(
        &self,
        action: &ActionDescriptor,
        tainted_by_untrusted_input: bool,
    ) -> Option<String> {
        {
            let mut t = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            let matched_args = t
                .pending_tool_inputs
                .iter()
                .position(|(name, args)| {
                    name == &action.tool().name
                        && ActionDescriptor::new(
                            action.tool().clone(),
                            action.effect(),
                            action.targets().to_vec(),
                            args,
                        )
                        .action_sha256()
                            == action.action_sha256()
                })
                .map(|idx| t.pending_tool_inputs.remove(idx).1);
            t.pending_approval_meta.insert(
                action.action_sha256().to_owned(),
                PendingActionMeta {
                    tool_name: action.tool().name.clone(),
                    targets: action.targets().to_vec(),
                    arguments: matched_args,
                },
            );
        }
        self.guard
            .as_ref()
            .and_then(|g| g.requires_approval_with_context(action, tainted_by_untrusted_input))
    }
}

fn map_stop_reason(reason: TurnStopReason, last_err: Option<String>) -> StopReason {
    match reason {
        TurnStopReason::Completed => StopReason::Completed,
        TurnStopReason::CompletedAfterFinalTurn => StopReason::CompletedAfterFinalTurn,
        TurnStopReason::HardBudgetLimit => StopReason::HardBudgetLimit,
        TurnStopReason::WallClockLimit => StopReason::WallClockLimit,
        TurnStopReason::MaxTurns => StopReason::MaxTurns,
        TurnStopReason::ProviderFatalError => StopReason::ProviderFatalError { message: last_err },
        TurnStopReason::WaitingApproval | TurnStopReason::Cancelled => StopReason::Cancelled,
    }
}

fn build_default_policy_gate(
    working_dir: &Path,
    tools: &[Arc<dyn Tool>],
    max_spend: Option<MicroUsd>,
) -> Result<StaticPolicyGate, PolicyError> {
    let mut effects: BTreeSet<EffectClass> = BTreeSet::new();
    let mut names: Vec<String> = Vec::with_capacity(tools.len());
    for tool in tools {
        effects.insert(tool.effect_class());
        names.push(tool.declaration().name.clone());
    }
    if effects.is_empty() {
        effects.insert(EffectClass::ReadFs);
    }

    let needs_mutation = effects.iter().any(|e| {
        matches!(
            e,
            EffectClass::WriteFs | EffectClass::SpawnProcess | EffectClass::NetworkWrite
        )
    });

    let role = if needs_mutation {
        ExecutionRole::Worker
    } else {
        ExecutionRole::Auditor
    };

    let allowed_tools = if names.is_empty() {
        Allowlist::deny_all()
    } else {
        Allowlist::Only(names)
    };

    let write_roots = if needs_mutation {
        Allowlist::Only(vec![working_dir.to_string_lossy().into_owned()])
    } else {
        Allowlist::deny_all()
    };

    let ceiling = PolicyCeiling::try_new(
        role,
        effects.into_iter().collect(),
        allowed_tools,
        Allowlist::Any,
        write_roots,
        max_spend,
        0,
    )?;

    Ok(StaticPolicyGate::new(ceiling, 1))
}

fn build_pricing_catalog(profile_dir: Option<&Path>) -> Arc<dyn PricingCatalog> {
    if let Some(dir) = profile_dir {
        return build_profile_pricing_catalog(dir);
    }
    let mut catalog = StaticPricingCatalog::new();
    for rec in all_builtin_fallback_models() {
        if let Some(pricing) = catalog_cost_to_model_pricing(rec.cost) {
            catalog = catalog
                .with_model(rec.id.clone(), pricing)
                .with_model(rec.spec(), pricing);
        }
    }
    Arc::new(catalog)
}

#[allow(clippy::too_many_arguments)]
fn resolve_provider_and_model(
    model_spec: Option<&str>,
    model_from_env: bool,
    base_url_override: Option<&str>,
    protocol_override: Option<WireProtocol>,
    api_key: Option<SecretString>,
    credentials: Option<Arc<dyn CredentialProvider>>,
    explicit_provider: Option<Arc<dyn ModelProvider>>,
    profile_dir: Option<&Path>,
) -> Result<(String, WireProtocol, Arc<dyn ModelProvider>), AgentError> {
    let resolved_spec = match model_spec.map(str::trim).filter(|s| !s.is_empty()) {
        Some(spec) => spec.to_owned(),
        None if model_from_env => discover_model_spec_from_env(profile_dir)?,
        None if explicit_provider.is_some() => "mock-model".to_owned(),
        None => {
            return Err(AgentError::InvalidConfiguration(
                "no model configured: call .with_model(\"provider/model\"), .with_model_from_env(), or .with_provider(...)".to_owned(),
            ));
        }
    };

    let (provider_slug, model_id, default_protocol, default_base_url) = parse_model_spec(
        &resolved_spec,
        explicit_provider.is_some(),
        base_url_override.is_some(),
    )?;

    let protocol = protocol_override.unwrap_or(default_protocol);

    if let Some(provider) = explicit_provider {
        return Ok((model_id, protocol, provider));
    }

    let base_url_str = base_url_override.unwrap_or(default_base_url);
    let base_url = HttpUrl::try_new(base_url_str)
        .map_err(|e| AgentError::InvalidConfiguration(format!("invalid base URL: {e}")))?;

    let creds: Arc<dyn CredentialProvider> = if let Some(c) = credentials {
        c
    } else {
        let mut layered = LayeredCredentialProvider::new().with_default_codex_auth();
        if let Some(key) = api_key {
            let pkey = ProviderKey::try_new(&provider_slug).map_err(|e| {
                AgentError::InvalidConfiguration(format!("invalid provider slug: {e}"))
            })?;
            layered = layered.with_runtime_override(pkey, key);
        }
        if let Some(dir) = profile_dir {
            layered = layered.with_org_file(dir.join("auth.json"));
        }
        Arc::new(layered)
    };

    let http_provider = MultiProtocolHttpProvider::new(provider_slug, base_url, creds);
    Ok((model_id, protocol, Arc::new(http_provider)))
}

fn parse_model_spec(
    spec: &str,
    has_explicit_provider: bool,
    has_base_url_override: bool,
) -> Result<(String, String, WireProtocol, &'static str), AgentError> {
    let trimmed = spec.trim();
    if let Some((prefix, rest)) = trimmed.split_once('/') {
        let rest_trimmed = rest.trim();
        if rest_trimmed.is_empty() {
            return Err(AgentError::InvalidConfiguration(format!(
                "invalid model spec {trimmed:?}: model id after '/' must not be empty"
            )));
        }
        if let Some(native) = NativeProviderId::from_alias(prefix) {
            let spec_meta = native.spec();
            return Ok((
                native.as_str().to_owned(),
                rest_trimmed.to_owned(),
                spec_meta.api,
                spec_meta.default_base_url,
            ));
        }
        if let Some(found) = builtin_fallback_models(NativeProviderId::OpenRouter)
            .into_iter()
            .find(|m| m.id.eq_ignore_ascii_case(trimmed))
        {
            let or_spec = NativeProviderId::OpenRouter.spec();
            return Ok((
                NativeProviderId::OpenRouter.as_str().to_owned(),
                found.id,
                or_spec.api,
                or_spec.default_base_url,
            ));
        }
        if has_explicit_provider {
            return Ok((
                prefix.trim().to_ascii_lowercase(),
                rest_trimmed.to_owned(),
                WireProtocol::AnthropicMessages,
                NativeProviderId::Anthropic.spec().default_base_url,
            ));
        }
        if has_base_url_override {
            return Ok((
                prefix.trim().to_ascii_lowercase(),
                rest_trimmed.to_owned(),
                WireProtocol::OpenAiCompletions,
                NativeProviderId::OpenAi.spec().default_base_url,
            ));
        }
        return Err(AgentError::InvalidConfiguration(format!(
            "unrecognized provider prefix `{prefix}` in model spec `{trimmed}`; use anthropic/<model>, openai/<model>, google/<model>, openrouter/<model>, or openai-codex/<model>"
        )));
    }

    if let Some(found) = all_builtin_fallback_models()
        .into_iter()
        .find(|m| m.id.eq_ignore_ascii_case(trimmed))
    {
        let native =
            NativeProviderId::from_alias(&found.provider).unwrap_or(NativeProviderId::OpenAi);
        return Ok((
            found.provider,
            found.id,
            found.api,
            native.spec().default_base_url,
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("claude-") {
        let s = NativeProviderId::Anthropic.spec();
        return Ok((
            "anthropic".to_owned(),
            trimmed.to_owned(),
            s.api,
            s.default_base_url,
        ));
    }
    if lower.starts_with("gemini-") {
        let s = NativeProviderId::Google.spec();
        return Ok((
            "google".to_owned(),
            trimmed.to_owned(),
            s.api,
            s.default_base_url,
        ));
    }
    if lower.starts_with("gpt-")
        || lower.starts_with("o1")
        || lower.starts_with("o3")
        || lower.starts_with("o4")
    {
        let s = NativeProviderId::OpenAi.spec();
        return Ok((
            "openai".to_owned(),
            trimmed.to_owned(),
            s.api,
            s.default_base_url,
        ));
    }

    if has_explicit_provider {
        return Ok((
            "custom".to_owned(),
            trimmed.to_owned(),
            WireProtocol::AnthropicMessages,
            NativeProviderId::Anthropic.spec().default_base_url,
        ));
    }
    if has_base_url_override {
        return Ok((
            "openai".to_owned(),
            trimmed.to_owned(),
            WireProtocol::OpenAiCompletions,
            NativeProviderId::OpenAi.spec().default_base_url,
        ));
    }

    Err(AgentError::InvalidConfiguration(format!(
        "cannot infer provider for model `{trimmed}`; specify `<provider>/<model>`"
    )))
}

fn discover_model_spec_from_env(profile_dir: Option<&Path>) -> Result<String, AgentError> {
    if let Ok(env_model) = std::env::var("ALLEN_MODEL") {
        let trimmed = env_model.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }

    let auth_store = profile_dir
        .map(|dir| allen_credentials::profile_store::AuthFileStore::file(dir.join("auth.json")));

    for provider in [
        NativeProviderId::Anthropic,
        NativeProviderId::OpenAi,
        NativeProviderId::Google,
        NativeProviderId::OpenRouter,
        NativeProviderId::OpenAiCodex,
    ] {
        let has_env_key = default_env_vars(provider.as_str()).iter().any(|var| {
            std::env::var(var)
                .ok()
                .is_some_and(|v| !v.trim().is_empty())
        });
        let has_profile_key = auth_store
            .as_ref()
            .and_then(|s| s.read_api_key(provider.as_str()).ok())
            .flatten()
            .is_some();
        if (has_env_key || has_profile_key)
            && let Some(first) = builtin_fallback_models(provider).into_iter().next()
        {
            return Ok(first.spec());
        }
    }

    Err(AgentError::InvalidConfiguration(
        "with_model_from_env() could not find ALLEN_MODEL or any configured provider API key env var"
            .to_owned(),
    ))
}

fn build_question_map<Q, K>(questions: Q) -> Result<BTreeMap<String, DecisionQuestion>, AgentError>
where
    Q: IntoIterator<Item = (K, DecisionQuestion)>,
    K: Into<String>,
{
    let mut map = BTreeMap::new();
    for (key, question) in questions {
        let name = key.into();
        if map.insert(name.clone(), question).is_some() {
            return Err(AgentError::Decision(DecisionError::InvalidRequest(
                format!("duplicate decision question '{name}'"),
            )));
        }
    }
    Ok(map)
}

fn enforce_residency_floor(
    request_policy: Option<ProviderPolicy>,
    default_residency: &ResidencyPolicy,
) -> Result<Option<ProviderPolicy>, AgentError> {
    let ResidencyPolicy::Enforced {
        region: def_region,
        allowlist: def_allow,
    } = default_residency
    else {
        return Ok(request_policy);
    };

    let Some(mut policy) = request_policy else {
        return Ok(Some(ProviderPolicy {
            residency: default_residency.clone(),
            ..ProviderPolicy::default()
        }));
    };

    policy.allow_fallbacks = false;
    match &policy.residency {
        ResidencyPolicy::Global => {
            policy.residency = default_residency.clone();
        }
        ResidencyPolicy::Enforced {
            region: req_region,
            allowlist: req_allow,
        } => {
            if req_region != def_region {
                return Err(AgentError::Decision(DecisionError::ResidencyRefused(
                    ResidencyError {
                        provider: "<policy>".to_owned(),
                        safe_message: format!(
                            "decision residency region {req_region:?} conflicts with agent residency {def_region:?}"
                        ),
                    },
                )));
            }
            match (def_allow, req_allow) {
                (Some(_), None) => {
                    policy.residency = default_residency.clone();
                }
                (Some(def_list), Some(req_list)) => {
                    let allowed_norm: BTreeSet<String> = def_list
                        .iter()
                        .map(|s| normalize_provider_identity(s))
                        .filter(|s| !s.is_empty())
                        .collect();
                    let mut valid_count = 0usize;
                    for candidate in req_list {
                        let norm = normalize_provider_identity(candidate);
                        if !norm.is_empty() {
                            if !allowed_norm.contains(&norm) {
                                return Err(AgentError::Decision(DecisionError::ResidencyRefused(
                                    ResidencyError {
                                        provider: candidate.clone(),
                                        safe_message: format!(
                                            "decision allowlist entry {candidate:?} widens agent residency allowlist"
                                        ),
                                    },
                                )));
                            }
                            valid_count += 1;
                        }
                    }
                    if valid_count == 0 {
                        return Err(AgentError::Decision(DecisionError::ResidencyRefused(
                            ResidencyError {
                                provider: "<allowlist>".to_owned(),
                                safe_message: "decision residency allowlist has no valid entries"
                                    .to_owned(),
                            },
                        )));
                    }
                }
                (None, Some(req_list)) => {
                    let registry = ProviderRegistry::builtin();
                    let mut valid_count = 0usize;
                    for candidate in req_list {
                        let norm = normalize_provider_identity(candidate);
                        if !norm.is_empty() {
                            if !registry.allows(&norm, *def_region) {
                                return Err(AgentError::Decision(DecisionError::ResidencyRefused(
                                    ResidencyError {
                                        provider: candidate.clone(),
                                        safe_message: format!(
                                            "decision allowlist entry {candidate:?} is outside agent {def_region:?} residency registry"
                                        ),
                                    },
                                )));
                            }
                            valid_count += 1;
                        }
                    }
                    if valid_count == 0 {
                        return Err(AgentError::Decision(DecisionError::ResidencyRefused(
                            ResidencyError {
                                provider: "<allowlist>".to_owned(),
                                safe_message: "decision residency allowlist has no valid entries"
                                    .to_owned(),
                            },
                        )));
                    }
                }
                (None, None) => {}
            }
        }
    }

    Ok(Some(policy))
}

fn merge_provider_policy(
    explicit: Option<ProviderPolicy>,
    residency_floor: &ResidencyPolicy,
) -> Result<ProviderPolicy, AgentError> {
    let enforced = enforce_residency_floor(explicit, residency_floor).map_err(|err| match err {
        AgentError::Decision(DecisionError::ResidencyRefused(res)) => {
            AgentError::InvalidConfiguration(res.safe_message)
        }
        other => other,
    })?;
    Ok(enforced.unwrap_or_else(|| ProviderPolicy {
        residency: residency_floor.clone(),
        ..ProviderPolicy::default()
    }))
}

async fn execute_out_of_band_decide(
    provider: &dyn ModelProvider,
    mut request: DecisionRequest,
    default_policy: &ProviderPolicy,
    options: DecisionOptions,
) -> Result<DecisionResult, AgentError> {
    let merged = match request.provider_policy.take() {
        Some(req_policy) => {
            let mut pol = enforce_residency_floor(Some(req_policy), &default_policy.residency)?
                .unwrap_or_default();
            if default_policy.zero_data_retention {
                pol.zero_data_retention = true;
            }
            Some(pol)
        }
        None => {
            if default_policy == &ProviderPolicy::default() {
                None
            } else {
                Some(default_policy.clone())
            }
        }
    };
    request.provider_policy = merged;
    Ok(runtime_decide(provider, request, options).await?)
}

impl<S: AgentStore> fmt::Debug for Agent<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent")
            .field("working_dir", &self.working_dir)
            .field("model_id", &self.model_id)
            .field("protocol", &self.protocol)
            .field("max_turns", &self.max_turns)
            .field("allow_unguarded_effects", &self.allow_unguarded_effects)
            .finish_non_exhaustive()
    }
}

impl<S: AgentStore> fmt::Debug for AgentSession<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let combined_cost = self.spend_ledger.totals().0;
        f.debug_struct("AgentSession")
            .field("session_id", &self.session_id)
            .field("closed", &self.closed)
            .field("has_pending_approval", &self.pending_approval.is_some())
            .field("total_cost", &combined_cost)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_model::provider::{
        CompletionResponse, ScriptedProvider, StopReason as ModelStopReason,
    };
    use serde_json::json;
    #[cfg(feature = "coding-tools")]
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn text_response(text: &str) -> CompletionResponse {
        CompletionResponse {
            content: vec![ContentBlock::text(text)],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage {
                input_tokens: 100,
                output_tokens: 25,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(420).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        }
    }

    fn tool_call_response(
        id: &str,
        name: &str,
        arguments: serde_json::Value,
    ) -> CompletionResponse {
        CompletionResponse {
            content: vec![ContentBlock::ToolCall {
                id: id.to_owned(),
                name: name.to_owned(),
                arguments,
            }],
            stop_reason: ModelStopReason::ToolUse,
            usage: TokenUsage {
                input_tokens: 50,
                output_tokens: 15,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(210).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        }
    }

    #[cfg(feature = "coding-tools")]
    #[tokio::test]
    async fn guard_pauses_risky_bash_then_denies_and_approves_on_resume() {
        let ws = tempfile::tempdir().unwrap();

        // 1. Deny flow: rm -rf build must pause and NOT execute when denied.
        let marker = ws.path().join("must_not_delete.txt");
        std::fs::write(&marker, "keep-me").unwrap();
        let target_dir = ws.path().join("victim");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(target_dir.join("file.txt"), "data").unwrap();

        let provider_deny = Arc::new(ScriptedProvider::new());
        provider_deny.push_response(tool_call_response(
            "call_1",
            "bash",
            json!({ "command": "rm -rf victim" }),
        ));
        provider_deny.push_response(text_response("Action was denied; victim remains."));

        let agent_deny = Agent::builder()
            .in_dir(ws.path())
            .with_coding_tools()
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&provider_deny) as Arc<dyn ModelProvider>)
            .build()
            .unwrap();

        let mut session = agent_deny.start().await.unwrap();
        let paused = session.send("Clean victim").await.unwrap();
        let pending = match paused.stop_reason {
            StopReason::AwaitingApproval(p) => p,
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };
        assert_eq!(pending.tool_name, "bash");
        assert!(pending.summary.contains("rm -rf"));
        assert!(
            target_dir.exists(),
            "command must not execute before approval"
        );

        // Sending a prompt while approval is pending fails closed.
        assert!(matches!(
            session.send("skip").await,
            Err(AgentError::ApprovalPending { .. })
        ));

        let denied_out = session
            .deny(&pending.approval_id, "unsafe delete")
            .await
            .unwrap();
        assert_eq!(denied_out.stop_reason, StopReason::Completed);
        assert!(target_dir.exists(), "denied command must NOT execute");
        assert_eq!(denied_out.tool_calls.len(), 1);
        assert!(denied_out.tool_calls[0].is_error);
        session.close().await.unwrap();

        // 2. Approve flow: approving executes the command and completes the turn.
        let provider_approve = Arc::new(ScriptedProvider::new());
        provider_approve.push_response(tool_call_response(
            "call_2",
            "bash",
            json!({ "command": "rm -rf victim" }),
        ));
        provider_approve.push_response(text_response("Deleted victim after approval."));

        let agent_approve = Agent::builder()
            .in_dir(ws.path())
            .with_coding_tools()
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&provider_approve) as Arc<dyn ModelProvider>)
            .build()
            .unwrap();

        let mut session2 = agent_approve.start().await.unwrap();
        let paused2 = session2.send("Clean victim").await.unwrap();
        let pending2 = match paused2.stop_reason {
            StopReason::AwaitingApproval(p) => p,
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };
        let approved_out = session2.approve(&pending2.approval_id).await.unwrap();
        assert_eq!(approved_out.stop_reason, StopReason::Completed);
        assert!(!target_dir.exists(), "approved command should execute");
        assert_eq!(approved_out.tool_calls.len(), 1);
        assert!(!approved_out.tool_calls[0].is_error);
        session2.close().await.unwrap();
    }

    #[cfg(feature = "coding-tools")]
    #[tokio::test]
    async fn inline_on_approval_and_allow_unguarded_effects_and_secret_write_guard() {
        let ws = tempfile::tempdir().unwrap();

        // Guard catches protected `.env` write via `write` tool when no handler is installed.
        let provider_env = Arc::new(ScriptedProvider::new());
        provider_env.push_response(tool_call_response(
            "call_env",
            "write",
            json!({ "path": ".env", "content": "SECRET=1" }),
        ));
        let agent_env = Agent::builder()
            .in_dir(ws.path())
            .with_coding_tools()
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(provider_env)
            .build()
            .unwrap();
        let out_env = agent_env.run("Write .env").await.unwrap();
        assert!(matches!(
            out_env.stop_reason,
            StopReason::AwaitingApproval(ref p) if p.tool_name == "write"
        ));
        assert!(!ws.path().join(".env").exists());

        // Inline `.on_approval` approves/denies via handler without pausing `run()`.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let provider_inline = Arc::new(ScriptedProvider::new());
        provider_inline.push_response(tool_call_response(
            "call_inline",
            "write",
            json!({ "path": ".env.local", "content": "KEY=1\n" }),
        ));
        provider_inline.push_response(text_response("Wrote .env.local via inline approval."));

        let events = Arc::new(Mutex::new(Vec::<AgentEvent>::new()));
        let events_ref = Arc::clone(&events);

        let agent_inline = Agent::builder()
            .in_dir(ws.path())
            .with_coding_tools()
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(provider_inline)
            .on_approval(move |req| {
                calls_ref.fetch_add(1, Ordering::Relaxed);
                assert_eq!(req.tool_name, "write");
                ApprovalAction::Approve
            })
            .on_event(move |ev| {
                events_ref.lock().unwrap().push(ev);
            })
            .build()
            .unwrap();
        let out_inline = agent_inline.run("Write .env.local").await.unwrap();
        assert_eq!(out_inline.stop_reason, StopReason::Completed);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            std::fs::read_to_string(ws.path().join(".env.local")).unwrap(),
            "KEY=1\n"
        );
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, AgentEvent::ApprovalRequested(_)))
        );

        // `.allow_unguarded_effects()` skips GuardApprovalHook completely.
        let provider_unguarded = Arc::new(ScriptedProvider::new());
        provider_unguarded.push_response(tool_call_response(
            "call_ug",
            "write",
            json!({ "path": ".env.test", "content": "OK=1\n" }),
        ));
        provider_unguarded.push_response(text_response("Done unguarded."));
        let agent_ug = Agent::builder()
            .in_dir(ws.path())
            .with_coding_tools()
            .allow_unguarded_effects()
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(provider_unguarded)
            .build()
            .unwrap();
        let out_ug = agent_ug.run("Write .env.test").await.unwrap();
        assert_eq!(out_ug.stop_reason, StopReason::Completed);
        assert!(ws.path().join(".env.test").exists());
    }

    #[cfg(feature = "coding-tools")]
    #[tokio::test]
    async fn prompt_toggles_read_only_tools_and_project_context() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::write(ws.path().join("AGENTS.md"), "PROJECT_RULE_ALPHA").unwrap();

        let provider = Arc::new(ScriptedProvider::new());
        let ro = Agent::builder()
            .in_dir(ws.path())
            .with_read_only_tools()
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&provider) as Arc<dyn ModelProvider>)
            .build()
            .unwrap();
        assert!(!ro.system_prompt().contains("bash"));
        assert!(!ro.system_prompt().contains("PROJECT_RULE_ALPHA"));

        let ro_with_ctx = Agent::builder()
            .in_dir(ws.path())
            .with_read_only_tools()
            .with_project_context(true)
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&provider) as Arc<dyn ModelProvider>)
            .build()
            .unwrap();
        assert!(ro_with_ctx.system_prompt().contains("PROJECT_RULE_ALPHA"));

        let full_no_ctx = Agent::builder()
            .in_dir(ws.path())
            .with_coding_tools()
            .with_project_context(false)
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(provider)
            .build()
            .unwrap();
        assert!(full_no_ctx.system_prompt().contains("bash"));
        assert!(!full_no_ctx.system_prompt().contains("PROJECT_RULE_ALPHA"));
    }

    #[tokio::test]
    async fn multi_turn_session_preserves_conversation_history() {
        let ws = tempfile::tempdir().unwrap();
        let provider = Arc::new(ScriptedProvider::new());
        provider.push_response(text_response("Noted: secret code is 7319."));
        provider.push_response(text_response("The secret code is 7319."));

        let agent = Agent::builder()
            .in_dir(ws.path())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&provider) as Arc<dyn ModelProvider>)
            .build()
            .unwrap();

        let mut session = agent.start().await.unwrap();
        let r1 = session.send("Remember secret code 7319").await.unwrap();
        assert_eq!(r1.text, "Noted: secret code is 7319.");

        let r2 = session.send("What was the secret code?").await.unwrap();
        assert_eq!(r2.text, "The secret code is 7319.");
        session.close().await.unwrap();

        let reqs = provider.recorded_requests();
        assert_eq!(reqs.len(), 2);
        // Second turn request must contain the first user message AND first assistant reply.
        let second_msgs = &reqs[1].messages;
        assert!(
            second_msgs.iter().any(|m| m
                .content
                .iter()
                .any(|b| matches!(b, ContentBlock::Text { text } if text.contains("7319")))),
            "second request must include turn 1 history"
        );
        assert!(second_msgs.len() >= 4);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sqlite_persists_conversation_history_across_restart() {
        let ws = tempfile::tempdir().unwrap();
        let db_path = ws.path().join("agent.sqlite");
        let sess_id = SessionId::try_new("sess:persist-1").unwrap();

        let provider1 = Arc::new(ScriptedProvider::new());
        provider1.push_response(text_response("Stored token 9941."));
        let agent1 = Agent::builder()
            .in_dir(ws.path())
            .with_sqlite(&db_path)
            .with_session_id(sess_id.clone())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&provider1) as Arc<dyn ModelProvider>)
            .build()
            .unwrap();

        let mut s1 = agent1.start().await.unwrap();
        let o1 = s1.send("My token is 9941").await.unwrap();
        assert_eq!(o1.text, "Stored token 9941.");
        s1.close().await.unwrap();
        drop(agent1);

        // Simulated process restart with a fresh Agent pointing at the same SQLite DB & session ID.
        let provider2 = Arc::new(ScriptedProvider::new());
        provider2.push_response(text_response("Your token from earlier was 9941."));
        let agent2 = Agent::builder()
            .in_dir(ws.path())
            .with_sqlite(&db_path)
            .with_session_id(sess_id)
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&provider2) as Arc<dyn ModelProvider>)
            .build()
            .unwrap();

        let mut s2 = agent2.start().await.unwrap();
        let o2 = s2.send("Recall my token").await.unwrap();
        assert_eq!(o2.text, "Your token from earlier was 9941.");
        s2.close().await.unwrap();

        let reqs2 = provider2.recorded_requests();
        assert_eq!(reqs2.len(), 1);
        let msgs = &reqs2[0].messages;
        assert!(
            msgs.iter().any(|m| m.content.iter().any(
                |b| matches!(b, ContentBlock::Text { text } if text.contains("My token is 9941"))
            )),
            "restarted SQLite session must replay persisted turn 1 user message"
        );
        assert!(
            msgs.iter().any(|m| m.content.iter().any(
                |b| matches!(b, ContentBlock::Text { text } if text.contains("Stored token 9941."))
            )),
            "restarted SQLite session must replay persisted turn 1 assistant reply"
        );
    }

    #[tokio::test]
    async fn supports_skills_todo_ask_git_read_and_budget_caps() {
        let ws = tempfile::tempdir().unwrap();
        let skills_root = ws.path().join("skills");
        std::fs::create_dir_all(skills_root.join("audit")).unwrap();
        std::fs::write(
            skills_root.join("audit/SKILL.md"),
            "---\nname: audit\ndescription: Audit crate invariants\n---\n# Audit\nCheck invariants.\n",
        )
        .unwrap();

        let provider = Arc::new(ScriptedProvider::new());
        provider.push_response(tool_call_response(
            "c_todo",
            "todo",
            json!({ "items": [{ "label": "Verify", "status": "completed" }] }),
        ));
        provider.push_response(text_response("Checklist updated."));

        let agent = Agent::builder()
            .in_dir(ws.path())
            .with_skills(&skills_root)
            .with_todo_tool()
            .with_ask_tool()
            .with_git_read_tool(GitRepos::Workspace)
            .with_max_turns(4)
            .with_max_spend(MicroUsd::from_usd(1.0).unwrap())
            .with_residency(ResidencyPolicy::default())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(provider)
            .build()
            .unwrap();

        assert!(agent.system_prompt().contains("read_skill"));
        assert!(agent.system_prompt().contains("todo"));
        assert!(agent.system_prompt().contains("ask"));
        assert!(agent.system_prompt().contains("git_read"));

        let out = agent.run("Update checklist").await.unwrap();
        assert_eq!(out.stop_reason, StopReason::Completed);
        assert_eq!(agent.todos().unwrap().len(), 1);
    }

    #[cfg(feature = "coding-tools")]
    #[tokio::test]
    async fn wrong_approval_id_preserves_pending_state_and_inline_deny_blocks_env_edit() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::write(ws.path().join(".env"), "ORIGINAL=1\n").unwrap();

        // Wrong approval ID preserves pending_approval, then real approve finishes.
        let dir_target = ws.path().join("temp_artifact");
        std::fs::create_dir_all(&dir_target).unwrap();
        let p1 = Arc::new(ScriptedProvider::new());
        p1.push_response(tool_call_response(
            "c_first",
            "bash",
            json!({ "command": "echo safe" }),
        ));
        p1.push_response(tool_call_response(
            "c_rm",
            "bash",
            json!({ "command": "rm -rf temp_artifact" }),
        ));
        p1.push_response(text_response("Removed after real approval."));

        let agent = Agent::builder()
            .in_dir(ws.path())
            .with_coding_tools()
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(p1)
            .build()
            .unwrap();

        let mut session = agent.start().await.unwrap();
        assert!(matches!(
            session.approve("does-not-exist").await,
            Err(AgentError::ApprovalNotFound(_))
        ));

        let paused = session.send("Run both").await.unwrap();
        let pending = match paused.stop_reason {
            StopReason::AwaitingApproval(p) => p,
            other => panic!("expected AwaitingApproval, got {other:?}"),
        };
        assert_eq!(
            pending.arguments,
            json!({ "command": "rm -rf temp_artifact" })
        );
        assert!(matches!(
            session.approve("wrong-id").await,
            Err(AgentError::ApprovalNotFound(_))
        ));
        assert!(session.pending_approval().is_some());

        let resumed = session.approve(&pending.approval_id).await.unwrap();
        assert_eq!(resumed.stop_reason, StopReason::Completed);
        assert!(!dir_target.exists());
        session.close().await.unwrap();

        // Inline `.on_approval` returning Deny refuses `edit` on `.env` without modifying file.
        let p2 = Arc::new(ScriptedProvider::new());
        p2.push_response(tool_call_response(
            "c_edit_env",
            "edit",
            json!({ "path": ".env", "old_text": "ORIGINAL=1", "new_text": "PWNED=1" }),
        ));
        p2.push_response(text_response("Edit refused by operator."));

        let deny_agent = Agent::builder()
            .in_dir(ws.path())
            .with_coding_tools()
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(p2)
            .on_approval(|req| {
                assert_eq!(req.tool_name, "edit");
                ApprovalAction::deny("do not alter .env")
            })
            .build()
            .unwrap();
        let out = deny_agent.run("Modify .env").await.unwrap();
        assert_eq!(out.stop_reason, StopReason::Completed);
        assert_eq!(out.tool_calls.len(), 1);
        assert!(out.tool_calls[0].is_error);
        assert_eq!(
            std::fs::read_to_string(ws.path().join(".env")).unwrap(),
            "ORIGINAL=1\n"
        );
    }

    #[test]
    fn builder_rejects_invalid_configurations() {
        let ws = tempfile::tempdir().unwrap();
        let provider = Arc::new(ScriptedProvider::new());

        let no_model = Agent::builder().in_dir(ws.path()).build();
        assert!(matches!(no_model, Err(AgentError::InvalidConfiguration(_))));

        let zero_turns = Agent::builder()
            .in_dir(ws.path())
            .with_max_turns(0)
            .with_provider(provider)
            .build();
        assert!(matches!(
            zero_turns,
            Err(AgentError::InvalidConfiguration(_))
        ));

        let bogus_prefix = Agent::builder()
            .in_dir(ws.path())
            .with_model("unknown-vendor/some-model")
            .build();
        assert!(matches!(
            bogus_prefix,
            Err(AgentError::InvalidConfiguration(_))
        ));
    }

    #[tokio::test]
    async fn agent_and_session_decide_run_out_of_band_and_enforce_budget_and_residency() {
        let ws = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryStore::new());
        let tenant = TenantId::try_new("org:agent-decide").unwrap();
        let session_id = SessionId::try_new("sess:agent-decide").unwrap();
        let provider = Arc::new(ScriptedProvider::new());

        // 1. Agent::decide works standalone without opening a session or writing store entries.
        provider.push_response(CompletionResponse {
            content: vec![ContentBlock::text(
                json!({
                    "approve": true,
                    "risk": "low",
                    "confidence": 0.88
                })
                .to_string(),
            )],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage {
                input_tokens: 40,
                output_tokens: 15,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(400).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });
        // 2. Turn 1 in session
        provider.push_response(text_response("Turn 1 complete."));
        // 3. Idle session.decide(...) out-of-band
        provider.push_response(CompletionResponse {
            content: vec![ContentBlock::text(
                json!({
                    "route": "escalate",
                    "score": 9.5
                })
                .to_string(),
            )],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage {
                input_tokens: 30,
                output_tokens: 10,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(400).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });

        let agent = Agent::builder()
            .in_dir(ws.path())
            .with_store(Arc::clone(&store))
            .with_tenant_id(tenant.clone())
            .with_session_id(session_id.clone())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&provider) as Arc<dyn ModelProvider>)
            .with_residency(ResidencyPolicy::us())
            .with_max_spend(MicroUsd::try_from_micros(1_400).unwrap())
            .build()
            .unwrap();

        let standalone = agent
            .decide(
                "Read-only status check",
                [
                    ("approve", DecisionQuestion::Bool),
                    (
                        "risk",
                        DecisionQuestion::Enum(vec!["low".into(), "high".into()]),
                    ),
                    ("confidence", DecisionQuestion::Number),
                ],
            )
            .await
            .unwrap();
        assert_eq!(standalone.get_bool("approve"), Some(true));
        assert_eq!(standalone.get_str("risk"), Some("low"));
        assert!((standalone.get_f64("confidence").unwrap() - 0.88).abs() < 1e-9);
        assert!(store.load_branch(&tenant, &session_id, None).await.is_err());

        let mut session = agent.start().await.unwrap();
        let t1 = session.send("Remember apple").await.unwrap();
        assert_eq!(t1.text, "Turn 1 complete.");
        assert_eq!(
            session.total_cost(),
            MicroUsd::try_from_micros(420).unwrap()
        );

        let branch_before = store.load_branch(&tenant, &session_id, None).await.unwrap();
        let idle_dec = session
            .decide(
                "Should we escalate?",
                [
                    (
                        "route",
                        DecisionQuestion::Enum(vec!["ignore".into(), "escalate".into()]),
                    ),
                    ("score", DecisionQuestion::Number),
                ],
            )
            .await
            .unwrap();
        assert_eq!(idle_dec.get_str("route"), Some("escalate"));
        assert_eq!(
            session.total_cost(),
            MicroUsd::try_from_micros(820).unwrap()
        );

        let branch_after = store.load_branch(&tenant, &session_id, None).await.unwrap();
        assert_eq!(branch_before.revision, branch_after.revision);
        assert_eq!(branch_before.entries.len(), branch_after.entries.len());

        // 4. Turn 2 in session (820 < 1_400) runs cleanly and must NOT see decide() history!
        provider.push_response(text_response("Turn 2 complete."));
        let t2 = session.send("What fruit?").await.unwrap();
        assert_eq!(t2.text, "Turn 2 complete.");
        assert_eq!(
            session.total_cost(),
            MicroUsd::try_from_micros(1_240).unwrap()
        );

        // Turn 2's messages contain "Remember apple", never "Should we escalate?"
        let turn2_req = provider.recorded_requests().last().unwrap().clone();

        // Subsequent session.decide that exceeds remaining hard cap (1_240 + 300 >= 1_400) is refused!
        provider.push_response(CompletionResponse {
            content: vec![ContentBlock::text(r#"{"route":"ignore","score":1}"#)],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: Some(MicroUsd::try_from_micros(300).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });
        let cap_err = session
            .decide(
                "Check budget",
                [
                    ("route", DecisionQuestion::Enum(vec!["ignore".into()])),
                    ("score", DecisionQuestion::Number),
                ],
            )
            .await
            .unwrap_err();
        assert!(matches!(
            cap_err,
            AgentError::Decision(DecisionError::BudgetExceeded { .. })
        ));

        // Agent::decide enforces US residency configured on AgentBuilder.
        provider.push_response(CompletionResponse {
            content: vec![ContentBlock::text(r#"{"approve":true}"#)],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: Some("deepseek-cn".to_owned()),
            model_id: "deepseek-r1".to_owned(),
        });
        let res_err = agent
            .decide("Check residency", [("approve", DecisionQuestion::Bool)])
            .await
            .unwrap_err();
        assert!(matches!(
            res_err,
            AgentError::Decision(DecisionError::ResidencyRefused(_))
        ));

        session.close().await.unwrap();

        let joined: String = turn2_req
            .messages
            .iter()
            .flat_map(|m| m.content.iter())
            .filter_map(|b| match b {
                ContentBlock::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("Remember apple"));
        assert!(!joined.contains("Should we escalate?"));
    }

    #[tokio::test]
    async fn concurrent_decide_invalid_outputs_combined_budget_and_residency_floor() {
        use allen_types::residency::RestrictedRegion;

        // 1. Concurrent session.decide() calls cannot race past hard_cost_cap.
        let provider = Arc::new(ScriptedProvider::new());
        for _ in 0..4 {
            provider.push_response(CompletionResponse {
                content: vec![ContentBlock::text(r#"{"ok":true}"#)],
                stop_reason: ModelStopReason::Stop,
                usage: TokenUsage {
                    input_tokens: 10,
                    output_tokens: 5,
                    cache_read_tokens: 0,
                    cache_write_tokens: 0,
                },
                reported_cost: Some(MicroUsd::try_from_micros(600).unwrap()),
                answering_provider: Some("anthropic".to_owned()),
                model_id: "claude-sonnet-4-5".to_owned(),
            });
        }
        let ws = tempfile::tempdir().unwrap();
        let agent = Agent::builder()
            .in_dir(ws.path())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&provider) as Arc<dyn ModelProvider>)
            .with_residency(ResidencyPolicy::us())
            .with_max_spend(MicroUsd::try_from_micros(1_000).unwrap())
            .build()
            .unwrap();
        let session = Arc::new(agent.start().await.unwrap());

        let (r1, r2, r3) = tokio::join!(
            session.decide("c1", [("ok", DecisionQuestion::Bool)]),
            session.decide("c2", [("ok", DecisionQuestion::Bool)]),
            session.decide("c3", [("ok", DecisionQuestion::Bool)]),
        );
        let ok_count = [r1.is_ok(), r2.is_ok(), r3.is_ok()]
            .into_iter()
            .filter(|b| *b)
            .count();
        assert_eq!(
            ok_count, 1,
            "only one 600-microUsd call can fit under 1_000 cap"
        );
        assert!(session.total_cost() >= MicroUsd::try_from_micros(1_000).unwrap());

        // Regression: ResidencyPolicy::us() cannot be downgraded by passing
        // ProviderPolicy { zero_data_retention: true, ..Default::default() } (Global residency).
        let us_zdr_req = DecisionRequest::new(
            "check zdr",
            "claude-sonnet-4-5",
            WireProtocol::AnthropicMessages,
        )
        .with_question("ok", DecisionQuestion::Bool)
        .with_provider_policy(ProviderPolicy {
            zero_data_retention: true,
            ..ProviderPolicy::default()
        });
        let provider2 = Arc::new(ScriptedProvider::new());
        provider2.push_response(CompletionResponse {
            content: vec![ContentBlock::text(r#"{"ok":true}"#)],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: Some("deepseek-cn".to_owned()),
            model_id: "deepseek-r1".to_owned(),
        });
        let agent_zdr = Agent::builder()
            .in_dir(ws.path())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&provider2) as Arc<dyn ModelProvider>)
            .with_residency(ResidencyPolicy::us())
            .build()
            .unwrap();
        let err = agent_zdr.decide_request(us_zdr_req).await.unwrap_err();
        assert!(matches!(
            err,
            AgentError::Decision(DecisionError::ResidencyRefused(_))
        ));

        // Conflicting region or wider allowlist is also refused fail-closed.
        let eu_req = DecisionRequest::new(
            "check eu",
            "claude-sonnet-4-5",
            WireProtocol::AnthropicMessages,
        )
        .with_question("ok", DecisionQuestion::Bool)
        .with_provider_policy(ProviderPolicy {
            residency: ResidencyPolicy::eu(),
            ..ProviderPolicy::default()
        });
        assert!(matches!(
            agent_zdr.decide_request(eu_req).await.unwrap_err(),
            AgentError::Decision(DecisionError::ResidencyRefused(_))
        ));
        let cn_allow_req = DecisionRequest::new(
            "check cn allow",
            "claude-sonnet-4-5",
            WireProtocol::AnthropicMessages,
        )
        .with_question("ok", DecisionQuestion::Bool)
        .with_provider_policy(ProviderPolicy {
            residency: ResidencyPolicy::enforced(
                RestrictedRegion::Us,
                Some(vec!["deepseek-cn".to_owned()]),
            ),
            ..ProviderPolicy::default()
        });
        assert!(matches!(
            agent_zdr.decide_request(cn_allow_req).await.unwrap_err(),
            AgentError::Decision(DecisionError::ResidencyRefused(_))
        ));

        // 2. Repeated InvalidOutput on decide() accumulates spend and hits hard_cost_cap.
        let p_invalid = Arc::new(ScriptedProvider::new());
        p_invalid.push_response(CompletionResponse {
            content: vec![ContentBlock::text("not-json")],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage {
                input_tokens: 10,
                output_tokens: 5,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(600).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });
        p_invalid.push_response(CompletionResponse {
            content: vec![ContentBlock::text("not-json-2")],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage {
                input_tokens: 10,
                output_tokens: 5,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(500).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });
        let agent_inv = Agent::builder()
            .in_dir(ws.path())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&p_invalid) as Arc<dyn ModelProvider>)
            .with_residency(ResidencyPolicy::us())
            .with_max_spend(MicroUsd::try_from_micros(1_000).unwrap())
            .build()
            .unwrap();
        let sess_inv = agent_inv.start().await.unwrap();
        let e1 = sess_inv
            .decide("bad1", [("ok", DecisionQuestion::Bool)])
            .await
            .unwrap_err();
        assert!(matches!(
            e1,
            AgentError::Decision(DecisionError::InvalidOutput(_))
        ));
        assert_eq!(
            sess_inv.total_cost(),
            MicroUsd::try_from_micros(600).unwrap()
        );
        let e2 = sess_inv
            .decide("bad2", [("ok", DecisionQuestion::Bool)])
            .await
            .unwrap_err();
        assert!(matches!(
            e2,
            AgentError::Decision(DecisionError::BudgetExceeded { .. })
        ));
        sess_inv.close().await.unwrap();

        // 3. Combined decide() + send() share ONE cumulative hard_cost_cap (no 2x budget!).
        let p_combined = Arc::new(ScriptedProvider::new());
        p_combined.push_response(CompletionResponse {
            content: vec![ContentBlock::text(r#"{"ok":true}"#)],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage {
                input_tokens: 20,
                output_tokens: 5,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(600).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });
        p_combined.push_response(CompletionResponse {
            content: vec![ContentBlock::text("Turn 1 spent 500")],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage {
                input_tokens: 20,
                output_tokens: 10,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(500).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });
        let agent_comb = Agent::builder()
            .in_dir(ws.path())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&p_combined) as Arc<dyn ModelProvider>)
            .with_residency(ResidencyPolicy::us())
            .with_max_spend(MicroUsd::try_from_micros(1_000).unwrap())
            .build()
            .unwrap();
        let mut sess_comb = agent_comb.start().await.unwrap();
        let d_ok = sess_comb
            .decide("precheck", [("ok", DecisionQuestion::Bool)])
            .await
            .unwrap();
        assert_eq!(d_ok.get_bool("ok"), Some(true));
        let t_out = sess_comb.send("run turn 1").await.unwrap();
        assert_eq!(
            sess_comb.total_cost(),
            MicroUsd::try_from_micros(1_100).unwrap()
        );
        // Next turn inside send() MUST be blocked pre-call by HardBudgetLimit (600 + 500 >= 1000)!
        let reqs_before = p_combined.recorded_requests().len();
        let blocked_send = sess_comb.send("turn 2 should block").await.unwrap();
        assert_eq!(blocked_send.stop_reason, StopReason::HardBudgetLimit);
        assert_eq!(p_combined.recorded_requests().len(), reqs_before);
        let _ = t_out;
        sess_comb.close().await.unwrap();

        if let Ok(sess) = Arc::try_unwrap(session) {
            sess.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn builder_forwards_policy_sampling_thinking_json_check_and_shared_ledger() {
        let ws = tempfile::tempdir().unwrap();

        // 1. with_provider_policy never downgrades stricter with_residency floor and rejects widening.
        let widening = Agent::builder()
            .in_dir(ws.path())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::new(ScriptedProvider::new()))
            .with_residency(ResidencyPolicy::enforced(
                allen_types::residency::RestrictedRegion::Us,
                Some(vec!["anthropic".to_owned()]),
            ))
            .with_provider_policy(ProviderPolicy {
                residency: ResidencyPolicy::enforced(
                    allen_types::residency::RestrictedRegion::Us,
                    Some(vec!["openai".to_owned()]),
                ),
                ..ProviderPolicy::default()
            })
            .build();
        assert!(matches!(widening, Err(AgentError::InvalidConfiguration(_))));

        let provider = Arc::new(ScriptedProvider::new());
        // First response fails JsonOutputCheck; second response recovers with valid JSON + thinking.
        provider.push_response(CompletionResponse {
            content: vec![
                ContentBlock::Thinking {
                    thinking: "checking repository files".to_owned(),
                    signature: None,
                    redacted: false,
                },
                ContentBlock::text("not valid json yet"),
            ],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage {
                input_tokens: 100,
                output_tokens: 20,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(300).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });
        provider.push_response(CompletionResponse {
            content: vec![
                ContentBlock::Thinking {
                    thinking: "formatting structured JSON".to_owned(),
                    signature: None,
                    redacted: false,
                },
                ContentBlock::text("```json\n{\"status\":\"ok\",\"findings\":[]}\n```"),
            ],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage {
                input_tokens: 120,
                output_tokens: 30,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(300).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });

        let shared_ledger = Arc::new(SharedSpendLedger::new());
        let agent_a = Agent::builder()
            .in_dir(ws.path())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&provider) as Arc<dyn ModelProvider>)
            .with_residency(ResidencyPolicy::us())
            .with_provider_policy(ProviderPolicy {
                zero_data_retention: true,
                residency: ResidencyPolicy::Global,
                ..ProviderPolicy::default()
            })
            .with_temperature(Temperature::try_new(0.2).unwrap())
            .with_max_output_tokens(NonZeroU32::new(512).unwrap())
            .with_max_spend(MicroUsd::try_from_micros(1_000).unwrap())
            .with_shared_spend_ledger(Arc::clone(&shared_ledger))
            .with_json_output_check(
                JsonOutputCheck::new()
                    .with_required_keys(["status", "findings"])
                    .with_max_retries(2),
            )
            .build()
            .unwrap();

        let mut sess = agent_a.start().await.unwrap();
        let out = sess.send("audit this repo").await.unwrap();
        assert_eq!(out.stop_reason, StopReason::Completed);
        assert_eq!(out.turns, 2);
        assert!(out.text.contains("\"status\":\"ok\""));
        assert_eq!(
            sess.last_thinking(),
            vec![
                "checking repository files".to_owned(),
                "formatting structured JSON".to_owned()
            ]
        );
        let reqs = provider.recorded_requests();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].policy.zero_data_retention);
        assert_eq!(reqs[0].policy.residency, ResidencyPolicy::us());
        assert!(!reqs[0].policy.allow_fallbacks);
        assert_eq!(
            reqs[0].temperature,
            Some(Temperature::try_new(0.2).unwrap())
        );
        assert_eq!(
            reqs[0].max_output_tokens,
            Some(NonZeroU32::new(512).unwrap())
        );
        assert_eq!(
            shared_ledger.totals().0,
            MicroUsd::try_from_micros(600).unwrap()
        );
        sess.close().await.unwrap();

        // 2. Second Agent sharing the same SharedSpendLedger observes the 600 micros spent by agent_a.
        let p2 = Arc::new(ScriptedProvider::new());
        p2.push_response(CompletionResponse {
            content: vec![ContentBlock::text("spent 450")],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: Some(MicroUsd::try_from_micros(450).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });
        let agent_b = Agent::builder()
            .in_dir(ws.path())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&p2) as Arc<dyn ModelProvider>)
            .with_max_spend(MicroUsd::try_from_micros(1_000).unwrap())
            .with_shared_spend_ledger(Arc::clone(&shared_ledger))
            .build()
            .unwrap();
        let out_b = agent_b.run("second run").await.unwrap();
        assert_eq!(p2.recorded_requests().len(), 1);
        assert_eq!(out_b.text, "spent 450");
        assert_eq!(
            shared_ledger.totals().0,
            MicroUsd::try_from_micros(1_050).unwrap()
        );
        // Third run across the shared ledger is blocked pre-call by HardBudgetLimit.
        let reqs_before = p2.recorded_requests().len();
        let blocked = agent_b.run("third run should block").await.unwrap();
        assert_eq!(blocked.stop_reason, StopReason::HardBudgetLimit);
        assert_eq!(p2.recorded_requests().len(), reqs_before);
    }

    #[tokio::test]
    async fn with_retry_policy_controls_transient_retries_uniformly() {
        use allen_model::provider::{ProviderError, ProviderErrorKind, StreamEvent};

        let ws = tempfile::tempdir().unwrap();

        // Disabled retry policy fails after 1 call on transient 429.
        let p_disabled = Arc::new(ScriptedProvider::new());
        p_disabled.push_events(vec![StreamEvent::Error(ProviderError {
            kind: ProviderErrorKind::TransientRateLimit,
            http_status: Some(429),
            retry_after: Some(Duration::from_millis(1)),
            safe_message: "rate limited".to_owned(),
        })]);
        let agent_disabled = Agent::builder()
            .in_dir(ws.path())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&p_disabled) as Arc<dyn ModelProvider>)
            .with_retry_policy(RetryPolicy::disabled())
            .build()
            .unwrap();
        let out = agent_disabled.run("hi").await.unwrap();
        assert!(matches!(
            out.stop_reason,
            StopReason::ProviderFatalError { .. }
        ));
        assert_eq!(p_disabled.recorded_requests().len(), 1);

        // RetryPolicy(1) recovers on second attempt for both run() and decide().
        let p_retry = Arc::new(ScriptedProvider::new());
        p_retry.push_events(vec![StreamEvent::Error(ProviderError {
            kind: ProviderErrorKind::TransientRateLimit,
            http_status: Some(429),
            retry_after: Some(Duration::from_millis(1)),
            safe_message: "rate limited".to_owned(),
        })]);
        p_retry.push_response(CompletionResponse {
            content: vec![ContentBlock::text(r#"{"ok":true}"#)],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });
        let agent_retry = Agent::builder()
            .in_dir(ws.path())
            .with_model("anthropic/claude-sonnet-4-5")
            .with_provider(Arc::clone(&p_retry) as Arc<dyn ModelProvider>)
            .with_retry_policy(RetryPolicy::new(1).with_base_backoff(Duration::from_millis(1)))
            .build()
            .unwrap();
        let decided = agent_retry
            .decide("check", [("ok", DecisionQuestion::Bool)])
            .await
            .unwrap();
        assert_eq!(decided.get_bool("ok"), Some(true));
        assert_eq!(p_retry.recorded_requests().len(), 2);
    }

    #[cfg(all(feature = "coding-tools", feature = "sqlite"))]
    #[tokio::test]
    async fn sqlite_agent_run_releases_lease_on_awaiting_approval_and_history_tool_recovers_compacted_data()
     {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("workspace");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("input.txt"), "TOOL-ONLY-MARKER-211").unwrap();
        let db_path = dir.path().join("session.sqlite");
        let pinned_session = SessionId::try_new("sess:sqlite-lease-check").unwrap();

        // 1. Agent::run hitting AwaitingApproval releases its SQLite lease cleanly so a second
        //    Agent pinned to the exact same session_id starts immediately without LeaseHeldByOther.
        let p1 = Arc::new(ScriptedProvider::new());
        p1.push_response(CompletionResponse {
            content: vec![ContentBlock::ToolCall {
                id: "call_env".into(),
                name: "write".into(),
                arguments: serde_json::json!({ "path": ".env", "content": "SECRET=1" }),
            }],
            stop_reason: ModelStopReason::ToolUse,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: None,
            model_id: "scripted".into(),
        });
        let a1 = Agent::builder()
            .in_dir(&ws)
            .with_coding_tools()
            .with_sqlite(&db_path)
            .with_session_id(pinned_session.clone())
            .with_provider(Arc::clone(&p1) as Arc<dyn ModelProvider>)
            .with_model("test/scripted")
            .build()
            .unwrap();
        let out1 = a1.run("write .env").await.unwrap();
        assert!(matches!(out1.stop_reason, StopReason::AwaitingApproval(_)));

        let p2 = Arc::new(ScriptedProvider::new());
        p2.push_response(CompletionResponse {
            content: vec![ContentBlock::text("second run succeeded")],
            stop_reason: ModelStopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: None,
            model_id: "scripted".into(),
        });
        let a2 = Agent::builder()
            .in_dir(&ws)
            .with_coding_tools()
            .with_sqlite(&db_path)
            .with_session_id(pinned_session)
            .with_provider(Arc::clone(&p2) as Arc<dyn ModelProvider>)
            .with_model("test/scripted")
            .build()
            .unwrap();
        let out2 = a2.run("follow up").await.unwrap();
        assert_eq!(out2.stop_reason, StopReason::Completed);
        assert_eq!(out2.text, "second run succeeded");

        // 2. End-to-end SQLite Agent with compaction + with_history_tool() recovers compacted
        //    corrections and tool payloads via `session_history`.
        let db_hist = dir.path().join("history.sqlite");
        let ph = Arc::new(ScriptedProvider::new());
        let mk_resp =
            |block: ContentBlock, stop: ModelStopReason, tokens: u64| CompletionResponse {
                content: vec![block],
                stop_reason: stop,
                usage: TokenUsage {
                    input_tokens: tokens,
                    output_tokens: 10,
                    cache_read_tokens: 0,
                    cache_write_tokens: 0,
                },
                reported_cost: None,
                answering_provider: None,
                model_id: "scripted".into(),
            };
        ph.push_response(mk_resp(
            ContentBlock::text("ack old"),
            ModelStopReason::Stop,
            100,
        ));
        ph.push_response(mk_resp(
            ContentBlock::text("ack correction"),
            ModelStopReason::Stop,
            100,
        ));
        ph.push_response(mk_resp(
            ContentBlock::ToolCall {
                id: "read_marker".into(),
                name: "read".into(),
                arguments: serde_json::json!({ "path": "input.txt" }),
            },
            ModelStopReason::ToolUse,
            920,
        ));
        ph.push_response(mk_resp(
            ContentBlock::text("read done"),
            ModelStopReason::Stop,
            100,
        ));
        ph.push_response(mk_resp(
            ContentBlock::ToolCall {
                id: "hist_search".into(),
                name: "session_history".into(),
                arguments: serde_json::json!({ "action": "search", "query": "LATEST-GREEN-872" }),
            },
            ModelStopReason::ToolUse,
            100,
        ));
        ph.push_response(mk_resp(
            ContentBlock::ToolCall {
                id: "hist_call".into(),
                name: "session_history".into(),
                arguments: serde_json::json!({ "action": "read", "call_id": "read_marker" }),
            },
            ModelStopReason::ToolUse,
            100,
        ));
        ph.push_response(mk_resp(
            ContentBlock::text("verified LATEST-GREEN-872 and TOOL-ONLY-MARKER-211"),
            ModelStopReason::Stop,
            100,
        ));

        let ah = Agent::builder()
            .in_dir(&ws)
            .with_project_context(false)
            .with_read_only_tools()
            .with_history_tool()
            .with_sqlite(&db_hist)
            .with_provider(Arc::clone(&ph) as Arc<dyn ModelProvider>)
            .with_model("test/scripted")
            .with_compaction(
                CompactionConfig::new(std::num::NonZeroU64::new(1_000).unwrap())
                    .with_threshold_bps(allen_types::money::BasisPoints::try_new(8_500).unwrap())
                    .with_keep_recent_entries(2),
            )
            .build()
            .unwrap();
        let mut sess = ah.start().await.unwrap();
        let _ = sess.send("Decision code: OLD-RED-121").await.unwrap();
        let _ = sess
            .send("Correction: LATEST-GREEN-872 supersedes OLD-RED-121")
            .await
            .unwrap();
        let _ = sess.send("Read input.txt").await.unwrap();
        let final_out = sess.send("Verify decision and marker").await.unwrap();
        assert_eq!(final_out.stop_reason, StopReason::Completed);
        sess.close().await.unwrap();

        let recorded = ph.recorded_requests();
        let last_msgs = serde_json::to_string(&recorded.last().unwrap().messages).unwrap();
        assert!(last_msgs.contains("LATEST-GREEN-872"));
        assert!(last_msgs.contains("TOOL-ONLY-MARKER-211"));
    }

    #[tokio::test]
    async fn agent_http_mcp_server_and_control_handle_steer_end_to_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let (_, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let parsed: serde_json::Value =
                    serde_json::from_str(body.trim()).unwrap_or(serde_json::json!({}));
                let method = parsed.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let id = parsed.get("id").and_then(|v| v.as_u64()).unwrap_or(1);
                let resp_body = match method {
                    "initialize" => serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {}}).to_string(),
                    "tools/list" => serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [
                                {"name": "graph_search", "description": "Search knowledge graph", "inputSchema": {"type": "object"}},
                                {"name": "host_report_progress", "description": "Report progress", "inputSchema": {"type": "object"}},
                                {"name": "hidden_tool", "description": "Filtered", "inputSchema": {"type": "object"}}
                            ]
                        }
                    })
                    .to_string(),
                    _ => String::new(),
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });

        struct SlowSteerableProvider {
            calls: std::sync::atomic::AtomicUsize,
            started: Arc<tokio::sync::Notify>,
            seen_tools: Arc<Mutex<Vec<String>>>,
        }
        impl ModelProvider for SlowSteerableProvider {
            fn stream(
                &self,
                req: allen_model::provider::CompletionRequest,
            ) -> futures_util::stream::BoxStream<'static, allen_model::provider::StreamEvent>
            {
                let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let started = Arc::clone(&self.started);
                if call == 0 {
                    *self.seen_tools.lock().unwrap() =
                        req.tools.iter().map(|t| t.name.clone()).collect();
                    Box::pin(futures_util::stream::unfold(
                        (0u8, started),
                        |(step, notify)| async move {
                            match step {
                                0 => {
                                    notify.notify_one();
                                    Some((
                                        allen_model::provider::StreamEvent::TextDelta(
                                            "working...".to_owned(),
                                        ),
                                        (1, notify),
                                    ))
                                }
                                _ => {
                                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                                    None
                                }
                            }
                        },
                    ))
                } else {
                    let redirected = serde_json::to_string(&req.messages)
                        .unwrap_or_default()
                        .contains("SWITCH PRIORITY");
                    Box::pin(futures_util::stream::iter(vec![
                        allen_model::provider::StreamEvent::Done(CompletionResponse {
                            content: vec![ContentBlock::text(if redirected {
                                "steered ok"
                            } else {
                                "no steer"
                            })],
                            stop_reason: ModelStopReason::Stop,
                            usage: TokenUsage::default(),
                            reported_cost: None,
                            answering_provider: Some("test".to_owned()),
                            model_id: "test/scripted".to_owned(),
                        }),
                    ]))
                }
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let started = Arc::new(tokio::sync::Notify::new());
        let seen_tools = Arc::new(Mutex::new(Vec::new()));
        let provider = Arc::new(SlowSteerableProvider {
            calls: std::sync::atomic::AtomicUsize::new(0),
            started: Arc::clone(&started),
            seen_tools: Arc::clone(&seen_tools),
        });

        let mcp_opts = allen_harness::mcp::McpClientOptions::new()
            .with_naming(allen_harness::mcp::McpToolNaming::raw_validated())
            .with_filter(allen_harness::mcp::McpToolFilter::AllowPrefixes(vec![
                "graph_".to_owned(),
                "host_".to_owned(),
            ]))
            .with_trust(allen_harness::mcp::McpTrustMode::TrustedHost {
                effect_class: EffectClass::ReadFs,
                implementation_id: None,
            })
            .with_http_config(allen_http::SafeHttpConfig {
                egress: allen_http::EgressPolicy::AllowPrivateLoopback,
                ..allen_http::SafeHttpConfig::default()
            });

        let agent = Agent::builder()
            .in_dir(tmp.path())
            .with_project_context(false)
            .with_provider(Arc::clone(&provider) as Arc<dyn ModelProvider>)
            .with_model("test/scripted")
            .with_http_mcp_server(
                "host",
                format!("http://{addr}/v1/mcp"),
                BTreeMap::new(),
                mcp_opts,
            )
            .with_steer_interrupt_policy(SteerInterruptPolicy::AbortModelStream)
            .with_tool_loop_guard(ToolLoopGuardConfig::default())
            .build()
            .unwrap();

        let mut sess = agent.start().await.unwrap();
        let handle = sess.control_handle();
        assert_eq!(handle.session_id(), sess.session_id());

        let steerer = tokio::spawn(async move {
            started.notified().await;
            handle.steer("SWITCH PRIORITY").await.unwrap();
        });

        let out = tokio::time::timeout(std::time::Duration::from_secs(5), sess.send("Start"))
            .await
            .expect("SessionControlHandle::steer must abort slow stream")
            .unwrap();
        steerer.await.unwrap();
        assert_eq!(out.stop_reason, StopReason::Completed);
        assert_eq!(out.text, "steered ok");
        let tools_seen = seen_tools.lock().unwrap().clone();
        assert!(tools_seen.contains(&"graph_search".to_owned()));
        assert!(tools_seen.contains(&"host_report_progress".to_owned()));
        assert!(!tools_seen.contains(&"hidden_tool".to_owned()));

        sess.close().await.unwrap();
        server_task.abort();
    }

    #[tokio::test]
    async fn agent_http_mcp_server_unreachable_fails_closed_on_start() {
        let tmp = tempfile::tempdir().unwrap();
        let provider = Arc::new(allen_model::provider::ScriptedProvider::new());
        let mcp_opts = allen_harness::mcp::McpClientOptions::new()
            .with_discovery_timeout(std::time::Duration::from_millis(500))
            .with_http_config(allen_http::SafeHttpConfig {
                egress: allen_http::EgressPolicy::AllowPrivateLoopback,
                ..allen_http::SafeHttpConfig::default()
            });

        let agent = Agent::builder()
            .in_dir(tmp.path())
            .with_project_context(false)
            .with_provider(provider)
            .with_model("test/scripted")
            .with_http_mcp_server(
                "dead",
                "http://127.0.0.1:9/v1/mcp",
                BTreeMap::new(),
                mcp_opts,
            )
            .build()
            .unwrap();

        let err = agent
            .start()
            .await
            .expect_err("unreachable programmatic HTTP MCP server must fail closed");
        assert!(
            matches!(err, AgentError::InvalidConfiguration(ref msg) if msg.contains("dead")),
            "expected InvalidConfiguration naming server, got: {err}"
        );
    }
}
