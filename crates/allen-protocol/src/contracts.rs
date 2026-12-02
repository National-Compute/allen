//! Wire contract types shared across the authority server, terminal client, and web gateway.
//!
//! These Rust definitions are the sole source of truth for the wire schema. Every opaque
//! identifier validates length (`1..=256`) and safe ASCII characters on construction, unsigned
//! [`Counter`] values serialize as canonical decimal strings so JavaScript cannot lose
//! precision, and [`Digest`] values enforce lowercase 64-character SHA-256 hex strings.
use serde::{Deserialize, Serialize};

macro_rules! ids {
    ($($(#[$meta:meta])* $name:ident),+ $(,)?) => {$(
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);
        impl $name {
            /// Validates that `value` is 1..=256 ASCII bytes starting with an alphanumeric
            /// character and containing only ASCII alphanumerics or `.`, `_`, `:`, `-`.
            ///
            /// # Errors
            ///
            /// Returns an error if `value` is empty, exceeds 256 bytes, or contains disallowed bytes.
            pub fn new(value: impl Into<String>) -> Result<Self, String> {
                let value = value.into();
                if value.is_empty() || value.len() > 256
                    || !value.as_bytes()[0].is_ascii_alphanumeric()
                    || !value.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
                { return Err("invalid opaque identity".into()); }
                Ok(Self(value))
            }
            /// Returns the validated identifier string slice.
            pub fn as_str(&self) -> &str { &self.0 }
        }
        impl TryFrom<String> for $name {
            type Error = String;
            fn try_from(value: String) -> Result<Self, Self::Error> { Self::new(value) }
        }
        impl From<$name> for String { fn from(value: $name) -> Self { value.0 } }
    )+};
}
ids!(
    /// Opaque tenant or organization namespace identifier.
    TenantId,
    /// Authenticated user or local-owner subject identifier.
    SubjectId,
    /// Unique identifier for a running native runtime instance.
    InstanceId,
    /// Unique identifier for a durable agent session.
    SessionId,
    /// Unique identifier for a connected client or gateway stream.
    ClientId,
    /// Monotonic identifier for a conversation branch epoch.
    BranchEpoch,
    /// Monotonic identifier for a session runtime activity epoch.
    ActivityEpoch,
    /// Identifier of the server process currently owning a session lease.
    OwnerId,
    /// Unique token identifying a single session ownership lease.
    LeaseId,
    /// Optional identifier grouping related turns or checklist items under one work unit.
    WorkId,
    /// Client-supplied idempotency identifier for one [`CommandEnvelope`].
    CommandId,
    /// Server-assigned identifier for one planned or dispatched side effect.
    EffectId,
    /// Server-assigned identifier for a pending human approval prompt.
    ApprovalId,
    /// Server-assigned identifier for a pending human question dialog.
    DialogId,
    /// Server-assigned identifier for a wait barrier.
    WaitId,
    /// Unique identifier for a single committed or live [`TranscriptEntry`].
    EntryId,
    /// Unique identifier for a stored session artifact.
    ArtifactId,
    /// Identifier naming a server fact projection stream (such as `"session:main"`).
    ProjectionId,
    /// Identifier of a server stream epoch used to detect restarts during replay.
    StreamEpoch,
    /// Startup-configured identifier naming one approved workspace directory.
    WorkspaceId,
    /// Identifier for a project associated with a session.
    ProjectId,
    /// Identifier for a conversation thread linked to a session.
    ConversationId,
    /// Identifier for an authenticated headless trigger event.
    TriggerId
);

impl std::borrow::Borrow<str> for WorkspaceId {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

/// Unsigned 64-bit counter serialized as a canonical decimal string so JavaScript cannot round it.
///
/// # Examples
///
/// ```
/// use allen_protocol::contracts::Counter;
///
/// let c = Counter::try_from("42".to_owned()).unwrap();
/// assert_eq!(c.next(), Some(Counter(43)));
/// assert!(Counter::try_from("042".to_owned()).is_err());
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct Counter(
    /// Underlying unsigned 64-bit counter value.
    pub u64,
);
impl Counter {
    /// Returns the next counter value, or `None` on `u64::MAX` overflow.
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}
impl TryFrom<String> for Counter {
    type Error = String;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.is_empty()
            || (value.len() > 1 && value.starts_with('0'))
            || !value.bytes().all(|c| c.is_ascii_digit())
        {
            return Err("expected canonical unsigned decimal string".into());
        }
        value
            .parse()
            .map(Self)
            .map_err(|_| "counter overflow".into())
    }
}
impl From<Counter> for String {
    fn from(value: Counter) -> Self {
        value.0.to_string()
    }
}

/// Validated lowercase 64-character hexadecimal SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct Digest(String);

impl Digest {
    /// Returns the validated 64-character lowercase hex digest slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Digest {
    type Error = String;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() != 64
            || !value
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err("expected lowercase SHA-256".into());
        }
        Ok(Self(value))
    }
}
impl From<Digest> for String {
    fn from(value: Digest) -> Self {
        value.0
    }
}

/// Major and minor wire protocol version negotiated during handshake and command admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProtocolVersion {
    /// Breaking wire protocol major version.
    pub major: u16,
    /// Backwards-compatible wire protocol minor version.
    pub minor: u16,
}

/// Current wire protocol version enforced by the authority daemon (`1.0`).
pub const VERSION: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

/// Full hierarchical scope fencing a session, branch, and activity epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// Tenant owning the session.
    pub tenant_id: TenantId,
    /// Active runtime instance identifier.
    pub instance_id: InstanceId,
    /// Target session identifier.
    pub session_id: SessionId,
    /// Active conversation branch epoch.
    pub branch_epoch: BranchEpoch,
    /// Active session activity epoch.
    pub activity_epoch: ActivityEpoch,
    /// Optional active work item identifier.
    pub work_id: Option<WorkId>,
}

/// Monotonically fenced ownership lease held by the server process running a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OwnerLease {
    /// Process-level owner identifier.
    pub owner_id: OwnerId,
    /// Unique lease identifier issued when the session was opened.
    pub lease_id: LeaseId,
    /// Monotonic fencing token incremented every time ownership transfers.
    pub fence: Counter,
}

/// Optimistic concurrency guard required on every mutating [`CommandEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CommandGuard {
    /// Expected session scope.
    pub scope: Scope,
    /// Expected session owner lease and fence.
    pub owner: OwnerLease,
    /// Expected durable session revision counter.
    pub revision: Counter,
    /// Expected active transcript branch leaf entry, if any.
    pub selected_leaf: Option<EntryId>,
    /// Expected SHA-256 digest of the session's active policy ceiling.
    pub policy_digest: Digest,
}

/// Position cursor used to resume a live subscription stream from retained [`Delta`] frames.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ReplayCursor {
    /// Projection stream identifier (for example `"session:main"`).
    pub projection_id: ProjectionId,
    /// Session scope bound to the stream.
    pub scope: Scope,
    /// Stream epoch identifying the live server instance.
    pub epoch: StreamEpoch,
    /// Sequence number of the last delta observed by the client.
    pub after_sequence: Counter,
}

/// Feature capability advertised in [`ServerWelcome`] and per-session [`Snapshot`]s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Capability {
    /// Stable capability name (such as `"submit"`, `"approval"`, or `"workspace"`).
    pub name: String,
    /// Capability schema version number.
    pub version: u16,
    /// Whether callers may currently invoke operations requiring this capability.
    pub available: bool,
    /// Human-readable explanation when `available` is `false`.
    pub reason: Option<String>,
}

/// Initial client handshake payload sent in [`crate::protocol::Request::Hello`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ClientHello {
    /// Protocol version requested by the client.
    pub version: ProtocolVersion,
    /// Caller-chosen identifier for this client connection.
    pub client_id: ClientId,
    /// Capability names the client requires the server to support.
    pub required_capabilities: Vec<String>,
    /// Optional cursor when reconnecting an existing subscription.
    pub resume: Option<ReplayCursor>,
}

/// Initial server handshake reply sent in [`crate::protocol::Response::Welcome`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ServerWelcome {
    /// Protocol version spoken by the server.
    pub version: ProtocolVersion,
    /// Capabilities available on this server instance.
    pub capabilities: Vec<Capability>,
    /// Maximum wire frame size in bytes enforced by the server.
    pub max_frame_bytes: Counter,
    /// Maximum transcript entries returned per history page.
    pub max_page_entries: Counter,
}

/// Adapter-reviewed display text carried on wire snapshots and deltas.
///
/// This wrapper performs no secret redaction or HTML/ANSI escaping; each rendering surface
/// must escape control sequences and markup for its own target medium.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct PublicText(
    /// Underlying UTF-8 display string.
    pub String,
);

/// Rendering format hint for a [`WireContentBlock::Text`] block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TextFormat {
    /// Literal unformatted text.
    Plain,
    /// GitHub-flavored Markdown text.
    Markdown,
}

/// Typed content segment inside a [`TranscriptEntry`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(rename = "ContentBlock"))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WireContentBlock {
    /// Plain or Markdown text segment.
    Text {
        /// Format hint describing how clients should render `text`.
        format: TextFormat,
        /// Display text content.
        text: PublicText,
    },
    /// Publicly shareable summary of model reasoning linked to a transcript entry.
    PublicThinkingSummary {
        /// Summarized reasoning text safe for display.
        text: PublicText,
        /// Originating transcript entry identifier.
        source: EntryId,
    },
    /// Reference to a tool call projected as a separate [`Fact::Tool`] record.
    Tool {
        /// Tool invocation identifier matching [`ToolView::invocation_id`].
        invocation_id: String,
    },
    /// Reference to a stored artifact projected as a [`Fact::Artifact`] record.
    Artifact {
        /// Artifact identifier matching [`ArtifactView::artifact_id`].
        artifact_id: ArtifactId,
    },
    /// Reference to a delegated worker run projected as a [`Fact::Delegated`] record.
    Delegated {
        /// Delegated worker instance identifier.
        instance_id: InstanceId,
        /// Delegated run identifier.
        run_id: String,
    },
    /// Placeholder for a native entry content kind not projected directly to clients.
    Unsupported {
        /// Native content discriminator string.
        native_kind: String,
    },
}

/// Speaker role of a [`TranscriptEntry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    /// Message authored by a human user or peer agent.
    User,
    /// Message produced by the assistant model.
    Assistant,
    /// Tool execution result message.
    Tool,
    /// Extension or system-defined custom transcript entry.
    Custom,
}

/// Single committed or live-streaming conversation entry projected to clients.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TranscriptEntry {
    /// Unique identifier of this entry.
    pub id: EntryId,
    /// Parent entry identifier on the session tree, or `None` for the root entry.
    pub parent_id: Option<EntryId>,
    /// Speaker role of this entry.
    pub role: MessageRole,
    /// Ordered content blocks belonging to this entry.
    pub content: Vec<WireContentBlock>,
    /// Optional structured sender provenance (human user, peer agent, or system).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<allen_types::session::MessageOrigin>,
    /// Delivery mode (`Start`, `Steer`, or `FollowUp`) recorded for user submissions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<WireInputBehavior>,
}

/// Completion status of a [`ChecklistRow`] item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ChecklistStatus {
    /// Step has not started.
    Pending,
    /// Step is actively being executed.
    InProgress,
    /// Step completed successfully.
    Done,
    /// Step cannot advance until a blocker is resolved.
    Blocked,
    /// Step was intentionally abandoned.
    Abandoned,
}

/// Single step in a session checklist ([`WorkflowView::todos`] or [`PlanView::steps`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ChecklistRow {
    /// Stable step identifier within the checklist.
    pub id: String,
    /// Concise description of the step.
    pub text: PublicText,
    /// Current completion status.
    pub status: ChecklistStatus,
    /// Optional phase or stage label grouping related steps.
    pub phase: Option<String>,
    /// Optional work identifier linked to this step.
    pub work_id: Option<WorkId>,
}

/// Active high-level workflow controller governing a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Controller {
    /// Standard interactive turn-by-turn controller.
    Ordinary,
    /// Autonomous multi-turn goal controller.
    Goal,
    /// Explicit plan-review-execute controller.
    Plan,
}

/// Execution status of an active [`GoalView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum GoalStatus {
    /// Goal loop is running.
    Active,
    /// Goal loop is paused awaiting user resumption.
    Paused,
    /// Goal loop is blocked on an external condition or error.
    Blocked,
    /// Goal loop stopped due to a provider usage or rate limit.
    UsageLimited,
    /// Goal loop stopped because it reached its configured token or spend budget.
    BudgetLimited,
}

/// Projection of an active autonomous goal inside [`WorkflowView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct GoalView {
    /// Unique goal identifier.
    pub id: String,
    /// Monotonic goal revision counter.
    pub revision: Counter,
    /// Human-readable goal statement.
    pub text: PublicText,
    /// Current lifecycle status of the goal.
    pub status: GoalStatus,
    /// Cumulative tokens spent on this goal, if tracked.
    pub tokens_used: Option<Counter>,
    /// Optional token ceiling configured for this goal.
    pub token_budget: Option<Counter>,
    /// Number of autonomous model turns executed so far.
    pub automatic_turns: Counter,
}

/// Lifecycle status of a structured [`PlanView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    /// Plan is being drafted and is not ready for approval.
    Draft,
    /// Plan is ready and waiting for human approval before execution.
    AwaitingApproval,
    /// Plan has been approved and is executing.
    Executing,
    /// All planned steps finished.
    Complete,
    /// Planning mode is disabled for this session.
    Disabled,
}

/// Projection of an active execution plan inside [`WorkflowView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PlanView {
    /// Unique plan identifier.
    pub id: String,
    /// Monotonic plan revision counter.
    pub revision: Counter,
    /// Current plan lifecycle status.
    pub status: PlanStatus,
    /// Human-readable plan body.
    pub text: PublicText,
    /// Ordered checklist rows representing discrete plan steps.
    pub steps: Vec<ChecklistRow>,
}

/// Projection of a wait condition blocking further workflow progress.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WaitView {
    /// Unique wait identifier.
    pub id: String,
    /// Monotonic wait revision counter.
    pub revision: Counter,
    /// Whether human input is required to clear this wait.
    pub human: bool,
    /// Whether the wait barrier is still active.
    pub pending: bool,
    /// Human-readable reason the session is waiting.
    pub reason: PublicText,
}

/// Aggregate workflow state published under [`Fact::Workflow`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WorkflowView {
    /// Active workflow controller mode, if set.
    pub controller: Option<Controller>,
    /// Top-level session objective text, if set.
    pub objective: Option<PublicText>,
    /// Live session checklist updated by `todo` or workflow controllers.
    pub todos: Vec<ChecklistRow>,
    /// Active autonomous goal state, if any.
    pub goal: Option<GoalView>,
    /// Active structured plan state, if any.
    pub plan: Option<PlanView>,
    /// Active wait barrier, if any.
    pub wait: Option<WaitView>,
    /// Whether policy restricts the session to read-only reporting.
    pub report_only: bool,
    /// Whether the session is quarantined from mutating side effects.
    pub quarantined: bool,
    /// Whether strict plan adherence is currently enforced.
    pub strict_plan_effective: bool,
    /// Whether cleanup or resource containment is pending.
    pub containment_pending: bool,
    /// Human-readable explanations for recent workflow policy decisions.
    pub decision_reasons: Vec<PublicText>,
}
/// Durable execution state of a planned or dispatched side effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(rename = "EffectState"))]
#[serde(rename_all = "snake_case")]
pub enum WireEffectState {
    /// Effect intent was durably recorded before dispatch.
    Prepared,
    /// Effect was claimed and dispatched to the runtime or tool.
    Dispatched,
    /// Effect finished and produced terminal observation evidence.
    Observed,
    /// Effect failed before performing any physical side effect.
    FailedBeforeDispatch,
    /// Outcome could not be verified after a crash or disconnect.
    Unknown,
}

/// Live or completed tool invocation projection published under [`Fact::Tool`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ToolView {
    /// Unique identifier for this tool call.
    pub invocation_id: String,
    /// Model request identifier that emitted this tool call, if known.
    pub source_request_id: Option<String>,
    /// Parent tool invocation identifier for nested tool calls, if any.
    pub parent_invocation_id: Option<String>,
    /// Canonical tool name.
    pub name: String,
    /// Optional SHA-256 digest pinning the tool's schema and implementation.
    pub implementation_digest: Option<Digest>,
    /// Durable effect identifier associated with this call, if tracked.
    pub effect_id: Option<EffectId>,
    /// Current lifecycle state of the tool call's effect.
    pub state: WireEffectState,
    /// Whether the tool completed with an error result, once known.
    pub is_error: Option<bool>,
    /// Structured JSON arguments passed to the tool, if exposed.
    pub input: Option<serde_json::Value>,
    /// Structured or text JSON output returned by the tool, once available.
    pub output: Option<serde_json::Value>,
    /// Identifiers of stored artifacts produced by this tool call.
    pub artifacts: Vec<ArtifactId>,
}

/// Delegated child worker or background resource projection published under [`Fact::Delegated`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DelegatedView {
    /// Runtime instance identifier of the delegated worker, if assigned.
    pub instance_id: Option<InstanceId>,
    /// Session owning this delegated resource, if distinct.
    pub owner_session_id: Option<SessionId>,
    /// Stable resource identifier within the session.
    pub resource_id: String,
    /// Delegated run identifier, if launched.
    pub run_id: Option<String>,
    /// Monotonic process epoch counter for the delegated worker.
    pub process_epoch: Option<Counter>,
    /// Current lifecycle state string (such as `"running"` or `"exited"`).
    pub process_state: String,
    /// Terminal run outcome label, once finished.
    pub run_outcome: Option<String>,
    /// Whether cleanup of the delegated process and its resources has been confirmed.
    pub cleanup_confirmed: Option<bool>,
    /// Final summary report returned by the delegated worker, if any.
    pub report: Option<PublicText>,
}

/// Cumulative model, token, and cost accounting published under [`Fact::Usage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UsageView {
    /// Active model provider name, if configured.
    pub provider: Option<String>,
    /// Active model identifier, if configured.
    pub model: Option<String>,
    /// Active thinking effort level, if configured.
    pub thinking_level: Option<String>,
    /// Cumulative prompt input tokens consumed.
    pub input_tokens: Option<Counter>,
    /// Cumulative completion output tokens generated.
    pub output_tokens: Option<Counter>,
    /// Cumulative prompt cache read tokens.
    pub cache_read_tokens: Option<Counter>,
    /// Cumulative prompt cache creation tokens.
    pub cache_write_tokens: Option<Counter>,
    /// Total tokens across all categories.
    pub total_tokens: Option<Counter>,
    /// Estimated token count of the current prompt context.
    pub context_tokens: Option<Counter>,
    /// Maximum context window size of the active model.
    pub context_window: Option<Counter>,
    /// Decimal USD string estimating session spend from the local pricing table.
    pub estimated_cost_usd: Option<String>,
    /// Decimal USD string reporting observed provider-billed spend, when supplied.
    pub billed_cost_usd: Option<String>,
}

/// Resolved profile settings snapshot published under [`Fact::Settings`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SettingsView {
    /// SHA-256 digest of the persisted settings object used for compare-and-swap writes.
    pub revision: Digest,
    /// Ordered list of editable and read-only setting descriptors.
    pub fields: Vec<SettingField>,
}

/// Single setting field inside [`SettingsView::fields`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SettingField {
    /// Dot-delimited setting key (such as `"model.id"` or `"guards.enabled"`).
    pub key: String,
    /// Human-readable field label.
    pub label: PublicText,
    /// JSON Schema describing valid values and UI metadata for this setting.
    pub schema: serde_json::Value,
    /// Current resolved setting value.
    pub value: serde_json::Value,
    /// Source that supplied `value` (such as `"default"` or `"profile"`).
    pub provenance: String,
    /// Whether the setting is locked against edits.
    pub locked: bool,
    /// Whether changing this setting requires restarting the session runtime.
    pub restart_required: bool,
    /// Display section heading grouping related fields, when provided by the settings service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// Human-readable help text describing the effect of this setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<PublicText>,
    /// Primitive or enum type name (`"boolean"`, `"integer"`, `"string"`, or `"enum"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Recommended UI editor widget (`"toggle"`, `"select"`, or `"number"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor: Option<String>,
    /// Allowed picker choices when `editor` is `"select"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<serde_json::Value>>,
    /// Marks a credential field that is never displayed or written through the settings UI.
    #[serde(default)]
    pub secret: bool,
}

/// Cryptographic binding tying a human approval decision to one exact pending effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(rename = "ApprovalBinding"))]
#[serde(deny_unknown_fields)]
pub struct WireApprovalBinding {
    /// Unique identifier for this pending approval prompt.
    pub approval_id: ApprovalId,
    /// Durable effect identifier gated on this approval.
    pub effect_id: EffectId,
    /// Session guard active when the approval was requested.
    pub guard: CommandGuard,
    /// Revision at which the approval request was issued.
    pub request_revision: Counter,
    /// SHA-256 digest of the canonical tool action awaiting approval.
    pub action_digest: Digest,
}

/// Cryptographic binding tying human dialog answers to one exact pending question set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DialogBinding {
    /// Unique identifier for this pending dialog prompt.
    pub dialog_id: DialogId,
    /// Session guard active when the dialog was requested.
    pub guard: CommandGuard,
    /// Monotonic revision of the dialog request.
    pub revision: Counter,
    /// SHA-256 digest of the canonicalized [`Question`] list.
    pub questions_digest: Digest,
}

/// Active interactive human prompt published under [`Fact::Dialog`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum DialogView {
    /// Guarded action paused for a human [`Decision::Allow`] or [`Decision::Deny`].
    Approval {
        /// Exact binding echoed in [`CommandBody::DecideApproval`].
        binding: WireApprovalBinding,
        /// Human-readable description of the guarded command or write target.
        summary: PublicText,
    },
    /// Structured `ask` dialog paused for human [`Answer`] submissions.
    Questions {
        /// Exact binding echoed in [`CommandBody::AnswerDialog`].
        binding: DialogBinding,
        /// Ordered list of questions presented to the user.
        questions: Vec<Question>,
    },
    /// Fallback indicating the worker opened a prompt that cannot be answered remotely.
    NativeOnly {
        /// Human-readable explanation of why remote resolution is unavailable.
        reason: PublicText,
    },
}

/// Single structured question presented inside [`DialogView::Questions`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Question {
    /// Stable question identifier matched by [`Answer::question_id`].
    pub id: String,
    /// Question text displayed to the user.
    pub prompt: PublicText,
    /// Predefined selectable choices; empty for free-text questions.
    pub options: Vec<String>,
    /// Whether the user may provide a custom answer outside `options`.
    pub allow_other: bool,
}

/// Metadata for a stored session artifact published under [`Fact::Artifact`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ArtifactView {
    /// Unique artifact identifier.
    pub artifact_id: ArtifactId,
    /// SHA-256 digest of the artifact bytes.
    pub digest: Digest,
    /// MIME media type (such as `"text/plain"` or `"image/png"`).
    pub media_type: String,
    /// Artifact byte length.
    pub bytes: Counter,
    /// Human-readable display label.
    pub label: PublicText,
    /// Whether clients can download the artifact payload.
    pub download_available: bool,
}

/// Coarse execution phase of a session's runtime task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RuntimePhase {
    /// No turn is executing and the session is ready for input.
    Idle,
    /// The session is starting its runtime or applying a control change.
    Preparing,
    /// An agent turn (model streaming or tool execution) is actively running.
    Running,
    /// Execution is paused waiting on a human approval or question dialog.
    Waiting,
    /// Cancellation has been requested and the active turn is unwinding.
    Stopping,
    /// The session is reconciling unresolved effects after interruption or restart.
    Reconciling,
}

/// Runtime lifecycle and settlement summary published under [`Fact::Runtime`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RuntimeView {
    /// Command ID of the last admitted user turn start; independent of native activity epochs.
    #[serde(default)]
    pub user_run_id: Option<CommandId>,
    /// Current runtime execution phase.
    pub phase: RuntimePhase,
    /// Structured outer lifecycle state separating setup and control transitions from active turns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_state: Option<allen_types::lifecycle::SessionLifecycleState>,
    /// Whether the underlying runtime has settled with no in-flight inference or tools.
    pub native_settled: bool,
    /// Whether a priority stop has been requested for the active run.
    pub stop_requested: bool,
    /// Effects whose terminal outcome has not yet been confirmed.
    pub unresolved_effects: Vec<EffectId>,
    /// Whether all external processes and leases have confirmed clean teardown.
    pub cleanup_confirmed: bool,
}
impl RuntimeView {
    /// Derives [`allen_types::lifecycle::SessionLifecycleState`] from `(phase, native_started)`
    /// so setup states (`Draft`, `Opening`, `ApplyingControl`) remain distinct from active turns.
    pub fn derive_lifecycle_state(
        phase: &RuntimePhase,
        native_started: bool,
    ) -> allen_types::lifecycle::SessionLifecycleState {
        use allen_types::lifecycle::{SessionLifecycleState as S, TurnState as T};
        if !native_started {
            return match phase {
                RuntimePhase::Preparing => S::Opening,
                _ => S::Draft,
            };
        }
        match phase {
            RuntimePhase::Idle => S::Ready(T::Idle),
            RuntimePhase::Preparing | RuntimePhase::Reconciling => S::Ready(T::ApplyingControl),
            RuntimePhase::Running => S::Ready(T::Running),
            RuntimePhase::Waiting => S::Ready(T::Waiting),
            RuntimePhase::Stopping => S::Ready(T::Stopping),
        }
    }

    /// Returns the explicit [`RuntimeView::lifecycle_state`] when populated, or derives it
    /// from [`RuntimeView::phase`] and `native_started`.
    pub fn lifecycle_state(
        &self,
        native_started: bool,
    ) -> allen_types::lifecycle::SessionLifecycleState {
        self.lifecycle_state
            .unwrap_or_else(|| Self::derive_lifecycle_state(&self.phase, native_started))
    }
}

/// Active tools, commands, models, and thinking levels published under [`Fact::Catalog`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeCatalogView {
    /// Monotonic catalog revision counter.
    pub revision: Counter,
    /// Tools declared in this session's registry.
    pub tools: Vec<ToolDescriptor>,
    /// Slash commands declared in this session.
    pub commands: Vec<CommandDescriptor>,
    /// Models currently selectable for this session.
    pub models: Vec<ModelDescriptor>,
    /// Reasoning effort levels supported by the active model.
    pub thinking_levels: Vec<String>,
}

/// Tool entry inside [`NativeCatalogView::tools`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ToolDescriptor {
    /// Canonical tool name.
    pub name: String,
    /// Human-readable display label.
    pub label: PublicText,
    /// Short summary of what the tool does.
    pub description: PublicText,
    /// JSON Schema describing accepted tool arguments.
    pub input_schema: serde_json::Value,
    /// Whether the tool is enabled for this session.
    pub active: bool,
    /// Whether the model may invoke the tool in the current state.
    pub callable: bool,
}

/// Slash-command entry inside [`NativeCatalogView::commands`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CommandDescriptor {
    /// Command name without a leading slash.
    pub name: String,
    /// Short description of the command's behavior.
    pub description: PublicText,
    /// Whether the command is supported only in the local native console.
    pub native_only: bool,
}

/// Model entry inside [`NativeCatalogView::models`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ModelDescriptor {
    /// Provider name (such as `"anthropic"`, `"openai"`, or `"openrouter"`).
    pub provider: String,
    /// Provider-scoped model identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: PublicText,
    /// Maximum context window size in tokens.
    pub context_window: Counter,
}

/// Full model record returned by [`crate::protocol::Request::ModelCatalog`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CatalogModelEntry {
    /// Provider name.
    pub provider: String,
    /// Provider-scoped model identifier.
    pub id: String,
    /// Combined `"<provider>/<id>"` selection string used by settings and controls.
    pub spec: String,
    /// Human-readable model name.
    pub name: PublicText,
    /// Whether the model supports explicit reasoning / thinking effort levels.
    pub reasoning: bool,
    /// Maximum context window size in tokens.
    pub context_window: Counter,
    /// Maximum output tokens per completion.
    pub max_tokens: Counter,
}

/// Model catalog response payload for [`crate::protocol::Response::ModelCatalog`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ModelCatalogView {
    /// Available models sorted by provider and ID.
    pub models: Vec<CatalogModelEntry>,
    /// Whether the catalog includes entries synced from upstream provider APIs.
    pub synced: bool,
}

/// Per-provider outcome recorded during [`crate::protocol::Request::SyncModelCatalog`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProviderSyncOutcome {
    /// Provider name that was queried.
    pub provider: String,
    /// Whether syncing this provider succeeded.
    pub ok: bool,
    /// Number of models fetched from this provider.
    pub fetched: Counter,
    /// Error message when `ok` is `false`.
    pub error: Option<String>,
}

/// Aggregate result returned by [`crate::protocol::Response::ModelCatalogSynced`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ModelCatalogSyncResult {
    /// Updated model catalog after merging synced provider entries.
    pub catalog: ModelCatalogView,
    /// Individual sync status for each queried provider.
    pub results: Vec<ProviderSyncOutcome>,
}
/// Ingress source of a queued or delivered [`InputView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum InputSource {
    /// Submitted interactively by a user client.
    Interactive,
    /// Submitted programmatically via RPC.
    Rpc,
    /// Injected by a session extension or hook.
    Extension,
    /// Scheduled by a managed background task or trigger.
    ManagedTask,
}

/// Queue delivery stage of an [`InputView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum InputStage {
    /// Validated and admitted by the server.
    Accepted,
    /// Queued pending the next turn or steering boundary.
    Queued,
    /// Committed into the transcript and delivered to the model.
    Delivered,
    /// Cleared from the queue before delivery.
    Cleared,
}

/// Queued or recently delivered user input published under [`Fact::Input`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct InputView {
    /// Unique identifier for this submitted input.
    pub input_id: String,
    /// Channel that originated the input.
    pub source: InputSource,
    /// Current delivery stage.
    pub stage: InputStage,
    /// Whether the input is eligible for delivery at the next boundary.
    pub eligible: bool,
    /// Committed transcript entry ID once delivered, if any.
    pub message_entry_id: Option<EntryId>,
    /// Delivery behavior (`Start`, `Steer`, or `FollowUp`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior: Option<WireInputBehavior>,
    /// Display preview of the queued input text, if exposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<PublicText>,
    /// Attributed sender origin for multiplayer sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<allen_types::session::MessageOrigin>,
}

/// Live multiplayer presence and Driver lease state published under [`Fact::Presence`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PresenceView {
    /// User currently holding the exclusive session Driver lease, if any.
    pub driver: Option<allen_types::session::SessionDriver>,
    /// All human subscribers currently attached to this session stream.
    pub watchers: Vec<allen_types::session::SessionWatcher>,
}

/// Keyed state record stored in [`Snapshot::facts`] and incrementally updated in [`Delta::upserts`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FactRecord {
    /// Typed fact identifier (for example `"runtime"`, `"entry:<id>"`, or `"tool:<id>"`).
    pub id: String,
    /// Typed fact payload.
    pub fact: Fact,
}

/// Discriminated union of all state projections published by a session actor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Fact {
    /// Checklist, goal, plan, wait, and policy state.
    Workflow(WorkflowView),
    /// Committed conversation transcript entry.
    Entry(TranscriptEntry),
    /// Transient streaming entry kept separate from committed transcript pagination.
    LiveEntry(TranscriptEntry),
    /// Live or completed tool invocation state.
    Tool(ToolView),
    /// Delegated child worker or managed resource state.
    Delegated(DelegatedView),
    /// Cumulative token and spend metrics.
    Usage(UsageView),
    /// Profile settings snapshot and revision.
    Settings(SettingsView),
    /// Available tools, commands, models, and thinking levels.
    Catalog(NativeCatalogView),
    /// Queued or delivered user prompt state.
    Input(InputView),
    /// Pending human approval or structured question dialog.
    Dialog(DialogView),
    /// Stored artifact metadata.
    Artifact(ArtifactView),
    /// Session execution phase, settlement flags, and unresolved effects.
    Runtime(RuntimeView),
    /// Observed native runtime identity and branch leaf.
    NativeState(NativeStateView),
    /// Full native console compatibility snapshot.
    NativeConsole(Box<crate::native_console::NativeConsoleSnapshot>),
    /// Embedded transcript history page.
    HistoryPage(Box<crate::native_history::NativeHistoryPage>),
    /// Live multiplayer Driver and watcher presence.
    Presence(PresenceView),
}

/// Closed set of fact kinds published by the authority.
///
/// [`FactKind::ALL`] lists every variant, [`Fact::kind`] maps each [`Fact`] arm
/// exhaustively to its [`FactKind`], and the serde tag matches the JSON `kind` field
/// read by clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactKind {
    /// Discriminant for [`Fact::Workflow`].
    Workflow,
    /// Discriminant for [`Fact::Entry`].
    Entry,
    /// Discriminant for [`Fact::LiveEntry`].
    LiveEntry,
    /// Discriminant for [`Fact::Tool`].
    Tool,
    /// Discriminant for [`Fact::Delegated`].
    Delegated,
    /// Discriminant for [`Fact::Usage`].
    Usage,
    /// Discriminant for [`Fact::Settings`].
    Settings,
    /// Discriminant for [`Fact::Catalog`].
    Catalog,
    /// Discriminant for [`Fact::Input`].
    Input,
    /// Discriminant for [`Fact::Dialog`].
    Dialog,
    /// Discriminant for [`Fact::Artifact`].
    Artifact,
    /// Discriminant for [`Fact::Runtime`].
    Runtime,
    /// Discriminant for [`Fact::NativeState`].
    NativeState,
    /// Discriminant for [`Fact::NativeConsole`].
    NativeConsole,
    /// Discriminant for [`Fact::HistoryPage`].
    HistoryPage,
    /// Discriminant for [`Fact::Presence`].
    Presence,
}

impl FactKind {
    /// Exhaustive list of every [`FactKind`] published on the wire.
    pub const ALL: [FactKind; 16] = [
        FactKind::Workflow,
        FactKind::Entry,
        FactKind::LiveEntry,
        FactKind::Tool,
        FactKind::Delegated,
        FactKind::Usage,
        FactKind::Settings,
        FactKind::Catalog,
        FactKind::Input,
        FactKind::Dialog,
        FactKind::Artifact,
        FactKind::Runtime,
        FactKind::NativeState,
        FactKind::NativeConsole,
        FactKind::HistoryPage,
        FactKind::Presence,
    ];
}

impl Fact {
    /// Returns the [`FactKind`] tag corresponding to this [`Fact`] variant.
    pub fn kind(&self) -> FactKind {
        match self {
            Fact::Workflow(_) => FactKind::Workflow,
            Fact::Entry(_) => FactKind::Entry,
            Fact::LiveEntry(_) => FactKind::LiveEntry,
            Fact::Tool(_) => FactKind::Tool,
            Fact::Delegated(_) => FactKind::Delegated,
            Fact::Usage(_) => FactKind::Usage,
            Fact::Settings(_) => FactKind::Settings,
            Fact::Catalog(_) => FactKind::Catalog,
            Fact::Input(_) => FactKind::Input,
            Fact::Dialog(_) => FactKind::Dialog,
            Fact::Artifact(_) => FactKind::Artifact,
            Fact::Runtime(_) => FactKind::Runtime,
            Fact::NativeState(_) => FactKind::NativeState,
            Fact::NativeConsole(_) => FactKind::NativeConsole,
            Fact::HistoryPage(_) => FactKind::HistoryPage,
            Fact::Presence(_) => FactKind::Presence,
        }
    }
}

/// Observed native runtime identity, epochs, and branch leaf published under [`Fact::NativeState`].
///
/// These values reflect observations reported by the runtime rather than client-supplied claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeStateView {
    /// Identifier of the running native runtime instance.
    pub runtime_id: String,
    /// Native session identifier.
    pub session_id: String,
    /// Current branch epoch identifier.
    pub branch_epoch: String,
    /// Current activity epoch identifier.
    pub activity_epoch: String,
    /// Optional active work identifier.
    pub work_id: Option<String>,
    /// Observed durable session revision counter.
    pub revision: Counter,
    /// Publication sequence counter at the time of this observation.
    pub publication_sequence: Counter,
    /// Currently selected transcript tree leaf ID, if any.
    pub selected_leaf: Option<String>,
}

/// Complete point-in-time state of a session returned by [`crate::protocol::Response::Snapshot`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// Protocol version used to encode this snapshot.
    pub version: ProtocolVersion,
    /// Current optimistic concurrency guard to attach to subsequent commands.
    pub guard: CommandGuard,
    /// Stream replay cursor positioned at this snapshot.
    pub cursor: ReplayCursor,
    /// Capabilities currently available on this session.
    pub capabilities: Vec<Capability>,
    /// All active [`FactRecord`] projections for the session.
    pub facts: Vec<FactRecord>,
}

/// Incremental state transition advancing a subscriber from `from` to `to`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Delta {
    /// Replay cursor immediately preceding this delta.
    pub from: ReplayCursor,
    /// Replay cursor immediately following this delta (`after_sequence == from.after_sequence + 1`).
    pub to: ReplayCursor,
    /// Session guard revision prior to applying this delta.
    pub base_revision: Counter,
    /// Updated [`CommandGuard`] active after applying this delta.
    pub next_guard: CommandGuard,
    /// Upserts keyed by typed fact identity; deletion is explicit via `removed_fact_ids`, never inferred from omission.
    pub upserts: Vec<FactRecord>,
    /// Typed fact IDs explicitly deleted by this transition.
    pub removed_fact_ids: Vec<String>,
}

/// Reason why a subscription stream cannot resume incrementally and must reset to a fresh [`Snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ResetReason {
    /// Client's last sequence fell behind the server's retained delta window.
    RetentionExpired,
    /// Server restarted or rotated its [`StreamEpoch`].
    EpochChanged,
    /// Session scope, owner lease, or projection identity changed.
    ScopeChanged,
    /// Expected and observed sequence numbers or revisions did not advance contiguously.
    SequenceGap,
    /// Client requested an unsupported wire protocol version.
    VersionUnsupported,
    /// Subscriber fell behind its bounded channel capacity and was dropped.
    SlowSubscriber,
}

/// Reset notification instructing a subscriber to discard cached state and reload a [`Snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Reset {
    /// Specific reason incremental replay could not proceed.
    pub reason: ResetReason,
    /// Current server cursor to use after fetching a new snapshot.
    pub snapshot_cursor: ReplayCursor,
    /// Current durable revision of the session.
    pub snapshot_revision: Counter,
}

/// How [`CommandBody::Submit`] schedules a user prompt relative to any active turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(rename = "InputBehavior"))]
#[serde(rename_all = "snake_case")]
pub enum WireInputBehavior {
    /// Starts a new turn immediately when the session is idle.
    Start,
    /// Injects mid-turn steering feedback at the next safe tool/model boundary.
    Steer,
    /// Queues a follow-up turn to run automatically after the current turn settles.
    FollowUp,
}

/// Binary human verdict for a guarded tool approval request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Permits the paused tool action to execute.
    Allow,
    /// Blocks the paused tool action and returns a denial to the model.
    Deny,
}

/// Runtime control command dispatched via [`CommandBody::NativeControl`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum NativeControl {
    /// Switches the session's active model provider and model ID.
    Model {
        /// Target provider name.
        provider: String,
        /// Target provider-scoped model ID.
        model: String,
    },
    /// Changes the reasoning effort level (`"off"`, `"minimal"`, `"low"`, `"medium"`, `"high"`, `"xhigh"`).
    Thinking {
        /// Target thinking effort level name.
        level: String,
    },
    /// Replaces the subset of enabled tool names for this session.
    Tools {
        /// Tool names to keep active.
        names: Vec<String>,
    },
    /// Sets or resets the per-run assistant turn limit for this session (`1..=64`, `None` resets to `64`).
    MaxTurns {
        /// Optional maximum assistant turns per submitted run (`None` resets to default `64`).
        max_turns: Option<u32>,
    },
    /// Updates or resets one profile setting using compare-and-swap on `settings_revision`.
    Setting {
        /// Setting key from [`SettingsView::fields`].
        key: String,
        /// New JSON value, or `None` to reset the key to its default.
        value: Option<serde_json::Value>,
        /// Expected SHA-256 digest of `settings.json`.
        settings_revision: Digest,
    },
    /// Renames the session's display title.
    Rename {
        /// New session title.
        name: String,
    },
    /// Triggers manual context compaction on the conversation history.
    Compact {
        /// Optional custom instructions guiding the compaction summary.
        instructions: Option<String>,
    },
    /// Reloads profile instructions, skills, and model catalog into the runtime.
    Reload,
    /// Clears all queued steering and follow-up inputs without aborting the active turn.
    ClearQueue,
    /// Invokes an explicit admitted native command without falling through to a normal prompt.
    Command {
        /// Admitted native command name.
        name: String,
        /// Raw command argument text.
        arguments: String,
    },
}

/// Mutating session command carried inside [`CommandEnvelope::body`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum CommandBody {
    /// Transitions a draft session to open and initializes its runtime.
    OpenSession,
    /// Submits a user message to start, steer, or queue a follow-up turn.
    Submit {
        /// User message text.
        text: String,
        /// Scheduling behavior relative to any active turn.
        behavior: WireInputBehavior,
    },
    /// Cancels an active turn ahead of queued ordinary commands.
    PriorityStop {
        /// Expected [`RuntimeView::user_run_id`] of the turn being stopped.
        expected_user_run_id: Option<CommandId>,
    },
    /// Resolves a pending [`DialogView::Approval`] prompt.
    DecideApproval {
        /// Exact approval binding captured from the active dialog fact.
        binding: WireApprovalBinding,
        /// Human verdict (`Allow` or `Deny`).
        decision: Decision,
    },
    /// Resolves a pending [`DialogView::Questions`] prompt.
    AnswerDialog {
        /// Exact dialog binding captured from the active dialog fact.
        binding: DialogBinding,
        /// One answer per question in the active dialog.
        answers: Vec<Answer>,
    },
    /// Applies a [`NativeControl`] change such as model switching, settings, or compaction.
    NativeControl(NativeControl),
    /// Persists an unsent composer draft guarded by `draft_revision`.
    SaveDraft {
        /// Draft text to persist.
        text: String,
        /// Expected current `draft_revision` counter.
        draft_revision: Counter,
    },
    /// Claims the multiplayer Driver lease for the calling user.
    TakeControl,
    /// Releases the multiplayer Driver lease if held by the calling user.
    ReleaseControl,
    /// Appends a passive attributed note to the session transcript without triggering a turn.
    AppendNote {
        /// Note body text.
        text: String,
    },
    /// Closes the session and shuts down its runtime.
    CloseSession,
}

/// Single answer paired with a [`Question::id`] inside [`CommandBody::AnswerDialog`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// Identifier of the question being answered.
    pub question_id: String,
    /// Selected option value or free-text answer string.
    pub value: String,
}

/// Idempotent, guarded command submission envelope sent via [`crate::protocol::Request::Command`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CommandEnvelope {
    /// Wire protocol version (`VERSION`).
    pub version: ProtocolVersion,
    /// Client connection identifier submitting the command.
    pub client_id: ClientId,
    /// Unique idempotency identifier for this command within the session.
    pub command_id: CommandId,
    /// Expected authority guard verified during preflight and durable admission.
    pub expected: CommandGuard,
    /// Command payload to execute.
    pub body: CommandBody,
}

/// Durable settlement phase of an admitted or rejected [`WireCommandReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ReceiptPhase {
    /// Command passed preflight and its receipt and planned effects were persisted.
    Prepared,
    /// Command failed preflight or authorization checks and was durably rejected.
    Rejected,
    /// Command finished executing and produced terminal completion evidence.
    Completed,
    /// Command outcome could not be verified after an interruption or crash.
    Unknown,
}

/// Durable idempotency receipt returned for every submitted [`CommandEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(rename = "CommandReceipt"))]
#[serde(deny_unknown_fields)]
pub struct WireCommandReceipt {
    /// Command identifier echoed from the originating [`CommandEnvelope`].
    pub command_id: CommandId,
    /// SHA-256 digest of the canonical command envelope for retry conflict detection.
    pub request_digest: Digest,
    /// Authenticated subject that submitted the command.
    pub subject: SubjectId,
    /// Session scope under which the command was evaluated.
    pub scope: Scope,
    /// Durable session revision recorded when the command was admitted or rejected.
    pub admitted_revision: Counter,
    /// Current settlement phase of the command.
    pub phase: ReceiptPhase,
    /// Effect identifiers planned for this command.
    pub effects: Vec<EffectId>,
    /// Evidence identifiers or refusal markers recorded alongside the receipt.
    pub evidence_ids: Vec<String>,
}

/// Coarse lifecycle state of a session in the authority catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycle {
    /// Session metadata exists on disk but no runtime turn has started yet.
    Draft,
    /// Session is open for interactive commands and streaming turns.
    Open,
    /// Session is permanently closed to new mutating work.
    Closed,
}

/// Execution mode governing a session's workspace isolation and toolset (`"code"` or `"chat"`).
///
/// Re-exported from [`allen_types::session::SessionMode`].
pub use allen_types::session::SessionMode;

/// Summary row representing one session in [`crate::protocol::Response::Catalog`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SessionCatalogEntry {
    /// Tenant owning the session.
    pub tenant_id: TenantId,
    /// Unique session identifier.
    pub session_id: SessionId,
    /// Active runtime instance identifier, once initialized.
    pub instance_id: Option<InstanceId>,
    /// Approved workspace identifier bound to the session.
    pub workspace_id: WorkspaceId,
    /// Execution mode (`Code` or `Chat`); defaults to `Code` when omitted.
    #[serde(default)]
    pub workspace_mode: SessionMode,
    /// Human-readable session title.
    pub title: PublicText,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: Counter,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub updated_at_ms: Counter,
    /// Current coarse lifecycle state (`Draft`, `Open`, or `Closed`).
    pub lifecycle: SessionLifecycle,
    /// Current durable session revision counter.
    pub revision: Counter,
    /// Current unsent draft compare-and-swap revision counter.
    pub draft_revision: Counter,
    /// Most recently saved unsent composer draft text.
    pub unsent_draft: String,
    /// Native session identifier once the first native entry is committed, or `None` before then.
    pub native_session_id: Option<String>,
    /// Parent session identifier when this session was spawned as a child.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<SessionId>,
}

/// Core session wire message union used to generate the standalone contract schema.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WireMessage {
    /// Client handshake message.
    Hello(ClientHello),
    /// Server handshake acknowledgment.
    Welcome(ServerWelcome),
    /// Full session state snapshot.
    Snapshot(Box<Snapshot>),
    /// Incremental session delta.
    Delta(Box<Delta>),
    /// Stream reset notification.
    Reset(Reset),
    /// Guarded client command submission.
    Command(Box<CommandEnvelope>),
    /// Durable command receipt.
    Receipt(WireCommandReceipt),
    /// Session catalog listing.
    Catalog(Vec<SessionCatalogEntry>),
}

/// Generates the JSON Schema for [`WireMessage`].
///
/// # Examples
///
/// ```
/// use allen_protocol::contracts::wire_schema;
///
/// let schema = wire_schema();
/// let json = serde_json::to_value(&schema).expect("valid schema JSON");
/// assert_eq!(json["title"], "WireMessage");
/// ```
#[cfg(feature = "schemars")]
#[cfg_attr(docsrs, doc(cfg(feature = "schemars")))]
pub fn wire_schema() -> schemars::Schema {
    schemars::schema_for!(WireMessage)
}
