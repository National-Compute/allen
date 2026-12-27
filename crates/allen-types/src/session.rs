//! Durable session-tree entries, multimodal content blocks, multiplayer presence,
//! typed session commands, and execution run statuses.
//!
//! A session's history forms an append-only tree of [`SessionEntry`] nodes linked
//! by `parent_entry_id`. Clients mutate a session by sending idempotent
//! [`SessionCommand`] envelopes carrying a [`CommandId`], an optional
//! optimistic CAS [`SessionRevision`], and a [`SessionCommandBody`].
//!
//! All enums in this module serialize with explicit `serde` tags and
//! `snake_case` (or `lowercase` for [`ThinkingLevel`]) discriminators locked by
//! wire-format golden tests.
//!
//! # Examples
//!
//! ```rust
//! use allen_types::ids::{CommandId, SessionRevision};
//! use allen_types::session::{
//!     ContentBlock, InputBehavior, RunStatus, SessionCommand, SessionCommandBody,
//! };
//!
//! let cmd = SessionCommand {
//!     command_id: CommandId::try_new("cmd-1")?,
//!     expected_revision: Some(SessionRevision::from_u64(2)),
//!     origin: None,
//!     body: SessionCommandBody::Submit {
//!         behavior: InputBehavior::Start,
//!         blocks: vec![ContentBlock::text("Summarize the diff.")],
//!     },
//! };
//! let json = serde_json::to_string(&cmd)?;
//! let round_tripped: SessionCommand = serde_json::from_str(&json)?;
//! assert_eq!(round_tripped, cmd);
//!
//! let status: RunStatus = "waiting_approval".parse()?;
//! assert_eq!(status, RunStatus::WaitingApproval);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::ids::{CommandId, EntryId, RunId, SessionId, SessionRevision, TenantId};
use crate::money::{CostBasis, MicroUsd, TokenUsage};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use strum::VariantArray as _;
use thiserror::Error;

/// Execution mode governing a session's workspace isolation and role framing.
///
/// [`SessionMode::Code`] frames the assistant as an engineering assistant operating inside a
/// local workspace; [`SessionMode::Chat`] frames it as a conversational assistant in either a
/// private workspace or a team channel.
///
/// # Examples
///
/// ```rust
/// use allen_types::session::SessionMode;
///
/// assert_eq!(SessionMode::default(), SessionMode::Code);
/// assert_eq!(serde_json::to_string(&SessionMode::Code).unwrap(), "\"code\"");
/// assert_eq!(serde_json::to_string(&SessionMode::Chat).unwrap(), "\"chat\"");
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    /// Engineering session bound to a local workspace with code editing and process tools.
    #[default]
    Code,
    /// Conversational session running in a private workspace or team channel.
    Chat,
}

/// Extended-thinking effort budget requested from reasoning-capable model providers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThinkingLevel {
    /// Disables extended thinking output.
    #[default]
    Off,
    /// Requests minimal reasoning effort.
    Minimal,
    /// Requests low reasoning effort.
    Low,
    /// Requests balanced reasoning effort.
    Medium,
    /// Requests deep reasoning effort.
    High,
    /// Requests maximum reasoning effort supported by the model.
    Xhigh,
}

/// One typed element inside a user message or assistant turn.
///
/// Serializes with an internal `"type"` tag (`snake_case`).
///
/// `Debug` output names a thinking signature without its text.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    /// Plain UTF-8 text segment.
    Text {
        /// Text body.
        text: String,
    },
    /// Model reasoning trace emitted when extended thinking is enabled.
    Thinking {
        /// Plaintext reasoning content (empty when `redacted` is `true`).
        thinking: String,
        /// Opaque provider signature that returns the reasoning to the model that wrote it (Anthropic, OpenRouter, OpenAI Responses).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
        /// `true` when the provider withheld plaintext reasoning and supplied only an opaque signature.
        #[serde(default)]
        redacted: bool,
    },
    /// Inline or referenced image payload passed to vision-capable models.
    Image {
        /// MIME media type (for example `"image/png"`).
        media_type: String,
        /// Base64 data or opaque blob reference resolved at the provider boundary.
        data_ref: String,
    },
    /// Named file or document attachment referenced by a message.
    Attachment {
        /// Display filename of the attachment.
        name: String,
        /// MIME media type of the attachment.
        media_type: String,
        /// Base64 data or opaque blob reference resolved at the provider boundary.
        data_ref: String,
    },
    /// Tool invocation requested by the model during an assistant turn.
    ToolCall {
        /// Provider-assigned call identifier correlated with [`ContentBlock::ToolResult::call_id`].
        id: String,
        /// Registered tool name to invoke.
        name: String,
        /// JSON arguments supplied by the model for the tool call.
        arguments: serde_json::Value,
    },
    /// Tool output fed back to the model for a prior [`ContentBlock::ToolCall`].
    ToolResult {
        /// Identifier matching the originating [`ContentBlock::ToolCall::id`].
        call_id: String,
        /// Serialized text output produced by the tool.
        content: String,
        /// `true` when the tool failed or returned an error payload.
        is_error: bool,
    },
}

impl std::fmt::Debug for ContentBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text { text } => f.debug_struct("Text").field("text", text).finish(),
            Self::Thinking {
                thinking,
                signature,
                redacted,
            } => f
                .debug_struct("Thinking")
                .field("thinking", thinking)
                .field("signature", &signature.as_ref().map(|_| "[redacted]"))
                .field("redacted", redacted)
                .finish(),
            Self::Image {
                media_type,
                data_ref,
            } => f
                .debug_struct("Image")
                .field("media_type", media_type)
                .field("data_ref", data_ref)
                .finish(),
            Self::Attachment {
                name,
                media_type,
                data_ref,
            } => f
                .debug_struct("Attachment")
                .field("name", name)
                .field("media_type", media_type)
                .field("data_ref", data_ref)
                .finish(),
            Self::ToolCall {
                id,
                name,
                arguments,
            } => f
                .debug_struct("ToolCall")
                .field("id", id)
                .field("name", name)
                .field("arguments", arguments)
                .finish(),
            Self::ToolResult {
                call_id,
                content,
                is_error,
            } => f
                .debug_struct("ToolResult")
                .field("call_id", call_id)
                .field("content", content)
                .field("is_error", is_error)
                .finish(),
        }
    }
}

impl ContentBlock {
    /// Constructs a [`ContentBlock::Text`] variant from any string-like value.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_types::session::ContentBlock;
    ///
    /// let block = ContentBlock::text("hello");
    /// assert_eq!(block, ContentBlock::Text { text: "hello".to_owned() });
    /// ```
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text { text: text.into() }
    }
}

/// Delivery mode specifying how a submitted user message interacts with an active run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum InputBehavior {
    /// Start a fresh turn when the session is idle.
    Start,
    /// Inject guidance into the currently running turn at the next model boundary.
    Steer,
    /// Queue the message to run automatically after the current turn finishes.
    FollowUp,
}

/// Attribution naming the human, peer session, or system component that injected a message or command.
///
/// Serializes with an internal `"kind"` tag (`snake_case`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MessageOrigin {
    /// Originated from an authenticated human user.
    Human {
        /// Stable user identifier in the host authority.
        user_id: String,
        /// Human-readable display name at the time of submission.
        display_name: String,
    },
    /// Originated from another agent session (for example a delegated peer or reviewer).
    Session {
        /// Identifier of the sending session.
        session_id: SessionId,
        /// Human-readable role or agent label for the sending session.
        label: String,
    },
    /// Originated from an automated host component (for example a scheduler or guardrail).
    System {
        /// Component name describing the automated source.
        label: String,
    },
}

/// Active driver lease holder with write control over a multiplayer session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionDriver {
    /// Stable user identifier holding the driver lease.
    pub user_id: String,
    /// Human-readable display name of the driver.
    pub display_name: String,
    /// Unix epoch timestamp in milliseconds when this driver acquired the lease.
    pub acquired_at_ms: i64,
    /// Monotonic lease epoch incremented each time driver ownership changes.
    pub lease_epoch: u64,
}

/// Read-only participant attached to observe a multiplayer session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SessionWatcher {
    /// Stable user identifier of the connected watcher.
    pub user_id: String,
    /// Human-readable display name of the watcher.
    pub display_name: String,
    /// Unix epoch timestamp in milliseconds when the watcher connected.
    pub connected_at_ms: i64,
}

/// Binary human verdict on a pending approval request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    /// Approves the bound action to proceed.
    Approved,
    /// Refuses the bound action.
    Rejected,
}

impl ApprovalDecision {
    /// Returns `true` when this decision is [`ApprovalDecision::Approved`].
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_types::session::ApprovalDecision;
    ///
    /// assert!(ApprovalDecision::Approved.is_approved());
    /// assert!(!ApprovalDecision::Rejected.is_approved());
    /// ```
    #[must_use]
    pub const fn is_approved(self) -> bool {
        matches!(self, Self::Approved)
    }
}

/// Cryptographic and revision binding tying a human approval decision to one exact action.
///
/// Checking `request_revision` and `action_sha256` ensures an approval cannot be
/// replayed against a mutated action or a stale session state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalBinding {
    /// Unique identifier for the pending approval prompt.
    pub approval_id: String,
    /// Session revision at which the runtime emitted the approval request.
    pub request_revision: SessionRevision,
    /// Deterministic SHA-256 hex digest of the `ActionDescriptor` being approved.
    pub action_sha256: String,
}

/// Durable session-tree node payload persisted at turn, tool, approval, control, or compaction boundaries.
///
/// Serializes with an internal `"kind"` tag (`snake_case`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionEntryPayload {
    /// Message submitted by a user, peer session, or system component.
    UserMessage {
        /// Ordered multimodal content blocks forming the message.
        blocks: Vec<ContentBlock>,
        /// Optional attribution describing who submitted the message.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<MessageOrigin>,
        /// Optional delivery mode (`Start`, `Steer`, or `FollowUp`) used when admitted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delivery: Option<InputBehavior>,
    },
    /// Completed model turn together with its token usage and settled cost.
    AssistantTurn {
        /// Provider model identifier that generated this turn.
        model_id: String,
        /// Optional provider slug (for example `"anthropic"` or `"openai"`).
        provider: Option<String>,
        /// Ordered multimodal blocks produced by the model (text, thinking, tool calls).
        blocks: Vec<ContentBlock>,
        /// Provider stop reason string (for example `"end_turn"` or `"tool_use"`).
        stop_reason: String,
        /// Token counts reported for this turn.
        usage: TokenUsage,
        /// Settled monetary cost of this turn in exact integer [`MicroUsd`].
        cost: MicroUsd,
        /// Provenance explaining how `cost` was settled.
        cost_basis: CostBasis,
    },
    /// Persisted output of a single tool invocation.
    ToolResult {
        /// Identifier correlating this result with the model's [`ContentBlock::ToolCall::id`].
        call_id: String,
        /// Registered name of the tool that ran.
        tool_name: String,
        /// Rendered text output returned to the model.
        output_text: String,
        /// `true` when the tool exited with an error.
        is_error: bool,
        /// `true` when the runtime truncated `output_text` to respect context limits.
        truncated: bool,
    },
    /// Recorded human decision for an approval-gated action.
    HumanApproval {
        /// Revision and action-digest binding for the decided approval request.
        binding: ApprovalBinding,
        /// Stable identifier of the human actor who made the decision.
        actor_id: String,
        /// `true` when approved; `false` when rejected.
        approved: bool,
        /// Optional free-text rationale supplied by the approver.
        note: Option<String>,
    },
    /// Structured interactive dialog prompt emitted by a tool or workflow.
    DialogPrompt {
        /// Unique identifier correlating this prompt with a subsequent [`Self::DialogAnswer`].
        dialog_id: String,
        /// Schema-specific JSON prompt body presented to the human.
        payload: serde_json::Value,
    },
    /// Human response to a prior [`Self::DialogPrompt`].
    DialogAnswer {
        /// Identifier matching [`Self::DialogPrompt::dialog_id`].
        dialog_id: String,
        /// Stable identifier of the human actor who answered the dialog.
        actor_id: String,
        /// Structured JSON answer payload.
        payload: serde_json::Value,
    },
    /// Configuration checkpoint recording a switch to a new model and provider.
    ModelChange {
        /// Provider slug selected for subsequent turns.
        provider: String,
        /// Model identifier selected for subsequent turns.
        model_id: String,
    },
    /// Configuration checkpoint recording a change to [`ThinkingLevel`].
    ThinkingChange {
        /// New extended-thinking effort level.
        level: ThinkingLevel,
    },
    /// Context compaction checkpoint summarizing an ancestor prefix of the session tree.
    CompactionSummary {
        /// Inclusive boundary [`EntryId`] covered by `summary_text`.
        summarizes_up_to: EntryId,
        /// Condensed summary injected into future prompts in place of older entries.
        summary_text: String,
    },
    /// Extensible typed entry for product-specific state (for example `"allen:state:v1"`).
    Custom {
        /// Namespaced schema tag identifying the payload structure.
        custom_type: String,
        /// Arbitrary JSON body owned by the product layer.
        payload: serde_json::Value,
    },
}

/// One durable node in a session's append-only entry tree.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionEntry {
    /// Tenant scope owning this entry.
    pub tenant_id: TenantId,
    /// Session to which this entry belongs.
    pub session_id: SessionId,
    /// Unique identifier of this tree node.
    pub entry_id: EntryId,
    /// Parent node in the session tree, or `None` for a root entry.
    pub parent_entry_id: Option<EntryId>,
    /// Execution run that produced this entry, if associated with a run.
    pub run_id: Option<RunId>,
    /// Unix epoch timestamp in milliseconds supplied by the caller when persisting this entry.
    pub created_at_ms: i64,
    /// Typed durable payload stored at this node.
    pub payload: SessionEntryPayload,
}

/// Configuration or maintenance action applied to a session while idle or during opening.
///
/// Serializes with an internal `"control"` tag (`snake_case`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "control", rename_all = "snake_case")]
pub enum ControlAction {
    /// Switches the active provider and model identifier for future turns.
    SetModel {
        /// Provider slug (for example `"anthropic"`).
        provider: String,
        /// Model identifier recognized by `provider`.
        model_id: String,
    },
    /// Updates the extended-thinking effort level.
    SetThinking {
        /// Desired [`ThinkingLevel`].
        level: ThinkingLevel,
    },
    /// Restricts or updates the list of model-visible tool names allowed in the session.
    SetAllowedTools {
        /// Tool names to expose to the model (subject to the session's policy ceiling).
        tools: Vec<String>,
    },
    /// Sets one named session setting key to a JSON value.
    SetSetting {
        /// Setting key name.
        key: String,
        /// New JSON value for `key`.
        value: serde_json::Value,
    },
    /// Reloads session configuration, workspace instructions, and policy snapshots.
    Reload,
    /// Compacts older session history into a [`SessionEntryPayload::CompactionSummary`].
    Compact {
        /// Optional focus instructions guiding what the compaction summary preserves.
        #[serde(default)]
        custom_instructions: Option<String>,
    },
}

/// Idempotent client command envelope addressed to one session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionCommand {
    /// Caller-supplied deduplication identifier for receipt tracking and idempotent retry.
    pub command_id: CommandId,
    /// Optional optimistic CAS precondition; the runtime rejects the command if the session's current revision differs.
    pub expected_revision: Option<SessionRevision>,
    /// Optional attribution identifying the human, peer session, or system that issued the command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<MessageOrigin>,
    /// Typed operation to execute on the session.
    pub body: SessionCommandBody,
}

/// Operation carried inside a [`SessionCommand`].
///
/// Serializes with an internal `"kind"` tag (`snake_case`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionCommandBody {
    /// Opens a draft session and applies an initial ordered list of [`ControlAction`] steps.
    OpenAndConfigure {
        /// Initial control actions applied before admitting turns.
        controls: Vec<ControlAction>,
    },
    /// Submits a user message to start, steer, or queue behind a turn.
    Submit {
        /// Delivery mode controlling interaction with an active run.
        behavior: InputBehavior,
        /// Multimodal content blocks forming the user prompt.
        blocks: Vec<ContentBlock>,
    },
    /// Empties any queued follow-up messages waiting behind the active turn.
    ClearQueue,
    /// Applies one [`ControlAction`] to an open session.
    ApplyControl {
        /// Control operation to execute.
        control: ControlAction,
    },
    /// Submits a human approval or rejection for a pending action.
    DecideApproval {
        /// Revision and action-digest binding matching the pending request.
        binding: ApprovalBinding,
        /// Stable identifier of the human actor deciding the request.
        actor_id: String,
        /// `true` to approve execution; `false` to deny it.
        approved: bool,
        /// Optional rationale recorded alongside the decision.
        note: Option<String>,
    },
    /// Submits a human answer to an open interactive dialog prompt.
    AnswerDialog {
        /// Identifier matching the pending [`SessionEntryPayload::DialogPrompt::dialog_id`].
        dialog_id: String,
        /// Stable identifier of the human actor answering the dialog.
        actor_id: String,
        /// Structured JSON answer payload.
        payload: serde_json::Value,
    },
    /// Switches the session's active tree leaf to another [`EntryId`], bumping `branch_epoch`.
    SwitchLeaf {
        /// Target entry node to make the active branch tip.
        target_entry_id: EntryId,
    },
    /// Requests immediate cancellation of the active turn or wait state.
    PriorityStop {
        /// Optional human-readable cancellation reason.
        reason: Option<String>,
    },
    /// Permanently closes the session into [`crate::lifecycle::SessionLifecycleState::Closed`].
    Close,
}

/// Error returned by [`FromStr`] when parsing an unrecognized [`RunStatus`] string.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("unknown run status '{0}'")]
pub struct ParseRunStatusError(
    /// The unrecognized input string that failed to parse as a [`RunStatus`].
    pub String,
);

/// Persisted execution status of an agent run.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    strum::IntoStaticStr,
    strum::Display,
    strum::VariantArray,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum RunStatus {
    /// Run is durably queued and waiting for a worker lease.
    Queued,
    /// Worker holds a lease and is actively executing turns.
    Running,
    /// Run is paused awaiting a human approval or dialog response.
    WaitingApproval,
    /// Run was parked by a spend or policy guardrail and requires human intervention.
    Parked,
    /// Run finished successfully.
    Completed,
    /// Run terminated due to an unrecoverable error or hard limit.
    Failed,
    /// Run stopped in response to an explicit cancellation request.
    Cancelled,
}

impl RunStatus {
    /// Returns the canonical `snake_case` wire representation of this status.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// Parses a canonical `snake_case` string into a [`RunStatus`], returning `None` if unrecognized.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_types::session::RunStatus;
    ///
    /// assert_eq!(RunStatus::parse("running"), Some(RunStatus::Running));
    /// assert_eq!(RunStatus::parse("unknown"), None);
    /// ```
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::VARIANTS.iter().copied().find(|s| s.as_str() == value)
    }
}

impl FromStr for RunStatus {
    type Err = ParseRunStatusError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| ParseRunStatusError(s.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_status_display_and_from_str_roundtrip() {
        for status in [
            RunStatus::Queued,
            RunStatus::Running,
            RunStatus::WaitingApproval,
            RunStatus::Parked,
            RunStatus::Completed,
            RunStatus::Failed,
            RunStatus::Cancelled,
        ] {
            let rendered = status.to_string();
            assert_eq!(rendered, status.as_str());
            assert_eq!(rendered.parse::<RunStatus>().unwrap(), status);
        }
        assert!("bogus".parse::<RunStatus>().is_err());
    }

    #[test]
    fn approval_decision_helpers_and_wire_format() {
        assert!(ApprovalDecision::Approved.is_approved());
        assert!(!ApprovalDecision::Rejected.is_approved());
        assert_eq!(
            serde_json::to_value(ApprovalDecision::Approved).unwrap(),
            serde_json::json!("approved")
        );
        assert_eq!(
            serde_json::to_value(ApprovalDecision::Rejected).unwrap(),
            serde_json::json!("rejected")
        );
    }
}
