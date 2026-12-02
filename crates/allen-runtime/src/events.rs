//! Ephemeral, secret-free runtime events, sinks, and turn-loop outcome summaries.
//!
//! [`SessionRuntime`](crate::SessionRuntime) streams lifecycle transitions, text and thinking
//! deltas, tool progress, budget snapshots, and command settlements through [`RuntimeEvent`] and
//! [`EventSink`] without writing per-delta rows to durable [`allen_types::session::SessionEntry`]
//! storage. Producers must ensure every emitted event omits raw API keys and credentials.
//!
//! # Examples
//!
//! ```rust
//! use allen_runtime::events::RuntimeEvent;
//! use allen_types::ids::{ScopeEpochs, SessionRevision};
//! use allen_types::lifecycle::{SessionLifecycleState, TurnState};
//!
//! let event = RuntimeEvent::LifecycleChanged {
//!     state: SessionLifecycleState::Ready(TurnState::Running),
//!     revision: SessionRevision::from_u64(4),
//!     epochs: ScopeEpochs::new(1, 2),
//! };
//! let value = serde_json::to_value(&event)?;
//! assert_eq!(value["event"], "lifecycle_changed");
//! assert_eq!(value["revision"], 4);
//! # Ok::<(), serde_json::Error>(())
//! ```

use crate::turn_fsm::TurnStopReason;
use allen_model::provider::CompletionResponse;
use allen_policy::spend::BudgetSnapshot;
use allen_types::ids::{CommandId, ScopeEpochs, SessionRevision};
use allen_types::lifecycle::{CommandSettlement, SessionLifecycleState};
use allen_types::session::ApprovalBinding;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

/// Secret-free live event emitted by an agent runtime during session and turn execution.
///
/// Serializes with an internal `"event"` tag (`snake_case`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RuntimeEvent {
    /// Emitted whenever the session advances its outer [`SessionLifecycleState`].
    LifecycleChanged {
        /// New lifecycle state after the transition.
        state: SessionLifecycleState,
        /// Durable session revision after the transition committed.
        revision: SessionRevision,
        /// Updated branch and activity epochs for stream synchronization.
        epochs: ScopeEpochs,
    },
    /// Emitted when an idempotent [`allen_types::session::SessionCommand`] reaches a settlement status.
    CommandSettled {
        /// Identifier of the settled command.
        command_id: CommandId,
        /// Whether the command was admitted, completed, or rejected.
        settlement: CommandSettlement,
        /// Session revision observed at settlement time.
        revision: SessionRevision,
    },
    /// Incremental assistant text chunk streamed from the model provider.
    TextDelta {
        /// UTF-8 text fragment to append to the active assistant message buffer.
        delta: String,
    },
    /// Incremental extended-thinking chunk streamed from the model provider.
    ThinkingDelta {
        /// UTF-8 reasoning fragment to append to the active thinking buffer.
        delta: String,
    },
    /// Signals that a transient provider stream attempt failed and is restarting cleanly.
    ///
    /// UI projections must discard any partial text or thinking buffered for
    /// the failed attempt when they receive this event.
    StreamReset,
    /// Secret-safe notice emitted when a provider turn terminates with a fatal error.
    ProviderError {
        /// Sanitized error summary safe to display to end users and store in audit logs.
        message: String,
    },
    /// Emitted immediately before executing a tool call requested by the model.
    ToolStarted {
        /// Provider-assigned identifier for this tool invocation.
        call_id: String,
        /// Registered name of the tool being invoked.
        tool_name: String,
        /// JSON arguments passed to the tool.
        #[serde(default)]
        input: serde_json::Value,
    },
    /// Emitted once a tool invocation completes or fails.
    ToolFinished {
        /// Identifier matching the preceding [`Self::ToolStarted::call_id`].
        call_id: String,
        /// Registered name of the tool matching the preceding [`Self::ToolStarted::tool_name`].
        #[serde(default)]
        tool_name: String,
        /// `true` when the tool exited with an error.
        is_error: bool,
        /// Rendered text output returned by the tool.
        #[serde(default)]
        output_text: String,
    },
    /// Emitted when execution pauses for a human approval decision.
    ApprovalRequested {
        /// Revision and action-digest binding that the human approval must echo back.
        binding: ApprovalBinding,
        /// Plain-language description of the gated action awaiting review.
        summary: String,
    },
    /// Emitted when a tool or workflow pauses for a structured human dialog answer.
    DialogRequested {
        /// Unique identifier correlating the prompt with a subsequent [`allen_types::session::SessionCommandBody::AnswerDialog`].
        dialog_id: String,
        /// Schema-specific JSON prompt body to render.
        payload: serde_json::Value,
    },
    /// Emitted whenever committed or reserved spend changes mid-run.
    BudgetUpdated {
        /// Latest evaluated [`BudgetSnapshot`].
        budget: BudgetSnapshot,
    },
    /// Emitted at the end of one model/tool turn within a multi-turn run.
    TurnCompleted {
        /// One-based index of the turn that just completed.
        turn: u32,
        /// Evaluated [`BudgetSnapshot`] after settling this turn's cost.
        budget: BudgetSnapshot,
    },
    /// Terminal event emitted once an entire run reaches a [`TurnStopReason`].
    RunCompleted {
        /// Terminal reason explaining why the run stopped.
        stop_reason: TurnStopReason,
        /// Total number of turns completed during the run.
        turns: u32,
        /// Final evaluated [`BudgetSnapshot`] for the run.
        budget: BudgetSnapshot,
    },
}

/// Non-blocking sink for ephemeral [`RuntimeEvent`] updates emitted during session execution.
///
/// [`SessionRuntime`](crate::SessionRuntime) emits lifecycle transitions, streaming text and
/// thinking deltas, tool start/finish notifications, budget updates, approval/dialog requests,
/// and command settlements through this trait without writing per-delta rows to the
/// [`allen_store::AgentStore`]. Implementations should return promptly and avoid blocking the
/// async runtime executor.
///
/// # Examples
///
/// ```rust
/// use allen_runtime::events::RuntimeEvent;
/// use allen_runtime::{CollectingEventSink, EventSink};
///
/// let sink = CollectingEventSink::new();
/// sink.emit(RuntimeEvent::TextDelta {
///     delta: "hello".to_owned(),
/// });
/// let events = sink.snapshot();
/// assert_eq!(events.len(), 1);
/// assert!(matches!(
///     &events[0],
///     RuntimeEvent::TextDelta { delta } if delta == "hello"
/// ));
/// ```
pub trait EventSink: Send + Sync {
    /// Receives a single ephemeral [`RuntimeEvent`] emitted by
    /// [`SessionRuntime`](crate::SessionRuntime).
    fn emit(&self, event: RuntimeEvent);
}

/// [`EventSink`] that discards every [`RuntimeEvent`].
///
/// Installed by default on [`SessionRuntimeBuilder`](crate::SessionRuntimeBuilder) when callers
/// do not attach a custom sink.
pub struct NoopEventSink;

impl EventSink for NoopEventSink {
    fn emit(&self, _event: RuntimeEvent) {}
}

/// Thread-safe in-memory [`EventSink`] that records every emitted [`RuntimeEvent`] in order.
///
/// Intended for tests, local projections, and batch callers that inspect events after a run.
#[derive(Default)]
pub struct CollectingEventSink {
    events: Mutex<Vec<RuntimeEvent>>,
}

impl CollectingEventSink {
    /// Creates an empty [`CollectingEventSink`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned snapshot of all [`RuntimeEvent`] values recorded so far, in emission
    /// order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<RuntimeEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl EventSink for CollectingEventSink {
    fn emit(&self, event: RuntimeEvent) {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
    }
}

/// Summary of a completed or interrupted turn loop returned by
/// [`SessionRuntime::run_once`](crate::SessionRuntime::run_once) and
/// [`SessionRuntime::serve_session_with_outcome`](crate::SessionRuntime::serve_session_with_outcome).
#[derive(Clone, Debug)]
pub struct RunOutcome {
    /// Terminal reason the turn loop exited (for example `Completed`, `MaxTurns`,
    /// `HardBudgetLimit`, `WallClockLimit`, `Cancelled`, or `ProviderFatalError`).
    pub stop_reason: TurnStopReason,
    /// Last non-aborted [`CompletionResponse`] received from the model during the run, if any.
    pub final_response: Option<CompletionResponse>,
    /// Cumulative spend, token usage, and budget verdict after the final turn settled.
    pub budget: BudgetSnapshot,
    /// Number of assistant turns committed during this turn loop (excluding blank-first restarts).
    pub turns: u32,
    /// Number of blank-first-reply restarts consumed before counting the first completed turn.
    pub blank_restarts: u8,
}

#[cfg(test)]
mod tests {
    use super::RuntimeEvent;

    #[test]
    fn tool_finished_round_trips_with_tool_name() {
        let event = RuntimeEvent::ToolFinished {
            call_id: "call_1".into(),
            tool_name: "read".into(),
            is_error: false,
            output_text: "contents".into(),
        };
        let encoded = serde_json::to_value(&event).expect("serialize ToolFinished");
        assert_eq!(
            encoded,
            serde_json::json!({
                "event": "tool_finished",
                "call_id": "call_1",
                "tool_name": "read",
                "is_error": false,
                "output_text": "contents"
            })
        );
        let decoded: RuntimeEvent =
            serde_json::from_value(encoded).expect("deserialize ToolFinished");
        assert_eq!(decoded, event);
    }

    #[test]
    fn tool_finished_deserializes_when_tool_name_is_omitted() {
        let legacy: RuntimeEvent = serde_json::from_value(serde_json::json!({
            "event": "tool_finished",
            "call_id": "call_legacy",
            "is_error": true,
            "output_text": "failed"
        }))
        .expect("deserialize legacy ToolFinished without tool_name");
        assert_eq!(
            legacy,
            RuntimeEvent::ToolFinished {
                call_id: "call_legacy".into(),
                tool_name: String::new(),
                is_error: true,
                output_text: "failed".into(),
            }
        );

        let minimal: RuntimeEvent = serde_json::from_value(serde_json::json!({
            "event": "tool_finished",
            "call_id": "call_minimal",
            "is_error": false
        }))
        .expect("deserialize minimal ToolFinished without tool_name or output_text");
        assert_eq!(
            minimal,
            RuntimeEvent::ToolFinished {
                call_id: "call_minimal".into(),
                tool_name: String::new(),
                is_error: false,
                output_text: String::new(),
            }
        );
    }
}
