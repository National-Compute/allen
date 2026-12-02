//! Outer session lifecycle finite state machine, submit admission rules, and command settlement.
//!
//! This module separates session setup and control settlement
//! ([`SessionLifecycleState::Draft`], [`SessionLifecycleState::Opening`], and
//! [`TurnState::ApplyingControl`]) from active turn execution
//! ([`TurnState::Running`], [`TurnState::Waiting`], and [`TurnState::Stopping`]).
//! Callers use [`transition_session_lifecycle`] to advance state through the 15
//! legal edges and [`classify_submit`] to decide whether an incoming prompt
//! starts a turn, steers an active turn, waits for lifecycle settlement, or
//! fails immediately.
//!
//! # Legal Transitions
//!
//! | From | Event | To |
//! | --- | --- | --- |
//! | `Draft` | `BeginOpen` | `Opening` |
//! | `Draft` | `Close` | `Closed` |
//! | `Opening` | `OpenSucceeded` | `Ready(Idle)` |
//! | `Opening` | `OpenFailed` | `Draft` |
//! | `Ready(Idle)` | `BeginControl` | `Ready(ApplyingControl)` |
//! | `Ready(Idle)` | `SubmitTurn` | `Ready(Running)` |
//! | `Ready(Idle)` | `Close` | `Closed` |
//! | `Ready(ApplyingControl)` | `ControlSettled` | `Ready(Idle)` |
//! | `Ready(Running)` | `SteerTurn` | `Ready(Running)` |
//! | `Ready(Running)` | `AwaitHuman` | `Ready(Waiting)` |
//! | `Ready(Running)` | `RequestStop` | `Ready(Stopping)` |
//! | `Ready(Running)` | `TurnSettled` | `Ready(Idle)` |
//! | `Ready(Waiting)` | `HumanResponded` | `Ready(Running)` |
//! | `Ready(Waiting)` | `RequestStop` | `Ready(Stopping)` |
//! | `Ready(Stopping)` | `TurnSettled` | `Ready(Idle)` |
//!
//! [`SessionLifecycleState::Closed`] is strictly absorbing and rejects all 12
//! events.

use rust_fsm::{StateMachine, StateMachineImpl};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Outer lifecycle state of a session.
///
/// Separating `Draft`, `Opening`, and `Ready(TurnState::ApplyingControl)` from
/// `Ready(TurnState::Running)` ensures [`classify_submit`] never misclassifies
/// session initialization or control application as another caller's busy turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycleState {
    /// Session record exists but has not opened a live runtime yet.
    Draft,
    /// Runtime is initializing workspace, credentials, or session state.
    Opening,
    /// Session is open and governed by the nested [`TurnState`].
    Ready(TurnState),
    /// Terminal absorbing state after the session closes; rejects every event.
    Closed,
}

/// Execution state inside [`SessionLifecycleState::Ready`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TurnState {
    /// Session is ready to accept a new turn, a control action, or [`SessionLifecycleEvent::Close`].
    Idle,
    /// Session is applying a configuration or maintenance control action (such as model change or compaction).
    ApplyingControl,
    /// Session is executing an active model or tool turn.
    Running,
    /// Active turn is paused waiting for a human approval or dialog response.
    Waiting,
    /// Active turn has received a stop request and is draining before returning to [`Self::Idle`].
    Stopping,
}

/// Event that attempts to advance [`SessionLifecycleState`] via [`transition_session_lifecycle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycleEvent {
    /// Begins opening a [`SessionLifecycleState::Draft`] session.
    BeginOpen,
    /// Completes session opening and enters [`TurnState::Idle`].
    OpenSucceeded,
    /// Aborts session opening and returns to [`SessionLifecycleState::Draft`].
    OpenFailed,
    /// Begins applying a control action from [`TurnState::Idle`].
    BeginControl,
    /// Finishes applying a control action and returns to [`TurnState::Idle`].
    ControlSettled,
    /// Admits a new user prompt and transitions from [`TurnState::Idle`] to [`TurnState::Running`].
    SubmitTurn,
    /// Injects steering input into an already [`TurnState::Running`] turn.
    SteerTurn,
    /// Pauses a [`TurnState::Running`] turn to wait for human approval or dialog input.
    AwaitHuman,
    /// Resumes a [`TurnState::Waiting`] turn after the human responds.
    HumanResponded,
    /// Requests cancellation of a [`TurnState::Running`] or [`TurnState::Waiting`] turn.
    RequestStop,
    /// Completes or cancels an active turn and returns to [`TurnState::Idle`].
    TurnSettled,
    /// Permanently closes a [`SessionLifecycleState::Draft`] or [`TurnState::Idle`] session.
    Close,
}

/// Policy controlling whether a prompt submitted during [`TurnState::Running`] may steer the active turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SteerPolicy {
    /// Reject prompts submitted while a turn is running with [`SubmitAdmission::RejectBusy`].
    Disallow,
    /// Route prompts submitted while a turn is running to [`SubmitAdmission::SteerActiveTurn`].
    Allow,
}

/// Admission verdict returned by [`classify_submit`] for an incoming user submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmitAdmission {
    /// Session is [`TurnState::Idle`]; start a new turn immediately.
    StartTurn,
    /// Session is [`TurnState::Running`] and steering is allowed; inject input into the active turn.
    SteerActiveTurn,
    /// Session is in `Draft`, `Opening`, or `Ready(ApplyingControl)`; wait for lifecycle settlement instead of rejecting as busy.
    WaitForLifecycleSettlement,
    /// Session is running without steering permission, waiting on a human, or stopping; reject the submission as busy.
    RejectBusy,
    /// Session is [`SessionLifecycleState::Closed`]; reject the submission permanently.
    RejectClosed,
}

/// Error returned by [`transition_session_lifecycle`] when `event` is not legal from `from`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IllegalLifecycleTransition {
    /// Lifecycle state before the rejected transition.
    pub from: SessionLifecycleState,
    /// Event rejected from [`Self::from`].
    pub event: SessionLifecycleEvent,
}

impl fmt::Display for IllegalLifecycleTransition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "illegal session lifecycle transition from {:?} on {:?}",
            self.from, self.event
        )
    }
}

impl std::error::Error for IllegalLifecycleTransition {}

pub(crate) struct SessionLifecycleMachine;

impl StateMachineImpl for SessionLifecycleMachine {
    type State = SessionLifecycleState;
    type Input = SessionLifecycleEvent;
    type Output = ();
    const INITIAL_STATE: SessionLifecycleState = SessionLifecycleState::Draft;

    fn transition(
        state: &SessionLifecycleState,
        event: &SessionLifecycleEvent,
    ) -> Option<SessionLifecycleState> {
        use SessionLifecycleEvent as E;
        use SessionLifecycleState as S;
        use TurnState as T;
        match (state, event) {
            (S::Draft, E::BeginOpen) => Some(S::Opening),
            (S::Opening, E::OpenSucceeded) => Some(S::Ready(T::Idle)),
            (S::Opening, E::OpenFailed) => Some(S::Draft),
            (S::Ready(T::Idle), E::BeginControl) => Some(S::Ready(T::ApplyingControl)),
            (S::Ready(T::ApplyingControl), E::ControlSettled) => Some(S::Ready(T::Idle)),
            (S::Ready(T::Idle), E::SubmitTurn) => Some(S::Ready(T::Running)),
            (S::Ready(T::Running), E::SteerTurn) => Some(S::Ready(T::Running)),
            (S::Ready(T::Running), E::AwaitHuman) => Some(S::Ready(T::Waiting)),
            (S::Ready(T::Waiting), E::HumanResponded) => Some(S::Ready(T::Running)),
            (S::Ready(T::Running | T::Waiting), E::RequestStop) => Some(S::Ready(T::Stopping)),
            (S::Ready(T::Running | T::Stopping), E::TurnSettled) => Some(S::Ready(T::Idle)),
            (S::Draft | S::Ready(T::Idle), E::Close) => Some(S::Closed),
            _ => None,
        }
    }

    fn output(_: &SessionLifecycleState, _: &SessionLifecycleEvent) -> Option<()> {
        None
    }
}

/// Applies one lifecycle `event` to `from` and returns the resulting [`SessionLifecycleState`].
///
/// Enforces the 15 legal edges documented on the [`crate::lifecycle`] module and
/// guarantees [`SessionLifecycleState::Closed`] is absorbing.
///
/// # Errors
///
/// Returns [`IllegalLifecycleTransition`] if `event` is not permitted from `from`.
///
/// # Examples
///
/// ```rust
/// use allen_types::lifecycle::{
///     SessionLifecycleEvent, SessionLifecycleState, TurnState, transition_session_lifecycle,
/// };
///
/// let opening = transition_session_lifecycle(
///     SessionLifecycleState::Draft,
///     SessionLifecycleEvent::BeginOpen,
/// )?;
/// let idle = transition_session_lifecycle(opening, SessionLifecycleEvent::OpenSucceeded)?;
/// assert_eq!(idle, SessionLifecycleState::Ready(TurnState::Idle));
///
/// let closed = transition_session_lifecycle(idle, SessionLifecycleEvent::Close)?;
/// assert!(transition_session_lifecycle(closed, SessionLifecycleEvent::BeginOpen).is_err());
/// # Ok::<(), allen_types::lifecycle::IllegalLifecycleTransition>(())
/// ```
#[must_use = "lifecycle FSM transition returns the new state or an illegal-transition error"]
pub fn transition_session_lifecycle(
    from: SessionLifecycleState,
    event: SessionLifecycleEvent,
) -> Result<SessionLifecycleState, IllegalLifecycleTransition> {
    let mut machine = StateMachine::<SessionLifecycleMachine>::from_state(from);
    machine
        .consume(&event)
        .map_err(|_| IllegalLifecycleTransition { from, event })?;
    Ok(*machine.state())
}

/// Classifies how a session in `state` admits an incoming prompt under `steer`.
///
/// Setup and control states (`Draft`, `Opening`, and `Ready(ApplyingControl)`)
/// always return [`SubmitAdmission::WaitForLifecycleSettlement`] regardless of
/// `steer`, so callers wait for initialization or control completion instead of
/// surfacing a spurious busy error.
///
/// # Examples
///
/// ```rust
/// use allen_types::lifecycle::{
///     SessionLifecycleState, SteerPolicy, SubmitAdmission, TurnState, classify_submit,
/// };
///
/// assert_eq!(
///     classify_submit(SessionLifecycleState::Opening, SteerPolicy::Disallow),
///     SubmitAdmission::WaitForLifecycleSettlement
/// );
/// assert_eq!(
///     classify_submit(SessionLifecycleState::Ready(TurnState::Idle), SteerPolicy::Disallow),
///     SubmitAdmission::StartTurn
/// );
/// assert_eq!(
///     classify_submit(SessionLifecycleState::Ready(TurnState::Running), SteerPolicy::Allow),
///     SubmitAdmission::SteerActiveTurn
/// );
/// assert_eq!(
///     classify_submit(SessionLifecycleState::Ready(TurnState::Running), SteerPolicy::Disallow),
///     SubmitAdmission::RejectBusy
/// );
/// ```
#[must_use]
pub const fn classify_submit(state: SessionLifecycleState, steer: SteerPolicy) -> SubmitAdmission {
    use SessionLifecycleState as S;
    use TurnState as T;
    match state {
        S::Draft | S::Opening | S::Ready(T::ApplyingControl) => {
            SubmitAdmission::WaitForLifecycleSettlement
        }
        S::Ready(T::Idle) => SubmitAdmission::StartTurn,
        S::Ready(T::Running) => match steer {
            SteerPolicy::Allow => SubmitAdmission::SteerActiveTurn,
            SteerPolicy::Disallow => SubmitAdmission::RejectBusy,
        },
        S::Ready(T::Waiting | T::Stopping) => SubmitAdmission::RejectBusy,
        S::Closed => SubmitAdmission::RejectClosed,
    }
}

/// Outcome recorded for an idempotent [`crate::session::SessionCommand`] receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandSettlement {
    /// Command passed validation and entered execution or the queue.
    Admitted,
    /// Command finished executing and its state transition committed.
    Completed,
    /// Command failed validation, policy, revision CAS, or admission checks.
    Rejected,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_and_control_never_misclassify_as_busy() {
        assert_eq!(
            classify_submit(SessionLifecycleState::Draft, SteerPolicy::Disallow),
            SubmitAdmission::WaitForLifecycleSettlement
        );
        assert_eq!(
            classify_submit(SessionLifecycleState::Opening, SteerPolicy::Disallow),
            SubmitAdmission::WaitForLifecycleSettlement
        );
        assert_eq!(
            classify_submit(
                SessionLifecycleState::Ready(TurnState::ApplyingControl),
                SteerPolicy::Disallow
            ),
            SubmitAdmission::WaitForLifecycleSettlement
        );
        assert_eq!(
            classify_submit(
                SessionLifecycleState::Ready(TurnState::Idle),
                SteerPolicy::Disallow
            ),
            SubmitAdmission::StartTurn
        );
        assert_eq!(
            classify_submit(
                SessionLifecycleState::Ready(TurnState::Running),
                SteerPolicy::Allow
            ),
            SubmitAdmission::SteerActiveTurn
        );
        assert_eq!(
            classify_submit(
                SessionLifecycleState::Ready(TurnState::Running),
                SteerPolicy::Disallow
            ),
            SubmitAdmission::RejectBusy
        );
        assert_eq!(
            classify_submit(SessionLifecycleState::Closed, SteerPolicy::Allow),
            SubmitAdmission::RejectClosed
        );
    }

    #[test]
    fn lifecycle_fsm_walks_open_control_turn_wait_stop_close() {
        let s = transition_session_lifecycle(
            SessionLifecycleState::Draft,
            SessionLifecycleEvent::BeginOpen,
        )
        .unwrap();
        let s = transition_session_lifecycle(s, SessionLifecycleEvent::OpenSucceeded).unwrap();
        let s = transition_session_lifecycle(s, SessionLifecycleEvent::BeginControl).unwrap();
        assert!(transition_session_lifecycle(s, SessionLifecycleEvent::SubmitTurn).is_err());
        let s = transition_session_lifecycle(s, SessionLifecycleEvent::ControlSettled).unwrap();
        let s = transition_session_lifecycle(s, SessionLifecycleEvent::SubmitTurn).unwrap();
        let s = transition_session_lifecycle(s, SessionLifecycleEvent::AwaitHuman).unwrap();
        let s = transition_session_lifecycle(s, SessionLifecycleEvent::RequestStop).unwrap();
        let s = transition_session_lifecycle(s, SessionLifecycleEvent::TurnSettled).unwrap();
        let s = transition_session_lifecycle(s, SessionLifecycleEvent::Close).unwrap();
        assert_eq!(s, SessionLifecycleState::Closed);
        assert!(transition_session_lifecycle(s, SessionLifecycleEvent::BeginOpen).is_err());
    }

    #[test]
    fn exhaustive_lifecycle_fsm_matrix_and_terminal_absorption() {
        use SessionLifecycleEvent as E;
        use SessionLifecycleState as S;
        use TurnState as T;

        let all_states = [
            S::Draft,
            S::Opening,
            S::Ready(T::Idle),
            S::Ready(T::ApplyingControl),
            S::Ready(T::Running),
            S::Ready(T::Waiting),
            S::Ready(T::Stopping),
            S::Closed,
        ];
        let all_events = [
            E::BeginOpen,
            E::OpenSucceeded,
            E::OpenFailed,
            E::BeginControl,
            E::ControlSettled,
            E::SubmitTurn,
            E::SteerTurn,
            E::AwaitHuman,
            E::HumanResponded,
            E::RequestStop,
            E::TurnSettled,
            E::Close,
        ];

        let mut legal_count = 0usize;
        for &state in &all_states {
            for &event in &all_events {
                let res = transition_session_lifecycle(state, event);
                if state == S::Closed {
                    assert!(
                        res.is_err(),
                        "Closed must be strictly absorbing, yet allowed {event:?}"
                    );
                }
                if res.is_ok() {
                    legal_count += 1;
                }
            }
        }
        // Exact 15 legal edges in SessionLifecycleMachine:
        // Draft->BeginOpen, Opening->OpenSucceeded/OpenFailed, Idle->BeginControl/SubmitTurn/Close,
        // ApplyingControl->ControlSettled, Running->SteerTurn/AwaitHuman/RequestStop/TurnSettled,
        // Waiting->HumanResponded/RequestStop, Stopping->TurnSettled, Draft->Close.
        assert_eq!(legal_count, 15);

        // No non-turn setup/control state may ever classify as RejectBusy
        for s in [S::Draft, S::Opening, S::Ready(T::ApplyingControl)] {
            for steer in [SteerPolicy::Disallow, SteerPolicy::Allow] {
                assert_eq!(
                    classify_submit(s, steer),
                    SubmitAdmission::WaitForLifecycleSettlement
                );
            }
        }
    }
}
