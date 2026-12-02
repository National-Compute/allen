//! Crash-recoverable external effect journal finite state machine.
//!
//! Before dispatching a side-effecting tool or external API call, the runtime
//! writes an [`EffectRecord`] in [`EffectState::Prepared`], claims it under its
//! [`OwnerFence`], and transitions it via [`transition_effect`]. If the worker
//! crashes while an effect is [`EffectState::Claimed`], recovery moves the
//! record to [`EffectState::Unknown`] so the runtime performs a read-only
//! reconciliation check instead of blindly re-executing the side effect.
//!
//! # Legal Transitions
//!
//! | From | Event | To |
//! | --- | --- | --- |
//! | `Prepared` | `Claim` | `Claimed` |
//! | `Prepared` | `FailBeforeDispatch` | `FailedBeforeDispatch` |
//! | `Claimed` | `Observe` | `Observed` |
//! | `Claimed` | `FailBeforeDispatch` | `FailedBeforeDispatch` |
//! | `Claimed` | `RecoverCrash` | `Unknown` |
//! | `Unknown` | `ReconcileObserved` | `Observed` |
//! | `Unknown` | `ReconcileAbsent` | `FailedBeforeDispatch` |
//!
//! [`EffectState::Observed`] and [`EffectState::FailedBeforeDispatch`] are
//! strictly absorbing terminal states. [`EffectState::Unknown`] rejects
//! [`EffectEvent::Claim`].

use crate::ids::{EffectId, OwnerFence, RunId, TenantId};
use rust_fsm::{StateMachine, StateMachineImpl};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Lifecycle state of an external side effect in the durable effect journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectState {
    /// Journal record has been durably written, but no worker has claimed dispatch yet.
    Prepared,
    /// A fenced worker owns the effect and may be dispatching it externally.
    Claimed,
    /// Terminal state: the runtime observed the external effect and recorded its outcome.
    Observed,
    /// Terminal state: dispatch failed before the external system could execute the effect, or reconciliation confirmed absence.
    FailedBeforeDispatch,
    /// Worker crashed while `Claimed`: reconcile read-only before deciding whether the effect landed.
    Unknown,
}

impl EffectState {
    /// Returns the canonical `snake_case` wire representation of this state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Claimed => "claimed",
            Self::Observed => "observed",
            Self::FailedBeforeDispatch => "failed_before_dispatch",
            Self::Unknown => "unknown",
        }
    }

    /// Parses a canonical `snake_case` string into an [`EffectState`], returning `None` for unrecognized values.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_types::journal::EffectState;
    ///
    /// assert_eq!(EffectState::parse("prepared"), Some(EffectState::Prepared));
    /// assert_eq!(
    ///     EffectState::parse("failed_before_dispatch"),
    ///     Some(EffectState::FailedBeforeDispatch)
    /// );
    /// assert_eq!(EffectState::parse("bogus"), None);
    /// ```
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "prepared" => Some(Self::Prepared),
            "claimed" => Some(Self::Claimed),
            "observed" => Some(Self::Observed),
            "failed_before_dispatch" => Some(Self::FailedBeforeDispatch),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Event that attempts to advance [`EffectState`] via [`transition_effect`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectEvent {
    /// Claims a [`EffectState::Prepared`] record for dispatch.
    Claim,
    /// Records the observed external result of a [`EffectState::Claimed`] effect.
    Observe,
    /// Marks a [`EffectState::Prepared`] or [`EffectState::Claimed`] effect as failed prior to external execution.
    FailBeforeDispatch,
    /// Marks a [`EffectState::Claimed`] effect as [`EffectState::Unknown`] during crash recovery.
    RecoverCrash,
    /// Resolves an [`EffectState::Unknown`] effect to [`EffectState::Observed`] after read-only reconciliation finds it applied.
    ReconcileObserved,
    /// Resolves an [`EffectState::Unknown`] effect to [`EffectState::FailedBeforeDispatch`] after read-only reconciliation confirms it did not apply.
    ReconcileAbsent,
}

/// Error returned by [`transition_effect`] when `event` is illegal from `from`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IllegalEffectTransition {
    /// Effect state before the rejected transition.
    pub from: EffectState,
    /// Event rejected from [`Self::from`].
    pub event: EffectEvent,
}

impl fmt::Display for IllegalEffectTransition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "illegal effect transition from {:?} on {:?}",
            self.from, self.event
        )
    }
}

impl std::error::Error for IllegalEffectTransition {}

pub(crate) struct EffectMachine;

impl StateMachineImpl for EffectMachine {
    type State = EffectState;
    type Input = EffectEvent;
    type Output = ();
    const INITIAL_STATE: EffectState = EffectState::Prepared;

    fn transition(state: &EffectState, input: &EffectEvent) -> Option<EffectState> {
        match (state, input) {
            (EffectState::Prepared, EffectEvent::Claim) => Some(EffectState::Claimed),
            (EffectState::Prepared, EffectEvent::FailBeforeDispatch) => {
                Some(EffectState::FailedBeforeDispatch)
            }
            (EffectState::Claimed, EffectEvent::Observe) => Some(EffectState::Observed),
            (EffectState::Claimed, EffectEvent::FailBeforeDispatch) => {
                Some(EffectState::FailedBeforeDispatch)
            }
            (EffectState::Claimed, EffectEvent::RecoverCrash) => Some(EffectState::Unknown),
            (EffectState::Unknown, EffectEvent::ReconcileObserved) => Some(EffectState::Observed),
            (EffectState::Unknown, EffectEvent::ReconcileAbsent) => {
                Some(EffectState::FailedBeforeDispatch)
            }
            _ => None,
        }
    }

    fn output(_: &EffectState, _: &EffectEvent) -> Option<()> {
        None
    }
}

/// Applies one effect journal `event` to `from` and returns the next [`EffectState`].
///
/// Enforces the 7 legal edges documented on the [`crate::journal`] module so
/// terminal states remain absorbing and crash-recovered [`EffectState::Unknown`]
/// records cannot be re-claimed without reconciliation.
///
/// # Errors
///
/// Returns [`IllegalEffectTransition`] if `event` is not permitted from `from`.
///
/// # Examples
///
/// ```rust
/// use allen_types::journal::{EffectEvent, EffectState, transition_effect};
///
/// let claimed = transition_effect(EffectState::Prepared, EffectEvent::Claim)?;
/// let unknown = transition_effect(claimed, EffectEvent::RecoverCrash)?;
/// assert!(transition_effect(unknown, EffectEvent::Claim).is_err());
///
/// let observed = transition_effect(unknown, EffectEvent::ReconcileObserved)?;
/// assert_eq!(observed, EffectState::Observed);
/// # Ok::<(), allen_types::journal::IllegalEffectTransition>(())
/// ```
#[must_use = "effect FSM transition returns the new state or an illegal-transition error"]
pub fn transition_effect(
    from: EffectState,
    event: EffectEvent,
) -> Result<EffectState, IllegalEffectTransition> {
    let mut machine = StateMachine::<EffectMachine>::from_state(from);
    machine
        .consume(&event)
        .map_err(|_| IllegalEffectTransition { from, event })?;
    Ok(*machine.state())
}

/// Durable journal record tracking one external side effect across lease fences and crashes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectRecord {
    /// Tenant scope owning this effect record.
    pub tenant_id: TenantId,
    /// Unique identifier for this journaled effect.
    pub effect_id: EffectId,
    /// Execution run that prepared and dispatched the effect.
    pub run_id: RunId,
    /// Caller-supplied deduplication key preventing duplicate dispatch of the same logical action.
    pub idempotency_key: String,
    /// Lease fencing epoch of the runtime that owns or claimed this record.
    pub fence: OwnerFence,
    /// Current FSM state of the effect.
    pub state: EffectState,
    /// Deterministic SHA-256 hex digest of the authorized `ActionDescriptor`.
    pub action_sha256: String,
    /// Optional SHA-256 hex digest of the observed result payload once reconciled or observed.
    pub result_digest: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effect_fsm_enforces_crash_recovery_and_forbids_reclaiming_unknown_or_terminal() {
        assert_eq!(
            transition_effect(EffectState::Prepared, EffectEvent::Claim).unwrap(),
            EffectState::Claimed
        );
        assert_eq!(
            transition_effect(EffectState::Claimed, EffectEvent::RecoverCrash).unwrap(),
            EffectState::Unknown
        );
        assert_eq!(
            transition_effect(EffectState::Unknown, EffectEvent::ReconcileObserved).unwrap(),
            EffectState::Observed
        );
        assert_eq!(
            transition_effect(EffectState::Unknown, EffectEvent::ReconcileAbsent).unwrap(),
            EffectState::FailedBeforeDispatch
        );

        for forbidden in [
            EffectState::Claimed,
            EffectState::Observed,
            EffectState::FailedBeforeDispatch,
            EffectState::Unknown,
        ] {
            assert!(transition_effect(forbidden, EffectEvent::Claim).is_err());
        }
    }

    #[test]
    fn exhaustive_effect_fsm_matrix_and_terminal_absorption() {
        let all_states = [
            EffectState::Prepared,
            EffectState::Claimed,
            EffectState::Observed,
            EffectState::FailedBeforeDispatch,
            EffectState::Unknown,
        ];
        let all_events = [
            EffectEvent::Claim,
            EffectEvent::Observe,
            EffectEvent::FailBeforeDispatch,
            EffectEvent::RecoverCrash,
            EffectEvent::ReconcileObserved,
            EffectEvent::ReconcileAbsent,
        ];

        let mut legal_count = 0usize;
        for &state in &all_states {
            assert_eq!(EffectState::parse(state.as_str()), Some(state));
            for &event in &all_events {
                let res = transition_effect(state, event);
                if matches!(
                    state,
                    EffectState::Observed | EffectState::FailedBeforeDispatch
                ) {
                    assert!(
                        res.is_err(),
                        "terminal state {state:?} must reject {event:?}"
                    );
                }
                if res.is_ok() {
                    legal_count += 1;
                }
            }
        }
        // Exact 7 legal edges in EffectMachine
        assert_eq!(legal_count, 7);
    }
}
