//! Pure deterministic turn-step decision engine for agent execution loops.
//!
//! After each model response (or before launching the next step), the runtime
//! packs its counters, interrupt flag, last outcome, and [`BudgetSnapshot`]
//! into [`TurnStepInput`] and calls [`decide_next_step`]. The decision engine
//! applies a strict precedence order so cancellation, hard budget caps,
//! wall-clock timeouts, human-input pauses, blank-first-reply restarts, and
//! soft-stop final synthesis turns never conflict.
//!
//! # Decision Precedence
//!
//! 1. [`RunInterrupt::Cancelled`] -> [`TurnDecision::Finish`]`(`[`TurnStopReason::Cancelled`]`)`
//! 2. [`SpendVerdict::DenyHardLimit`] or [`SpendVerdict::FailClosed`] -> [`TurnDecision::Finish`]`(`[`TurnStopReason::HardBudgetLimit`]`)`
//! 3. [`RunInterrupt::WallClockExceeded`] -> [`TurnDecision::Finish`]`(`[`TurnStopReason::WallClockLimit`]`)`
//! 4. [`LastModelOutcome::NeedsHumanInput`] -> [`TurnDecision::ParkForHuman`]
//! 5. Blank first reply (`turns_completed == 0`, [`LastModelOutcome::Blank`], and `blank_restarts < max_blank_first_restarts`) -> retry via [`TurnDecision::CallModel`]
//! 6. [`FinalTurnState::AlreadyUsed`] -> [`TurnDecision::Finish`]`(`[`TurnStopReason::CompletedAfterFinalTurn`]`)`
//! 7. [`SpendVerdict::SoftStopForFinalTurn`] -> grant one bounded final synthesis turn via [`TurnDecision::CallModel`] with `final_turn: true`
//! 8. Normal progression based on [`LastModelOutcome`] and `max_turns`

use allen_policy::spend::{BudgetSnapshot, SpendVerdict};
use serde::{Deserialize, Serialize};

/// Fine-grained phase of an in-progress turn loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnPhase {
    /// No model call or tool batch is currently executing.
    Idle,
    /// Waiting on a model provider response.
    CallingModel {
        /// One-based or zero-based retry attempt index tracked by the runtime.
        attempt: u8,
        /// `true` when this call is the bounded soft-stop final synthesis turn.
        final_turn: bool,
    },
    /// Executing the batch of tool calls requested by the last model response.
    ExecutingTools,
    /// Paused awaiting human approval or dialog input.
    WaitingHuman,
    /// Turn reached a terminal [`TurnStopReason`] and committed its settlement.
    Settled,
}

/// Terminal reason explaining why an agent run stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnStopReason {
    /// Model produced a complete answer (or exhausted blank-first-reply retries) within budget.
    Completed,
    /// Run completed after consuming its single bounded soft-stop final synthesis turn.
    CompletedAfterFinalTurn,
    /// Run parked awaiting a human approval or dialog decision.
    WaitingApproval,
    /// Committed plus reserved spend or token usage hit a hard cap or failed closed on overflow.
    HardBudgetLimit,
    /// Run exceeded its configured maximum wall-clock duration.
    WallClockLimit,
    /// Run reached `max_turns` before the model produced a final answer.
    MaxTurns,
    /// Provider terminated the turn with an unrecoverable error.
    ProviderFatalError,
    /// Caller or supervisor cancelled the run.
    Cancelled,
}

impl TurnStopReason {
    /// Stable snake-case terminal reason used in durable run summaries.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::CompletedAfterFinalTurn => "completed_after_final_turn",
            Self::WaitingApproval => "waiting_approval",
            Self::HardBudgetLimit => "hard_budget_limit",
            Self::WallClockLimit => "wall_clock_limit",
            Self::MaxTurns => "max_turns",
            Self::ProviderFatalError => "provider_fatal_error",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Next action returned by [`decide_next_step`] for the runtime loop to execute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TurnDecision {
    /// Invoke the model again.
    CallModel {
        /// `true` when this call is the bounded final synthesis turn triggered by a soft stop.
        final_turn: bool,
        /// Updated count of blank-first-reply restarts to store for the next step.
        blank_restart_count: u8,
    },
    /// Execute the tool calls emitted in the last model response.
    RunTools,
    /// Park the run and wait for human approval or dialog input.
    ParkForHuman,
    /// Terminate the run with the given [`TurnStopReason`].
    Finish(TurnStopReason),
}

/// Asynchronous interrupt signal observed before choosing the next turn step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunInterrupt {
    /// No interrupt is active.
    #[default]
    None,
    /// Caller or supervisor cancelled the run (highest precedence).
    Cancelled,
    /// Run exceeded its wall-clock time limit.
    WallClockExceeded,
}

/// Classification of the most recent model turn output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LastModelOutcome {
    /// Model returned no text and no tool calls.
    Blank,
    /// Model emitted one or more tool calls to execute.
    ToolCalls,
    /// Model requested human approval or dialog input before proceeding.
    NeedsHumanInput,
    /// Model returned a complete answer with no pending tool calls or steering.
    CompleteAnswer,
    /// Model stopped early or a user steer message arrived while the turn was running.
    IncompleteOrPendingSteer,
}

/// Tracks whether the single bounded soft-stop final synthesis turn has been consumed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalTurnState {
    /// Run has not yet spent its soft-stop final synthesis turn.
    #[default]
    Available,
    /// Run already executed the final synthesis turn and must finish immediately.
    AlreadyUsed,
}

/// Complete immutable input to [`decide_next_step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TurnStepInput {
    /// Number of non-blank turns completed so far in this run.
    pub turns_completed: u32,
    /// Maximum number of turns permitted before stopping with [`TurnStopReason::MaxTurns`].
    pub max_turns: u32,
    /// Number of blank-first-reply restarts already attempted in this run.
    pub blank_restarts: u8,
    /// Maximum number of blank-first-reply restarts allowed before finishing.
    pub max_blank_first_restarts: u8,
    /// Active cancellation or wall-clock interrupt signal.
    pub interrupt: RunInterrupt,
    /// Outcome classification of the last model response.
    pub last_outcome: LastModelOutcome,
    /// Whether the bounded soft-stop final synthesis turn is still available.
    pub final_turn: FinalTurnState,
    /// Latest budget evaluation snapshot from [`BudgetSnapshot::evaluate`].
    pub budget: BudgetSnapshot,
}

/// Selects the next [`TurnDecision`] from `input` using the deterministic precedence rules.
///
/// See the [`crate::turn_fsm`] module documentation for the full precedence
/// table.
///
/// # Examples
///
/// ```rust
/// use allen_policy::spend::{BudgetSnapshot, SpendVerdict};
/// use allen_runtime::turn_fsm::{
///     FinalTurnState, LastModelOutcome, RunInterrupt, TurnDecision, TurnStepInput,
///     TurnStopReason, decide_next_step,
/// };
/// use allen_types::money::{MicroUsd, SpendError};
///
/// let soft_budget = BudgetSnapshot {
///     committed_cost: MicroUsd::try_from_micros(850_000)?,
///     reserved_in_flight: MicroUsd::ZERO,
///     committed_tokens: 50_000,
///     verdict: SpendVerdict::SoftStopForFinalTurn,
/// };
///
/// // Soft stop grants one bounded final synthesis turn instead of running more tools.
/// let first = decide_next_step(TurnStepInput {
///     turns_completed: 3,
///     max_turns: 10,
///     blank_restarts: 0,
///     max_blank_first_restarts: 2,
///     interrupt: RunInterrupt::None,
///     last_outcome: LastModelOutcome::ToolCalls,
///     final_turn: FinalTurnState::Available,
///     budget: soft_budget,
/// });
/// assert_eq!(
///     first,
///     TurnDecision::CallModel {
///         final_turn: true,
///         blank_restart_count: 0,
///     }
/// );
///
/// // Once that final turn finishes, the next step settles immediately.
/// let second = decide_next_step(TurnStepInput {
///     turns_completed: 4,
///     max_turns: 10,
///     blank_restarts: 0,
///     max_blank_first_restarts: 2,
///     interrupt: RunInterrupt::None,
///     last_outcome: LastModelOutcome::ToolCalls,
///     final_turn: FinalTurnState::AlreadyUsed,
///     budget: soft_budget,
/// });
/// assert_eq!(second, TurnDecision::Finish(TurnStopReason::CompletedAfterFinalTurn));
/// # Ok::<(), SpendError>(())
/// ```
#[must_use]
pub fn decide_next_step(input: TurnStepInput) -> TurnDecision {
    match input.interrupt {
        RunInterrupt::Cancelled => return TurnDecision::Finish(TurnStopReason::Cancelled),
        RunInterrupt::None | RunInterrupt::WallClockExceeded => {}
    }

    match input.budget.verdict {
        SpendVerdict::DenyHardLimit | SpendVerdict::FailClosed => {
            return TurnDecision::Finish(TurnStopReason::HardBudgetLimit);
        }
        SpendVerdict::Allow | SpendVerdict::SoftStopForFinalTurn => {}
    }

    match input.interrupt {
        RunInterrupt::WallClockExceeded => {
            return TurnDecision::Finish(TurnStopReason::WallClockLimit);
        }
        RunInterrupt::None | RunInterrupt::Cancelled => {}
    }

    if matches!(input.last_outcome, LastModelOutcome::NeedsHumanInput) {
        return TurnDecision::ParkForHuman;
    }

    // Blank first reply restart (only before any successful non-blank turn completed).
    if input.turns_completed == 0
        && matches!(input.last_outcome, LastModelOutcome::Blank)
        && input.blank_restarts < input.max_blank_first_restarts
    {
        return TurnDecision::CallModel {
            final_turn: false,
            blank_restart_count: input.blank_restarts.saturating_add(1),
        };
    }

    // If we already ran the bounded final synthesis turn, settle immediately.
    match input.final_turn {
        FinalTurnState::AlreadyUsed => {
            return TurnDecision::Finish(TurnStopReason::CompletedAfterFinalTurn);
        }
        FinalTurnState::Available => {}
    }

    // Soft-stop reserve reached: grant one bounded final synthesis turn instead of more tool exploration.
    match input.budget.verdict {
        SpendVerdict::SoftStopForFinalTurn => {
            return TurnDecision::CallModel {
                final_turn: true,
                blank_restart_count: input.blank_restarts,
            };
        }
        SpendVerdict::Allow | SpendVerdict::DenyHardLimit | SpendVerdict::FailClosed => {}
    }

    match input.last_outcome {
        LastModelOutcome::ToolCalls => {
            if input.turns_completed >= input.max_turns {
                TurnDecision::Finish(TurnStopReason::MaxTurns)
            } else {
                TurnDecision::RunTools
            }
        }
        LastModelOutcome::IncompleteOrPendingSteer => {
            if input.turns_completed >= input.max_turns {
                TurnDecision::Finish(TurnStopReason::MaxTurns)
            } else {
                TurnDecision::CallModel {
                    final_turn: false,
                    blank_restart_count: input.blank_restarts,
                }
            }
        }
        LastModelOutcome::Blank | LastModelOutcome::CompleteAnswer => {
            TurnDecision::Finish(TurnStopReason::Completed)
        }
        LastModelOutcome::NeedsHumanInput => TurnDecision::ParkForHuman,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_types::money::MicroUsd;

    fn ok_budget() -> BudgetSnapshot {
        BudgetSnapshot {
            committed_cost: MicroUsd::try_from_micros(100).unwrap(),
            reserved_in_flight: MicroUsd::ZERO,
            committed_tokens: 100,
            verdict: SpendVerdict::Allow,
        }
    }

    fn base_input() -> TurnStepInput {
        TurnStepInput {
            turns_completed: 1,
            max_turns: 10,
            blank_restarts: 0,
            max_blank_first_restarts: 2,
            interrupt: RunInterrupt::None,
            last_outcome: LastModelOutcome::CompleteAnswer,
            final_turn: FinalTurnState::Available,
            budget: ok_budget(),
        }
    }

    #[test]
    fn blank_first_reply_restarts_up_to_cap() {
        let mut inp = base_input();
        inp.turns_completed = 0;
        inp.last_outcome = LastModelOutcome::Blank;
        assert_eq!(
            decide_next_step(inp),
            TurnDecision::CallModel {
                final_turn: false,
                blank_restart_count: 1
            }
        );
        inp.blank_restarts = 2;
        assert_eq!(
            decide_next_step(inp),
            TurnDecision::Finish(TurnStopReason::Completed)
        );
    }

    #[test]
    fn soft_stop_grants_one_final_turn_then_completes() {
        let mut inp = base_input();
        inp.last_outcome = LastModelOutcome::ToolCalls;
        inp.budget.verdict = SpendVerdict::SoftStopForFinalTurn;
        assert_eq!(
            decide_next_step(inp),
            TurnDecision::CallModel {
                final_turn: true,
                blank_restart_count: 0
            }
        );

        inp.final_turn = FinalTurnState::AlreadyUsed;
        assert_eq!(
            decide_next_step(inp),
            TurnDecision::Finish(TurnStopReason::CompletedAfterFinalTurn)
        );
    }

    #[test]
    fn interrupts_hard_limit_human_wait_and_max_turns_follow_priority() {
        let mut cancelled = base_input();
        cancelled.interrupt = RunInterrupt::Cancelled;
        cancelled.budget.verdict = SpendVerdict::DenyHardLimit;
        assert_eq!(
            decide_next_step(cancelled),
            TurnDecision::Finish(TurnStopReason::Cancelled)
        );

        let mut hard = base_input();
        hard.interrupt = RunInterrupt::WallClockExceeded;
        hard.budget.verdict = SpendVerdict::DenyHardLimit;
        assert_eq!(
            decide_next_step(hard),
            TurnDecision::Finish(TurnStopReason::HardBudgetLimit)
        );

        let mut wall = base_input();
        wall.interrupt = RunInterrupt::WallClockExceeded;
        assert_eq!(
            decide_next_step(wall),
            TurnDecision::Finish(TurnStopReason::WallClockLimit)
        );

        let mut human = base_input();
        human.last_outcome = LastModelOutcome::NeedsHumanInput;
        assert_eq!(decide_next_step(human), TurnDecision::ParkForHuman);

        let mut steer = base_input();
        steer.last_outcome = LastModelOutcome::IncompleteOrPendingSteer;
        assert_eq!(
            decide_next_step(steer),
            TurnDecision::CallModel {
                final_turn: false,
                blank_restart_count: 0
            }
        );

        let mut max_t = base_input();
        max_t.turns_completed = 10;
        max_t.last_outcome = LastModelOutcome::ToolCalls;
        assert_eq!(
            decide_next_step(max_t),
            TurnDecision::Finish(TurnStopReason::MaxTurns)
        );
    }
}
