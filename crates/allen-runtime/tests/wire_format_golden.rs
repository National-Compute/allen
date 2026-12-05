//! Golden wire-format stability tests for `allen-runtime` events and turn-FSM types.

#![forbid(unsafe_code)]

use allen_policy::spend::{BudgetLimits, BudgetSnapshot, SpendVerdict};
use allen_runtime::events::RuntimeEvent;
use allen_runtime::turn_fsm::{FinalTurnState, LastModelOutcome, RunInterrupt, TurnStopReason};
use allen_types::ids::{ScopeEpochs, SessionRevision};
use allen_types::lifecycle::{SessionLifecycleState, TurnState};
use allen_types::money::MicroUsd;

#[allow(clippy::needless_pass_by_value)]
fn assert_json_roundtrip<T>(value: &T, expected: serde_json::Value)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let actual = serde_json::to_value(value).expect("serialize");
    assert_eq!(actual, expected);
    let back: T = serde_json::from_value(actual).expect("deserialize");
    assert_eq!(&back, value);
}

#[test]
fn runtime_event_and_turn_fsm_wire_formats_are_stable() {
    let budget = BudgetSnapshot::evaluate(
        MicroUsd::try_from_micros(50_000).unwrap(),
        MicroUsd::ZERO,
        1_000,
        BudgetLimits::default(),
    );
    assert_eq!(budget.verdict, SpendVerdict::Allow);

    let ev = RuntimeEvent::LifecycleChanged {
        state: SessionLifecycleState::Ready(TurnState::Running),
        revision: SessionRevision::from_u64(4),
        epochs: ScopeEpochs::new(1, 2),
    };
    assert_json_roundtrip(
        &ev,
        serde_json::json!({
            "event": "lifecycle_changed",
            "state": { "ready": "running" },
            "revision": 4,
            "epochs": { "branch_epoch": 1, "activity_epoch": 2 }
        }),
    );

    let tool_finished = RuntimeEvent::ToolFinished {
        call_id: "call_1".into(),
        tool_name: "read".into(),
        is_error: false,
        output_text: "ok".into(),
    };
    assert_json_roundtrip(
        &tool_finished,
        serde_json::json!({
            "event": "tool_finished",
            "call_id": "call_1",
            "tool_name": "read",
            "is_error": false,
            "output_text": "ok"
        }),
    );

    // Older RuntimeEvent::ToolFinished payloads without `tool_name` still deserialize cleanly.
    let legacy_tool_finished: RuntimeEvent = serde_json::from_value(serde_json::json!({
        "event": "tool_finished",
        "call_id": "call_legacy",
        "is_error": true,
        "output_text": "boom"
    }))
    .expect("legacy tool_finished without tool_name deserializes");
    assert_eq!(
        legacy_tool_finished,
        RuntimeEvent::ToolFinished {
            call_id: "call_legacy".into(),
            tool_name: String::new(),
            is_error: true,
            output_text: "boom".into(),
        }
    );

    assert_json_roundtrip(
        &TurnStopReason::CompletedAfterFinalTurn,
        serde_json::json!("completed_after_final_turn"),
    );
    assert_json_roundtrip(
        &RunInterrupt::WallClockExceeded,
        serde_json::json!("wall_clock_exceeded"),
    );
    assert_json_roundtrip(
        &LastModelOutcome::IncompleteOrPendingSteer,
        serde_json::json!("incomplete_or_pending_steer"),
    );
    assert_json_roundtrip(
        &FinalTurnState::AlreadyUsed,
        serde_json::json!("already_used"),
    );
}
