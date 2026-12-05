//! Golden wire-format stability and round-trip serialization tests for `allen-types`.

#![forbid(unsafe_code)]

use allen_types::ids::{CommandId, EntryId, OwnerFence, SessionId, SessionRevision};
use allen_types::journal::EffectState;
use allen_types::lifecycle::{
    CommandSettlement, SessionLifecycleState, SteerPolicy, SubmitAdmission, TurnState,
};
use allen_types::money::{
    BasisPoints, BillingClass, CostBasis, MicroUsd, SpendCategory, TokenUsage,
};
use allen_types::session::{
    ApprovalBinding, ApprovalDecision, ContentBlock, ControlAction, InputBehavior, MessageOrigin,
    RunStatus, SessionCommand, SessionCommandBody, SessionDriver, SessionEntryPayload,
    SessionWatcher, ThinkingLevel,
};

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
fn lifecycle_journal_and_money_wire_formats_are_stable() {
    assert_json_roundtrip(&SessionLifecycleState::Draft, serde_json::json!("draft"));
    assert_json_roundtrip(
        &SessionLifecycleState::Opening,
        serde_json::json!("opening"),
    );
    assert_json_roundtrip(
        &SessionLifecycleState::Ready(TurnState::Idle),
        serde_json::json!({"ready": "idle"}),
    );
    assert_json_roundtrip(
        &SessionLifecycleState::Ready(TurnState::ApplyingControl),
        serde_json::json!({"ready": "applying_control"}),
    );
    assert_json_roundtrip(
        &SessionLifecycleState::Ready(TurnState::Running),
        serde_json::json!({"ready": "running"}),
    );
    assert_json_roundtrip(
        &SessionLifecycleState::Ready(TurnState::Waiting),
        serde_json::json!({"ready": "waiting"}),
    );
    assert_json_roundtrip(
        &SessionLifecycleState::Ready(TurnState::Stopping),
        serde_json::json!({"ready": "stopping"}),
    );
    assert_json_roundtrip(&SessionLifecycleState::Closed, serde_json::json!("closed"));

    assert_json_roundtrip(&SteerPolicy::Allow, serde_json::json!("allow"));
    assert_json_roundtrip(&SteerPolicy::Disallow, serde_json::json!("disallow"));

    assert_json_roundtrip(&EffectState::Prepared, serde_json::json!("prepared"));
    assert_json_roundtrip(&EffectState::Claimed, serde_json::json!("claimed"));
    assert_json_roundtrip(&EffectState::Observed, serde_json::json!("observed"));
    assert_json_roundtrip(
        &EffectState::FailedBeforeDispatch,
        serde_json::json!("failed_before_dispatch"),
    );
    assert_json_roundtrip(&EffectState::Unknown, serde_json::json!("unknown"));

    assert_json_roundtrip(&CommandSettlement::Admitted, serde_json::json!("admitted"));
    assert_json_roundtrip(
        &CommandSettlement::Completed,
        serde_json::json!("completed"),
    );
    assert_json_roundtrip(&CommandSettlement::Rejected, serde_json::json!("rejected"));
    assert_json_roundtrip(
        &SubmitAdmission::WaitForLifecycleSettlement,
        serde_json::json!("wait_for_lifecycle_settlement"),
    );

    assert_json_roundtrip(
        &MicroUsd::try_from_micros(1_250_000).unwrap(),
        serde_json::json!(1_250_000),
    );
    assert_json_roundtrip(&BasisPoints::DEFAULT_SOFT_STOP, serde_json::json!(8_500));
    assert_json_roundtrip(&BillingClass::Billable, serde_json::json!("billable"));
    assert_json_roundtrip(
        &BillingClass::InternalNonBillable,
        serde_json::json!("internal_non_billable"),
    );
    assert_json_roundtrip(
        &SpendCategory::Inference {
            provider: Some("anthropic".into()),
            model_id: "claude-sonnet-4-5".into(),
            usage: TokenUsage {
                input_tokens: 100,
                output_tokens: 50,
                cache_read_tokens: 10,
                cache_write_tokens: 0,
            },
        },
        serde_json::json!({
            "category": "inference",
            "provider": "anthropic",
            "model_id": "claude-sonnet-4-5",
            "usage": {
                "input_tokens": 100,
                "output_tokens": 50,
                "cache_read_tokens": 10,
                "cache_write_tokens": 0
            }
        }),
    );
}

#[test]
fn session_command_and_entry_wire_formats_are_stable() {
    let thinking_without_sig = ContentBlock::Thinking {
        thinking: "step 1".into(),
        signature: None,
        redacted: false,
    };
    assert_json_roundtrip(
        &thinking_without_sig,
        serde_json::json!({
            "type": "thinking",
            "thinking": "step 1",
            "redacted": false
        }),
    );

    let cmd = SessionCommand {
        command_id: CommandId::try_new("cmd:1").unwrap(),
        expected_revision: Some(SessionRevision::from_u64(3)),
        origin: None,
        body: SessionCommandBody::Submit {
            behavior: InputBehavior::Steer,
            blocks: vec![ContentBlock::text("focus on auth")],
        },
    };
    assert_json_roundtrip(
        &cmd,
        serde_json::json!({
            "command_id": "cmd:1",
            "expected_revision": 3,
            "body": {
                "kind": "submit",
                "behavior": "steer",
                "blocks": [{ "type": "text", "text": "focus on auth" }]
            }
        }),
    );

    let attributed_cmd = SessionCommand {
        command_id: CommandId::try_new("cmd:2").unwrap(),
        expected_revision: None,
        origin: Some(MessageOrigin::Human {
            user_id: "usr:logan".into(),
            display_name: "Logan".into(),
        }),
        body: SessionCommandBody::ClearQueue,
    };
    assert_json_roundtrip(
        &attributed_cmd,
        serde_json::json!({
            "command_id": "cmd:2",
            "expected_revision": null,
            "origin": {
                "kind": "human",
                "user_id": "usr:logan",
                "display_name": "Logan"
            },
            "body": { "kind": "clear_queue" }
        }),
    );

    assert_json_roundtrip(
        &MessageOrigin::Session {
            session_id: SessionId::try_new("sess:peer-1").unwrap(),
            label: "security-reviewer".into(),
        },
        serde_json::json!({
            "kind": "session",
            "session_id": "sess:peer-1",
            "label": "security-reviewer"
        }),
    );
    assert_json_roundtrip(
        &MessageOrigin::System {
            label: "scheduler".into(),
        },
        serde_json::json!({ "kind": "system", "label": "scheduler" }),
    );
    assert_json_roundtrip(
        &SessionDriver {
            user_id: "usr:logan".into(),
            display_name: "Logan".into(),
            acquired_at_ms: 1_700_000_000_000,
            lease_epoch: 1,
        },
        serde_json::json!({
            "user_id": "usr:logan",
            "display_name": "Logan",
            "acquired_at_ms": 1_700_000_000_000i64,
            "lease_epoch": 1
        }),
    );
    assert_json_roundtrip(
        &SessionWatcher {
            user_id: "usr:alex".into(),
            display_name: "Alex".into(),
            connected_at_ms: 1_700_000_000_500,
        },
        serde_json::json!({
            "user_id": "usr:alex",
            "display_name": "Alex",
            "connected_at_ms": 1_700_000_000_500i64
        }),
    );

    let legacy_user: SessionEntryPayload = serde_json::from_value(serde_json::json!({
        "kind": "user_message",
        "blocks": [{ "type": "text", "text": "hello" }]
    }))
    .expect("legacy user_message deserializes");
    assert_eq!(
        legacy_user,
        SessionEntryPayload::UserMessage {
            blocks: vec![ContentBlock::text("hello")],
            origin: None,
            delivery: None,
        }
    );

    let approval_entry = SessionEntryPayload::HumanApproval {
        binding: ApprovalBinding {
            approval_id: "appr:1".into(),
            request_revision: SessionRevision::from_u64(2),
            action_sha256: "abc".into(),
        },
        actor_id: "usr:logan".into(),
        approved: true,
        note: Some("looks good".into()),
    };
    assert_json_roundtrip(
        &approval_entry,
        serde_json::json!({
            "kind": "human_approval",
            "binding": {
                "approval_id": "appr:1",
                "request_revision": 2,
                "action_sha256": "abc"
            },
            "actor_id": "usr:logan",
            "approved": true,
            "note": "looks good"
        }),
    );

    assert_json_roundtrip(&ApprovalDecision::Approved, serde_json::json!("approved"));
    assert_json_roundtrip(&ApprovalDecision::Rejected, serde_json::json!("rejected"));

    let ctrl = ControlAction::SetThinking {
        level: ThinkingLevel::High,
    };
    assert_json_roundtrip(
        &ctrl,
        serde_json::json!({"control": "set_thinking", "level": "high"}),
    );

    assert_json_roundtrip(
        &RunStatus::WaitingApproval,
        serde_json::json!("waiting_approval"),
    );
    assert_json_roundtrip(
        &CostBasis::ConservativeFallback,
        serde_json::json!("conservative_fallback"),
    );
    assert_json_roundtrip(&EntryId::try_new("e:1").unwrap(), serde_json::json!("e:1"));
    assert_json_roundtrip(&OwnerFence::INITIAL, serde_json::json!(1));
}

#[cfg(feature = "schemars")]
#[test]
fn schemars_generates_valid_schema_for_session_lifecycle_state() {
    let schema = schemars::schema_for!(SessionLifecycleState);
    let json = serde_json::to_value(&schema).expect("serialize schema");
    assert!(json.is_object());
    assert!(
        serde_json::to_string(&json)
            .unwrap()
            .contains("applying_control")
    );

    let approval_schema = schemars::schema_for!(ApprovalDecision);
    let approval_json = serde_json::to_value(&approval_schema).expect("serialize schema");
    assert!(
        serde_json::to_string(&approval_json)
            .unwrap()
            .contains("approved")
    );

    let origin_schema = schemars::schema_for!(MessageOrigin);
    let origin_json = serde_json::to_value(&origin_schema).expect("serialize schema");
    assert!(
        serde_json::to_string(&origin_json)
            .unwrap()
            .contains("session_id")
    );

    let driver_schema = schemars::schema_for!(SessionDriver);
    let driver_json = serde_json::to_value(&driver_schema).expect("serialize schema");
    assert!(
        serde_json::to_string(&driver_json)
            .unwrap()
            .contains("lease_epoch")
    );
}
