//! Golden wire-format stability and round-trip serialization tests for `allen-policy`.

#![forbid(unsafe_code)]

use allen_policy::policy::{
    Allowlist, ApprovalPolicy, EffectClass, ExecutionRole, HandoffTarget, PolicyError,
    QualificationVerdict,
};
use allen_policy::policy_codec::{SettledCallEvent, SettledCallOutcome};
use allen_policy::spend::{
    BudgetLimits, BudgetSnapshot, BurnRateSample, ScopeSpendDelta, SpendVerdict,
};
use allen_types::money::{CostBasis, MicroUsd, SettledCost, TokenUsage};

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
fn policy_and_spend_guardrail_wire_formats_are_stable() {
    assert_json_roundtrip(&ExecutionRole::Auditor, serde_json::json!("auditor"));
    assert_json_roundtrip(&EffectClass::WriteFs, serde_json::json!("write-fs"));
    assert_json_roundtrip(
        &ApprovalPolicy::TwoPartyHuman,
        serde_json::json!("two_party_human"),
    );
    assert_json_roundtrip(
        &QualificationVerdict::NeedsDecision,
        serde_json::json!("needs_decision"),
    );
    assert_json_roundtrip(&Allowlist::<String>::Any, serde_json::json!("any"));
    assert_json_roundtrip(
        &Allowlist::Only(vec!["read".to_owned()]),
        serde_json::json!({"only": ["read"]}),
    );
    assert_json_roundtrip(
        &HandoffTarget::Operational(ExecutionRole::Worker),
        serde_json::json!({"operational": "worker"}),
    );
    assert_json_roundtrip(
        &HandoffTarget::Gate {
            role: ExecutionRole::Auditor,
            frozen_digest: "sha256:abc".to_owned(),
        },
        serde_json::json!({"gate": {"role": "auditor", "frozen_digest": "sha256:abc"}}),
    );
    assert_json_roundtrip(
        &PolicyError::NetworkTargetDenied("private IP 169.254.169.254 is blocked".to_owned()),
        serde_json::json!({"network_target_denied": "private IP 169.254.169.254 is blocked"}),
    );
    assert_json_roundtrip(
        &PolicyError::RateLimited {
            retry_after_ms: 1_500,
        },
        serde_json::json!({"rate_limited": {"retry_after_ms": 1_500}}),
    );

    assert_json_roundtrip(
        &BurnRateSample {
            trailing_hourly: MicroUsd::try_from_micros(1_000_000).unwrap(),
            current_hourly: MicroUsd::try_from_micros(3_000_000).unwrap(),
        },
        serde_json::json!({
            "trailing_hourly": 1_000_000,
            "current_hourly": 3_000_000
        }),
    );
    assert_json_roundtrip(
        &ScopeSpendDelta::AlreadyIncluded,
        serde_json::json!("already_included"),
    );
    assert_json_roundtrip(
        &ScopeSpendDelta::IncludeDelta(MicroUsd::try_from_micros(500).unwrap()),
        serde_json::json!({"include_delta": 500}),
    );

    let budget = BudgetSnapshot::evaluate(
        MicroUsd::try_from_micros(50_000).unwrap(),
        MicroUsd::ZERO,
        1_000,
        BudgetLimits::default(),
    );
    assert_eq!(budget.verdict, SpendVerdict::Allow);
    assert_json_roundtrip(
        &budget,
        serde_json::json!({
            "committed_cost": 50_000,
            "reserved_in_flight": 0,
            "committed_tokens": 1_000,
            "verdict": "allow"
        }),
    );

    assert_json_roundtrip(
        &SettledCallOutcome::Succeeded,
        serde_json::json!("succeeded"),
    );
    assert_json_roundtrip(
        &SettledCallOutcome::ResidencyRefused,
        serde_json::json!("residency_refused"),
    );
    assert_json_roundtrip(
        &SettledCallOutcome::UpstreamHttpError,
        serde_json::json!("upstream_http_error"),
    );
    assert_json_roundtrip(
        &SettledCallOutcome::UpstreamRedirectRefused,
        serde_json::json!("upstream_redirect_refused"),
    );
    assert_json_roundtrip(
        &SettledCallOutcome::TruncatedStream,
        serde_json::json!("truncated_stream"),
    );
    assert_json_roundtrip(
        &SettledCallOutcome::TransportError,
        serde_json::json!("transport_error"),
    );
    assert_json_roundtrip(
        &SettledCallOutcome::DownstreamStalled,
        serde_json::json!("downstream_stalled"),
    );
    assert_json_roundtrip(
        &SettledCallEvent {
            call_id: 7,
            started_at_ms: 1_700_000_000_000,
            finished_at_ms: 1_700_000_000_500,
            model_id: "openai/o3".to_owned(),
            answering_provider: Some("OpenAI".to_owned()),
            http_status: Some(200),
            usage: Some(TokenUsage {
                input_tokens: 100,
                output_tokens: 25,
                cache_read_tokens: 10,
                cache_write_tokens: 0,
            }),
            settled: SettledCost {
                amount: MicroUsd::try_from_micros(2_000).unwrap(),
                basis: CostBasis::ProviderReported,
            },
            reserved_micro_usd: MicroUsd::try_from_micros(10_000).unwrap(),
            outcome: SettledCallOutcome::Succeeded,
        },
        serde_json::json!({
            "call_id": 7,
            "started_at_ms": 1_700_000_000_000_i64,
            "finished_at_ms": 1_700_000_000_500_i64,
            "model_id": "openai/o3",
            "answering_provider": "OpenAI",
            "http_status": 200,
            "usage": {
                "input_tokens": 100,
                "output_tokens": 25,
                "cache_read_tokens": 10,
                "cache_write_tokens": 0
            },
            "settled": {
                "amount": 2_000,
                "basis": "provider_reported"
            },
            "reserved_micro_usd": 10_000,
            "outcome": "succeeded"
        }),
    );
}

#[cfg(feature = "schemars")]
#[test]
fn schemars_generates_valid_schema_for_guardrail_verdict() {
    use allen_policy::spend::{GuardrailVerdictKind, SpendGuardrailVerdict};
    let schema = schemars::schema_for!(SpendGuardrailVerdict);
    let json = serde_json::to_value(&schema).expect("serialize schema");
    assert!(json.is_object());
    let serialized = serde_json::to_string(&json).unwrap();
    assert!(serialized.contains("SpendVerdictKind"));
    assert!(serialized.contains("SpendReasonCode"));

    let kind_schema = schemars::schema_for!(GuardrailVerdictKind);
    let kind_json = serde_json::to_value(&kind_schema).expect("serialize schema");
    assert!(
        serde_json::to_string(&kind_json)
            .unwrap()
            .contains("park_and_require_approval")
    );
}
