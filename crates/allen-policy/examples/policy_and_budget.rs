//! Demonstrates pure policy narrowing, unforgeable permits, checked `MicroUsd`
//! spend evaluation, and chat-completions request rewriting with zero I/O or network calls.

#![forbid(unsafe_code)]

use allen_policy::prelude::*;
use allen_types::money::{BasisPoints, MicroUsd};
use allen_types::residency::{ProviderPolicy, ResidencyPolicy};
use serde_json::json;
use std::collections::BTreeMap;
use std::num::NonZeroU32;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Monotonic PolicyCeiling narrowing (and escalation rejection).
    let manager_ceiling = PolicyCeiling::try_new(
        ExecutionRole::Manager,
        vec![
            EffectClass::ReadFs,
            EffectClass::WriteFs,
            EffectClass::Delegate,
        ],
        Allowlist::Only(vec!["read".to_owned(), "edit".to_owned()]),
        Allowlist::Only(vec!["/repo".to_owned()]),
        Allowlist::Only(vec!["/repo/src".to_owned()]),
        Some(MicroUsd::from_usd(5.0)?),
        2,
    )?;

    let worker_request = PolicyCeiling::try_new(
        ExecutionRole::Worker,
        vec![EffectClass::ReadFs, EffectClass::WriteFs],
        Allowlist::Only(vec!["read".to_owned()]),
        Allowlist::Only(vec!["/repo/src".to_owned()]),
        Allowlist::Only(vec!["/repo/src".to_owned()]),
        Some(MicroUsd::from_usd(1.5)?),
        4,
    )?;
    let worker_ceiling = manager_ceiling.narrow(&worker_request)?;
    assert_eq!(worker_ceiling.max_depth, 1);
    assert_eq!(worker_ceiling.max_spend, Some(MicroUsd::from_usd(1.5)?));

    let escalated_request = PolicyCeiling::try_new(
        ExecutionRole::Worker,
        vec![EffectClass::ReadFs],
        Allowlist::Only(vec!["read".to_owned()]),
        Allowlist::Only(vec!["/repo/src".to_owned()]),
        Allowlist::deny_all(),
        Some(MicroUsd::from_usd(20.0)?),
        1,
    )?;
    let escalation = manager_ceiling
        .narrow(&escalated_request)
        .expect_err("child spend exceeding parent ceiling must fail closed");
    println!(
        "1. Narrowed ceiling depth={} max_spend={:?}; escalation refused: {escalation}",
        worker_ceiling.max_depth,
        worker_ceiling.max_spend.map(|m| m.as_micros())
    );

    // 2. Unforgeable StaticPolicyGate authorization and permit verification.
    let gate = StaticPolicyGate::new(worker_ceiling, 7);
    let read_tool = ToolIdentity {
        name: "read".to_owned(),
        implementation_id: "allen-sandbox::read".to_owned(),
        schema_sha256: "e3b0c44298fc1c149afbf4c8996fb924".to_owned(),
    };
    let action = ActionDescriptor::new(
        read_tool.clone(),
        EffectClass::ReadFs,
        vec!["/repo/src/lib.rs".to_owned()],
        &json!({ "path": "/repo/src/lib.rs" }),
    );
    let permit = gate.authorize(&action)?;
    gate.verify_permit(&permit, &action)?;

    let forged = Permit::issue("forged-1", 7, action.action_sha256(), read_tool);
    let forged_err = gate
        .verify_permit(&forged, &action)
        .expect_err("untagged permit must be rejected");
    println!(
        "2. Verified permit={}; forged permit rejected: {forged_err}",
        permit.permit_id()
    );

    // 3. Checked integer MicroUsd budget evaluation.
    let limits = BudgetLimits {
        hard_cost_cap: Some(MicroUsd::from_usd(1.0)?),
        soft_stop_bps: BasisPoints::DEFAULT_SOFT_STOP,
        ..BudgetLimits::default()
    };
    let allow_snap = BudgetSnapshot::evaluate(
        MicroUsd::try_from_micros(250_000)?,
        MicroUsd::try_from_micros(50_000)?,
        4_000,
        limits,
    );
    let soft_snap = BudgetSnapshot::evaluate(
        MicroUsd::try_from_micros(850_000)?,
        MicroUsd::ZERO,
        12_000,
        limits,
    );
    let hard_snap = BudgetSnapshot::evaluate(
        MicroUsd::try_from_micros(1_000_000)?,
        MicroUsd::ZERO,
        15_000,
        limits,
    );
    assert_eq!(allow_snap.verdict, SpendVerdict::Allow);
    assert_eq!(soft_snap.verdict, SpendVerdict::SoftStopForFinalTurn);
    assert_eq!(hard_snap.verdict, SpendVerdict::DenyHardLimit);
    println!(
        "3. Budget verdicts: allow={:?} soft={:?} hard={:?}",
        allow_snap.verdict, soft_snap.verdict, hard_snap.verdict
    );

    // 4. Pure chat-completions policy rewriting.
    let mut max_tokens = BTreeMap::new();
    max_tokens.insert(
        "gpt-5".to_owned(),
        NonZeroU32::new(2048).expect("non-zero token bound"),
    );
    let mut token_fields = BTreeMap::new();
    token_fields.insert("gpt-5".to_owned(), "max_completion_tokens".to_owned());

    let rewrite_policy = RequestRewritePolicy {
        allowed_models: vec!["gpt-5".to_owned()],
        forbidden_request_keys: vec!["provider".to_owned()],
        stripped_request_keys: vec!["store".to_owned()],
        model_max_output_tokens: max_tokens,
        model_token_fields: token_fields,
        inject_usage: true,
        provider_policy: ProviderPolicy {
            residency: ResidencyPolicy::us(),
            ..ProviderPolicy::default()
        },
    };
    let incoming = br#"{"model":"gpt-5","max_tokens":16000,"store":true,"messages":[{"role":"user","content":"status"}]}"#;
    let prepared = rewrite_chat_completions_request(incoming, &rewrite_policy)?;
    assert_eq!(prepared.max_output_tokens, 2048);
    let rewritten: serde_json::Value = serde_json::from_slice(&prepared.body.into_bytes())?;
    assert!(rewritten.get("store").is_none());
    assert_eq!(rewritten["max_completion_tokens"], json!(2048));
    assert_eq!(rewritten["usage"]["include"], json!(true));
    println!(
        "4. Rewrote request for model={} max_output_tokens={} usage_include={}",
        prepared.model_id, prepared.max_output_tokens, rewritten["usage"]["include"]
    );

    Ok(())
}
