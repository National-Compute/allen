//! Shared backend conformance and concurrency verification suite for [`crate::AgentStore`].
//!
//! Concrete persistence backends (`InMemoryStore`, `SqliteAgentStore`, and
//! external custom backends) execute [`run_all`] and [`run_concurrency`] to prove identical
//! behavior across:
//!
//! - Exclusive session leasing, pull-queue claiming, heartbeat renewal, and post-finish
//!   [`allen_types::ids::OwnerFence`] invalidation.
//! - Atomic [`crate::CommandStore::commit_step`] execution with full rollback of entries,
//!   effects, spend rows, and command receipts on [`crate::StoreError::RevisionConflict`] or
//!   [`crate::StoreError::IllegalTransition`].
//! - Tenant isolation across reads, mutations, and effect queries.
//! - Crash recovery (`recover_expired_run`, `reclaim_expired_run`, `force_recover_run`,
//!   and lease superseding) moving in-flight `Claimed` effects atomically to `Unknown`.
//! - High-contention worker queue claiming, CAS revision racing, expired-lease sweeping,
//!   and deadlock-free lock ordering (`sessions -> runs -> effects`).

use crate::{
    AgentStore, EffectTransition, LeaseToken, NewEffect, NewSpendEntry, OwnerId,
    PendingCommandReceipt, PoolName, StepCommit, StoreError, TerminalRunStatus,
};
use allen_types::ids::{
    CommandId, EffectId, EntryId, OwnerFence, RunId, SessionId, SessionRevision, TenantId,
};
use allen_types::journal::{EffectEvent, EffectState, IllegalEffectTransition};
use allen_types::lifecycle::CommandSettlement;
use allen_types::money::{BillingClass, CostBasis, MicroUsd, SpendCategory, TokenUsage};
use allen_types::session::{ContentBlock, SessionEntry, SessionEntryPayload};
use std::time::Duration;

#[track_caller]
fn must_ok<T, E: std::fmt::Debug>(res: Result<T, E>, context: &str) -> T {
    match res {
        Ok(val) => val,
        Err(err) => panic!("{context}: {err:?}"),
    }
}

#[track_caller]
fn must_some<T>(opt: Option<T>, context: &str) -> T {
    match opt {
        Some(val) => val,
        None => panic!("{context}"),
    }
}

#[track_caller]
fn must_err<T: std::fmt::Debug, E>(res: Result<T, E>, context: &str) -> E {
    match res {
        Ok(val) => panic!("{context}: expected Err, got Ok({val:?})"),
        Err(err) => err,
    }
}

/// Runs the sequential functional conformance suite against `store`.
///
/// Exercises session creation, interactive leasing, cross-tenant rejection, atomic step
/// commits, command receipt deduplication, CAS rollback, effect transitions, crash
/// recovery (`recover_expired_run`, `force_recover_run`, `reclaim_expired_run`),
/// branching and leaf switching, spend aggregation by billing class, terminal fencing,
/// and pull-queue worker claiming.
///
/// # Panics
///
/// Panics with a diagnostic assertion message if `store` violates any [`AgentStore`]
/// contract invariant.
///
/// # Examples
///
/// ```rust
/// use allen_store::{InMemoryStore, conformance};
///
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// let store = InMemoryStore::new();
/// conformance::run_all(&store).await;
/// # });
/// ```
pub async fn run_all<S: AgentStore>(store: &S) {
    let tenant_a = must_ok(TenantId::try_new("tenant:alpha"), "conformance assertion");
    let tenant_b = must_ok(TenantId::try_new("tenant:beta"), "conformance assertion");
    let session_a = must_ok(
        SessionId::try_new("sess:conformance-1"),
        "conformance assertion",
    );
    let owner_1 = must_ok(OwnerId::try_new("owner-1"), "conformance assertion");
    let owner_2 = must_ok(OwnerId::try_new("owner-2"), "conformance assertion");
    let owner_evil = must_ok(OwnerId::try_new("owner-evil"), "conformance assertion");

    // 1. Session creation + interactive lease + atomic commit_step
    let created = must_ok(
        store.create_session(&tenant_a, &session_a, None).await,
        "create_session",
    );
    assert_eq!(created.new_revision, SessionRevision::INITIAL);

    let lease1 = must_ok(
        store
            .acquire_session_lease(&tenant_a, &session_a, &owner_1, Duration::from_secs(30))
            .await,
        "acquire_session_lease",
    );
    assert_eq!(lease1.fence(), OwnerFence::INITIAL);
    assert_eq!(lease1.owner_id(), &owner_1);

    // Cross-tenant access must fail closed
    assert!(matches!(
        must_err(
            store.load_branch(&tenant_b, &session_a, None).await,
            "expected Err"
        ),
        StoreError::TenantMismatch | StoreError::NotFound(_)
    ));
    assert!(matches!(
        must_err(
            store
                .acquire_session_lease(&tenant_b, &session_a, &owner_evil, Duration::from_secs(10))
                .await,
            "expected Err"
        ),
        StoreError::TenantMismatch | StoreError::NotFound(_)
    ));

    let e1 = must_ok(EntryId::try_new("entry:1"), "conformance assertion");
    let cmd1 = must_ok(CommandId::try_new("cmd:1"), "conformance assertion");
    let eff1 = must_ok(EffectId::try_new("eff:1"), "conformance assertion");

    let mut step1 = StepCommit::empty(SessionRevision::INITIAL);
    step1.entries.push(SessionEntry {
        tenant_id: tenant_a.clone(),
        session_id: session_a.clone(),
        entry_id: e1.clone(),
        parent_entry_id: None,
        run_id: Some(lease1.run_id().clone()),
        created_at_ms: 1_000,
        payload: SessionEntryPayload::UserMessage {
            blocks: vec![ContentBlock::text("hello")],
            origin: None,
            delivery: None,
        },
    });
    step1.bump_activity_epoch = true;
    step1.prepare_effects.push(NewEffect {
        effect_id: eff1.clone(),
        idempotency_key: "idem:eff1".to_owned(),
        action_sha256: "sha:a1".to_owned(),
    });
    step1.effect_transitions.push(EffectTransition {
        effect_id: eff1.clone(),
        event: EffectEvent::Claim,
        result_digest: None,
    });
    step1.spend.push(NewSpendEntry {
        billing_class: BillingClass::Billable,
        category: SpendCategory::Inference {
            provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
            usage: TokenUsage {
                input_tokens: 100,
                output_tokens: 50,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
        },
        cost: must_ok(MicroUsd::try_from_micros(15_000), "conformance assertion"),
        basis: CostBasis::ProviderReported,
        recorded_at_ms: 1_000,
    });
    step1.spend.push(NewSpendEntry {
        billing_class: BillingClass::InternalNonBillable,
        category: SpendCategory::SandboxCompute {
            provider: "podman".to_owned(),
            runtime_class: "scanner".to_owned(),
            duration_ms: 500,
        },
        cost: must_ok(MicroUsd::try_from_micros(5_000), "conformance assertion"),
        basis: CostBasis::EstimatedFromCatalog,
        recorded_at_ms: 1_000,
    });
    step1.receipt = Some(PendingCommandReceipt {
        command_id: cmd1.clone(),
        settlement: CommandSettlement::Completed,
        payload_json: serde_json::json!({"ok": true}),
    });

    let res1 = must_ok(store.commit_step(&lease1, step1).await, "commit step1");
    assert_eq!(res1.new_revision, SessionRevision::from_u64(1));
    assert_eq!(res1.epochs.activity_epoch(), 1);

    // Receipt lookup returns persisted receipt with derived tenant/session/revision/epochs
    let receipt = must_some(
        must_ok(
            store.lookup_receipt(&tenant_a, &session_a, &cmd1).await,
            "lookup_receipt",
        ),
        "receipt present",
    );
    assert_eq!(receipt.tenant_id, tenant_a);
    assert_eq!(receipt.session_id, session_a);
    assert_eq!(receipt.resulting_revision, SessionRevision::from_u64(1));
    assert_eq!(receipt.epochs.activity_epoch(), 1);
    assert_eq!(receipt.settlement, CommandSettlement::Completed);

    // Illegal effect transition returns typed IllegalEffectTransition
    let mut bad_transition = StepCommit::empty(SessionRevision::from_u64(1));
    bad_transition.effect_transitions.push(EffectTransition {
        effect_id: eff1.clone(),
        event: EffectEvent::Claim,
        result_digest: None,
    });
    assert_eq!(
        must_err(
            store.commit_step(&lease1, bad_transition).await,
            "expected Err"
        ),
        StoreError::IllegalTransition(IllegalEffectTransition {
            from: EffectState::Claimed,
            event: EffectEvent::Claim,
        })
    );

    // 2. Stale expected_revision must fail with RevisionConflict AND roll back spend/entries/receipt
    let mut bad_rev = StepCommit::empty(SessionRevision::INITIAL);
    bad_rev.entries.push(SessionEntry {
        tenant_id: tenant_a.clone(),
        session_id: session_a.clone(),
        entry_id: must_ok(EntryId::try_new("entry:rollback"), "conformance assertion"),
        parent_entry_id: Some(e1.clone()),
        run_id: Some(lease1.run_id().clone()),
        created_at_ms: 1_500,
        payload: SessionEntryPayload::UserMessage {
            blocks: vec![ContentBlock::text("should roll back")],
            origin: None,
            delivery: None,
        },
    });
    bad_rev.spend.push(NewSpendEntry {
        billing_class: BillingClass::Billable,
        category: SpendCategory::ExternalTool {
            tool_name: "exa".to_owned(),
            units: 1,
        },
        cost: must_ok(MicroUsd::try_from_micros(999_000), "conformance assertion"),
        basis: CostBasis::ProviderReported,
        recorded_at_ms: 1_500,
    });
    assert_eq!(
        must_err(store.commit_step(&lease1, bad_rev).await, "expected Err"),
        StoreError::RevisionConflict {
            expected: SessionRevision::INITIAL,
            actual: SessionRevision::from_u64(1),
        }
    );

    // Verify rollback left spend and branch untouched
    assert_eq!(
        must_ok(
            store
                .sum_spend_since(&tenant_a, 0, Some(BillingClass::Billable))
                .await,
            "conformance assertion"
        ),
        must_ok(MicroUsd::try_from_micros(15_000), "conformance assertion")
    );
    assert_eq!(
        must_ok(
            store
                .sum_spend_since(&tenant_a, 0, Some(BillingClass::InternalNonBillable))
                .await,
            "conformance assertion"
        ),
        must_ok(MicroUsd::try_from_micros(5_000), "conformance assertion")
    );
    assert_eq!(
        must_ok(
            store.sum_spend_since(&tenant_a, 0, None).await,
            "conformance assertion"
        ),
        must_ok(MicroUsd::try_from_micros(20_000), "conformance assertion")
    );
    assert_eq!(
        must_ok(
            store.sum_run_spend(&tenant_a, lease1.run_id()).await,
            "conformance assertion"
        ),
        must_ok(MicroUsd::try_from_micros(20_000), "conformance assertion")
    );

    // 3. Duplicate CommandId must be rejected
    let mut dup_cmd = StepCommit::empty(SessionRevision::from_u64(1));
    dup_cmd.receipt = Some(PendingCommandReceipt {
        command_id: cmd1.clone(),
        settlement: CommandSettlement::Completed,
        payload_json: serde_json::json!({}),
    });
    assert!(matches!(
        must_err(store.commit_step(&lease1, dup_cmd).await, "expected Err"),
        StoreError::DuplicateIdempotencyKey(_)
    ));

    // 4. list_claimed_effects sees the active claimed effect before recovery;
    //    cross-tenant effect queries fail closed with TenantMismatch;
    //    recover_expired_run MUST refuse a live non-expired lease (fail-closed);
    //    force_recover_run advances OwnerFence, moves Claimed -> Unknown atomically, fences out old lease
    assert!(matches!(
        must_err(
            store.list_claimed_effects(&tenant_b, lease1.run_id()).await,
            "expected Err"
        ),
        StoreError::TenantMismatch
    ));
    let claimed_before = must_ok(
        store.list_claimed_effects(&tenant_a, lease1.run_id()).await,
        "list_claimed_effects before",
    );
    assert_eq!(claimed_before.len(), 1);
    assert_eq!(claimed_before[0].effect_id, eff1);

    // Live non-expired lease (30s TTL) MUST NOT be stolen by recover_expired_run
    assert!(matches!(
        must_err(
            store
                .recover_expired_run(
                    &tenant_a,
                    lease1.run_id(),
                    &owner_2,
                    Duration::from_secs(30),
                )
                .await,
            "expected Err"
        ),
        StoreError::LeaseHeldByOther { .. }
    ));

    // Explicit force_recover_run takes over live running lease and transitions Claimed -> Unknown
    let lease2 = must_ok(
        store
            .force_recover_run(
                &tenant_a,
                lease1.run_id(),
                &owner_2,
                Duration::from_secs(30),
            )
            .await,
        "force_recover_run",
    );
    assert!(lease2.fence() > lease1.fence());
    assert_eq!(lease2.owner_id(), &owner_2);

    let claimed_after = must_ok(
        store.list_claimed_effects(&tenant_a, lease1.run_id()).await,
        "list_claimed_effects after",
    );
    assert!(claimed_after.is_empty());

    assert!(matches!(
        must_err(
            store.list_unknown_effects(&tenant_b, lease1.run_id()).await,
            "expected Err"
        ),
        StoreError::TenantMismatch
    ));
    let unknown_list = must_ok(
        store.list_unknown_effects(&tenant_a, lease1.run_id()).await,
        "list_unknown_effects",
    );
    assert_eq!(unknown_list.len(), 1);
    assert_eq!(unknown_list[0].effect_id, eff1);
    assert_eq!(unknown_list[0].state, EffectState::Unknown);

    // Old lease is rejected with StaleFence across commit_step, renew_lease, and finish_run
    assert!(matches!(
        must_err(
            store
                .commit_step(&lease1, StepCommit::empty(SessionRevision::from_u64(1)))
                .await,
            "expected Err"
        ),
        StoreError::StaleFence { .. }
    ));
    assert!(matches!(
        must_err(
            store.renew_lease(&lease1, Duration::from_secs(30)).await,
            "expected Err"
        ),
        StoreError::StaleFence { .. }
    ));
    assert!(matches!(
        must_err(
            store
                .finish_run(&lease1, TerminalRunStatus::Failed, Some("stale"))
                .await,
            "expected Err"
        ),
        StoreError::StaleFence { .. }
    ));

    // 5. Branching + SwitchLeaf under new lease2
    let e2a = must_ok(EntryId::try_new("entry:2a"), "conformance assertion");
    let e2b = must_ok(EntryId::try_new("entry:2b"), "conformance assertion");
    let mut step2 = StepCommit::empty(SessionRevision::from_u64(1));
    step2.entries.push(SessionEntry {
        tenant_id: tenant_a.clone(),
        session_id: session_a.clone(),
        entry_id: e2a.clone(),
        parent_entry_id: Some(e1.clone()),
        run_id: Some(lease2.run_id().clone()),
        created_at_ms: 2_000,
        payload: SessionEntryPayload::UserMessage {
            blocks: vec![ContentBlock::text("branch A")],
            origin: None,
            delivery: None,
        },
    });
    step2.entries.push(SessionEntry {
        tenant_id: tenant_a.clone(),
        session_id: session_a.clone(),
        entry_id: e2b.clone(),
        parent_entry_id: Some(e1.clone()),
        run_id: Some(lease2.run_id().clone()),
        created_at_ms: 2_100,
        payload: SessionEntryPayload::UserMessage {
            blocks: vec![ContentBlock::text("branch B")],
            origin: None,
            delivery: None,
        },
    });
    step2.new_leaf = Some(e2a.clone());
    step2.bump_branch_epoch = true;
    step2.effect_transitions.push(EffectTransition {
        effect_id: eff1.clone(),
        event: EffectEvent::ReconcileObserved,
        result_digest: Some("res:ok".to_owned()),
    });
    let res2 = must_ok(store.commit_step(&lease2, step2).await, "commit step2");
    assert_eq!(res2.new_revision, SessionRevision::from_u64(2));
    assert_eq!(res2.epochs.branch_epoch(), 1);

    // Active leaf is e2a; loading e2b returns [e1, e2b]
    let branch_a = must_ok(
        store.load_branch(&tenant_a, &session_a, None).await,
        "load active branch",
    );
    assert_eq!(branch_a.revision, SessionRevision::from_u64(2));
    assert_eq!(branch_a.epochs.branch_epoch(), 1);
    assert_eq!(branch_a.entries.len(), 2);
    assert_eq!(branch_a.entries[1].entry_id, e2a);

    let branch_b = must_ok(
        store.load_branch(&tenant_a, &session_a, Some(&e2b)).await,
        "load branch b",
    );
    assert_eq!(branch_b.entries.len(), 2);
    assert_eq!(branch_b.entries[1].entry_id, e2b);

    // Reconciled effect is no longer Unknown
    assert!(
        must_ok(
            store.list_unknown_effects(&tenant_a, lease2.run_id()).await,
            "conformance assertion"
        )
        .is_empty()
    );

    must_ok(
        store
            .finish_run(&lease2, TerminalRunStatus::Completed, Some("done"))
            .await,
        "finish_run",
    );

    // 5b. Post-finish fencing: finish_run bumped owner_epoch so commit_step, renew_lease, and
    //     finish_run all fail with StaleFence, and neither recover_expired_run nor
    //     force_recover_run can resurrect a terminal run.
    assert!(matches!(
        must_err(
            store
                .commit_step(&lease2, StepCommit::empty(SessionRevision::from_u64(2)))
                .await,
            "expected Err"
        ),
        StoreError::StaleFence { .. }
    ));
    assert!(matches!(
        must_err(
            store.renew_lease(&lease2, Duration::from_secs(30)).await,
            "expected Err"
        ),
        StoreError::StaleFence { .. }
    ));
    assert!(matches!(
        must_err(
            store
                .finish_run(&lease2, TerminalRunStatus::Failed, Some("again"))
                .await,
            "expected Err"
        ),
        StoreError::StaleFence { .. }
    ));
    assert!(
        store
            .recover_expired_run(
                &tenant_a,
                lease2.run_id(),
                &owner_1,
                Duration::from_secs(30),
            )
            .await
            .is_err(),
        "recover_expired_run must refuse finished run"
    );
    assert!(
        store
            .force_recover_run(
                &tenant_a,
                lease2.run_id(),
                &owner_1,
                Duration::from_secs(30),
            )
            .await
            .is_err(),
        "force_recover_run must refuse finished run"
    );

    // 6. Pull-queue worker claiming (`enqueue_run` + `claim_queued_run`)
    let queued_session = must_ok(SessionId::try_new("sess:queued-1"), "conformance assertion");
    must_ok(
        store.create_session(&tenant_a, &queued_session, None).await,
        "create queued session",
    );
    let queued_run = must_ok(RunId::try_new("run:queued-1"), "conformance assertion");
    let scanner_pool = must_ok(PoolName::try_new("scanner-pool"), "conformance assertion");
    let worker_1 = must_ok(OwnerId::try_new("worker-1"), "conformance assertion");
    let worker_2 = must_ok(OwnerId::try_new("worker-2"), "conformance assertion");
    must_ok(
        store
            .enqueue_run(&tenant_a, &queued_session, &queued_run, &scanner_pool)
            .await,
        "enqueue_run",
    );

    // Unclaimed queued run must refuse finish_run, recover_expired_run, and force_recover_run
    let forged_queued_lease = LeaseToken::from_backend(
        tenant_a.clone(),
        queued_session.clone(),
        queued_run.clone(),
        worker_1.clone(),
        OwnerFence::INITIAL,
        i64::MAX,
    );
    assert!(
        store
            .finish_run(&forged_queued_lease, TerminalRunStatus::Completed, None)
            .await
            .is_err(),
        "finish_run must refuse unclaimed queued run"
    );
    assert!(
        store
            .recover_expired_run(&tenant_a, &queued_run, &worker_1, Duration::from_secs(30))
            .await
            .is_err(),
        "recover_expired_run must refuse queued run"
    );
    assert!(
        store
            .force_recover_run(&tenant_a, &queued_run, &worker_1, Duration::from_secs(30))
            .await
            .is_err(),
        "force_recover_run must refuse queued run"
    );

    let claimed = must_some(
        must_ok(
            store
                .claim_queued_run(&worker_1, &scanner_pool, Duration::from_secs(30))
                .await,
            "claim_queued_run",
        ),
        "should claim queued run",
    );
    assert_eq!(claimed.run_id(), &queued_run);

    // Second worker sees no remaining queued run
    assert!(
        must_ok(
            store
                .claim_queued_run(&worker_2, &scanner_pool, Duration::from_secs(30))
                .await,
            "second claim"
        )
        .is_none()
    );

    let renewed = must_ok(
        store.renew_lease(&claimed, Duration::from_secs(60)).await,
        "renew_lease",
    );
    assert_eq!(renewed.fence(), claimed.fence());
    must_ok(
        store
            .finish_run(&renewed, TerminalRunStatus::Completed, None)
            .await,
        "finish queued run",
    );

    // 7. Expired-lease sweeper (`reclaim_expired_run`) + fail-closed `recover_expired_run`
    let reclaim_pool = must_ok(PoolName::try_new("reclaim-pool"), "conformance assertion");
    let live_sess = must_ok(
        SessionId::try_new("sess:live-pool"),
        "conformance assertion",
    );
    let live_run = must_ok(RunId::try_new("run:live-pool"), "conformance assertion");
    must_ok(
        store.create_session(&tenant_a, &live_sess, None).await,
        "create live pool session",
    );
    must_ok(
        store
            .enqueue_run(&tenant_a, &live_sess, &live_run, &reclaim_pool)
            .await,
        "enqueue live pool run",
    );
    let live_lease = must_some(
        must_ok(
            store
                .claim_queued_run(&worker_1, &reclaim_pool, Duration::from_secs(60))
                .await,
            "claim live pool run",
        ),
        "live pool lease",
    );

    // Live non-expired lease is NOT reclaimed
    assert!(
        must_ok(
            store
                .reclaim_expired_run(&worker_2, &reclaim_pool, Duration::from_secs(30))
                .await,
            "reclaim on live only"
        )
        .is_none()
    );

    // Enqueue an expired run with a Claimed effect
    let exp_sess = must_ok(
        SessionId::try_new("sess:expired-pool"),
        "conformance assertion",
    );
    let exp_run = must_ok(RunId::try_new("run:expired-pool"), "conformance assertion");
    let eff_reclaim = must_ok(EffectId::try_new("eff:reclaim-1"), "conformance assertion");
    must_ok(
        store.create_session(&tenant_a, &exp_sess, None).await,
        "create expired pool session",
    );
    must_ok(
        store
            .enqueue_run(&tenant_a, &exp_sess, &exp_run, &reclaim_pool)
            .await,
        "enqueue expired pool run",
    );
    let exp_lease = must_some(
        must_ok(
            store
                .claim_queued_run(&worker_1, &reclaim_pool, Duration::ZERO)
                .await,
            "claim expired pool run",
        ),
        "expired pool lease",
    );
    let mut exp_step = StepCommit::empty(SessionRevision::INITIAL);
    exp_step.prepare_effects.push(NewEffect {
        effect_id: eff_reclaim.clone(),
        idempotency_key: "idem:eff_reclaim".to_owned(),
        action_sha256: "sha:reclaim".to_owned(),
    });
    exp_step.effect_transitions.push(EffectTransition {
        effect_id: eff_reclaim.clone(),
        event: EffectEvent::Claim,
        result_digest: None,
    });
    must_ok(
        store.commit_step(&exp_lease, exp_step).await,
        "commit claimed effect on expiring run",
    );

    let reclaimed = must_some(
        must_ok(
            store
                .reclaim_expired_run(&worker_2, &reclaim_pool, Duration::from_secs(30))
                .await,
            "reclaim_expired_run",
        ),
        "should reclaim expired run",
    );
    assert_eq!(reclaimed.run_id(), &exp_run);
    assert_eq!(reclaimed.owner_id(), &worker_2);
    assert!(reclaimed.fence() > exp_lease.fence());

    // Claimed effect transitioned atomically to Unknown; old lease is fenced out
    assert!(
        must_ok(
            store.list_claimed_effects(&tenant_a, &exp_run).await,
            "conformance assertion"
        )
        .is_empty()
    );
    let reclaimed_unknown = must_ok(
        store.list_unknown_effects(&tenant_a, &exp_run).await,
        "conformance assertion",
    );
    assert_eq!(reclaimed_unknown.len(), 1);
    assert_eq!(reclaimed_unknown[0].effect_id, eff_reclaim);
    assert_eq!(reclaimed_unknown[0].fence, reclaimed.fence());
    assert!(matches!(
        must_err(
            store
                .commit_step(&exp_lease, StepCommit::empty(SessionRevision::from_u64(1)))
                .await,
            "expected Err"
        ),
        StoreError::StaleFence { .. }
    ));

    // No other expired runs remain (live_lease is still untouched)
    assert!(
        must_ok(
            store
                .reclaim_expired_run(&worker_2, &reclaim_pool, Duration::from_secs(30))
                .await,
            "second reclaim"
        )
        .is_none()
    );
    must_ok(
        store
            .finish_run(&live_lease, TerminalRunStatus::Completed, None)
            .await,
        "finish live pool run",
    );
    must_ok(
        store
            .finish_run(&reclaimed, TerminalRunStatus::Completed, None)
            .await,
        "finish reclaimed pool run",
    );

    // Direct `recover_expired_run` succeeds on an actually expired running lease
    let rec_sess = must_ok(
        SessionId::try_new("sess:recover-expired"),
        "conformance assertion",
    );
    let eff_rec = must_ok(
        EffectId::try_new("eff:recover-expired-1"),
        "conformance assertion",
    );
    must_ok(
        store.create_session(&tenant_a, &rec_sess, None).await,
        "create recover-expired session",
    );
    let rec_old = must_ok(
        store
            .acquire_session_lease(&tenant_a, &rec_sess, &owner_1, Duration::ZERO)
            .await,
        "acquire expiring lease",
    );
    let mut rec_step = StepCommit::empty(SessionRevision::INITIAL);
    rec_step.prepare_effects.push(NewEffect {
        effect_id: eff_rec.clone(),
        idempotency_key: "idem:eff_rec".to_owned(),
        action_sha256: "sha:rec".to_owned(),
    });
    rec_step.effect_transitions.push(EffectTransition {
        effect_id: eff_rec.clone(),
        event: EffectEvent::Claim,
        result_digest: None,
    });
    must_ok(
        store.commit_step(&rec_old, rec_step).await,
        "commit claimed effect before recover_expired_run",
    );

    let (rec_new, rec_unknown) = must_ok(
        store
            .recover_expired_run(
                &tenant_a,
                rec_old.run_id(),
                &owner_2,
                Duration::from_secs(30),
            )
            .await,
        "recover_expired_run on expired lease",
    );
    assert!(rec_new.fence() > rec_old.fence());
    assert_eq!(rec_unknown.len(), 1);
    assert_eq!(rec_unknown[0].effect_id, eff_rec);
    assert_eq!(rec_unknown[0].state, EffectState::Unknown);
    assert!(matches!(
        must_err(
            store
                .commit_step(&rec_old, StepCommit::empty(SessionRevision::from_u64(1)))
                .await,
            "expected Err"
        ),
        StoreError::StaleFence { .. }
    ));

    // 8. `acquire_session_lease` superseding an active run atomically moves Claimed -> Unknown
    let sup_sess = must_ok(
        SessionId::try_new("sess:superseded-effects"),
        "conformance assertion",
    );
    let eff_sup = must_ok(
        EffectId::try_new("eff:superseded-1"),
        "conformance assertion",
    );
    must_ok(
        store.create_session(&tenant_a, &sup_sess, None).await,
        "create superseded session",
    );
    let sup_old = must_ok(
        store
            .acquire_session_lease(&tenant_a, &sup_sess, &owner_1, Duration::ZERO)
            .await,
        "acquire initial expiring session lease",
    );
    let mut sup_step = StepCommit::empty(SessionRevision::INITIAL);
    sup_step.prepare_effects.push(NewEffect {
        effect_id: eff_sup.clone(),
        idempotency_key: "idem:eff_sup".to_owned(),
        action_sha256: "sha:sup".to_owned(),
    });
    sup_step.effect_transitions.push(EffectTransition {
        effect_id: eff_sup.clone(),
        event: EffectEvent::Claim,
        result_digest: None,
    });
    must_ok(
        store.commit_step(&sup_old, sup_step).await,
        "commit claimed effect on superseded session",
    );

    let sup_new = must_ok(
        store
            .acquire_session_lease(&tenant_a, &sup_sess, &owner_2, Duration::from_secs(30))
            .await,
        "supersede expired session lease",
    );
    assert_eq!(sup_new.run_id(), sup_old.run_id());
    assert!(sup_new.fence() > sup_old.fence());
    assert!(
        must_ok(
            store
                .list_claimed_effects(&tenant_a, sup_new.run_id())
                .await,
            "conformance assertion"
        )
        .is_empty()
    );
    let sup_unknown = must_ok(
        store
            .list_unknown_effects(&tenant_a, sup_new.run_id())
            .await,
        "conformance assertion",
    );
    assert_eq!(sup_unknown.len(), 1);
    assert_eq!(sup_unknown[0].effect_id, eff_sup);
    assert_eq!(sup_unknown[0].fence, sup_new.fence());

    // Live lease held by owner_2 refuses takeover by owner_1
    assert!(matches!(
        must_err(
            store
                .acquire_session_lease(&tenant_a, &sup_sess, &owner_1, Duration::from_secs(30))
                .await,
            "expected Err"
        ),
        StoreError::LeaseHeldByOther { .. }
    ));
    // Old lease is fenced out
    assert!(matches!(
        must_err(
            store
                .commit_step(&sup_old, StepCommit::empty(SessionRevision::from_u64(1)))
                .await,
            "expected Err"
        ),
        StoreError::StaleFence { .. }
    ));

    // Verify all terminal statuses (failed, cancelled, parked) refuse recover_expired_run and
    // force_recover_run, and fence out stale leases.
    for (label, terminal) in [
        ("failed", TerminalRunStatus::Failed),
        ("cancelled", TerminalRunStatus::Cancelled),
        ("parked", TerminalRunStatus::Parked),
    ] {
        let term_sess = must_ok(
            SessionId::try_new(format!("sess:term-{label}")),
            "conformance assertion",
        );
        must_ok(
            store.create_session(&tenant_a, &term_sess, None).await,
            "create terminal session",
        );
        let term_lease = must_ok(
            store
                .acquire_session_lease(&tenant_a, &term_sess, &owner_1, Duration::ZERO)
                .await,
            "acquire terminal lease",
        );
        must_ok(
            store.finish_run(&term_lease, terminal, Some(label)).await,
            "finish terminal run",
        );
        assert!(matches!(
            must_err(
                store
                    .commit_step(&term_lease, StepCommit::empty(SessionRevision::INITIAL))
                    .await,
                "expected Err"
            ),
            StoreError::StaleFence { .. }
        ));
        assert!(
            store
                .recover_expired_run(
                    &tenant_a,
                    term_lease.run_id(),
                    &owner_2,
                    Duration::from_secs(30),
                )
                .await
                .is_err(),
            "recover_expired_run must refuse {label} run"
        );
        assert!(
            store
                .force_recover_run(
                    &tenant_a,
                    term_lease.run_id(),
                    &owner_2,
                    Duration::from_secs(30),
                )
                .await
                .is_err(),
            "force_recover_run must refuse {label} run"
        );
    }

    // Interactive lease acquisition must still fail closed with LeaseHeldByOther when another
    // owner holds a live claimed queued run on the same session alongside the caller's own row.
    let multi_sess = must_ok(
        SessionId::try_new("sess:multi-run-lease"),
        "conformance assertion",
    );
    let multi_pool = must_ok(
        PoolName::try_new("pool:multi-run-lease"),
        "conformance assertion",
    );
    let multi_run = must_ok(
        RunId::try_new("run:multi-run-lease"),
        "conformance assertion",
    );
    must_ok(
        store.create_session(&tenant_a, &multi_sess, None).await,
        "create multi-run lease session",
    );
    let interactive = must_ok(
        store
            .acquire_session_lease(&tenant_a, &multi_sess, &owner_1, Duration::from_secs(30))
            .await,
        "acquire interactive lease",
    );
    must_ok(
        store
            .enqueue_run(&tenant_a, &multi_sess, &multi_run, &multi_pool)
            .await,
        "enqueue concurrent run",
    );
    let claimed = must_some(
        must_ok(
            store
                .claim_queued_run(&owner_2, &multi_pool, Duration::from_secs(30))
                .await,
            "claim concurrent run",
        ),
        "expected claimed run",
    );
    assert!(matches!(
        must_err(
            store
                .acquire_session_lease(&tenant_a, &multi_sess, &owner_1, Duration::from_secs(30))
                .await,
            "acquire_session_lease must reject while another owner holds an active running lease"
        ),
        StoreError::LeaseHeldByOther { .. }
    ));
    must_ok(
        store
            .finish_run(&claimed, TerminalRunStatus::Completed, None)
            .await,
        "finish concurrent run",
    );
    let after_finish = must_ok(
        store
            .acquire_session_lease(&tenant_a, &multi_sess, &owner_1, Duration::from_secs(30))
            .await,
        "re-acquire interactive lease once other run finishes",
    );
    assert_eq!(after_finish.owner_id(), &owner_1);
    assert_eq!(after_finish.run_id(), interactive.run_id());
    assert_eq!(
        after_finish.fence(),
        must_some(OwnerFence::try_new(2), "fence 2")
    );

    // When an expired run owned by owner_2 has a lower run_id than a running run owned by
    // owner_1 on the same session, interactive acquire must still prefer owner_1's own run.
    let pref_sess = must_ok(
        SessionId::try_new("sess:prefer-own-run"),
        "conformance assertion",
    );
    let pref_pool = must_ok(
        PoolName::try_new("pool:prefer-own-run"),
        "conformance assertion",
    );
    let earlier_run = must_ok(
        RunId::try_new("run:a-earlier-expired"),
        "conformance assertion",
    );
    let later_own_run = must_ok(RunId::try_new("run:z-later-own"), "conformance assertion");
    must_ok(
        store.create_session(&tenant_a, &pref_sess, None).await,
        "create prefer-own session",
    );
    must_ok(
        store
            .enqueue_run(&tenant_a, &pref_sess, &earlier_run, &pref_pool)
            .await,
        "enqueue earlier run",
    );
    let _expired_other = must_some(
        must_ok(
            store
                .claim_queued_run(&owner_2, &pref_pool, Duration::ZERO)
                .await,
            "claim earlier expired run",
        ),
        "expected claimed earlier run",
    );
    must_ok(
        store
            .enqueue_run(&tenant_a, &pref_sess, &later_own_run, &pref_pool)
            .await,
        "enqueue later own run",
    );
    let _own_live = must_some(
        must_ok(
            store
                .claim_queued_run(&owner_1, &pref_pool, Duration::from_secs(30))
                .await,
            "claim later own run",
        ),
        "expected claimed own run",
    );
    let preferred = must_ok(
        store
            .acquire_session_lease(&tenant_a, &pref_sess, &owner_1, Duration::from_secs(30))
            .await,
        "prefer caller's own running run over earlier expired run",
    );
    assert_eq!(preferred.run_id(), &later_own_run);
    assert_eq!(
        preferred.fence(),
        must_some(OwnerFence::try_new(2), "fence 2")
    );

    // Interactive acquire must only reuse Running rows: never resurrect terminal runs
    // (whether owned by the caller or another owner) or hijack unclaimed queued runs.
    let non_run_sess = must_ok(
        SessionId::try_new("sess:skip-non-running"),
        "conformance assertion",
    );
    let non_run_pool = must_ok(
        PoolName::try_new("pool:skip-non-running"),
        "conformance assertion",
    );
    let queued_on_non_run = must_ok(
        RunId::try_new("run:queued-non-running"),
        "conformance assertion",
    );
    must_ok(
        store.create_session(&tenant_a, &non_run_sess, None).await,
        "create skip-non-running session",
    );
    let first_own = must_ok(
        store
            .acquire_session_lease(&tenant_a, &non_run_sess, &owner_1, Duration::from_secs(30))
            .await,
        "acquire first run for owner_1",
    );
    must_ok(
        store
            .finish_run(&first_own, TerminalRunStatus::Completed, None)
            .await,
        "finish first run",
    );
    let second_own = must_ok(
        store
            .acquire_session_lease(&tenant_a, &non_run_sess, &owner_1, Duration::from_secs(30))
            .await,
        "acquire fresh run after caller finished prior run",
    );
    assert_ne!(
        second_own.run_id(),
        first_own.run_id(),
        "acquire_session_lease must not resurrect caller's finished run"
    );
    assert_eq!(second_own.fence(), OwnerFence::INITIAL);
    must_ok(
        store
            .finish_run(&second_own, TerminalRunStatus::Completed, None)
            .await,
        "finish second run",
    );
    must_ok(
        store
            .enqueue_run(&tenant_a, &non_run_sess, &queued_on_non_run, &non_run_pool)
            .await,
        "enqueue queued run alongside finished runs",
    );
    let other_fresh = must_ok(
        store
            .acquire_session_lease(&tenant_a, &non_run_sess, &owner_2, Duration::from_secs(30))
            .await,
        "acquire fresh run for other owner alongside finished and queued runs",
    );
    assert_ne!(other_fresh.run_id(), first_own.run_id());
    assert_ne!(other_fresh.run_id(), second_own.run_id());
    assert_ne!(other_fresh.run_id(), &queued_on_non_run);
    assert_eq!(other_fresh.fence(), OwnerFence::INITIAL);
    let still_queued = must_some(
        must_ok(
            store
                .claim_queued_run(&owner_1, &non_run_pool, Duration::from_secs(30))
                .await,
            "claim queued run that interactive acquire must leave queued",
        ),
        "queued run must remain claimable",
    );
    assert_eq!(still_queued.run_id(), &queued_on_non_run);

    // Multiple competing live owners with distinct TTLs must report the maximum expires_at_ms,
    // and deterministic tie-breaking across equally eligible runs must pick run_id ASC.
    let tie_sess = must_ok(
        SessionId::try_new("sess:lease-tie-break"),
        "conformance assertion",
    );
    let tie_pool = must_ok(
        PoolName::try_new("pool:lease-tie-break"),
        "conformance assertion",
    );
    let owner_3 = must_ok(OwnerId::try_new("owner-3"), "conformance assertion");
    must_ok(
        store.create_session(&tenant_a, &tie_sess, None).await,
        "create tie-break session",
    );
    let r_short = must_ok(RunId::try_new("run:a-short-live"), "conformance assertion");
    let r_long = must_ok(RunId::try_new("run:z-long-live"), "conformance assertion");
    must_ok(
        store
            .enqueue_run(&tenant_a, &tie_sess, &r_short, &tie_pool)
            .await,
        "enqueue short live run",
    );
    let short_lease = must_some(
        must_ok(
            store
                .claim_queued_run(&owner_2, &tie_pool, Duration::from_secs(30))
                .await,
            "claim short live run",
        ),
        "short live lease",
    );
    must_ok(
        store
            .enqueue_run(&tenant_a, &tie_sess, &r_long, &tie_pool)
            .await,
        "enqueue long live run",
    );
    let long_lease = must_some(
        must_ok(
            store
                .claim_queued_run(&owner_3, &tie_pool, Duration::from_secs(120))
                .await,
            "claim long live run",
        ),
        "long live lease",
    );
    assert!(long_lease.expires_at_ms() > short_lease.expires_at_ms());
    match must_err(
        store
            .acquire_session_lease(&tenant_a, &tie_sess, &owner_1, Duration::from_secs(30))
            .await,
        "competing live leases must reject with maximum expires_at_ms",
    ) {
        StoreError::LeaseHeldByOther { expires_at_ms } => {
            assert_eq!(expires_at_ms, long_lease.expires_at_ms());
        }
        other => panic!("expected LeaseHeldByOther, got {other:?}"),
    }
    must_ok(
        store
            .finish_run(&short_lease, TerminalRunStatus::Completed, None)
            .await,
        "finish short live run",
    );
    must_ok(
        store
            .finish_run(&long_lease, TerminalRunStatus::Completed, None)
            .await,
        "finish long live run",
    );

    // Two caller-owned running runs inserted in reverse lexicographic order -> run_id ASC wins.
    let own_z = must_ok(RunId::try_new("run:z-own-first"), "conformance assertion");
    let own_a = must_ok(RunId::try_new("run:a-own-second"), "conformance assertion");
    must_ok(
        store
            .enqueue_run(&tenant_a, &tie_sess, &own_z, &tie_pool)
            .await,
        "enqueue own_z",
    );
    let own_z_lease = must_some(
        must_ok(
            store
                .claim_queued_run(&owner_1, &tie_pool, Duration::from_secs(30))
                .await,
            "claim own_z",
        ),
        "own_z lease",
    );
    must_ok(
        store
            .enqueue_run(&tenant_a, &tie_sess, &own_a, &tie_pool)
            .await,
        "enqueue own_a",
    );
    let own_a_lease = must_some(
        must_ok(
            store
                .claim_queued_run(&owner_1, &tie_pool, Duration::from_secs(30))
                .await,
            "claim own_a",
        ),
        "own_a lease",
    );
    let picked_own = must_ok(
        store
            .acquire_session_lease(&tenant_a, &tie_sess, &owner_1, Duration::from_secs(30))
            .await,
        "acquire among two caller-owned runs",
    );
    assert_eq!(picked_own.run_id(), &own_a);
    assert_eq!(
        picked_own.fence(),
        must_some(OwnerFence::try_new(2), "fence 2")
    );
    must_ok(
        store
            .finish_run(&own_z_lease, TerminalRunStatus::Completed, None)
            .await,
        "finish own_z",
    );
    must_ok(
        store
            .finish_run(&picked_own, TerminalRunStatus::Completed, None)
            .await,
        "finish own_a",
    );
    let _ = own_a_lease;

    // Two expired competing runs with no caller-owned run -> run_id ASC is superseded.
    let exp_z = must_ok(RunId::try_new("run:z-exp-first"), "conformance assertion");
    let exp_a = must_ok(RunId::try_new("run:a-exp-second"), "conformance assertion");
    must_ok(
        store
            .enqueue_run(&tenant_a, &tie_sess, &exp_z, &tie_pool)
            .await,
        "enqueue exp_z",
    );
    let _ = must_some(
        must_ok(
            store
                .claim_queued_run(&owner_2, &tie_pool, Duration::ZERO)
                .await,
            "claim exp_z",
        ),
        "exp_z lease",
    );
    must_ok(
        store
            .enqueue_run(&tenant_a, &tie_sess, &exp_a, &tie_pool)
            .await,
        "enqueue exp_a",
    );
    let _ = must_some(
        must_ok(
            store
                .claim_queued_run(&owner_3, &tie_pool, Duration::ZERO)
                .await,
            "claim exp_a",
        ),
        "exp_a lease",
    );
    let superseded_tie = must_ok(
        store
            .acquire_session_lease(&tenant_a, &tie_sess, &owner_1, Duration::from_secs(30))
            .await,
        "supersede lowest run_id among expired runs",
    );
    assert_eq!(superseded_tie.run_id(), &exp_a);
    assert_eq!(
        superseded_tie.fence(),
        must_some(OwnerFence::try_new(2), "fence 2")
    );

    // Pre-enqueued run:interactive:* IDs must remain claimable and not collide with interactive acquire.
    let col_sess = must_ok(
        SessionId::try_new("sess:interactive-id-collision"),
        "conformance assertion",
    );
    let col_pool = must_ok(
        PoolName::try_new("pool:interactive-id-collision"),
        "conformance assertion",
    );
    must_ok(
        store.create_session(&tenant_a, &col_sess, None).await,
        "create collision session",
    );
    let reserved = must_ok(
        RunId::try_new("run:interactive:999"),
        "conformance assertion",
    );
    must_ok(
        store
            .enqueue_run(&tenant_a, &col_sess, &reserved, &col_pool)
            .await,
        "enqueue reserved interactive run id",
    );
    let fresh_non_colliding = must_ok(
        store
            .acquire_session_lease(&tenant_a, &col_sess, &owner_1, Duration::from_secs(30))
            .await,
        "interactive acquire must leave queued run intact",
    );
    assert_eq!(fresh_non_colliding.fence(), OwnerFence::INITIAL);
    assert_ne!(fresh_non_colliding.run_id(), &reserved);
    let claimed_reserved = must_some(
        must_ok(
            store
                .claim_queued_run(&owner_2, &col_pool, Duration::from_secs(30))
                .await,
            "claim reserved queued run",
        ),
        "reserved queued run must stay claimable",
    );
    assert_eq!(claimed_reserved.run_id(), &reserved);
    assert_eq!(claimed_reserved.session_id(), &col_sess);

    // Cross-session and cross-tenant duplicate entry_id must fail with DuplicateIdempotencyKey
    // and roll back any fresh entry in the same StepCommit batch.
    let fresh_entry = must_ok(
        EntryId::try_new("entry:rollback-on-cross-dup"),
        "conformance assertion",
    );
    let mut dup_cross = StepCommit::empty(SessionRevision::INITIAL);
    dup_cross.entries.push(SessionEntry {
        tenant_id: tenant_a.clone(),
        session_id: multi_sess.clone(),
        entry_id: fresh_entry.clone(),
        parent_entry_id: None,
        run_id: Some(after_finish.run_id().clone()),
        created_at_ms: 8_999,
        payload: SessionEntryPayload::UserMessage {
            blocks: vec![ContentBlock::text("must roll back")],
            origin: None,
            delivery: None,
        },
    });
    dup_cross.entries.push(SessionEntry {
        tenant_id: tenant_a.clone(),
        session_id: multi_sess.clone(),
        entry_id: e1.clone(),
        parent_entry_id: Some(fresh_entry.clone()),
        run_id: Some(after_finish.run_id().clone()),
        created_at_ms: 9_000,
        payload: SessionEntryPayload::UserMessage {
            blocks: vec![ContentBlock::text("cross-session duplicate")],
            origin: None,
            delivery: None,
        },
    });
    assert!(matches!(
        must_err(
            store.commit_step(&after_finish, dup_cross).await,
            "cross-session duplicate entry_id must fail with DuplicateIdempotencyKey"
        ),
        StoreError::DuplicateIdempotencyKey(_)
    ));
    let multi_branch = must_ok(
        store.load_branch(&tenant_a, &multi_sess, None).await,
        "load multi_sess after rollback",
    );
    assert_eq!(
        multi_branch.revision,
        SessionRevision::INITIAL,
        "failed batch must preserve original session revision"
    );
    assert!(
        multi_branch.entries.is_empty(),
        "failed batch must not leave fresh entry persisted"
    );

    // Reusing the rolled-back fresh_entry at SessionRevision::INITIAL must succeed.
    let mut reuse_after_rollback = StepCommit::empty(SessionRevision::INITIAL);
    reuse_after_rollback.entries.push(SessionEntry {
        tenant_id: tenant_a.clone(),
        session_id: multi_sess.clone(),
        entry_id: fresh_entry.clone(),
        parent_entry_id: None,
        run_id: Some(after_finish.run_id().clone()),
        created_at_ms: 9_001,
        payload: SessionEntryPayload::UserMessage {
            blocks: vec![ContentBlock::text("reused after rollback")],
            origin: None,
            delivery: None,
        },
    });
    must_ok(
        store.commit_step(&after_finish, reuse_after_rollback).await,
        "fresh_entry rolled back from failed batch must remain available",
    );

    let tenant_b_sess = must_ok(
        SessionId::try_new("sess:cross-tenant-dup"),
        "conformance assertion",
    );
    must_ok(
        store.create_session(&tenant_b, &tenant_b_sess, None).await,
        "create tenant_b session",
    );
    let tenant_b_lease = must_ok(
        store
            .acquire_session_lease(&tenant_b, &tenant_b_sess, &owner_2, Duration::from_secs(30))
            .await,
        "acquire tenant_b lease",
    );
    let mut dup_tenant = StepCommit::empty(SessionRevision::INITIAL);
    dup_tenant.entries.push(SessionEntry {
        tenant_id: tenant_b.clone(),
        session_id: tenant_b_sess.clone(),
        entry_id: e1.clone(),
        parent_entry_id: None,
        run_id: Some(tenant_b_lease.run_id().clone()),
        created_at_ms: 9_100,
        payload: SessionEntryPayload::UserMessage {
            blocks: vec![ContentBlock::text("cross-tenant duplicate")],
            origin: None,
            delivery: None,
        },
    });
    assert!(matches!(
        must_err(
            store.commit_step(&tenant_b_lease, dup_tenant).await,
            "cross-tenant duplicate entry_id must fail with DuplicateIdempotencyKey"
        ),
        StoreError::DuplicateIdempotencyKey(_)
    ));
}

/// Runs the concurrent contention conformance suite against `store`.
///
/// Verifies four multi-task race invariants:
/// 1. 10 concurrent workers claiming 5 queued runs yield strictly 5 unique leases and 5 `None`.
/// 2. 8 concurrent [`crate::CommandStore::commit_step`] calls targeting revision 0 yield
///    strictly 1 winner and 7 [`StoreError::RevisionConflict`] errors with full rollback of
///    losers' entries and spend rows.
/// 3. 10 concurrent workers reclaiming 5 expired runs yield strictly 5 unique leases and move
///    each run's `Claimed` effect to `Unknown`.
/// 4. Interleaved `acquire_session_lease` and `commit_step` calls on the same session
///    complete without deadlocks under canonical `sessions -> runs -> effects` lock ordering.
///
/// # Panics
///
/// Panics with a diagnostic assertion message if `store` permits double-claims, partial
/// rollbacks, or unexpected errors under contention.
///
/// # Examples
///
/// ```rust
/// use allen_store::{InMemoryStore, conformance};
/// use std::sync::Arc;
///
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// let store = Arc::new(InMemoryStore::new());
/// conformance::run_concurrency(store).await;
/// # });
/// ```
pub async fn run_concurrency<S: AgentStore + Clone + 'static>(store: S) {
    use futures_util::future::join_all;
    use std::collections::BTreeSet;

    let tenant = must_ok(
        TenantId::try_new("tenant:concurrency"),
        "conformance assertion",
    );
    let concurrent_pool = must_ok(
        PoolName::try_new("concurrent-pool"),
        "conformance assertion",
    );

    // 1. 10 concurrent workers racing on 5 queued runs -> strictly 5 unique wins, 5 None.
    for i in 0..5 {
        let sess = must_ok(
            SessionId::try_new(format!("sess:race-q-{i}")),
            "conformance assertion",
        );
        let run = must_ok(
            RunId::try_new(format!("run:race-q-{i}")),
            "conformance assertion",
        );
        must_ok(
            store.create_session(&tenant, &sess, None).await,
            "conformance assertion",
        );
        must_ok(
            store
                .enqueue_run(&tenant, &sess, &run, &concurrent_pool)
                .await,
            "conformance assertion",
        );
    }

    let claim_futs = (0..10).map(|w| {
        let s = store.clone();
        let pool = concurrent_pool.clone();
        async move {
            let owner = must_ok(
                OwnerId::try_new(format!("worker-{w}")),
                "conformance assertion",
            );
            must_ok(
                s.claim_queued_run(&owner, &pool, Duration::from_secs(30))
                    .await,
                "claim_queued_run must not fail under contention",
            )
        }
    });
    let claimed: Vec<Option<crate::LeaseToken>> = join_all(claim_futs).await;
    let winners: Vec<RunId> = claimed
        .into_iter()
        .flatten()
        .map(|tok| tok.run_id().clone())
        .collect();
    assert_eq!(winners.len(), 5, "expected strictly 5 claimed runs");
    let unique: BTreeSet<RunId> = winners.into_iter().collect();
    assert_eq!(
        unique.len(),
        5,
        "each queued run must be claimed at most once"
    );

    // 2. 8 concurrent commit_step calls targeting expected_revision = 0 -> strictly 1 succeeds, 7 RevisionConflict.
    let cas_sess = must_ok(SessionId::try_new("sess:race-cas"), "conformance assertion");
    let cas_owner = must_ok(OwnerId::try_new("cas-owner"), "conformance assertion");
    must_ok(
        store.create_session(&tenant, &cas_sess, None).await,
        "conformance assertion",
    );
    let lease = must_ok(
        store
            .acquire_session_lease(&tenant, &cas_sess, &cas_owner, Duration::from_secs(30))
            .await,
        "conformance assertion",
    );

    let cas_futs = (0..8).map(|i| {
        let s = store.clone();
        let l = lease.clone();
        let t = tenant.clone();
        let sid = cas_sess.clone();
        async move {
            let mut commit = StepCommit::empty(SessionRevision::INITIAL);
            commit.entries.push(SessionEntry {
                tenant_id: t,
                session_id: sid,
                entry_id: must_ok(
                    EntryId::try_new(format!("entry:cas-{i}")),
                    "conformance assertion",
                ),
                parent_entry_id: None,
                run_id: Some(l.run_id().clone()),
                created_at_ms: 5_000 + i,
                payload: SessionEntryPayload::UserMessage {
                    blocks: vec![ContentBlock::text(format!("racer {i}"))],
                    origin: None,
                    delivery: None,
                },
            });
            commit.spend.push(NewSpendEntry {
                billing_class: BillingClass::Billable,
                category: SpendCategory::ExternalTool {
                    tool_name: "racer".to_owned(),
                    units: 1,
                },
                cost: must_ok(MicroUsd::try_from_micros(10_000), "conformance assertion"),
                basis: CostBasis::ProviderReported,
                recorded_at_ms: 5_000 + i,
            });
            s.commit_step(&l, commit).await
        }
    });

    let results = join_all(cas_futs).await;
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let conflict_count = results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::RevisionConflict { .. })))
        .count();
    assert_eq!(ok_count, 1, "strictly one CAS writer may win revision 0");
    assert_eq!(
        conflict_count, 7,
        "all 7 losing writers must get RevisionConflict"
    );

    let branch = must_ok(
        store.load_branch(&tenant, &cas_sess, None).await,
        "conformance assertion",
    );
    assert_eq!(branch.revision, SessionRevision::from_u64(1));
    assert_eq!(
        branch.entries.len(),
        1,
        "only winning entry may be committed"
    );
    assert_eq!(
        must_ok(
            store.sum_run_spend(&tenant, lease.run_id()).await,
            "conformance assertion"
        ),
        must_ok(MicroUsd::try_from_micros(10_000), "conformance assertion"),
        "only winning spend row may persist after rollback of losers"
    );

    // 3. 10 concurrent workers racing on 5 expired running runs (`reclaim_expired_run`)
    //    -> strictly 5 unique wins, 5 None, and every reclaimed run's Claimed effect is Unknown.
    let reclaim_pool = must_ok(
        PoolName::try_new("concurrent-reclaim-pool"),
        "conformance assertion",
    );
    let seed_owner = must_ok(OwnerId::try_new("seed-owner"), "conformance assertion");
    let mut expired_run_ids = Vec::new();
    for i in 0..5 {
        let sess = must_ok(
            SessionId::try_new(format!("sess:race-exp-{i}")),
            "conformance assertion",
        );
        let run = must_ok(
            RunId::try_new(format!("run:race-exp-{i}")),
            "conformance assertion",
        );
        let eff = must_ok(
            EffectId::try_new(format!("eff:race-exp-{i}")),
            "conformance assertion",
        );
        must_ok(
            store.create_session(&tenant, &sess, None).await,
            "conformance assertion",
        );
        must_ok(
            store.enqueue_run(&tenant, &sess, &run, &reclaim_pool).await,
            "conformance assertion",
        );
        let tok = must_some(
            must_ok(
                store
                    .claim_queued_run(&seed_owner, &reclaim_pool, Duration::ZERO)
                    .await,
                "conformance assertion",
            ),
            "expected Some",
        );
        let mut step = StepCommit::empty(SessionRevision::INITIAL);
        step.prepare_effects.push(NewEffect {
            effect_id: eff.clone(),
            idempotency_key: format!("idem:race-exp-{i}"),
            action_sha256: format!("sha:race-exp-{i}"),
        });
        step.effect_transitions.push(EffectTransition {
            effect_id: eff,
            event: EffectEvent::Claim,
            result_digest: None,
        });
        must_ok(store.commit_step(&tok, step).await, "conformance assertion");
        expired_run_ids.push(run);
    }

    let reclaim_futs = (0..10).map(|w| {
        let s = store.clone();
        let pool = reclaim_pool.clone();
        async move {
            let owner = must_ok(
                OwnerId::try_new(format!("reclaimer-{w}")),
                "conformance assertion",
            );
            must_ok(
                s.reclaim_expired_run(&owner, &pool, Duration::from_secs(30))
                    .await,
                "reclaim_expired_run must not fail under contention",
            )
        }
    });
    let reclaimed: Vec<Option<LeaseToken>> = join_all(reclaim_futs).await;
    let reclaim_winners: Vec<RunId> = reclaimed
        .into_iter()
        .flatten()
        .map(|tok| tok.run_id().clone())
        .collect();
    assert_eq!(
        reclaim_winners.len(),
        5,
        "expected strictly 5 reclaimed runs"
    );
    let unique_reclaimed: BTreeSet<RunId> = reclaim_winners.into_iter().collect();
    assert_eq!(
        unique_reclaimed.len(),
        5,
        "each expired run must be reclaimed at most once"
    );
    for run in &expired_run_ids {
        assert!(
            must_ok(
                store.list_claimed_effects(&tenant, run).await,
                "conformance assertion"
            )
            .is_empty(),
            "claimed effects must be transitioned to unknown on reclaim"
        );
        assert_eq!(
            must_ok(
                store.list_unknown_effects(&tenant, run).await,
                "conformance assertion"
            )
            .len(),
            1
        );
    }

    // 4. Concurrent `acquire_session_lease` + `commit_step` on the same session verifies
    //    canonical lock ordering (`sessions -> runs -> effects`) produces zero deadlocks.
    let lock_sess = must_ok(
        SessionId::try_new("sess:race-lock-order"),
        "conformance assertion",
    );
    let lock_owner = must_ok(OwnerId::try_new("lock-owner"), "conformance assertion");
    must_ok(
        store.create_session(&tenant, &lock_sess, None).await,
        "conformance assertion",
    );
    let initial_lock_lease = must_ok(
        store
            .acquire_session_lease(&tenant, &lock_sess, &lock_owner, Duration::from_secs(30))
            .await,
        "conformance assertion",
    );

    let lock_futs = (0..12).map(|i| {
        let s = store.clone();
        let t = tenant.clone();
        let sid = lock_sess.clone();
        let owner = lock_owner.clone();
        let tok = initial_lock_lease.clone();
        async move {
            if i % 2 == 0 {
                let res = s
                    .acquire_session_lease(&t, &sid, &owner, Duration::from_secs(30))
                    .await;
                assert!(
                    res.is_ok(),
                    "acquire_session_lease must not deadlock or fail: {res:?}"
                );
            } else {
                let res = s
                    .commit_step(&tok, StepCommit::empty(SessionRevision::INITIAL))
                    .await;
                assert!(
                    matches!(
                        res,
                        Ok(_)
                            | Err(StoreError::StaleFence { .. })
                            | Err(StoreError::RevisionConflict { .. })
                    ),
                    "commit_step under lease race must not deadlock: {res:?}"
                );
            }
        }
    });
    join_all(lock_futs).await;
}
