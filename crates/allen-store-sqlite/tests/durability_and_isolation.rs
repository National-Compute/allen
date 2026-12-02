//! Crash-restart durability, corrupt payload handling, and multi-tenant concurrent interleaving
//! stress tests for `allen-store-sqlite`.

#![forbid(unsafe_code)]

use allen_store::{
    CommandStore, EffectTransition, LeaseStore, NewEffect, NewSpendEntry, OwnerId,
    PendingCommandReceipt, SessionStore, SpendStore, StepCommit, StoreError,
};
use allen_store_sqlite::{SqliteAgentStore, SqliteStoreConfig};
use allen_types::ids::{CommandId, EffectId, EntryId, RunId, SessionId, SessionRevision, TenantId};
use allen_types::journal::{EffectEvent, EffectState};
use allen_types::lifecycle::CommandSettlement;
use allen_types::money::{BillingClass, CostBasis, MicroUsd, SpendCategory};
use allen_types::session::{ContentBlock, SessionEntry, SessionEntryPayload};
use futures_util::future::join_all;
use sqlx::ConnectOptions as _;
use sqlx::sqlite::SqliteConnectOptions;
use std::time::Duration;

#[tokio::test]
async fn sqlite_survives_process_restart_recovers_claimed_effects_and_rejects_corrupt_payload() {
    let dir = std::env::temp_dir().join(format!("allen-sqlite-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let db_path = dir.join("store.sqlite");

    let tenant = TenantId::try_new("tenant:durability").unwrap();
    let sess = SessionId::try_new("sess:restart-1").unwrap();
    let cmd = CommandId::try_new("cmd:restart-1").unwrap();
    let eff = EffectId::try_new("eff:restart-1").unwrap();
    let proc_1 = OwnerId::try_new("proc-1").unwrap();
    let proc_2 = OwnerId::try_new("proc-2").unwrap();

    // Process 1: create session, commit user entry + Claimed effect + spend + receipt, then drop store.
    let lease_before = {
        let store =
            SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(&db_path).unwrap())
                .await
                .unwrap();
        store.create_session(&tenant, &sess, None).await.unwrap();
        let lease = store
            .acquire_session_lease(&tenant, &sess, &proc_1, Duration::ZERO)
            .await
            .unwrap();
        let mut step = StepCommit::empty(SessionRevision::INITIAL);
        step.entries.push(SessionEntry {
            tenant_id: tenant.clone(),
            session_id: sess.clone(),
            entry_id: EntryId::try_new("entry:p1").unwrap(),
            parent_entry_id: None,
            run_id: Some(lease.run_id().clone()),
            created_at_ms: 10_000,
            payload: SessionEntryPayload::UserMessage {
                blocks: vec![ContentBlock::text("persisted across restart")],
                origin: None,
                delivery: None,
            },
        });
        step.prepare_effects.push(NewEffect {
            effect_id: eff.clone(),
            idempotency_key: "restart_eff_1".into(),
            action_sha256: "sha_restart".into(),
        });
        step.effect_transitions.push(EffectTransition {
            effect_id: eff.clone(),
            event: EffectEvent::Claim,
            result_digest: None,
        });
        step.spend.push(NewSpendEntry {
            billing_class: BillingClass::Billable,
            category: SpendCategory::ExternalTool {
                tool_name: "search".into(),
                units: 2,
            },
            cost: MicroUsd::try_from_micros(42_000).unwrap(),
            basis: CostBasis::ProviderReported,
            recorded_at_ms: 10_000,
        });
        step.receipt = Some(PendingCommandReceipt {
            command_id: cmd.clone(),
            settlement: CommandSettlement::Completed,
            payload_json: serde_json::json!({"ok": true}),
        });
        store.commit_step(&lease, step).await.unwrap();
        lease
    };

    // Process 2: reopen SQLite from disk, verify everything survived, recover Claimed -> Unknown.
    let store2 =
        SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(&db_path).unwrap())
            .await
            .unwrap();
    let branch = store2.load_branch(&tenant, &sess, None).await.unwrap();
    assert_eq!(branch.revision, SessionRevision::from_u64(1));
    assert_eq!(branch.entries.len(), 1);
    assert!(
        store2
            .lookup_receipt(&tenant, &sess, &cmd)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store2
            .sum_run_spend(&tenant, lease_before.run_id())
            .await
            .unwrap(),
        MicroUsd::try_from_micros(42_000).unwrap()
    );

    let (lease_after, unknown) = store2
        .recover_expired_run(
            &tenant,
            lease_before.run_id(),
            &proc_2,
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    assert!(lease_after.fence() > lease_before.fence());
    assert_eq!(unknown.len(), 1);
    assert_eq!(unknown[0].state, EffectState::Unknown);

    // Pre-crash lease is fenced out after restart
    assert!(matches!(
        store2
            .commit_step(
                &lease_before,
                StepCommit::empty(SessionRevision::from_u64(1))
            )
            .await
            .unwrap_err(),
        StoreError::StaleFence { .. }
    ));
    drop(store2);

    // Inject corrupt payload JSON directly -> load_branch fails closed with StoreError::Backend
    let mut raw = SqliteConnectOptions::new()
        .filename(&db_path)
        .connect()
        .await
        .unwrap();
    sqlx::query("UPDATE session_entries SET payload_json = '{corrupt' WHERE entry_id = 'entry:p1'")
        .execute(&mut raw)
        .await
        .unwrap();
    drop(raw);

    let store3 =
        SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(&db_path).unwrap())
            .await
            .unwrap();
    let err = store3.load_branch(&tenant, &sess, None).await.unwrap_err();
    assert!(matches!(err, StoreError::Backend(_)));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn multi_tenant_concurrent_interleaving_keeps_spend_branches_and_effects_isolated() {
    let dir = std::env::temp_dir().join(format!("allen-sqlite-tenants-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = SqliteAgentStore::connect_and_migrate(
        SqliteStoreConfig::try_new(dir.join("multi.sqlite")).unwrap(),
    )
    .await
    .unwrap();

    let tenant_a = TenantId::try_new("tenant:alpha").unwrap();
    let tenant_b = TenantId::try_new("tenant:beta").unwrap();
    let worker = OwnerId::try_new("worker").unwrap();

    let mut futs = Vec::new();
    for i in 0..10u64 {
        for (tenant, cost_micros) in [(&tenant_a, 1_000u64), (&tenant_b, 5_000u64)] {
            let s = store.clone();
            let t = tenant.clone();
            let w = worker.clone();
            futs.push(tokio::spawn(async move {
                let sid = SessionId::try_new(format!("sess:{}:{i}", t.as_str())).unwrap();
                s.create_session(&t, &sid, None).await.unwrap();
                let lease = s
                    .acquire_session_lease(&t, &sid, &w, Duration::from_secs(30))
                    .await
                    .unwrap();
                let mut step = StepCommit::empty(SessionRevision::INITIAL);
                step.entries.push(SessionEntry {
                    tenant_id: t.clone(),
                    session_id: sid.clone(),
                    entry_id: EntryId::try_new(format!("e:{}:{i}", t.as_str())).unwrap(),
                    parent_entry_id: None,
                    run_id: Some(lease.run_id().clone()),
                    created_at_ms: 50_000 + i as i64,
                    payload: SessionEntryPayload::UserMessage {
                        blocks: vec![ContentBlock::text(format!("msg-{}-{i}", t.as_str()))],
                        origin: None,
                        delivery: None,
                    },
                });
                step.spend.push(NewSpendEntry {
                    billing_class: BillingClass::Billable,
                    category: SpendCategory::ExternalTool {
                        tool_name: "tool".into(),
                        units: 1,
                    },
                    cost: MicroUsd::try_from_micros(cost_micros).unwrap(),
                    basis: CostBasis::ProviderReported,
                    recorded_at_ms: 50_000 + i as i64,
                });
                s.commit_step(&lease, step).await.unwrap();
                (t, sid, lease.run_id().clone())
            }));
        }
    }

    let created: Vec<(TenantId, SessionId, RunId)> = join_all(futs)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();

    // Exact per-tenant spend isolation
    assert_eq!(
        store.sum_spend_since(&tenant_a, 0, None).await.unwrap(),
        MicroUsd::try_from_micros(10_000).unwrap()
    );
    assert_eq!(
        store.sum_spend_since(&tenant_b, 0, None).await.unwrap(),
        MicroUsd::try_from_micros(50_000).unwrap()
    );

    // Every tenant's session & run refuses cross-tenant access
    for (owner, sid, rid) in &created {
        let intruder = if owner == &tenant_a {
            &tenant_b
        } else {
            &tenant_a
        };
        assert!(matches!(
            store.load_branch(intruder, sid, None).await.unwrap_err(),
            StoreError::TenantMismatch
        ));
        assert!(matches!(
            store.list_claimed_effects(intruder, rid).await.unwrap_err(),
            StoreError::TenantMismatch
        ));
        assert!(matches!(
            store.list_unknown_effects(intruder, rid).await.unwrap_err(),
            StoreError::TenantMismatch
        ));
    }

    let _ = std::fs::remove_dir_all(&dir);
}
