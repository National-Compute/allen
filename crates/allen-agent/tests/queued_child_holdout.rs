// Independent conformance holdout; no model inference, no external data or writes.
#![cfg(feature = "sqlite")]
use allen_agent::prelude::*;
use allen_store::{AgentStore, ChildJobSpec, ChildJobStore, SessionStore};
use allen_store_sqlite::{SqliteAgentStore, SqliteStoreConfig};
use allen_types::ids::{EntryId, RunId};
use allen_types::session::RunStatus;
use serde_json::json;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn spec(t: &TenantId, p: &SessionId, key: &str) -> Result<ChildJobSpec> {
    Ok(ChildJobSpec {
        tenant_id: t.clone(),
        parent_session_id: p.clone(),
        child_session_id: SessionId::try_new(format!("holdout-child-{key}"))?,
        run_id: RunId::try_new(format!("holdout-run-{key}"))?,
        descriptor_entry_id: EntryId::try_new(format!("holdout-entry-{key}"))?,
        descriptor: json!({"key":key,"source":"fictional"}),
        max_outstanding: 8,
        profile_id: "holdout".into(),
    })
}
async fn collision_holdout(s: impl AgentStore + ChildJobStore) -> Result<()> {
    let t = TenantId::try_new("holdout-t1")?;
    let u = TenantId::try_new("holdout-t2")?;
    let p = SessionId::try_new("holdout-p1")?;
    let q = SessionId::try_new("holdout-p2")?;
    let r = SessionId::try_new("holdout-p3")?;
    for (tenant, parent) in [(&t, &p), (&t, &q), (&u, &r)] {
        s.create_session(tenant, parent, None).await?;
    }
    let a = spec(&t, &p, "a")?;
    let mut b = spec(&u, &r, "b")?;
    b.descriptor_entry_id = a.descriptor_entry_id.clone();
    let (ar, br) = tokio::join!(s.enqueue_child(&a), s.enqueue_child(&b));
    assert_ne!(
        ar.is_ok(),
        br.is_ok(),
        "exactly one globally unique descriptor ID can win"
    );
    let (winner, loser) = if ar.is_ok() { (&a, &b) } else { (&b, &a) };
    assert_eq!(
        s.child_job(&winner.tenant_id, &winner.parent_session_id, &winner.run_id)
            .await?
            .spec,
        *winner
    );
    assert!(
        s.load_branch(&loser.tenant_id, &loser.child_session_id, None)
            .await
            .is_err()
    );
    assert!(
        s.child_job(&loser.tenant_id, &loser.parent_session_id, &loser.run_id)
            .await
            .is_err()
    );
    let same_tenant = spec(&t, &q, "same")?;
    let same_parent_run = ChildJobSpec {
        run_id: winner.run_id.clone(),
        ..same_tenant.clone()
    };
    assert!(s.enqueue_child(&same_parent_run).await.is_err());
    assert!(
        s.load_branch(&t, &same_tenant.child_session_id, None)
            .await
            .is_err()
    );
    let child_collision = ChildJobSpec {
        child_session_id: winner.child_session_id.clone(),
        ..same_tenant.clone()
    };
    assert!(s.enqueue_child(&child_collision).await.is_err());
    assert_eq!(
        s.child_job(&winner.tenant_id, &winner.parent_session_id, &winner.run_id)
            .await?
            .spec,
        *winner
    );
    assert!(s.child_job(&t, &q, &winner.run_id).await.is_err());
    s.enqueue_child(&same_tenant).await?;
    let page = s.list_child_jobs(&t, &q, None, 10).await?;
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].spec, same_tenant);
    Ok(())
}
async fn outbox_race_holdout(s: impl AgentStore + ChildJobStore) -> Result<()> {
    let t = TenantId::try_new("holdout-race-t1")?;
    let u = TenantId::try_new("holdout-race-t2")?;
    let p = SessionId::try_new("holdout-race-p1")?;
    let q = SessionId::try_new("holdout-race-p2")?;
    let r = SessionId::try_new("holdout-race-p3")?;
    for (tenant, parent) in [(&t, &p), (&t, &q), (&u, &r)] {
        s.create_session(tenant, parent, None).await?;
    }
    for key in ["a", "b", "c"] {
        let a = spec(&t, &p, key)?;
        s.enqueue_child(&a).await?;
        assert_eq!(
            s.cancel_queued_child(&t, &p, &a.run_id).await?.status,
            RunStatus::Cancelled
        );
    }
    let other = spec(&u, &r, "foreign")?;
    s.enqueue_child(&other).await?;
    s.cancel_queued_child(&u, &r, &other.run_id).await?;
    let es = s.child_result_events(&t, &p, None, 10).await?;
    assert_eq!(es.len(), 3);
    let (a, b, c) = (&es[0], &es[1], &es[2]);
    assert!(
        s.reserve_child_wake(&t, &q, a.sequence, &a.run_id)
            .await
            .is_err()
    );
    assert!(
        s.reserve_child_wake(&u, &r, a.sequence, &a.run_id)
            .await
            .is_err()
    );
    assert!(
        s.acknowledge_child_event(&t, &p, a.sequence, &b.run_id, false)
            .await
            .is_err()
    );
    assert!(
        s.acknowledge_child_event(&u, &r, a.sequence, &a.run_id, false)
            .await
            .is_err()
    );
    let (one, two) = tokio::join!(
        s.reserve_child_wake(&t, &p, a.sequence, &a.run_id),
        s.reserve_child_wake(&t, &p, b.sequence, &b.run_id)
    );
    assert_ne!(one.is_ok(), two.is_ok(), "one pending wake per parent");
    let (winner, other_event) = if one.is_ok() { (a, b) } else { (b, a) };
    let foreign_event = s.child_result_events(&u, &r, None, 10).await?.remove(0);
    assert!(
        s.reserve_child_wake(&u, &r, foreign_event.sequence, &foreign_event.run_id)
            .await?
            .wake_reserved
    );
    assert!(
        s.acknowledge_child_event(&t, &p, winner.sequence, &winner.run_id, false)
            .await
            .is_err()
    );
    assert!(
        s.acknowledge_child_event(&t, &p, winner.sequence, &winner.run_id, true)
            .await?
            .acknowledged
    );
    assert!(
        s.acknowledge_child_event(&t, &p, winner.sequence, &winner.run_id, true)
            .await?
            .acknowledged
    );
    // Direct consumption and wake reservation are mutually exclusive for one event.
    let (wake, ack) = tokio::join!(
        s.reserve_child_wake(&t, &p, other_event.sequence, &other_event.run_id),
        s.acknowledge_child_event(&t, &p, other_event.sequence, &other_event.run_id, false)
    );
    assert_ne!(wake.is_ok(), ack.is_ok());
    if wake.is_ok() {
        assert!(
            s.acknowledge_child_event(&t, &p, other_event.sequence, &other_event.run_id, true)
                .await?
                .acknowledged
        );
    }
    let rest = s.child_result_events(&t, &p, None, 10).await?;
    assert_eq!(rest, vec![c.clone()]);
    assert_eq!(s.child_result_events(&u, &r, None, 10).await?.len(), 1);
    for e in &es {
        assert_eq!(
            s.child_job(&t, &p, &e.run_id).await?.status,
            RunStatus::Cancelled
        );
    }
    Ok(())
}
#[tokio::test]
async fn independent_memory_cross_scope_collision() -> Result<()> {
    collision_holdout(InMemoryStore::new()).await
}
#[tokio::test]
async fn independent_sqlite_cross_scope_collision() -> Result<()> {
    let d = tempfile::tempdir()?;
    collision_holdout(
        SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(
            d.path().join("collision.sqlite"),
        )?)
        .await?,
    )
    .await
}
#[tokio::test]
async fn independent_memory_outbox_race() -> Result<()> {
    outbox_race_holdout(InMemoryStore::new()).await
}
#[tokio::test]
async fn independent_sqlite_outbox_race() -> Result<()> {
    let d = tempfile::tempdir()?;
    outbox_race_holdout(
        SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(
            d.path().join("race.sqlite"),
        )?)
        .await?,
    )
    .await
}

use allen_agent::queued_children::{ChildAssignment, ReadOnlyChildConfig, ReadOnlyChildQueue};
use allen_model::provider::ScriptedProvider;
use allen_policy::policy::{Allowlist, EffectClass, ExecutionRole, PolicyCeiling};
use allen_store::OwnerId;
use std::{num::NonZeroU32, sync::Arc};
use tokio::sync::{Semaphore, watch};

fn config() -> Result<ReadOnlyChildConfig> {
    Ok(ReadOnlyChildConfig {
        tenant_id: TenantId::try_new("holdout-config-tenant")?,
        parent_session_id: SessionId::try_new("holdout-config-parent")?,
        parent_ceiling: PolicyCeiling::try_new(
            ExecutionRole::Manager,
            vec![EffectClass::Delegate],
            Allowlist::Only(vec!["submit_child".into()]),
            Allowlist::deny_all(),
            Allowlist::deny_all(),
            Some(MicroUsd::try_from_micros(100_000)?),
            1,
        )?,
        model_id: "mock-model-a".into(),
        protocol: WireProtocol::AnthropicMessages,
        provider_policy: ProviderPolicy::default(),
        workers: 3,
        max_outstanding: 20,
        profile_id: "mock-profile-a".into(),
        child_role: ExecutionRole::Reviewer,
        thinking_level: ThinkingLevel::Off,
        max_output_tokens: NonZeroU32::new(256).expect("nonzero"),
        hard_token_cap: Some(5000),
        cost_authority: Some(allen_agent::queued_children::ChildCostAuthority::NoCharge),
        child_max_spend: MicroUsd::try_from_micros(50_000)?,
    })
}
#[tokio::test]
async fn independent_mock_capacity_0_through_20_and_invalid_boundaries() -> Result<()> {
    let s = Arc::new(InMemoryStore::new());
    let p = Arc::new(ScriptedProvider::new());
    let c = config()?;
    s.create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let ledger = Arc::new(SharedSpendLedger::new());
    let admit = Arc::new(Semaphore::new(20));
    for n in 0..=20 {
        let mut v = c.clone();
        v.workers = n;
        let q = ReadOnlyChildQueue::new(s.clone(), v, p.clone(), ledger.clone(), admit.clone())?;
        if n == 0 {
            assert!(
                q.submit(ChildAssignment {
                    key: "disabled".into(),
                    prompt: "nothing".into()
                })
                .await
                .is_err()
            );
            let (_tx, rx) = watch::channel(false);
            assert!(
                q.run_next(&OwnerId::try_new("disabled")?, rx)
                    .await?
                    .is_none()
            );
            assert!(q.list(None, 10).await?.is_empty());
        }
    }
    let mut bad = c.clone();
    bad.workers = 21;
    assert!(
        ReadOnlyChildQueue::new(s.clone(), bad, p.clone(), ledger.clone(), admit.clone()).is_err()
    );
    let mut bad = c.clone();
    bad.profile_id = "bad/escape".into();
    assert!(
        ReadOnlyChildQueue::new(s.clone(), bad, p.clone(), ledger.clone(), admit.clone()).is_err()
    );
    let mut bad = c.clone();
    bad.child_role = ExecutionRole::Manager;
    assert!(
        ReadOnlyChildQueue::new(s.clone(), bad, p.clone(), ledger.clone(), admit.clone()).is_err()
    );
    let mut bad = c.clone();
    bad.child_max_spend = MicroUsd::try_from_micros(100_001)?;
    assert!(
        ReadOnlyChildQueue::new(s.clone(), bad, p.clone(), ledger.clone(), admit.clone()).is_err()
    );
    assert!(
        p.recorded_requests().is_empty(),
        "provider config tests invoke zero inference"
    );
    Ok(())
}
#[tokio::test]
async fn independent_stale_token_budget_or_residency_never_runs() -> Result<()> {
    for case in ["budget", "residency"] {
        let s = Arc::new(InMemoryStore::new());
        let p = Arc::new(ScriptedProvider::new());
        let c = config()?;
        s.create_session(&c.tenant_id, &c.parent_session_id, None)
            .await?;
        let ledger = Arc::new(SharedSpendLedger::new());
        let admit = Arc::new(Semaphore::new(3));
        let q = ReadOnlyChildQueue::new(
            s.clone(),
            c.clone(),
            p.clone(),
            ledger.clone(),
            admit.clone(),
        )?;
        let job = q
            .submit(ChildAssignment {
                key: case.into(),
                prompt: "bounded synthetic source".into(),
            })
            .await?;
        let mut changed = c.clone();
        if case == "budget" {
            changed.max_output_tokens = NonZeroU32::new(255).expect("nonzero");
        } else {
            changed.provider_policy.zero_data_retention = true;
        }
        let q =
            ReadOnlyChildQueue::new(s.clone(), changed, p.clone(), ledger.clone(), admit.clone())?;
        let (_tx, rx) = watch::channel(false);
        assert!(q.run_next(&OwnerId::try_new("stale")?, rx).await.is_err());
        assert_eq!(q.status(&job.spec.run_id).await?.status, RunStatus::Parked);
        assert!(q.result(&job.spec.run_id).await.is_err());
        assert!(p.recorded_requests().is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn independent_native_wake_scoped_export() -> Result<()> {
    use allen_model::provider::{CompletionResponse, StopReason as ModelStop};
    use allen_policy::policy::StaticPolicyGate;
    use allen_store::CommandStore;
    use allen_types::{
        lifecycle::CommandSettlement,
        money::TokenUsage,
        session::{ContentBlock, MessageOrigin, SessionEntryPayload},
        text::sha256_hex,
    };
    use std::time::Duration;
    let d = tempfile::tempdir()?;
    let s = Arc::new(
        SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(
            d.path().join("wake-holdout.sqlite"),
        )?)
        .await?,
    );
    let mut c = config()?;
    c.model_id = "claude-sonnet-4-5".into();
    c.hard_token_cap = None;
    c.child_max_spend = MicroUsd::try_from_micros(100_000)?;
    let child = Arc::new(ScriptedProvider::new());
    let parent = Arc::new(ScriptedProvider::new());
    let result_txt =
        "Alpha: incomplete, missing authorization form; reviewer Rowan Gray; receipt A-731.";
    let resp = |txt: &str| CompletionResponse {
        content: vec![ContentBlock::text(txt)],
        stop_reason: ModelStop::Stop,
        usage: TokenUsage::default(),
        reported_cost: None,
        answering_provider: Some("anthropic".into()),
        model_id: "claude-sonnet-4-5".into(),
    };
    child.push_response(resp(result_txt));
    parent.push_response(resp(
        "Parent reviewed the exact child reference; no external changes.",
    ));
    let ledger = Arc::new(SharedSpendLedger::new());
    let q = ReadOnlyChildQueue::new(
        s.clone(),
        c.clone(),
        child.clone(),
        ledger.clone(),
        Arc::new(Semaphore::new(2)),
    )?;
    let agent = Agent::builder()
        .in_dir(d.path())
        .with_store(s.clone())
        .with_tenant_id(c.tenant_id.clone())
        .with_session_id(c.parent_session_id.clone())
        .with_model("anthropic/claude-sonnet-4-5")
        .with_provider(parent.clone())
        .with_policy_gate(Arc::new(StaticPolicyGate::new(c.parent_ceiling.clone(), 1)))
        .with_shared_spend_ledger(ledger.clone())
        .build()?;
    let mut session = agent.start().await?;
    let a=q.submit(ChildAssignment{key:"alpha".into(),prompt:"Fictional Alpha: incomplete, missing authorization form; reviewer Rowan Gray; receipt A-731.".into()}).await?;
    let b = q
        .submit(ChildAssignment {
            key: "cancelled".into(),
            prompt: "Fictional other source. No action authorized.".into(),
        })
        .await?;
    q.cancel_queued(&b.spec.run_id).await?;
    let (_tx, rx) = watch::channel(false);
    q.run_next(&OwnerId::try_new("holdout-wake-worker")?, rx)
        .await?;
    let before = q.list(None, 10).await?;
    let events = q.events(None, 10).await?;
    let completed = events
        .iter()
        .find(|e| e.run_id == a.spec.run_id)
        .expect("completed");
    let cancelled = events
        .iter()
        .find(|e| e.run_id == b.spec.run_id)
        .expect("cancelled");
    assert_eq!(cancelled.status, RunStatus::Cancelled);
    assert!(q.result(&b.spec.run_id).await.is_err());
    assert!(
        q.prepare_wake(cancelled.sequence, &cancelled.run_id)
            .await
            .is_err()
    );
    let result = q.result(&a.spec.run_id).await?;
    assert_eq!(result.preview, result_txt);
    assert_eq!(result.text_sha256, sha256_hex(result_txt.as_bytes()));
    let wake = q
        .prepare_wake(completed.sequence, &completed.run_id)
        .await?;
    let command_id = wake.command_id().clone();
    let (delivered, output) = session.deliver_child_wake_and_wait(wake).await?;
    assert_eq!(delivered, command_id);
    assert_eq!(
        output.text,
        "Parent reviewed the exact child reference; no external changes."
    );
    let receipt = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(r) = s
                .lookup_receipt(&c.tenant_id, &c.parent_session_id, &command_id)
                .await
                .expect("lookup")
            {
                break r;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(receipt.settlement, CommandSettlement::Completed);
    let branch = s
        .load_branch(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    assert_eq!(branch.entries.iter().filter(|e|matches!(&e.payload,SessionEntryPayload::UserMessage{origin:Some(MessageOrigin::Session{session_id,..}),..} if session_id==&completed.child_session_id)).count(),1);
    let ack = q
        .acknowledge_wake(completed.sequence, &completed.run_id)
        .await?;
    assert!(ack.acknowledged);
    assert_eq!(q.events(None, 10).await?, vec![cancelled.clone()]);
    let export = json!({
        "qualification":"actual SDK/SQLite/peer command; scripted provider, no inference, synthetic facts",
        "parent_session_id":c.parent_session_id,"jobs":before,"events_before_ack":events,
        "completed_result":result,"parent_command_receipt":receipt,"parent_branch":branch,
        "ack":ack,"events_after_ack":q.events(None,10).await?,
        "child_request_count":child.recorded_requests().len(),"parent_request_count":parent.recorded_requests().len()
    });
    if let Some(path) = std::env::var_os("ALLEN_HOLDOUT_EXPORT") {
        let path = std::path::PathBuf::from(path);
        assert_eq!(
            path.file_name().and_then(|p| p.to_str()),
            Some("NATIVE-SDK-WAKE-FIXTURE.json")
        );
        assert!(!path.exists(), "do not overwrite a previous receipt");
        std::fs::write(path, serde_json::to_vec_pretty(&export)?)?;
    }
    parent.push_response(resp("A distinct next human turn."));
    assert_eq!(
        session.send("Continue separately").await?.text,
        "A distinct next human turn."
    );
    session.close().await?;
    Ok(())
}
