//! Native child orchestration conformance through the conversational SDK.
#![cfg(feature = "sqlite")]

use allen_agent::prelude::*;
use allen_agent::queued_children::{ChildAssignment, ReadOnlyChildConfig, ReadOnlyChildQueue};
use allen_model::provider::{
    CompletionRequest, CompletionResponse, ScriptedProvider, StopReason as ModelStop, StreamEvent,
};
use allen_policy::policy::{
    Allowlist, EffectClass, ExecutionRole, PolicyCeiling, StaticPolicyGate,
};
use allen_store::{
    AgentStore, ChildJobSpec, ChildJobStore, OwnerId, SessionStore, StoreError, TerminalRunStatus,
};
use allen_store_sqlite::{SqliteAgentStore, SqliteStoreConfig};
use allen_types::ids::{EntryId, RunId};
use allen_types::money::TokenUsage;
use allen_types::session::{ContentBlock, RunStatus};
use allen_types::text::sha256_hex;
use futures_util::{StreamExt, stream::BoxStream};
use serde_json::json;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Semaphore, watch};

const MODEL: &str = "claude-sonnet-4-5";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn response(content: Vec<ContentBlock>, stop_reason: ModelStop) -> CompletionResponse {
    CompletionResponse {
        content,
        stop_reason,
        usage: TokenUsage::default(),
        reported_cost: None,
        answering_provider: Some("anthropic".into()),
        model_id: MODEL.into(),
    }
}
fn config() -> Result<ReadOnlyChildConfig> {
    Ok(ReadOnlyChildConfig {
        tenant_id: TenantId::try_new("test-tenant")?,
        parent_session_id: SessionId::try_new("test-parent")?,
        parent_ceiling: PolicyCeiling::try_new(
            ExecutionRole::Manager,
            vec![EffectClass::Delegate],
            Allowlist::Only(vec!["submit_child".into()]),
            Allowlist::deny_all(),
            Allowlist::deny_all(),
            Some(MicroUsd::try_from_micros(1_000_000)?),
            1,
        )?,
        model_id: MODEL.into(),
        protocol: WireProtocol::AnthropicMessages,
        provider_policy: ProviderPolicy::default(),
        workers: 3,
        max_outstanding: 4,
        profile_id: "default".into(),
        child_role: ExecutionRole::Reviewer,
        thinking_level: ThinkingLevel::Off,
        max_output_tokens: std::num::NonZeroU32::new(1024).expect("nonzero"),
        hard_token_cap: None,
        cost_authority: Some(allen_agent::queued_children::ChildCostAuthority::NoCharge),
        child_max_spend: MicroUsd::try_from_micros(1_000_000)?,
    })
}
fn assignment(key: &str) -> ChildAssignment {
    ChildAssignment {
        key: key.into(),
        prompt: format!("Investigate {key}"),
    }
}
fn spec(key: &str) -> Result<ChildJobSpec> {
    let c = config()?;
    Ok(ChildJobSpec {
        tenant_id: c.tenant_id,
        parent_session_id: c.parent_session_id,
        child_session_id: SessionId::try_new(format!("child-{key}"))?,
        run_id: RunId::try_new(format!("run-{key}"))?,
        descriptor_entry_id: EntryId::try_new(format!("entry-{key}"))?,
        descriptor: json!({"task":key}),
        max_outstanding: 2,
        profile_id: "default".into(),
    })
}
async fn store_conformance(store: impl AgentStore + ChildJobStore) -> Result<()> {
    let a = spec("a")?;
    let b = spec("b")?;
    let c = spec("c")?;
    assert!(
        store.enqueue_child(&a).await.is_err(),
        "missing parent must not create anything"
    );
    store
        .create_session(&a.tenant_id, &a.parent_session_id, None)
        .await?;
    let other = TenantId::try_new("other")?;
    let foreign = ChildJobSpec {
        tenant_id: other.clone(),
        ..a.clone()
    };
    assert!(matches!(
        store.enqueue_child(&foreign).await,
        Err(StoreError::TenantMismatch)
    ));
    let (one, two) = tokio::join!(store.enqueue_child(&a), store.enqueue_child(&a));
    assert_eq!(one?, two?);
    let mut conflict = a.clone();
    conflict.descriptor = json!({"changed":true});
    assert!(store.enqueue_child(&conflict).await.is_err());
    let mut collision = b.clone();
    collision.descriptor_entry_id = a.descriptor_entry_id.clone();
    assert!(store.enqueue_child(&collision).await.is_err());
    assert!(
        store
            .load_branch(&b.tenant_id, &b.child_session_id, None)
            .await
            .is_err(),
        "collision left partial child"
    );
    store.enqueue_child(&b).await?;
    assert!(store.enqueue_child(&c).await.is_err(), "backpressure");
    assert!(
        store
            .load_branch(&c.tenant_id, &c.child_session_id, None)
            .await
            .is_err()
    );
    assert!(
        store
            .child_job(&other, &a.parent_session_id, &a.run_id)
            .await
            .is_err()
    );
    assert!(
        store
            .child_job(&a.tenant_id, &SessionId::try_new("wrong")?, &a.run_id)
            .await
            .is_err()
    );
    let first = store
        .list_child_jobs(&a.tenant_id, &a.parent_session_id, None, 1)
        .await?;
    let second = store
        .list_child_jobs(
            &a.tenant_id,
            &a.parent_session_id,
            Some(&first[0].spec.run_id),
            1,
        )
        .await?;
    assert_ne!(first[0].spec.run_id, second[0].spec.run_id);
    assert!(
        store
            .list_child_jobs(&a.tenant_id, &a.parent_session_id, None, 0)
            .await
            .is_err()
    );
    let owner = OwnerId::try_new("test-worker")?;
    assert!(
        store
            .acquire_session_lease(
                &a.tenant_id,
                &a.child_session_id,
                &owner,
                Duration::from_secs(60)
            )
            .await
            .is_err()
    );
    assert!(
        store
            .enqueue_run(
                &a.tenant_id,
                &a.child_session_id,
                &RunId::try_new("duplicate-run")?,
                &a.pool_name()?
            )
            .await
            .is_err()
    );
    let cancelled = store
        .cancel_queued_child(&a.tenant_id, &a.parent_session_id, &a.run_id)
        .await?;
    assert_eq!(cancelled.status, RunStatus::Cancelled);
    assert_eq!(
        cancelled,
        store
            .cancel_queued_child(&a.tenant_id, &a.parent_session_id, &a.run_id)
            .await?
    );
    store.enqueue_child(&c).await?;
    let old = store
        .claim_queued_run(&owner, &a.pool_name()?, Duration::from_millis(1))
        .await?
        .expect("queued");
    assert_ne!(old.run_id(), &a.run_id);
    assert!(
        store
            .cancel_queued_child(&a.tenant_id, &a.parent_session_id, old.run_id())
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(10)).await;
    let new = store
        .reclaim_expired_run(
            &OwnerId::try_new("other-worker")?,
            &a.pool_name()?,
            Duration::from_secs(60),
        )
        .await?
        .expect("expired");
    assert_eq!(new.run_id(), old.run_id());
    assert!(matches!(
        store
            .finish_run(&old, TerminalRunStatus::Completed, None)
            .await,
        Err(StoreError::StaleFence { .. })
    ));
    store
        .finish_run(&new, TerminalRunStatus::Parked, Some("uncertain"))
        .await?;
    let last = store
        .claim_queued_run(&owner, &a.pool_name()?, Duration::from_secs(60))
        .await?
        .expect("remaining");
    assert_ne!(last.run_id(), old.run_id());
    store
        .finish_run(&last, TerminalRunStatus::Completed, Some("fixture"))
        .await?;
    let exact = store
        .child_terminal_event(&a.tenant_id, &a.parent_session_id, last.run_id())
        .await?;
    let mut changed = allen_store::StepCommit::empty(exact.revision);
    changed.bump_branch_epoch = true;
    assert!(
        store.commit_step(&last, changed).await.is_err(),
        "terminal lease cannot switch branch"
    );
    assert_eq!(
        store
            .child_terminal_event(&a.tenant_id, &a.parent_session_id, last.run_id())
            .await?,
        exact
    );

    assert!(
        store
            .claim_queued_run(&owner, &a.pool_name()?, Duration::from_secs(60))
            .await?
            .is_none()
    );
    Ok(())
}
#[tokio::test]
async fn memory_atomic_child_conformance() -> Result<()> {
    store_conformance(InMemoryStore::new()).await
}
#[tokio::test]
async fn sqlite_atomic_child_conformance() -> Result<()> {
    let dir = tempfile::tempdir()?;
    store_conformance(
        SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(
            dir.path().join("test.sqlite"),
        )?)
        .await?,
    )
    .await
}

struct Active(Arc<AtomicUsize>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
struct Delayed {
    inner: Arc<ScriptedProvider>,
    active: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}
impl ModelProvider for Delayed {
    fn stream(&self, req: CompletionRequest) -> BoxStream<'static, StreamEvent> {
        let count = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(count, Ordering::SeqCst);
        let guard = Active(Arc::clone(&self.active));
        let inner = self.inner.stream(req);
        Box::pin(futures_util::stream::unfold(
            (inner, Some(guard), true),
            |(mut stream, guard, first)| async move {
                if first {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                }
                stream
                    .next()
                    .await
                    .map(|event| (event, (stream, guard, false)))
            },
        ))
    }
}
#[tokio::test]
async fn native_parent_tool_rolling_three_slots_exact_result_and_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("queue.sqlite");
    let store =
        Arc::new(SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(&db)?).await?);
    let c = config()?;
    let provider = Arc::new(ScriptedProvider::new());
    for key in ["a", "b", "c", "d"] {
        provider.push_response(response(
            vec![ContentBlock::text(format!("result {key}"))],
            ModelStop::Stop,
        ));
    }
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let delayed = Arc::new(Delayed {
        inner: Arc::clone(&provider),
        active: Arc::clone(&active),
        peak: Arc::clone(&peak),
    });
    let ledger = Arc::new(SharedSpendLedger::new());
    let admission = Arc::new(Semaphore::new(3));
    let q = Arc::new(ReadOnlyChildQueue::new(
        Arc::clone(&store),
        c.clone(),
        delayed,
        Arc::clone(&ledger),
        Arc::clone(&admission),
    )?);
    let pp = Arc::new(ScriptedProvider::new());
    for key in ["a", "b", "c", "d"] {
        pp.push_response(response(
            vec![ContentBlock::ToolCall {
                id: format!("submit-{key}"),
                name: "submit_child".into(),
                arguments: json!({"key":key,"prompt":format!("Investigate {key}")}),
            }],
            ModelStop::ToolUse,
        ));
    }
    pp.push_response(response(
        vec![ContentBlock::text("Four jobs recorded.")],
        ModelStop::Stop,
    ));
    pp.push_response(response(
        vec![ContentBlock::text("Still responsive.")],
        ModelStop::Stop,
    ));
    let parent = Agent::builder()
        .in_dir(dir.path())
        .with_store(Arc::clone(&store))
        .with_tenant_id(c.tenant_id.clone())
        .with_session_id(c.parent_session_id.clone())
        .with_model(format!("anthropic/{MODEL}"))
        .with_provider(pp)
        .with_policy_gate(Arc::new(StaticPolicyGate::new(c.parent_ceiling.clone(), 1)))
        .with_shared_spend_ledger(Arc::clone(&ledger))
        .with_tool(q.submission_tool())
        .build()?;
    let mut session = parent.start().await?;
    let out = session.send("Queue jobs.").await?;
    assert_eq!(out.text, "Four jobs recorded.");
    assert_eq!(out.tool_calls.len(), 4);
    assert!(out.tool_calls.iter().all(|r| !r.is_error));
    assert_eq!(q.list(None, 10).await?.len(), 4);
    let mut jobs = tokio::task::JoinSet::new();
    for i in 0..3 {
        let q = Arc::clone(&q);
        jobs.spawn(async move {
            let (_tx, rx) = watch::channel(false);
            q.run_next(&OwnerId::try_new(format!("w-{i}")).expect("owner"), rx)
                .await
        });
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        while active.load(Ordering::SeqCst) < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let (_tx, rx) = watch::channel(false);
    assert!(
        q.run_next(&OwnerId::try_new("fourth")?, rx)
            .await?
            .is_none(),
        "capacity"
    );
    assert_eq!(
        session.send("Can we keep chatting?").await?.text,
        "Still responsive."
    );
    assert!(jobs.join_next().await.expect("job")??.is_some());
    // Immediately refill a freed slot, not a batch barrier.
    let q2 = Arc::clone(&q);
    jobs.spawn(async move {
        let (_tx, rx) = watch::channel(false);
        q2.run_next(&OwnerId::try_new("refill").expect("owner"), rx)
            .await
    });
    while let Some(result) = jobs.join_next().await {
        assert!(result??.is_some());
    }
    assert_eq!(peak.load(Ordering::SeqCst), 3);
    assert_eq!(provider.recorded_requests().len(), 4);
    assert!(
        provider
            .recorded_requests()
            .iter()
            .all(|r| r.tools.is_empty() && r.policy == c.provider_policy)
    );
    for job in q.list(None, 10).await? {
        let result = q.result(&job.spec.run_id).await?;
        assert_eq!(result.text_sha256, sha256_hex(result.preview.as_bytes()));
        assert!(!result.truncated);
    }
    session.close().await?;
    drop(parent);
    drop(q);
    drop(store);
    let store =
        Arc::new(SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(&db)?).await?);
    let q = ReadOnlyChildQueue::new(store, c, provider, ledger, admission)?;
    let prior = q.submit(assignment("a")).await?;
    assert_eq!(prior.status, RunStatus::Completed);
    assert!(
        q.result(&prior.spec.run_id)
            .await?
            .preview
            .starts_with("result ")
    );
    assert!(
        q.submit(ChildAssignment {
            key: "a".into(),
            prompt: "different".into()
        })
        .await
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn cancellation_policy_and_result_gates() -> Result<()> {
    let store = Arc::new(InMemoryStore::new());
    let mut c = config()?;
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let provider = Arc::new(ScriptedProvider::new());
    let ledger = Arc::new(SharedSpendLedger::new());
    let admit = Arc::new(Semaphore::new(3));
    let mut denied = c.clone();
    denied.parent_ceiling.max_depth = 0;
    assert!(
        ReadOnlyChildQueue::new(
            Arc::clone(&store),
            denied,
            provider.clone(),
            ledger.clone(),
            admit.clone()
        )
        .is_err()
    );
    let queue = ReadOnlyChildQueue::new(
        Arc::clone(&store),
        c.clone(),
        provider.clone(),
        ledger.clone(),
        admit.clone(),
    )?;
    let a = queue.submit(assignment("cancel")).await?;
    assert_eq!(
        queue.cancel_queued(&a.spec.run_id).await?.status,
        RunStatus::Cancelled
    );
    let (_tx, rx) = watch::channel(false);
    assert!(
        queue
            .run_next(&OwnerId::try_new("w")?, rx.clone())
            .await?
            .is_none()
    );
    assert!(queue.result(&a.spec.run_id).await.is_err());
    let b = queue.submit(assignment("policy")).await?;
    c.provider_policy.zero_data_retention = true;
    let changed = ReadOnlyChildQueue::new(
        Arc::clone(&store),
        c,
        provider.clone(),
        ledger.clone(),
        admit.clone(),
    )?;
    assert!(
        changed
            .run_next(&OwnerId::try_new("changed")?, rx.clone())
            .await
            .is_err()
    );
    assert_eq!(
        changed.status(&b.spec.run_id).await?.status,
        RunStatus::Parked
    );
    assert!(changed.result(&b.spec.run_id).await.is_err());
    assert!(provider.recorded_requests().is_empty());
    let bad = queue.submit(assignment("provider-fails")).await?;
    queue.run_next(&OwnerId::try_new("w")?, rx).await?;
    assert!(queue.result(&bad.spec.run_id).await.is_err());
    Ok(())
}

#[tokio::test]
async fn durable_outbox_peer_wake_receipt_and_idempotent_ack() -> Result<()> {
    use allen_store::CommandStore;
    use allen_types::lifecycle::CommandSettlement;
    use allen_types::session::{MessageOrigin, SessionEntryPayload};
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("wake.sqlite");
    let store =
        Arc::new(SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(&db)?).await?);
    let c = config()?;
    let child = Arc::new(ScriptedProvider::new());
    child.push_response(response(
        vec![ContentBlock::text("Evidence only: child one")],
        ModelStop::Stop,
    ));
    child.push_response(response(
        vec![ContentBlock::text("Evidence only: child two")],
        ModelStop::Stop,
    ));
    let ledger = Arc::new(SharedSpendLedger::new());
    let q = Arc::new(ReadOnlyChildQueue::new(
        Arc::clone(&store),
        c.clone(),
        child.clone(),
        ledger.clone(),
        Arc::new(Semaphore::new(3)),
    )?);
    let parent_provider = Arc::new(ScriptedProvider::new());
    let parent = Agent::builder()
        .in_dir(dir.path())
        .with_store(store.clone())
        .with_tenant_id(c.tenant_id.clone())
        .with_session_id(c.parent_session_id.clone())
        .with_model(format!("anthropic/{MODEL}"))
        .with_provider(parent_provider.clone())
        .with_policy_gate(Arc::new(StaticPolicyGate::new(c.parent_ceiling.clone(), 1)))
        .with_shared_spend_ledger(ledger.clone())
        .build()?;
    let mut session = parent.start().await?;
    q.submit(assignment("wake-one")).await?;
    q.submit(assignment("wake-two")).await?;
    let owner = OwnerId::try_new("worker")?;
    let (_tx, rx) = watch::channel(false);
    q.run_next(&owner, rx.clone()).await?;
    q.run_next(&owner, rx).await?;
    let events = q.events(None, 10).await?;
    assert_eq!(events.len(), 2);
    assert!(events[0].sequence < events[1].sequence);
    assert_eq!(
        q.events(Some(events[0].sequence), 1).await?,
        vec![events[1].clone()]
    );
    let first = &events[0];
    let second = &events[1];
    let wake = q.prepare_wake(first.sequence, &first.run_id).await?;
    let id = wake.command_id().clone();
    assert!(q.prepare_wake(first.sequence, &first.run_id).await.is_err());
    assert!(
        q.prepare_wake(second.sequence, &second.run_id)
            .await
            .is_err()
    );
    assert!(q.acknowledge(first.sequence, &first.run_id).await.is_err());
    assert!(
        q.acknowledge_wake(first.sequence, &first.run_id)
            .await
            .is_err(),
        "no parent receipt yet"
    );
    parent_provider.push_response(response(
        vec![ContentBlock::text("Parent reviewed the reference.")],
        ModelStop::Stop,
    ));
    let (delivered, out) = session.deliver_child_wake_and_wait(wake).await?;
    assert_eq!(delivered, id);
    assert_eq!(out.text, "Parent reviewed the reference.");
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(r) = store
                .lookup_receipt(&c.tenant_id, &c.parent_session_id, &id)
                .await
                .expect("receipt storage")
            {
                assert_eq!(r.settlement, CommandSettlement::Completed);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let branch = store
        .load_branch(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    assert!(branch.entries.iter().any(|e|matches!(&e.payload,SessionEntryPayload::UserMessage{origin:Some(MessageOrigin::Session{session_id,..}),..} if session_id==&first.child_session_id)));
    assert_eq!(parent_provider.recorded_requests().len(), 1);
    assert!(
        q.acknowledge_wake(first.sequence, &first.run_id)
            .await?
            .acknowledged
    );
    assert!(
        q.acknowledge_wake(first.sequence, &first.run_id)
            .await?
            .acknowledged
    );
    assert_eq!(q.events(None, 10).await?, vec![second.clone()]);
    parent_provider.push_response(response(
        vec![ContentBlock::text("Distinct subsequent human answer.")],
        ModelStop::Stop,
    ));
    let next = session.send("Separate new human turn.").await?;
    assert_eq!(next.text, "Distinct subsequent human answer.");
    assert_eq!(parent_provider.recorded_requests().len(), 2);
    // Simulate interruption after reserving but before parent submission.
    drop(q.prepare_wake(second.sequence, &second.run_id).await?);
    session.close().await?;
    drop(parent);
    drop(q);
    drop(store);
    let store =
        Arc::new(SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(&db)?).await?);
    let q = ReadOnlyChildQueue::new(store, c, child, ledger, Arc::new(Semaphore::new(3)))?;
    let recovered = q.events(None, 10).await?;
    assert_eq!(recovered.len(), 1);
    assert!(recovered[0].wake_reserved);
    assert!(
        q.prepare_wake(second.sequence, &second.run_id)
            .await
            .is_err()
    );
    assert!(
        q.acknowledge_wake(second.sequence, &second.run_id)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn cancellation_by_job_owned_watch_and_unknown_expired_spend_fail_closed() -> Result<()> {
    use allen_agent::queued_children::ChildCancellation;
    use allen_store::LeaseStore;
    let store = Arc::new(InMemoryStore::new());
    let c = config()?;
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let provider = Arc::new(ScriptedProvider::new());
    provider.push_response(response(
        vec![ContentBlock::text("should not complete")],
        ModelStop::Stop,
    ));
    let active = Arc::new(AtomicUsize::new(0));
    let delayed = Arc::new(Delayed {
        inner: provider.clone(),
        active: active.clone(),
        peak: Arc::new(AtomicUsize::new(0)),
    });
    let queue = Arc::new(ReadOnlyChildQueue::new(
        store.clone(),
        c.clone(),
        delayed,
        Arc::new(SharedSpendLedger::new()),
        Arc::new(Semaphore::new(3)),
    )?);
    let job = queue.submit(assignment("activecancel")).await?;
    let q = queue.clone();
    let worker = tokio::spawn(async move {
        let (_tx, rx) = watch::channel(false);
        q.run_next(&OwnerId::try_new("worker-cancel").expect("owner"), rx)
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while active.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert!(
        matches!(queue.cancel(&job.spec.run_id).await?,ChildCancellation::Requested(run) if run==job.spec.run_id)
    );
    assert_eq!(
        worker.await??.expect("settled").status,
        RunStatus::Cancelled
    );
    assert!(queue.result(&job.spec.run_id).await.is_err());
    assert_eq!(
        queue.events(None, 10).await?[0].status,
        RunStatus::Cancelled
    );

    let expired = queue.submit(assignment("crash")).await?;
    let abandoned = store
        .claim_queued_run(
            &OwnerId::try_new("lost")?,
            &expired.spec.pool_name()?,
            Duration::from_millis(1),
        )
        .await?
        .expect("claimed");
    let new = ReadOnlyChildQueue::new(
        store.clone(),
        c,
        provider.clone(),
        Arc::new(SharedSpendLedger::new()),
        Arc::new(Semaphore::new(3)),
    )?;
    let (_tx, rx) = watch::channel(false);
    assert!(
        new.run_next(&OwnerId::try_new("new")?, rx.clone())
            .await
            .is_err(),
        "running receipt unknown"
    );
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(
        new.park_expired(&OwnerId::try_new("new")?)
            .await?
            .expect("parked")
            .status,
        RunStatus::Parked
    );
    assert!(matches!(
        store
            .finish_run(&abandoned, TerminalRunStatus::Completed, None)
            .await,
        Err(StoreError::StaleFence { .. })
    ));
    new.submit(assignment("aftercrash")).await?;
    assert!(
        new.run_next(&OwnerId::try_new("new")?, rx).await.is_err(),
        "no new inference after uncertain crash"
    );
    Ok(())
}

#[tokio::test]
async fn restart_rehydrates_committed_spend_before_new_inference() -> Result<()> {
    use allen_store::SpendStore;
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("spend.sqlite");
    let c = config()?;
    let store =
        Arc::new(SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(&db)?).await?);
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let provider = Arc::new(ScriptedProvider::new());
    let mut paid = response(vec![ContentBlock::text("paid result")], ModelStop::Stop);
    paid.reported_cost = Some(MicroUsd::try_from_micros(20_000)?);
    paid.usage.input_tokens = 20;
    provider.push_response(paid.clone());
    provider.push_response(paid);
    let old = ReadOnlyChildQueue::new(
        store.clone(),
        c.clone(),
        provider.clone(),
        Arc::new(SharedSpendLedger::new()),
        Arc::new(Semaphore::new(3)),
    )?;
    let first = old.submit(assignment("paid1")).await?;
    let owner = OwnerId::try_new("worker")?;
    let (_tx, rx) = watch::channel(false);
    old.run_next(&owner, rx.clone()).await?;
    let spent = store
        .sum_run_spend(&c.tenant_id, &first.spec.run_id)
        .await?;
    assert!(spent > MicroUsd::ZERO);
    drop(old);
    drop(store);
    let reopened =
        Arc::new(SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(&db)?).await?);
    let ledger = Arc::new(SharedSpendLedger::new());
    let queue = ReadOnlyChildQueue::new(
        reopened.clone(),
        c.clone(),
        provider.clone(),
        ledger.clone(),
        Arc::new(Semaphore::new(3)),
    )?;
    queue.submit(assignment("paid2")).await?;
    queue.run_next(&owner, rx).await?;
    let persisted = reopened
        .sum_spend_since(&c.tenant_id, i64::MIN, None)
        .await?;
    assert!(persisted >= spent);
    assert!(ledger.totals().0 >= persisted);
    Ok(())
}

#[tokio::test]
async fn mixed_profile_coordinator_routing_capacity_and_disable() -> Result<()> {
    use allen_agent::queued_children::{ChildProfile, ReadOnlyChildCoordinator};
    let dir = tempfile::tempdir()?;
    let store = Arc::new(
        SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(
            dir.path().join("profiles.sqlite"),
        )?)
        .await?,
    );
    let c = config()?;
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let a = Arc::new(ScriptedProvider::new());
    let b = Arc::new(ScriptedProvider::new());
    let shared = Arc::new(Semaphore::new(1));
    let host = Arc::new(Semaphore::new(3));
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let make = |name: &str, scripted: Arc<ScriptedProvider>, effort: ThinkingLevel, max: u32| {
        let mut cfg = c.clone();
        cfg.profile_id = name.into();
        if name == "beta" {
            cfg.model_id = "claude-haiku-4-5".into();
        }
        cfg.max_outstanding = 32;
        cfg.thinking_level = effort;
        cfg.max_output_tokens = std::num::NonZeroU32::new(max).unwrap();
        ChildProfile {
            config: cfg,
            provider: Arc::new(Delayed {
                inner: scripted,
                active: active.clone(),
                peak: peak.clone(),
            }),
            admission: shared.clone(),
        }
    };
    let mk = |workers| {
        ReadOnlyChildCoordinator::new(
            store.clone(),
            workers,
            vec![
                make("alpha", a.clone(), ThinkingLevel::Off, 512),
                make("beta", b.clone(), ThinkingLevel::High, 1024),
            ],
            Arc::new(SharedSpendLedger::new()),
            host.clone(),
        )
    };
    let disabled = mk(0)?;
    assert!(
        disabled
            .submit("alpha", assignment("disabled"))
            .await
            .is_err()
    );
    let (_, rx) = watch::channel(false);
    let owner = OwnerId::try_new("coordinator")?;
    assert!(disabled.run_next(&owner, rx.clone()).await?.is_none());
    assert!(mk(20).is_ok());
    assert!(mk(21).is_err());
    let q = mk(2)?;
    assert!(
        q.submit("not-approved", assignment("foreign"))
            .await
            .is_err()
    );
    let first = q.submit("alpha", assignment("first")).await?;
    let second = q.submit("beta", assignment("second")).await?;
    assert!(q.submit("beta", assignment("first")).await.is_err());
    assert_eq!(q.submit("alpha", assignment("first")).await?, first);
    assert!(disabled.run_next(&owner, rx.clone()).await?.is_none());
    assert_eq!(
        disabled.status(&first.spec.run_id).await?.status,
        RunStatus::Queued
    );
    a.push_response(response(
        vec![ContentBlock::text("alpha answer")],
        ModelStop::Stop,
    ));
    let mut beta = response(vec![ContentBlock::text("beta answer")], ModelStop::Stop);
    beta.model_id = "claude-haiku-4-5".into();
    b.push_response(beta);
    let (_keep, rx) = watch::channel(false);
    let (x, y) = tokio::join!(
        q.run_next(&owner, rx.clone()),
        q.run_next(&owner, rx.clone())
    );
    assert_eq!(usize::from(x?.is_some()) + usize::from(y?.is_some()), 1);
    assert!(q.run_next(&owner, rx.clone()).await?.is_some());
    assert!(q.run_next(&owner, rx).await?.is_none());
    assert_eq!(peak.load(Ordering::SeqCst), 1);
    assert_eq!(q.result(&first.spec.run_id).await?.preview, "alpha answer");
    assert_eq!(q.result(&second.spec.run_id).await?.preview, "beta answer");
    assert_eq!(
        a.recorded_requests()[0].max_output_tokens.unwrap().get(),
        512
    );
    assert_eq!(
        b.recorded_requests()[0].max_output_tokens.unwrap().get(),
        1024
    );
    assert_eq!(b.recorded_requests()[0].thinking_level, ThinkingLevel::High);
    assert_eq!(b.recorded_requests()[0].model_id, "claude-haiku-4-5");
    assert_eq!(q.worker_limit(), 2);
    assert_eq!(q.profile_metadata().count(), 2);
    Ok(())
}

#[tokio::test]
async fn independent_provider_progress_when_another_provider_is_saturated() -> Result<()> {
    use allen_agent::queued_children::{ChildProfile, ReadOnlyChildCoordinator};
    let store = Arc::new(allen_store::InMemoryStore::new());
    let mut a_cfg = config()?;
    a_cfg.profile_id = "alpha".into();
    a_cfg.workers = 20;
    a_cfg.max_outstanding = 32;
    store
        .create_session(&a_cfg.tenant_id, &a_cfg.parent_session_id, None)
        .await?;
    let mut b_cfg = a_cfg.clone();
    b_cfg.profile_id = "beta".into();
    let a = Arc::new(ScriptedProvider::new());
    let b = Arc::new(ScriptedProvider::new());
    let a_capacity = Arc::new(Semaphore::new(1));
    let b_capacity = Arc::new(Semaphore::new(1));
    let global = Arc::new(Semaphore::new(4));
    // The host reserves one of its four permits for the parent.
    let _parent = global.clone().try_acquire_owned()?;
    // An unrelated request on alpha occupies its provider slot.
    let occupied_alpha = a_capacity.clone().try_acquire_owned()?;
    let q = ReadOnlyChildCoordinator::new(
        store,
        20,
        vec![
            ChildProfile {
                config: a_cfg,
                provider: a.clone(),
                admission: a_capacity,
            },
            ChildProfile {
                config: b_cfg,
                provider: b.clone(),
                admission: b_capacity,
            },
        ],
        Arc::new(SharedSpendLedger::new()),
        global.clone(),
    )?;
    let alpha = q.submit("alpha", assignment("alpha-first")).await?;
    let beta = q.submit("beta", assignment("beta-second")).await?;
    b.push_response(response(
        vec![ContentBlock::text("independent beta")],
        ModelStop::Stop,
    ));
    let owner = OwnerId::try_new("provider-isolation")?;
    let (_tx, rx) = watch::channel(false);
    assert_eq!(
        q.run_next(&owner, rx.clone())
            .await?
            .expect("beta not blocked")
            .spec
            .run_id,
        beta.spec.run_id
    );
    assert_eq!(
        q.status(&alpha.spec.run_id).await?.status,
        RunStatus::Queued
    );
    assert!(a.recorded_requests().is_empty());
    assert_eq!(b.recorded_requests().len(), 1);
    assert_eq!(
        q.result(&beta.spec.run_id).await?.preview,
        "independent beta"
    );
    assert_eq!(global.available_permits(), 3);
    assert!(q.run_next(&owner, rx.clone()).await?.is_none());
    drop(occupied_alpha);
    a.push_response(response(
        vec![ContentBlock::text("alpha recovered")],
        ModelStop::Stop,
    ));
    assert_eq!(
        q.run_next(&owner, rx)
            .await?
            .expect("alpha resumed")
            .spec
            .run_id,
        alpha.spec.run_id
    );
    assert_eq!(
        q.result(&alpha.spec.run_id).await?.preview,
        "alpha recovered"
    );
    assert_eq!(global.available_permits(), 3);
    Ok(())
}

#[tokio::test]
async fn dropped_worker_future_blocks_uncertain_settlement() -> Result<()> {
    let store = Arc::new(allen_store::InMemoryStore::new());
    let c = config()?;
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let provider = Arc::new(ScriptedProvider::new());
    provider.push_response(response(
        vec![ContentBlock::text("should not complete")],
        ModelStop::Stop,
    ));
    let active = Arc::new(AtomicUsize::new(0));
    let delayed = Arc::new(Delayed {
        inner: provider.clone(),
        active: active.clone(),
        peak: Arc::new(AtomicUsize::new(0)),
    });
    let q = Arc::new(ReadOnlyChildQueue::new(
        store,
        c,
        delayed,
        Arc::new(SharedSpendLedger::new()),
        Arc::new(Semaphore::new(3)),
    )?);
    let first = q.submit(assignment("dropped")).await?;
    let second = q.submit(assignment("pending")).await?;
    let owner = OwnerId::try_new("owner")?;
    let (_keep, rx) = watch::channel(false);
    let worker = tokio::spawn({
        let q = q.clone();
        let owner = owner.clone();
        let rx = rx.clone();
        async move { q.run_next(&owner, rx).await }
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while active.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    worker.abort();
    assert!(worker.await.is_err());
    assert_eq!(
        q.status(&first.spec.run_id).await?.status,
        RunStatus::Running
    );
    assert_eq!(
        q.status(&second.spec.run_id).await?.status,
        RunStatus::Queued
    );
    assert!(q.run_next(&owner, rx).await.is_err());
    assert_eq!(provider.recorded_requests().len(), 1);
    Ok(())
}

#[tokio::test]
async fn twenty_scripted_workers_respect_smaller_host_cap() -> Result<()> {
    use allen_agent::queued_children::{ChildProfile, ReadOnlyChildCoordinator};
    let store = Arc::new(allen_store::InMemoryStore::new());
    let mut c = config()?;
    c.workers = 20;
    c.max_outstanding = 32;
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let provider = Arc::new(ScriptedProvider::new());
    for _ in 0..20 {
        provider.push_response(response(
            vec![ContentBlock::text("completed")],
            ModelStop::Stop,
        ));
    }
    let peak = Arc::new(AtomicUsize::new(0));
    let delayed = Arc::new(Delayed {
        inner: provider.clone(),
        active: Arc::new(AtomicUsize::new(0)),
        peak: peak.clone(),
    });
    let host = Arc::new(Semaphore::new(3)); // host cap excludes parent
    let q = Arc::new(ReadOnlyChildCoordinator::new(
        store,
        20,
        vec![ChildProfile {
            config: c,
            provider: delayed,
            admission: Arc::new(Semaphore::new(10)),
        }],
        Arc::new(SharedSpendLedger::new()),
        host,
    )?);
    let mut expected = Vec::new();
    for k in 0..20 {
        expected.push(
            q.submit("default", assignment(&format!("queued-{k}")))
                .await?,
        );
    }
    let owner = OwnerId::try_new("host-cap-worker")?;
    let (_tx, rx) = watch::channel(false);
    for _ in 0..7 {
        let outcomes =
            futures_util::future::join_all((0..20).map(|_| q.run_next(&owner, rx.clone()))).await;
        for outcome in outcomes {
            outcome?;
        }
    }
    assert_eq!(peak.load(Ordering::SeqCst), 3);
    assert_eq!(provider.recorded_requests().len(), 20);
    for job in expected {
        assert_eq!(
            q.status(&job.spec.run_id).await?.status,
            RunStatus::Completed
        );
    }
    Ok(())
}

#[tokio::test]
async fn opted_in_idle_parent_lease_renews_before_next_human_turn() -> Result<()> {
    use allen_runtime::LeaseHeartbeat;
    use allen_store::LeaseStore;
    use allen_types::time::PositiveDuration;
    let store = Arc::new(InMemoryStore::new());
    let c = config()?;
    let dir = tempfile::tempdir()?;
    let provider = Arc::new(ScriptedProvider::new());
    provider.push_response(response(
        vec![ContentBlock::text("parent still available")],
        ModelStop::Stop,
    ));
    let heartbeat = LeaseHeartbeat::try_new(
        PositiveDuration::try_new(Duration::from_millis(20))?,
        PositiveDuration::try_new(Duration::from_millis(200))?,
    )?;
    let agent = Agent::builder()
        .in_dir(dir.path())
        .with_store(store.clone())
        .with_tenant_id(c.tenant_id.clone())
        .with_session_id(c.parent_session_id.clone())
        .with_model(format!("anthropic/{MODEL}"))
        .with_provider(provider.clone())
        .with_lease_heartbeat(heartbeat)
        .build()?;
    let mut session = agent.start().await?;
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(matches!(
        store
            .acquire_session_lease(
                &c.tenant_id,
                &c.parent_session_id,
                &OwnerId::try_new("foreign-host")?,
                Duration::from_secs(1)
            )
            .await,
        Err(StoreError::LeaseHeldByOther { .. })
    ));
    assert_eq!(
        session.send("Continue after idle").await?.text,
        "parent still available"
    );
    session.close().await?;
    Ok(())
}

#[tokio::test]
async fn same_parent_and_tenant_identifiers_in_other_store_do_not_receive_wake() -> Result<()> {
    let store = Arc::new(InMemoryStore::new());
    let foreign = Arc::new(InMemoryStore::new());
    let c = config()?;
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let child = Arc::new(ScriptedProvider::new());
    let parent = Arc::new(ScriptedProvider::new());
    child.push_response(response(
        vec![ContentBlock::text("first store result")],
        ModelStop::Stop,
    ));
    let q = ReadOnlyChildQueue::new(
        store,
        c.clone(),
        child,
        Arc::new(SharedSpendLedger::new()),
        Arc::new(Semaphore::new(1)),
    )?;
    let job = q.submit(assignment("scoped")).await?;
    let (_tx, rx) = watch::channel(false);
    q.run_next(&OwnerId::try_new("owned")?, rx).await?;
    let event = q.events(None, 1).await?.remove(0);
    let wake = q.prepare_wake(event.sequence, &job.spec.run_id).await?;
    let dir = tempfile::tempdir()?;
    let agent = Agent::builder()
        .in_dir(dir.path())
        .with_store(foreign.clone())
        .with_tenant_id(c.tenant_id.clone())
        .with_session_id(c.parent_session_id.clone())
        .with_model(format!("anthropic/{MODEL}"))
        .with_provider(parent.clone())
        .build()?;
    let mut session = agent.start().await?;
    assert!(session.deliver_child_wake_and_wait(wake).await.is_err());
    assert!(parent.recorded_requests().is_empty());
    assert!(q.events(None, 1).await?[0].wake_reserved);
    assert!(
        q.acknowledge_wake(event.sequence, &job.spec.run_id)
            .await
            .is_err()
    );
    session.close().await?;
    Ok(())
}

async fn abandon_wake_conformance<S: AgentStore + ChildJobStore + 'static>(
    store: Arc<S>,
) -> Result<()> {
    use allen_store::StepCommit;
    use allen_types::session::{InputBehavior, MessageOrigin, SessionEntry, SessionEntryPayload};
    let c = config()?;
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let p = Arc::new(ScriptedProvider::new());
    for _ in 0..2 {
        p.push_response(response(
            vec![ContentBlock::text("synthetic result")],
            ModelStop::Stop,
        ));
    }
    let q = ReadOnlyChildQueue::new(
        store.clone(),
        c.clone(),
        p,
        Arc::new(SharedSpendLedger::new()),
        Arc::new(Semaphore::new(1)),
    )?;
    q.submit(assignment("pre-send")).await?;
    q.submit(assignment("partial-delivery")).await?;
    let (_tx, rx) = watch::channel(false);
    let owner = OwnerId::try_new("wake-recovery-owner")?;
    q.run_next(&owner, rx.clone()).await?;
    q.run_next(&owner, rx).await?;
    let events = q.events(None, 10).await?;
    let first = &events[0];
    let second = &events[1];
    let wake = q.prepare_wake(first.sequence, &first.run_id).await?;
    let command = wake.command_id().clone();
    drop(wake);
    let lease = store
        .acquire_session_lease(
            &c.tenant_id,
            &c.parent_session_id,
            &owner,
            Duration::from_secs(60),
        )
        .await?;
    assert!(q.abandon_wake(first.sequence, &first.run_id).await.is_err());
    store
        .finish_run(&lease, TerminalRunStatus::Completed, None)
        .await?;
    assert!(
        store
            .abandon_child_wake(
                &c.tenant_id,
                &c.parent_session_id,
                first.sequence,
                &first.run_id,
                &allen_types::ids::CommandId::try_new("wrong")?
            )
            .await
            .is_err()
    );
    let abandoned = q.abandon_wake(first.sequence, &first.run_id).await?;
    assert!(abandoned.acknowledged && abandoned.wake_abandoned);
    assert_eq!(
        q.abandon_wake(first.sequence, &first.run_id).await?,
        abandoned
    );
    assert!(
        store
            .lookup_receipt(&c.tenant_id, &c.parent_session_id, &command)
            .await?
            .is_none()
    );
    assert!(
        q.acknowledge_wake(first.sequence, &first.run_id)
            .await
            .is_err()
    );
    assert_eq!(q.result(&first.run_id).await?.preview, "synthetic result");
    let pending = q.prepare_wake(second.sequence, &second.run_id).await?;
    drop(pending);
    let lease = store
        .acquire_session_lease(
            &c.tenant_id,
            &c.parent_session_id,
            &owner,
            Duration::from_secs(60),
        )
        .await?;
    let branch = store
        .load_branch(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let mut step = StepCommit::empty(branch.revision);
    step.entries.push(SessionEntry {
        tenant_id: c.tenant_id.clone(),
        session_id: c.parent_session_id.clone(),
        entry_id: EntryId::try_new("partial-peer-input")?,
        parent_entry_id: branch.entries.last().map(|e| e.entry_id.clone()),
        run_id: Some(lease.run_id().clone()),
        created_at_ms: 0,
        payload: SessionEntryPayload::UserMessage {
            blocks: vec![ContentBlock::text("partially delivered")],
            origin: Some(MessageOrigin::Session {
                session_id: second.child_session_id.clone(),
                label: format!("queued-child-event:{}", second.sequence),
            }),
            delivery: Some(InputBehavior::FollowUp),
        },
    });
    store.commit_step(&lease, step).await?;
    store
        .finish_run(&lease, TerminalRunStatus::Parked, None)
        .await?;
    assert!(
        q.abandon_wake(second.sequence, &second.run_id)
            .await
            .is_err(),
        "committed input without receipt is ambiguous"
    );
    assert!(q.events(None, 10).await?[0].wake_reserved);
    Ok(())
}
#[tokio::test]
async fn memory_abandon_wake_only_after_no_delivery_proof() -> Result<()> {
    abandon_wake_conformance(Arc::new(InMemoryStore::new())).await
}
#[tokio::test]
async fn sqlite_abandon_wake_only_after_no_delivery_proof() -> Result<()> {
    let d = tempfile::tempdir()?;
    abandon_wake_conformance(Arc::new(
        SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(
            d.path().join("abandon.sqlite"),
        )?)
        .await?,
    ))
    .await
}

#[tokio::test]
async fn typed_submit_refuses_different_effective_parent_ceiling() -> Result<()> {
    let store = Arc::new(InMemoryStore::new());
    let c = config()?;
    let child = Arc::new(ScriptedProvider::new());
    let parent = Arc::new(ScriptedProvider::new());
    let mut narrowed = c.parent_ceiling.clone();
    narrowed.max_spend = Some(MicroUsd::try_from_micros(500_000)?);
    let q = Arc::new(ReadOnlyChildQueue::new(
        store.clone(),
        c.clone(),
        child.clone(),
        Arc::new(SharedSpendLedger::new()),
        Arc::new(Semaphore::new(1)),
    )?);
    parent.push_response(response(
        vec![ContentBlock::ToolCall {
            id: "request".into(),
            name: "submit_child".into(),
            arguments: json!({"key":"mismatch","prompt":"test"}),
        }],
        ModelStop::ToolUse,
    ));
    parent.push_response(response(
        vec![ContentBlock::text("refused")],
        ModelStop::Stop,
    ));
    let d = tempfile::tempdir()?;
    let agent = Agent::builder()
        .in_dir(d.path())
        .with_store(store)
        .with_tenant_id(c.tenant_id.clone())
        .with_session_id(c.parent_session_id.clone())
        .with_model(format!("anthropic/{MODEL}"))
        .with_provider(parent)
        .with_policy_gate(Arc::new(StaticPolicyGate::new(narrowed, 1)))
        .with_tool(q.submission_tool())
        .build()?;
    let mut session = agent.start().await?;
    let out = session.send("Attempt one delegation").await?;
    assert_eq!(out.tool_calls.len(), 1);
    assert!(out.tool_calls[0].is_error);
    assert!(q.list(None, 10).await?.is_empty());
    assert!(child.recorded_requests().is_empty());
    session.close().await?;
    Ok(())
}

#[tokio::test]
async fn restart_parent_tokens_trigger_shared_committed_stop_threshold() -> Result<()> {
    let store = Arc::new(InMemoryStore::new());
    let mut c = config()?;
    let parent = Arc::new(ScriptedProvider::new());
    let mut prior = response(vec![ContentBlock::text("prior parent")], ModelStop::Stop);
    prior.usage.input_tokens = 80;
    prior.usage.output_tokens = 20;
    parent.push_response(prior);
    let d = tempfile::tempdir()?;
    let agent = Agent::builder()
        .in_dir(d.path())
        .with_store(store.clone())
        .with_tenant_id(c.tenant_id.clone())
        .with_session_id(c.parent_session_id.clone())
        .with_model(format!("anthropic/{MODEL}"))
        .with_provider(parent)
        .build()?;
    let mut session = agent.start().await?;
    session.send("Prior work").await?;
    session.close().await?;
    c.hard_token_cap = Some(70);
    let child = Arc::new(ScriptedProvider::new());
    let ledger = Arc::new(SharedSpendLedger::new());
    let mut unauth = c.clone();
    unauth.cost_authority = None;
    assert!(
        ReadOnlyChildQueue::new(
            store.clone(),
            unauth,
            child.clone(),
            ledger.clone(),
            Arc::new(Semaphore::new(1))
        )
        .is_err()
    );
    let q = ReadOnlyChildQueue::new(
        store,
        c,
        child.clone(),
        ledger.clone(),
        Arc::new(Semaphore::new(1)),
    )?;
    let job = q.submit(assignment("threshold")).await?;
    let (_tx, rx) = watch::channel(false);
    q.run_next(&OwnerId::try_new("budget")?, rx).await?;
    assert!(ledger.checked_totals().1.unwrap() >= 100);
    assert!(child.recorded_requests().is_empty());
    assert!(q.result(&job.spec.run_id).await.is_err());
    Ok(())
}

#[tokio::test]
async fn concurrent_committed_token_threshold_is_not_a_reservation() -> Result<()> {
    let store = Arc::new(InMemoryStore::new());
    let mut c = config()?;
    c.hard_token_cap = Some(50);
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let p = Arc::new(ScriptedProvider::new());
    for _ in 0..2 {
        let mut r = response(vec![ContentBlock::text("token usage")], ModelStop::Stop);
        r.usage.input_tokens = 30;
        r.usage.output_tokens = 10;
        p.push_response(r);
    }
    let delayed = Arc::new(Delayed {
        inner: p.clone(),
        active: Arc::new(AtomicUsize::new(0)),
        peak: Arc::new(AtomicUsize::new(0)),
    });
    let ledger = Arc::new(SharedSpendLedger::new());
    let q = ReadOnlyChildQueue::new(
        store,
        c,
        delayed,
        ledger.clone(),
        Arc::new(Semaphore::new(2)),
    )?;
    q.submit(assignment("token1")).await?;
    q.submit(assignment("token2")).await?;
    let (_tx, rx) = watch::channel(false);
    let owner = OwnerId::try_new("threshold-test")?;
    let (a, b) = tokio::join!(
        q.run_next(&owner, rx.clone()),
        q.run_next(&owner, rx.clone())
    );
    a?;
    b?;
    assert_eq!(p.recorded_requests().len(), 2);
    assert!(
        ledger.checked_totals().1.unwrap() >= 80,
        "explicitly not hard aggregate cap"
    );
    let third = q.submit(assignment("token3")).await?;
    q.run_next(&owner, rx).await?;
    assert_eq!(
        p.recorded_requests().len(),
        2,
        "next call blocked after settled threshold"
    );
    assert!(q.result(&third.spec.run_id).await.is_err());
    Ok(())
}

#[tokio::test]
async fn native_length_blank_aborted_children_never_certified_or_woken() -> Result<()> {
    use allen_types::session::SessionEntryPayload;
    let dir = tempfile::tempdir()?;
    let store = Arc::new(
        SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(
            dir.path().join("short-output.sqlite"),
        )?)
        .await?,
    );
    let c = config()?;
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let p = Arc::new(ScriptedProvider::new());
    let q = ReadOnlyChildQueue::new(
        store.clone(),
        c.clone(),
        p.clone(),
        Arc::new(SharedSpendLedger::new()),
        Arc::new(Semaphore::new(1)),
    )?;
    let owner = OwnerId::try_new("incomplete-holdout")?;
    let (_tx, rx) = watch::channel(false);
    for (key, blocks, stop, expected) in [
        (
            "length-partial",
            vec![ContentBlock::text("{\"status\":")],
            ModelStop::Length,
            "child_output_length",
        ),
        (
            "length-thinking",
            vec![ContentBlock::Thinking {
                thinking: "unfinished reasoning".into(),
                signature: None,
                redacted: false,
            }],
            ModelStop::Length,
            "child_output_length",
        ),
        ("blank-stop", vec![], ModelStop::Stop, "child_output_blank"),
        (
            "interrupted",
            vec![ContentBlock::text("partial")],
            ModelStop::Aborted,
            "child_output_aborted",
        ),
    ] {
        p.push_response(response(blocks, stop));
        let job = q.submit(assignment(key)).await?;
        let snapshot = q.run_next(&owner, rx.clone()).await?.expect("job");
        assert_eq!(snapshot.spec.run_id, job.spec.run_id);
        assert_eq!(snapshot.status, RunStatus::Failed);
        assert_eq!(snapshot.summary_code.as_deref(), Some(expected));
        let event = store
            .child_terminal_event(&c.tenant_id, &c.parent_session_id, &job.spec.run_id)
            .await?;
        assert_eq!(event.status, RunStatus::Failed);
        assert_eq!(event.summary_code.as_deref(), Some(expected));
        let branch = store
            .load_branch(&c.tenant_id, &job.spec.child_session_id, None)
            .await?;
        assert!(branch.entries.iter().any(|e|matches!(&e.payload,SessionEntryPayload::AssistantTurn{stop_reason,..} if stop_reason==&format!("{stop:?}"))));
        assert!(q.result(&job.spec.run_id).await.is_err());
        assert!(q.prepare_wake(event.sequence, &event.run_id).await.is_err());
        assert!(
            !store
                .child_terminal_event(&c.tenant_id, &c.parent_session_id, &event.run_id)
                .await?
                .wake_reserved
        );
        // Host explicitly records the incomplete receipt, then consumes the
        // notification without asserting success or parent synthesis.
        let acknowledged = q.acknowledge(event.sequence, &event.run_id).await?;
        assert!(acknowledged.acknowledged && !acknowledged.wake_reserved);
    }
    assert_eq!(p.recorded_requests().len(), 4, "no silent blank retries");
    p.push_response(response(
        vec![ContentBlock::text("Complete independent answer")],
        ModelStop::Stop,
    ));
    let valid = q.submit(assignment("valid-after-held")).await?;
    assert_eq!(
        q.run_next(&owner, rx).await?.expect("valid").status,
        RunStatus::Completed
    );
    assert_eq!(
        q.result(&valid.spec.run_id).await?.preview,
        "Complete independent answer"
    );
    assert_eq!(
        q.events(None, 10).await?.len(),
        1,
        "failed events do not reserve or block later success"
    );
    Ok(())
}

#[tokio::test]
async fn legacy_completed_summary_and_unknown_stop_cannot_override_terminal_answer() -> Result<()> {
    use allen_store::{CommandStore, LeaseStore, StepCommit};
    use allen_types::money::CostBasis;
    use allen_types::session::{SessionEntry, SessionEntryPayload};
    let store = Arc::new(InMemoryStore::new());
    let c = config()?;
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let p = Arc::new(ScriptedProvider::new());
    let q = ReadOnlyChildQueue::new(
        store.clone(),
        c.clone(),
        p,
        Arc::new(SharedSpendLedger::new()),
        Arc::new(Semaphore::new(1)),
    )?;
    for (key, stop) in [
        ("legacy-length", "Length"),
        ("unknown", "Other"),
        ("partial-final", "Aborted"),
    ] {
        let job = q.submit(assignment(key)).await?;
        let lease = store
            .claim_queued_run(
                &OwnerId::try_new("legacy")?,
                &job.spec.pool_name()?,
                Duration::from_secs(60),
            )
            .await?
            .expect("claim");
        let branch = store
            .load_branch(&c.tenant_id, &job.spec.child_session_id, None)
            .await?;
        let mut step = StepCommit::empty(branch.revision);
        step.entries.push(SessionEntry {
            tenant_id: c.tenant_id.clone(),
            session_id: job.spec.child_session_id.clone(),
            entry_id: EntryId::try_new(format!("assistant-{key}"))?,
            parent_entry_id: branch.entries.last().map(|e| e.entry_id.clone()),
            run_id: Some(job.spec.run_id.clone()),
            created_at_ms: 0,
            payload: SessionEntryPayload::AssistantTurn {
                model_id: MODEL.into(),
                provider: Some("anthropic".into()),
                blocks: vec![ContentBlock::text("partial answer")],
                stop_reason: stop.into(),
                usage: TokenUsage::default(),
                cost: MicroUsd::ZERO,
                cost_basis: CostBasis::ProviderReported,
            },
        });
        store.commit_step(&lease, step).await?;
        store
            .finish_run(
                &lease,
                TerminalRunStatus::Completed,
                Some("completed_after_final_turn"),
            )
            .await?;
        let event = store
            .child_terminal_event(&c.tenant_id, &c.parent_session_id, &job.spec.run_id)
            .await?;
        assert!(q.result(&job.spec.run_id).await.is_err());
        assert!(q.prepare_wake(event.sequence, &event.run_id).await.is_err());
        assert!(
            !store
                .child_terminal_event(&c.tenant_id, &c.parent_session_id, &job.spec.run_id)
                .await?
                .wake_reserved
        );
    }
    Ok(())
}

#[tokio::test]
async fn managed_final_synthesis_turn_only_certifies_natural_stop() -> Result<()> {
    use allen_runtime::tools::StaticToolRegistry;
    use allen_runtime::{PromptPrefix, RuntimeOptions, SessionRuntime, TurnStopReason};
    use allen_store::LeaseStore;
    let store = Arc::new(InMemoryStore::new());
    let c = config()?;
    store
        .create_session(&c.tenant_id, &c.parent_session_id, None)
        .await?;
    let p = Arc::new(ScriptedProvider::new());
    let q = ReadOnlyChildQueue::new(
        store.clone(),
        c.clone(),
        p.clone(),
        Arc::new(SharedSpendLedger::new()),
        Arc::new(Semaphore::new(1)),
    )?;
    let ceiling = PolicyCeiling::try_new(
        ExecutionRole::Reviewer,
        vec![],
        Allowlist::deny_all(),
        Allowlist::deny_all(),
        Allowlist::deny_all(),
        Some(MicroUsd::try_from_micros(1000)?),
        0,
    )?;
    for (key, stop) in [
        ("final-success", ModelStop::Stop),
        ("final-length", ModelStop::Length),
    ] {
        p.push_response(response(vec![ContentBlock::text("Final synthesis")], stop));
        let job = q.submit(assignment(key)).await?;
        let lease = store
            .claim_queued_run(
                &OwnerId::try_new("final-turn")?,
                &job.spec.pool_name()?,
                Duration::from_secs(60),
            )
            .await?
            .expect("claim");
        let runtime = SessionRuntime::builder(
            store.clone(),
            p.clone(),
            Arc::new(StaticPolicyGate::new(ceiling.clone(), 1)),
            Arc::new(StaticToolRegistry::try_new(vec![])?),
        )
        .build();
        let (_soft_tx, soft_rx) = watch::channel(true);
        let (_tx, rx) = watch::channel(false);
        let options = RuntimeOptions::new(MODEL, WireProtocol::AnthropicMessages)
            .with_external_soft_stop(soft_rx)
            .with_final_turn_prompt("Finish now")
            .with_max_blank_first_restarts(0);
        let outcome = runtime
            .run_once(
                lease,
                PromptPrefix::stable_only("Read-only task"),
                vec![ContentBlock::text("Synthetic bounded assignment")],
                options,
                rx,
            )
            .await?;
        assert_eq!(outcome.stop_reason, TurnStopReason::CompletedAfterFinalTurn);
        let snap = q.status(&job.spec.run_id).await?;
        if stop == ModelStop::Stop {
            assert_eq!(snap.status, RunStatus::Completed);
            assert_eq!(q.result(&job.spec.run_id).await?.preview, "Final synthesis");
        } else {
            assert_eq!(snap.status, RunStatus::Failed);
            assert_eq!(snap.summary_code.as_deref(), Some("child_output_length"));
            assert!(q.result(&job.spec.run_id).await.is_err());
        }
    }
    Ok(())
}
