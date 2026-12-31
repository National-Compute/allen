//! Reference in-memory implementation of [`crate::AgentStore`] for ephemeral runs,
//! offline tooling, and unit tests.
//!
//! [`InMemoryStore`] serializes all operations through an internal [`std::sync::Mutex`]
//! (recovering cleanly from lock poisoning) and pre-validates every [`crate::StepCommit`]
//! before mutating state so failed commits leave sessions, effects, spend rows, and
//! command receipts unchanged.

use crate::{
    ChildJobSnapshot, ChildJobSpec, ChildJobStore, ChildResultEvent, CommandReceipt, CommandStore,
    LeaseStore, LeaseToken, LoadedBranch, OwnerId, PoolName, SessionStore, SpendStore, StepCommit,
    StepCommitResult, StoreError, TerminalRunStatus,
};
use allen_types::ids::{
    CommandId, EffectId, EntryId, OwnerFence, RunId, ScopeEpochs, SessionId, SessionRevision,
    TenantId,
};
use allen_types::journal::{EffectEvent, EffectRecord, EffectState, transition_effect};
use allen_types::money::{BillingClass, CostBasis, MicroUsd, SpendCategory};
use allen_types::session::{RunStatus, SessionEntry};
use futures_util::future::BoxFuture;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

fn expires_at_from(now: i64, ttl: Duration) -> i64 {
    let ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
    now.saturating_add(ttl_ms)
}

fn advance_fence(current: Option<OwnerFence>) -> Result<OwnerFence, StoreError> {
    match current {
        None => Ok(OwnerFence::INITIAL),
        Some(f) => f
            .next()
            .ok_or_else(|| StoreError::Backend("fence overflow".into())),
    }
}

fn check_running_fence(run: &RunRow, lease: &LeaseToken) -> Result<(), StoreError> {
    match run.fence {
        Some(actual) if actual != lease.fence() => {
            return Err(StoreError::StaleFence {
                expected: lease.fence(),
                actual,
            });
        }
        None => {
            if run.status != RunStatus::Running {
                return Err(StoreError::Backend(format!(
                    "run {} is not running (status: {})",
                    lease.run_id(),
                    run.status
                )));
            }
            return Err(StoreError::Backend(format!(
                "run {} has no active ownership fence",
                lease.run_id()
            )));
        }
        Some(_) => {}
    }
    if run.status != RunStatus::Running {
        return Err(StoreError::Backend(format!(
            "run {} is not running (status: {})",
            lease.run_id(),
            run.status
        )));
    }
    Ok(())
}

fn transition_claimed_effects_to_unknown(
    effects: &mut BTreeMap<EffectId, EffectRecord>,
    tenant_id: &TenantId,
    run_id: &RunId,
    new_fence: OwnerFence,
) -> Result<Vec<EffectRecord>, StoreError> {
    let mut unknown = Vec::new();
    for eff in effects.values_mut() {
        if &eff.tenant_id == tenant_id && &eff.run_id == run_id && eff.state == EffectState::Claimed
        {
            eff.state = transition_effect(eff.state, EffectEvent::RecoverCrash)?;
            eff.fence = new_fence;
            unknown.push(eff.clone());
        }
    }
    Ok(unknown)
}

#[derive(Clone)]
struct SessionRow {
    tenant_id: TenantId,
    _parent_session_id: Option<SessionId>,
    revision: SessionRevision,
    epochs: ScopeEpochs,
    active_leaf: Option<EntryId>,
    entries: BTreeMap<EntryId, SessionEntry>,
}

#[derive(Clone)]
struct RunRow {
    tenant_id: TenantId,
    session_id: SessionId,
    run_id: RunId,
    pool_name: Option<PoolName>,
    status: RunStatus,
    owner_id: Option<OwnerId>,
    fence: Option<OwnerFence>,
    enqueue_seq: u64,
    expires_at_ms: i64,
    summary_code: Option<String>,
}

#[derive(Clone)]
struct SpendRow {
    tenant_id: TenantId,
    _session_id: SessionId,
    run_id: RunId,
    billing_class: BillingClass,
    _category: SpendCategory,
    cost: MicroUsd,
    _basis: CostBasis,
    recorded_at_ms: i64,
}

#[derive(Default)]
struct State {
    sessions: BTreeMap<SessionId, SessionRow>,
    runs: BTreeMap<RunId, RunRow>,
    effects: BTreeMap<EffectId, EffectRecord>,
    effect_idempotency: BTreeMap<(TenantId, String), EffectId>,
    receipts: BTreeMap<(TenantId, SessionId, CommandId), CommandReceipt>,
    spend: Vec<SpendRow>,
    next_run_seq: u64,
    child_events: BTreeMap<u64, (TenantId, SessionId, ChildResultEvent)>,
    next_child_event: u64,
}

/// Reference in-memory [`crate::AgentStore`] implementation with zero I/O dependencies.
///
/// Enforces the same [`allen_types::ids::OwnerFence`] fencing, optimistic
/// [`allen_types::ids::SessionRevision`] compare-and-swap rollback, tenant isolation,
/// idempotency checks, and crash-to-`Unknown` effect transitions as the durable SQLite
/// and PostgreSQL backends. Wrap in [`std::sync::Arc`] when sharing across tasks.
///
/// # Examples
///
/// ```rust
/// use allen_store::{InMemoryStore, SessionStore};
/// use allen_types::ids::{SessionId, SessionRevision, TenantId};
///
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// let store = InMemoryStore::new();
/// let tenant = TenantId::try_new("org:acme").unwrap();
/// let session = SessionId::try_new("sess:1").unwrap();
/// let created = store.create_session(&tenant, &session, None).await.unwrap();
/// assert_eq!(created.new_revision, SessionRevision::INITIAL);
/// # });
/// ```
#[derive(Default)]
pub struct InMemoryStore {
    state: Mutex<State>,
}

impl fmt::Debug for InMemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryStore").finish_non_exhaustive()
    }
}

impl InMemoryStore {
    /// Creates an empty [`InMemoryStore`] with no sessions, runs, effects, receipts, or spend rows.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn child_snapshot(
    st: &State,
    tenant: &TenantId,
    parent: &SessionId,
    run_id: &RunId,
) -> Result<ChildJobSnapshot, StoreError> {
    let run = st
        .runs
        .get(run_id)
        .ok_or_else(|| StoreError::NotFound("child job not found".into()))?;
    if &run.tenant_id != tenant {
        return Err(StoreError::TenantMismatch);
    }
    let sess = st
        .sessions
        .get(&run.session_id)
        .ok_or_else(|| StoreError::NotFound("child session not found".into()))?;
    if &sess.tenant_id != tenant || sess._parent_session_id.as_ref() != Some(parent) {
        return Err(StoreError::TenantMismatch);
    }
    let root = sess
        .entries
        .values()
        .find(|e| e.parent_entry_id.is_none() && e.run_id.as_ref() == Some(run_id))
        .ok_or_else(|| StoreError::NotFound("child descriptor not found".into()))?;
    let spec = ChildJobSpec::from_payload(&root.payload)?;
    if &spec.tenant_id != tenant
        || &spec.parent_session_id != parent
        || &spec.run_id != run_id
        || spec.child_session_id != run.session_id
        || spec.descriptor_entry_id != root.entry_id
        || run.pool_name.as_ref() != Some(&spec.pool_name()?)
    {
        return Err(StoreError::Backend("child binding mismatch".into()));
    }
    Ok(ChildJobSnapshot {
        spec,
        status: run.status,
        summary_code: run.summary_code.clone(),
        revision: sess.revision,
        active_leaf: sess.active_leaf.clone(),
    })
}

fn managed_child(sess: &SessionRow) -> bool {
    sess.entries.values().any(|e|e.parent_entry_id.is_none() && matches!(&e.payload,allen_types::session::SessionEntryPayload::Custom{custom_type,..} if custom_type==crate::children::CHILD_JOB_ENTRY))
}

fn scoped_parent(st: &State, tenant: &TenantId, parent: &SessionId) -> Result<(), StoreError> {
    let row = st
        .sessions
        .get(parent)
        .ok_or_else(|| StoreError::NotFound("parent session not found".into()))?;
    if &row.tenant_id != tenant {
        return Err(StoreError::TenantMismatch);
    }
    Ok(())
}

fn child_event(st: &mut State, snap: ChildJobSnapshot, sequence: u64) {
    let event = ChildResultEvent {
        sequence,
        run_id: snap.spec.run_id,
        child_session_id: snap.spec.child_session_id,
        status: snap.status,
        summary_code: snap.summary_code,
        revision: snap.revision,
        active_leaf: snap.active_leaf,
        acknowledged: false,
        wake_reserved: false,
        wake_abandoned: false,
    };
    st.child_events.insert(
        sequence,
        (snap.spec.tenant_id, snap.spec.parent_session_id, event),
    );
    st.next_child_event = sequence;
}

impl ChildJobStore for InMemoryStore {
    fn enqueue_child<'a>(
        &'a self,
        spec: &'a ChildJobSpec,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>> {
        Box::pin(async move {
            spec.validate()?;
            let payload = spec.payload()?;
            let pool = spec.pool_name()?;
            let mut st = self.lock_state();
            let parent = st
                .sessions
                .get(&spec.parent_session_id)
                .ok_or_else(|| StoreError::NotFound("parent session not found".into()))?;
            if parent.tenant_id != spec.tenant_id {
                return Err(StoreError::TenantMismatch);
            }
            if st.runs.contains_key(&spec.run_id) {
                let prior =
                    child_snapshot(&st, &spec.tenant_id, &spec.parent_session_id, &spec.run_id)?;
                if &prior.spec != spec {
                    return Err(StoreError::DuplicateIdempotencyKey(
                        "conflicting child dispatch".into(),
                    ));
                }
                return Ok(prior);
            }
            if st.sessions.contains_key(&spec.child_session_id)
                || st
                    .sessions
                    .values()
                    .any(|s| s.entries.contains_key(&spec.descriptor_entry_id))
            {
                return Err(StoreError::DuplicateIdempotencyKey(
                    "child session or descriptor ID already exists".into(),
                ));
            }
            let occupied = st
                .runs
                .values()
                .filter(|r| {
                    r.tenant_id == spec.tenant_id
                        && st.sessions.get(&r.session_id).is_some_and(|s| {
                            s._parent_session_id.as_ref() == Some(&spec.parent_session_id)
                                && managed_child(s)
                        })
                        && matches!(
                            r.status,
                            RunStatus::Queued | RunStatus::Running | RunStatus::WaitingApproval
                        )
                })
                .count();
            if occupied >= spec.max_outstanding as usize {
                return Err(StoreError::Backend(
                    "child queue backpressure limit reached".into(),
                ));
            }
            let seq = st.next_run_seq;
            st.next_run_seq = seq
                .checked_add(1)
                .ok_or_else(|| StoreError::Backend("queue sequence exhausted".into()))?;
            let entry = SessionEntry {
                tenant_id: spec.tenant_id.clone(),
                session_id: spec.child_session_id.clone(),
                entry_id: spec.descriptor_entry_id.clone(),
                parent_entry_id: None,
                run_id: Some(spec.run_id.clone()),
                created_at_ms: now_ms(),
                payload,
            };
            let revision = SessionRevision::from_u64(1);
            st.sessions.insert(
                spec.child_session_id.clone(),
                SessionRow {
                    tenant_id: spec.tenant_id.clone(),
                    _parent_session_id: Some(spec.parent_session_id.clone()),
                    revision,
                    epochs: ScopeEpochs::default(),
                    active_leaf: Some(spec.descriptor_entry_id.clone()),
                    entries: BTreeMap::from([(spec.descriptor_entry_id.clone(), entry)]),
                },
            );
            st.runs.insert(
                spec.run_id.clone(),
                RunRow {
                    tenant_id: spec.tenant_id.clone(),
                    session_id: spec.child_session_id.clone(),
                    run_id: spec.run_id.clone(),
                    pool_name: Some(pool),
                    status: RunStatus::Queued,
                    owner_id: None,
                    fence: None,
                    enqueue_seq: seq,
                    expires_at_ms: 0,
                    summary_code: None,
                },
            );
            Ok(ChildJobSnapshot {
                spec: spec.clone(),
                status: RunStatus::Queued,
                summary_code: None,
                revision,
                active_leaf: Some(spec.descriptor_entry_id.clone()),
            })
        })
    }
    fn child_job<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>> {
        Box::pin(async move { child_snapshot(&self.lock_state(), tenant, parent, run) })
    }
    fn list_child_jobs<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        after: Option<&'a RunId>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<ChildJobSnapshot>, StoreError>> {
        Box::pin(async move {
            if !(1..=100).contains(&limit) {
                return Err(StoreError::Backend("invalid child page limit".into()));
            }
            let st = self.lock_state();
            let row = st
                .sessions
                .get(parent)
                .ok_or_else(|| StoreError::NotFound("parent session not found".into()))?;
            if &row.tenant_id != tenant {
                return Err(StoreError::TenantMismatch);
            }
            st.runs
                .iter()
                .filter(|(id, r)| {
                    after.is_none_or(|a| *id > a)
                        && &r.tenant_id == tenant
                        && st.sessions.get(&r.session_id).is_some_and(|s| {
                            s._parent_session_id.as_ref() == Some(parent) && managed_child(s)
                        })
                })
                .take(limit as usize)
                .map(|(id, _)| child_snapshot(&st, tenant, parent, id))
                .collect()
        })
    }
    fn child_result_events<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        after: Option<u64>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<ChildResultEvent>, StoreError>> {
        Box::pin(async move {
            if !(1..=100).contains(&limit) {
                return Err(StoreError::Backend("invalid event page limit".into()));
            }
            let st = self.lock_state();
            scoped_parent(&st, tenant, parent)?;
            Ok(st
                .child_events
                .values()
                .filter(|(t, p, e)| {
                    t == tenant && p == parent && !e.acknowledged && e.sequence > after.unwrap_or(0)
                })
                .take(limit as usize)
                .map(|(_, _, e)| e.clone())
                .collect())
        })
    }
    fn child_terminal_event<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        Box::pin(async move {
            let st = self.lock_state();
            scoped_parent(&st, tenant, parent)?;
            st.child_events
                .values()
                .find(|(t, p, e)| t == tenant && p == parent && &e.run_id == run)
                .map(|(_, _, e)| e.clone())
                .ok_or_else(|| StoreError::NotFound("terminal child event not found".into()))
        })
    }
    fn abandon_child_wake<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
        command: &'a CommandId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        Box::pin(async move {
            if &crate::children::child_wake_command_id(tenant, parent, sequence, run)? != command {
                return Err(StoreError::Backend("wrong wake command identity".into()));
            }
            let mut st = self.lock_state();
            scoped_parent(&st, tenant, parent)?;
            let (t, p, e) = st
                .child_events
                .get(&sequence)
                .ok_or_else(|| StoreError::NotFound("child event not found".into()))?;
            if t != tenant || p != parent || &e.run_id != run {
                return Err(StoreError::TenantMismatch);
            }
            if e.wake_abandoned {
                return Ok(e.clone());
            }
            if !e.wake_reserved || e.acknowledged {
                return Err(StoreError::Backend("wake not reserved".into()));
            }
            let label = format!("queued-child-event:{sequence}");
            if st.runs.values().any(|r|&r.tenant_id==tenant&&&r.session_id==parent&&matches!(r.status,RunStatus::Running|RunStatus::WaitingApproval|RunStatus::Queued))
                ||st.receipts.contains_key(&(tenant.clone(),parent.clone(),command.clone()))
                ||st.sessions.get(parent).is_some_and(|s|s.entries.values().any(|entry|matches!(&entry.payload,allen_types::session::SessionEntryPayload::UserMessage{origin:Some(allen_types::session::MessageOrigin::Session{session_id,label:actual}),..} if session_id==&e.child_session_id&&actual==&label))){
                return Err(StoreError::Backend("parent active or delivery evidence exists; reconcile".into()));
            }
            let (_, _, event) = st
                .child_events
                .get_mut(&sequence)
                .ok_or_else(|| StoreError::NotFound("child event not found".into()))?;
            event.wake_abandoned = true;
            event.acknowledged = true;
            Ok(event.clone())
        })
    }
    fn reserve_child_wake<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();
            scoped_parent(&st, tenant, parent)?;
            if st
                .child_events
                .values()
                .any(|(t, p, e)| t == tenant && p == parent && e.wake_reserved && !e.acknowledged)
            {
                return Err(StoreError::Backend(
                    "parent has a pending wake; reconcile its receipt".into(),
                ));
            }
            let (t, p, e) = st
                .child_events
                .get_mut(&sequence)
                .ok_or_else(|| StoreError::NotFound("child result event not found".into()))?;
            if t != tenant || p != parent || &e.run_id != run {
                return Err(StoreError::TenantMismatch);
            }
            if e.acknowledged || e.wake_reserved {
                return Err(StoreError::Backend(
                    "event already consumed or wake reserved".into(),
                ));
            }
            e.wake_reserved = true;
            Ok(e.clone())
        })
    }
    fn acknowledge_child_event<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
        reserved_wake: bool,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();
            scoped_parent(&st, tenant, parent)?;
            let (t, p, e) = st
                .child_events
                .get_mut(&sequence)
                .ok_or_else(|| StoreError::NotFound("child result event not found".into()))?;
            if t != tenant || p != parent || &e.run_id != run {
                return Err(StoreError::TenantMismatch);
            }
            if e.wake_reserved != reserved_wake || e.wake_abandoned {
                return Err(StoreError::Backend(
                    "child event reservation mode changed".into(),
                ));
            }
            e.acknowledged = true;
            Ok(e.clone())
        })
    }
    fn cancel_queued_child<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();
            let mut snap = child_snapshot(&st, tenant, parent, run)?;
            if snap.status == RunStatus::Cancelled {
                return Ok(snap);
            }
            if snap.status != RunStatus::Queued {
                return Err(StoreError::Backend(
                    "child is not queued; use active runtime cancellation".into(),
                ));
            }
            let sequence = st
                .next_child_event
                .checked_add(1)
                .ok_or_else(|| StoreError::Backend("event sequence exhausted".into()))?;
            let row = st
                .runs
                .get_mut(run)
                .ok_or_else(|| StoreError::NotFound("child job not found".into()))?;
            row.status = RunStatus::Cancelled;
            row.summary_code = Some("cancelled-before-claim".into());
            snap.status = RunStatus::Cancelled;
            snap.summary_code.clone_from(&row.summary_code);
            child_event(&mut st, snap.clone(), sequence);
            Ok(snap)
        })
    }
}

impl LeaseStore for InMemoryStore {
    fn enqueue_run<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        session_id: &'a SessionId,
        run_id: &'a RunId,
        pool_name: &'a PoolName,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            if pool_name.as_str().starts_with("allen:child:") {
                return Err(StoreError::Backend("reserved child queue pool".into()));
            }
            let mut st = self.lock_state();
            let sess = st
                .sessions
                .get(session_id)
                .ok_or_else(|| StoreError::NotFound(format!("session {session_id} not found")))?;
            if &sess.tenant_id != tenant_id {
                return Err(StoreError::TenantMismatch);
            }
            if managed_child(sess) {
                return Err(StoreError::Backend(
                    "native queued child must be claimed by its queue".into(),
                ));
            }
            if st.runs.contains_key(run_id) {
                return Err(StoreError::DuplicateIdempotencyKey(format!(
                    "run {run_id} already exists"
                )));
            }
            let seq = st.next_run_seq;
            st.next_run_seq = st.next_run_seq.saturating_add(1);
            st.runs.insert(
                run_id.clone(),
                RunRow {
                    tenant_id: tenant_id.clone(),
                    session_id: session_id.clone(),
                    run_id: run_id.clone(),
                    pool_name: Some(pool_name.clone()),
                    status: RunStatus::Queued,
                    owner_id: None,
                    fence: None,
                    enqueue_seq: seq,
                    expires_at_ms: 0,
                    summary_code: None,
                },
            );
            Ok(())
        })
    }

    fn acquire_session_lease<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        session_id: &'a SessionId,
        owner_id: &'a OwnerId,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<LeaseToken, StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();
            let sess = st
                .sessions
                .get(session_id)
                .ok_or_else(|| StoreError::NotFound(format!("session {session_id} not found")))?;
            if &sess.tenant_id != tenant_id {
                return Err(StoreError::TenantMismatch);
            }
            if managed_child(sess) {
                return Err(StoreError::Backend(
                    "native queued child must be claimed by its queue".into(),
                ));
            }
            let now = now_ms();
            let expires_at_ms = expires_at_from(now, ttl);

            // Check if an active non-expired lease is held by another owner on this session.
            for run in st.runs.values() {
                if &run.session_id == session_id
                    && run.status == RunStatus::Running
                    && run.expires_at_ms > now
                    && run.owner_id.as_ref() != Some(owner_id)
                {
                    return Err(StoreError::LeaseHeldByOther {
                        expires_at_ms: run.expires_at_ms,
                    });
                }
            }

            // Re-acquire existing interactive run for this session if present, or create a new one.
            let existing_run_id = st
                .runs
                .values()
                .find(|r| &r.session_id == session_id && r.status == RunStatus::Running)
                .map(|r| r.run_id.clone());

            let superseded = existing_run_id.is_some();
            let run_id = if let Some(id) = existing_run_id {
                id
            } else {
                st.next_run_seq = st.next_run_seq.saturating_add(1);
                let seq = st.next_run_seq;
                let id = RunId::try_new(format!("run:interactive:{seq}"))
                    .map_err(|e| StoreError::Backend(format!("generated invalid run id: {e}")))?;
                st.runs.insert(
                    id.clone(),
                    RunRow {
                        tenant_id: tenant_id.clone(),
                        session_id: session_id.clone(),
                        run_id: id.clone(),
                        pool_name: None,
                        status: RunStatus::Running,
                        owner_id: None,
                        fence: None,
                        enqueue_seq: seq,
                        expires_at_ms: 0,
                        summary_code: None,
                    },
                );
                id
            };

            let (run_tenant_id, run_session_id, next_fence) = {
                let run = st
                    .runs
                    .get_mut(&run_id)
                    .ok_or_else(|| StoreError::Backend(format!("run {run_id} disappeared")))?;
                let next_fence = advance_fence(run.fence)?;
                run.status = RunStatus::Running;
                run.owner_id = Some(owner_id.clone());
                run.fence = Some(next_fence);
                run.expires_at_ms = expires_at_ms;
                (run.tenant_id.clone(), run.session_id.clone(), next_fence)
            };

            if superseded {
                let _ = transition_claimed_effects_to_unknown(
                    &mut st.effects,
                    tenant_id,
                    &run_id,
                    next_fence,
                )?;
            }

            Ok(LeaseToken::from_backend(
                run_tenant_id,
                run_session_id,
                run_id,
                owner_id.clone(),
                next_fence,
                expires_at_ms,
            ))
        })
    }

    fn claim_queued_run<'a>(
        &'a self,
        owner_id: &'a OwnerId,
        pool_name: &'a PoolName,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<Option<LeaseToken>, StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();
            let now = now_ms();
            let expires_at_ms = expires_at_from(now, ttl);
            let candidate_id = st
                .runs
                .values()
                .filter(|r| {
                    r.status == RunStatus::Queued && r.pool_name.as_ref() == Some(pool_name)
                })
                .min_by(|a, b| {
                    a.enqueue_seq
                        .cmp(&b.enqueue_seq)
                        .then_with(|| a.run_id.cmp(&b.run_id))
                })
                .map(|r| r.run_id.clone());
            let Some(run_id) = candidate_id else {
                return Ok(None);
            };
            let run = st
                .runs
                .get_mut(&run_id)
                .ok_or_else(|| StoreError::Backend(format!("run {run_id} disappeared")))?;
            let next_fence = advance_fence(run.fence)?;
            run.status = RunStatus::Running;
            run.owner_id = Some(owner_id.clone());
            run.fence = Some(next_fence);
            run.expires_at_ms = expires_at_ms;
            Ok(Some(LeaseToken::from_backend(
                run.tenant_id.clone(),
                run.session_id.clone(),
                run.run_id.clone(),
                owner_id.clone(),
                next_fence,
                expires_at_ms,
            )))
        })
    }

    fn reclaim_expired_run<'a>(
        &'a self,
        owner_id: &'a OwnerId,
        pool_name: &'a PoolName,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<Option<LeaseToken>, StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();
            let now = now_ms();
            let expires_at_ms = expires_at_from(now, ttl);
            let candidate_id = st
                .runs
                .values()
                .filter(|r| {
                    r.status == RunStatus::Running
                        && r.pool_name.as_ref() == Some(pool_name)
                        && r.expires_at_ms <= now
                })
                .min_by(|a, b| {
                    a.expires_at_ms
                        .cmp(&b.expires_at_ms)
                        .then_with(|| a.run_id.cmp(&b.run_id))
                })
                .map(|r| r.run_id.clone());
            let Some(run_id) = candidate_id else {
                return Ok(None);
            };
            let (tenant_id, session_id, next_fence) = {
                let run = st
                    .runs
                    .get_mut(&run_id)
                    .ok_or_else(|| StoreError::Backend(format!("run {run_id} disappeared")))?;
                let next_fence = advance_fence(run.fence)?;
                run.status = RunStatus::Running;
                run.owner_id = Some(owner_id.clone());
                run.fence = Some(next_fence);
                run.expires_at_ms = expires_at_ms;
                (run.tenant_id.clone(), run.session_id.clone(), next_fence)
            };
            let _ = transition_claimed_effects_to_unknown(
                &mut st.effects,
                &tenant_id,
                &run_id,
                next_fence,
            )?;
            Ok(Some(LeaseToken::from_backend(
                tenant_id,
                session_id,
                run_id,
                owner_id.clone(),
                next_fence,
                expires_at_ms,
            )))
        })
    }

    fn renew_lease<'a>(
        &'a self,
        lease: &'a LeaseToken,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<LeaseToken, StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();
            let run = st
                .runs
                .get_mut(lease.run_id())
                .ok_or_else(|| StoreError::NotFound(format!("run {} not found", lease.run_id())))?;
            if &run.tenant_id != lease.tenant_id() || &run.session_id != lease.session_id() {
                return Err(StoreError::TenantMismatch);
            }
            check_running_fence(run, lease)?;
            let expires_at_ms = expires_at_from(now_ms(), ttl);
            run.expires_at_ms = expires_at_ms;
            Ok(LeaseToken::from_backend(
                lease.tenant_id().clone(),
                lease.session_id().clone(),
                lease.run_id().clone(),
                lease.owner_id().clone(),
                lease.fence(),
                expires_at_ms,
            ))
        })
    }

    fn finish_run<'a>(
        &'a self,
        lease: &'a LeaseToken,
        status: TerminalRunStatus,
        summary_code: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();
            let child = if let Some(sess) = st.sessions.get(lease.session_id())
                && managed_child(sess)
            {
                let parent = sess
                    ._parent_session_id
                    .as_ref()
                    .ok_or_else(|| StoreError::Backend("missing child parent".into()))?;
                let snapshot = child_snapshot(&st, lease.tenant_id(), parent, lease.run_id())?;
                let sequence = st
                    .next_child_event
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Backend("event sequence exhausted".into()))?;
                Some((snapshot, sequence))
            } else {
                None
            };
            let run = st
                .runs
                .get_mut(lease.run_id())
                .ok_or_else(|| StoreError::NotFound(format!("run {} not found", lease.run_id())))?;
            if &run.tenant_id != lease.tenant_id() || &run.session_id != lease.session_id() {
                return Err(StoreError::TenantMismatch);
            }
            check_running_fence(run, lease)?;
            let next_fence = advance_fence(run.fence)?;
            run.fence = Some(next_fence);
            run.status = status.as_run_status();
            run.summary_code = summary_code.map(str::to_owned);
            run.expires_at_ms = 0;
            if let Some((mut snapshot, sequence)) = child {
                snapshot.status = status.as_run_status();
                snapshot.summary_code = summary_code.map(str::to_owned);
                child_event(&mut st, snapshot, sequence);
            }
            Ok(())
        })
    }

    fn recover_expired_run<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        run_id: &'a RunId,
        new_owner_id: &'a OwnerId,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(LeaseToken, Vec<EffectRecord>), StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();
            let now = now_ms();
            let (new_fence, session_id, expires_at_ms) = {
                let run = st
                    .runs
                    .get_mut(run_id)
                    .ok_or_else(|| StoreError::NotFound(format!("run {run_id} not found")))?;
                if &run.tenant_id != tenant_id {
                    return Err(StoreError::TenantMismatch);
                }
                if run.status != RunStatus::Running {
                    return Err(StoreError::Backend(format!(
                        "cannot recover run {run_id} in status {}",
                        run.status
                    )));
                }
                if run.expires_at_ms > now {
                    return Err(StoreError::LeaseHeldByOther {
                        expires_at_ms: run.expires_at_ms,
                    });
                }
                let next_fence = advance_fence(run.fence)?;
                let expires_at_ms = expires_at_from(now, ttl);
                run.fence = Some(next_fence);
                run.owner_id = Some(new_owner_id.clone());
                run.status = RunStatus::Running;
                run.expires_at_ms = expires_at_ms;
                (next_fence, run.session_id.clone(), expires_at_ms)
            };

            let unknown = transition_claimed_effects_to_unknown(
                &mut st.effects,
                tenant_id,
                run_id,
                new_fence,
            )?;

            let token = LeaseToken::from_backend(
                tenant_id.clone(),
                session_id,
                run_id.clone(),
                new_owner_id.clone(),
                new_fence,
                expires_at_ms,
            );
            Ok((token, unknown))
        })
    }

    fn force_recover_run<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        run_id: &'a RunId,
        new_owner_id: &'a OwnerId,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<LeaseToken, StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();
            let now = now_ms();
            let (new_fence, session_id, expires_at_ms) = {
                let run = st
                    .runs
                    .get_mut(run_id)
                    .ok_or_else(|| StoreError::NotFound(format!("run {run_id} not found")))?;
                if &run.tenant_id != tenant_id {
                    return Err(StoreError::TenantMismatch);
                }
                if !matches!(run.status, RunStatus::Running | RunStatus::WaitingApproval) {
                    return Err(StoreError::Backend(format!(
                        "cannot force-recover run {run_id} in status {}",
                        run.status
                    )));
                }
                let next_fence = advance_fence(run.fence)?;
                let expires_at_ms = expires_at_from(now, ttl);
                run.fence = Some(next_fence);
                run.owner_id = Some(new_owner_id.clone());
                run.status = RunStatus::Running;
                run.expires_at_ms = expires_at_ms;
                (next_fence, run.session_id.clone(), expires_at_ms)
            };

            let _ = transition_claimed_effects_to_unknown(
                &mut st.effects,
                tenant_id,
                run_id,
                new_fence,
            )?;

            Ok(LeaseToken::from_backend(
                tenant_id.clone(),
                session_id,
                run_id.clone(),
                new_owner_id.clone(),
                new_fence,
                expires_at_ms,
            ))
        })
    }
}

impl CommandStore for InMemoryStore {
    fn lookup_receipt<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        session_id: &'a SessionId,
        command_id: &'a CommandId,
    ) -> BoxFuture<'a, Result<Option<CommandReceipt>, StoreError>> {
        Box::pin(async move {
            let st = self.lock_state();
            if let Some(sess) = st.sessions.get(session_id)
                && &sess.tenant_id != tenant_id
            {
                return Err(StoreError::TenantMismatch);
            }
            Ok(st
                .receipts
                .get(&(tenant_id.clone(), session_id.clone(), command_id.clone()))
                .cloned())
        })
    }

    fn commit_step<'a>(
        &'a self,
        lease: &'a LeaseToken,
        commit: StepCommit,
    ) -> BoxFuture<'a, Result<StepCommitResult, StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();

            // 1. Validate run lease & fence
            let run = st
                .runs
                .get(lease.run_id())
                .ok_or_else(|| StoreError::NotFound(format!("run {} not found", lease.run_id())))?;
            if &run.tenant_id != lease.tenant_id() || &run.session_id != lease.session_id() {
                return Err(StoreError::TenantMismatch);
            }
            check_running_fence(run, lease)?;

            // 2. Validate session ownership & optimistic CAS revision BEFORE mutating anything
            let sess = st.sessions.get(lease.session_id()).ok_or_else(|| {
                StoreError::NotFound(format!("session {} not found", lease.session_id()))
            })?;
            if &sess.tenant_id != lease.tenant_id() {
                return Err(StoreError::TenantMismatch);
            }
            if sess.revision != commit.expected_revision {
                return Err(StoreError::RevisionConflict {
                    expected: commit.expected_revision,
                    actual: sess.revision,
                });
            }

            // 3. Validate all entries, effects, transitions, and receipt upfront for full atomicity
            let mut batch_entry_ids =
                std::collections::HashSet::with_capacity(commit.entries.len());
            for entry in &commit.entries {
                if &entry.tenant_id != lease.tenant_id() || &entry.session_id != lease.session_id()
                {
                    return Err(StoreError::TenantMismatch);
                }
                if sess.entries.contains_key(&entry.entry_id)
                    || !batch_entry_ids.insert(&entry.entry_id)
                {
                    return Err(StoreError::DuplicateIdempotencyKey(format!(
                        "entry {} already exists",
                        entry.entry_id
                    )));
                }
            }
            if let Some(ref receipt) = commit.receipt
                && st.receipts.contains_key(&(
                    lease.tenant_id().clone(),
                    lease.session_id().clone(),
                    receipt.command_id.clone(),
                ))
            {
                return Err(StoreError::DuplicateIdempotencyKey(format!(
                    "command {} already committed",
                    receipt.command_id
                )));
            }

            // Pre-validate prepared effects and effect transitions on a temporary map
            let mut pending_effects = st.effects.clone();
            let mut pending_idem = st.effect_idempotency.clone();
            for eff in &commit.prepare_effects {
                if pending_effects.contains_key(&eff.effect_id) {
                    return Err(StoreError::DuplicateIdempotencyKey(format!(
                        "effect {} already exists",
                        eff.effect_id
                    )));
                }
                let key = (lease.tenant_id().clone(), eff.idempotency_key.clone());
                if pending_idem.contains_key(&key) {
                    return Err(StoreError::DuplicateIdempotencyKey(
                        eff.idempotency_key.clone(),
                    ));
                }
                pending_idem.insert(key, eff.effect_id.clone());
                pending_effects.insert(
                    eff.effect_id.clone(),
                    EffectRecord {
                        tenant_id: lease.tenant_id().clone(),
                        effect_id: eff.effect_id.clone(),
                        run_id: lease.run_id().clone(),
                        idempotency_key: eff.idempotency_key.clone(),
                        fence: lease.fence(),
                        state: EffectState::Prepared,
                        action_sha256: eff.action_sha256.clone(),
                        result_digest: None,
                    },
                );
            }
            for tr in &commit.effect_transitions {
                let eff = pending_effects.get_mut(&tr.effect_id).ok_or_else(|| {
                    StoreError::NotFound(format!("effect {} not found", tr.effect_id))
                })?;
                if &eff.tenant_id != lease.tenant_id() || &eff.run_id != lease.run_id() {
                    return Err(StoreError::TenantMismatch);
                }
                let next_state = transition_effect(eff.state, tr.event)?;
                eff.state = next_state;
                eff.fence = lease.fence();
                if let Some(ref digest) = tr.result_digest {
                    eff.result_digest = Some(digest.clone());
                }
            }

            // Validate target leaf if explicitly supplied
            if let Some(ref leaf_id) = commit.new_leaf {
                let exists = sess.entries.contains_key(leaf_id)
                    || commit.entries.iter().any(|e| &e.entry_id == leaf_id);
                if !exists {
                    return Err(StoreError::NotFound(format!(
                        "leaf entry {leaf_id} not found"
                    )));
                }
            }

            // 4. All checks passed -> apply atomically
            let new_revision = sess
                .revision
                .next()
                .ok_or_else(|| StoreError::Backend("session revision overflow".into()))?;
            let mut new_epochs = sess.epochs;
            if commit.bump_branch_epoch {
                new_epochs = new_epochs.bump_branch();
            }
            if commit.bump_activity_epoch {
                new_epochs = new_epochs.bump_activity();
            }

            st.effects = pending_effects;
            st.effect_idempotency = pending_idem;
            for sp in commit.spend {
                st.spend.push(SpendRow {
                    tenant_id: lease.tenant_id().clone(),
                    _session_id: lease.session_id().clone(),
                    run_id: lease.run_id().clone(),
                    billing_class: sp.billing_class,
                    _category: sp.category,
                    cost: sp.cost,
                    _basis: sp.basis,
                    recorded_at_ms: sp.recorded_at_ms,
                });
            }
            if let Some(pending) = commit.receipt {
                let receipt = CommandReceipt {
                    tenant_id: lease.tenant_id().clone(),
                    session_id: lease.session_id().clone(),
                    command_id: pending.command_id,
                    settlement: pending.settlement,
                    resulting_revision: new_revision,
                    epochs: new_epochs,
                    payload_json: pending.payload_json,
                };
                st.receipts.insert(
                    (
                        receipt.tenant_id.clone(),
                        receipt.session_id.clone(),
                        receipt.command_id.clone(),
                    ),
                    receipt,
                );
            }

            let sess_mut = st.sessions.get_mut(lease.session_id()).ok_or_else(|| {
                StoreError::Backend(format!("session {} disappeared", lease.session_id()))
            })?;
            sess_mut.revision = new_revision;
            sess_mut.epochs = new_epochs;
            let mut last_appended = None;
            for entry in commit.entries {
                last_appended = Some(entry.entry_id.clone());
                sess_mut.entries.insert(entry.entry_id.clone(), entry);
            }
            if let Some(leaf) = commit.new_leaf {
                sess_mut.active_leaf = Some(leaf);
            } else if let Some(last) = last_appended {
                sess_mut.active_leaf = Some(last);
            }

            Ok(StepCommitResult {
                new_revision,
                epochs: new_epochs,
            })
        })
    }

    fn list_unknown_effects<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        run_id: &'a RunId,
    ) -> BoxFuture<'a, Result<Vec<EffectRecord>, StoreError>> {
        Box::pin(async move {
            let st = self.lock_state();
            if let Some(run) = st.runs.get(run_id)
                && &run.tenant_id != tenant_id
            {
                return Err(StoreError::TenantMismatch);
            }
            Ok(st
                .effects
                .values()
                .filter(|e| {
                    &e.tenant_id == tenant_id
                        && &e.run_id == run_id
                        && e.state == EffectState::Unknown
                })
                .cloned()
                .collect())
        })
    }

    fn list_claimed_effects<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        run_id: &'a RunId,
    ) -> BoxFuture<'a, Result<Vec<EffectRecord>, StoreError>> {
        Box::pin(async move {
            let st = self.lock_state();
            if let Some(run) = st.runs.get(run_id)
                && &run.tenant_id != tenant_id
            {
                return Err(StoreError::TenantMismatch);
            }
            Ok(st
                .effects
                .values()
                .filter(|e| {
                    &e.tenant_id == tenant_id
                        && &e.run_id == run_id
                        && e.state == EffectState::Claimed
                })
                .cloned()
                .collect())
        })
    }
}

impl SessionStore for InMemoryStore {
    fn create_session<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        session_id: &'a SessionId,
        parent_session_id: Option<&'a SessionId>,
    ) -> BoxFuture<'a, Result<StepCommitResult, StoreError>> {
        Box::pin(async move {
            let mut st = self.lock_state();
            if st.sessions.contains_key(session_id) {
                return Err(StoreError::DuplicateIdempotencyKey(format!(
                    "session {session_id} already exists"
                )));
            }
            st.sessions.insert(
                session_id.clone(),
                SessionRow {
                    tenant_id: tenant_id.clone(),
                    _parent_session_id: parent_session_id.cloned(),
                    revision: SessionRevision::INITIAL,
                    epochs: ScopeEpochs::default(),
                    active_leaf: None,
                    entries: BTreeMap::new(),
                },
            );
            Ok(StepCommitResult {
                new_revision: SessionRevision::INITIAL,
                epochs: ScopeEpochs::default(),
            })
        })
    }

    fn load_branch<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        session_id: &'a SessionId,
        leaf: Option<&'a EntryId>,
    ) -> BoxFuture<'a, Result<LoadedBranch, StoreError>> {
        Box::pin(async move {
            let st = self.lock_state();
            let sess = st
                .sessions
                .get(session_id)
                .ok_or_else(|| StoreError::NotFound(format!("session {session_id} not found")))?;
            if &sess.tenant_id != tenant_id {
                return Err(StoreError::TenantMismatch);
            }
            let target_leaf = leaf.cloned().or_else(|| sess.active_leaf.clone());
            let mut chain = Vec::new();
            let mut visited = std::collections::HashSet::new();
            let mut cursor = target_leaf;
            while let Some(ref id) = cursor {
                if !visited.insert(id.clone()) {
                    return Err(StoreError::Backend("cycle detected in session tree".into()));
                }
                let entry = sess
                    .entries
                    .get(id)
                    .ok_or_else(|| StoreError::NotFound(format!("entry {id} not found")))?;
                chain.push(entry.clone());
                cursor.clone_from(&entry.parent_entry_id);
            }
            chain.reverse();
            Ok(LoadedBranch {
                revision: sess.revision,
                epochs: sess.epochs,
                entries: chain,
            })
        })
    }
}

impl SpendStore for InMemoryStore {
    fn sum_spend_since<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        since_ms: i64,
        billing_class: Option<BillingClass>,
    ) -> BoxFuture<'a, Result<MicroUsd, StoreError>> {
        Box::pin(async move {
            let st = self.lock_state();
            let mut total = MicroUsd::ZERO;
            for item in &st.spend {
                if &item.tenant_id == tenant_id
                    && item.recorded_at_ms >= since_ms
                    && billing_class.is_none_or(|bc| item.billing_class == bc)
                {
                    total = total.saturating_add(item.cost);
                }
            }
            Ok(total)
        })
    }

    fn sum_run_spend<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        run_id: &'a RunId,
    ) -> BoxFuture<'a, Result<MicroUsd, StoreError>> {
        Box::pin(async move {
            let st = self.lock_state();
            let mut total = MicroUsd::ZERO;
            for item in &st.spend {
                if &item.tenant_id == tenant_id && &item.run_id == run_id {
                    total = total.saturating_add(item.cost);
                }
            }
            Ok(total)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn in_memory_store_passes_full_conformance_and_concurrency_suites() {
        let store = Arc::new(InMemoryStore::new());
        crate::conformance::run_all(&store).await;
        crate::conformance::run_concurrency(store).await;
    }

    #[tokio::test]
    async fn in_memory_store_recovers_from_poisoned_mutex() {
        let store = Arc::new(InMemoryStore::new());
        let poison_handle = Arc::clone(&store);
        let _ = std::thread::spawn(move || {
            let _guard = poison_handle.state.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
        assert!(store.state.is_poisoned());

        let tenant = TenantId::try_new("org:poison").unwrap();
        let session = SessionId::try_new("sess:poison").unwrap();
        let res = store.create_session(&tenant, &session, None).await.unwrap();
        assert_eq!(res.new_revision, SessionRevision::INITIAL);
    }

    #[tokio::test]
    async fn in_memory_store_rejects_duplicate_entry_ids_and_claims_fifo() {
        use allen_types::session::{ContentBlock, SessionEntryPayload};

        let store = InMemoryStore::new();
        let tenant = TenantId::try_new("org:dup").unwrap();
        let session = SessionId::try_new("sess:dup").unwrap();
        let owner = OwnerId::try_new("worker-1").unwrap();
        store.create_session(&tenant, &session, None).await.unwrap();
        let lease = store
            .acquire_session_lease(&tenant, &session, &owner, Duration::from_secs(30))
            .await
            .unwrap();

        let e1 = EntryId::try_new("e1").unwrap();
        let make_entry = |id: &EntryId, parent: Option<EntryId>, text: &str| SessionEntry {
            tenant_id: tenant.clone(),
            session_id: session.clone(),
            entry_id: id.clone(),
            parent_entry_id: parent,
            run_id: Some(lease.run_id().clone()),
            created_at_ms: 1_000,
            payload: SessionEntryPayload::UserMessage {
                blocks: vec![ContentBlock::text(text)],
                origin: None,
                delivery: None,
            },
        };

        // 1. Duplicate within a single StepCommit is rejected atomically.
        let mut dup_batch = StepCommit::empty(SessionRevision::INITIAL);
        dup_batch.entries.push(make_entry(&e1, None, "first"));
        dup_batch.entries.push(make_entry(&e1, None, "second"));
        let err = store
            .commit_step(&lease, dup_batch)
            .await
            .expect_err("duplicate entry_id inside batch must fail");
        assert!(matches!(err, StoreError::DuplicateIdempotencyKey(_)));
        assert!(
            store
                .load_branch(&tenant, &session, None)
                .await
                .unwrap()
                .entries
                .is_empty()
        );

        // 2. Commit e1 once, then reject overwriting e1 in a subsequent step.
        let mut ok_step = StepCommit::empty(SessionRevision::INITIAL);
        ok_step.entries.push(make_entry(&e1, None, "original"));
        let committed = store.commit_step(&lease, ok_step).await.unwrap();

        let mut overwrite_step = StepCommit::empty(committed.new_revision);
        overwrite_step
            .entries
            .push(make_entry(&e1, None, "mutated"));
        let err2 = store
            .commit_step(&lease, overwrite_step)
            .await
            .expect_err("re-using existing entry_id must fail");
        assert!(matches!(err2, StoreError::DuplicateIdempotencyKey(_)));

        let branch = store
            .load_branch(&tenant, &session, None)
            .await
            .unwrap()
            .entries;
        assert_eq!(branch.len(), 1);
        assert!(matches!(
            &branch[0].payload,
            SessionEntryPayload::UserMessage { blocks, .. }
                if matches!(blocks.first(), Some(ContentBlock::Text { text }) if text == "original")
        ));

        // 3. Queued runs claim in strict FIFO order even within the same millisecond.
        let pool = PoolName::try_new("default").unwrap();
        let s2 = SessionId::try_new("sess:fifo").unwrap();
        store.create_session(&tenant, &s2, None).await.unwrap();
        let r_z = RunId::try_new("run:z-first").unwrap();
        let r_a = RunId::try_new("run:a-second").unwrap();
        store.enqueue_run(&tenant, &s2, &r_z, &pool).await.unwrap();
        store.enqueue_run(&tenant, &s2, &r_a, &pool).await.unwrap();

        let claimed_first = store
            .claim_queued_run(&owner, &pool, Duration::from_secs(30))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claimed_first.run_id(), &r_z);
    }
}
