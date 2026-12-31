//! Optional, storage-agnostic atomic child job admission over the existing run queue.
//! This layer stores an opaque host-validated descriptor; policy belongs to the runtime.
use crate::{PoolName, StoreError};
use allen_types::ids::{CommandId, EntryId, RunId, SessionId, SessionRevision, TenantId};
use allen_types::session::{ContentBlock, RunStatus, SessionEntry, SessionEntryPayload};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

/// Root custom session entry tag reserved for native queued child jobs.
pub const CHILD_JOB_ENTRY: &str = "allen:child-job:v1";
/// Maximum serialized job descriptor size in bytes.
pub const MAX_CHILD_DESCRIPTOR_BYTES: usize = 64 * 1024;

/// Host-generated immutable child dispatch binding. A run ID is the stable
/// idempotency key; identical replay reuses the existing native run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChildJobSpec {
    /// Tenant owning the parent and child.
    pub tenant_id: TenantId,
    /// Existing conversational parent.
    pub parent_session_id: SessionId,
    /// New, unique child session.
    pub child_session_id: SessionId,
    /// New, stable queued run identifier.
    pub run_id: RunId,
    /// Globally unique first entry in the child session.
    pub descriptor_entry_id: EntryId,
    /// Host-validated assignment/policy/template envelope; never credentials.
    pub descriptor: serde_json::Value,
    /// Host-set upper bound on queued, running or waiting children for this parent.
    pub max_outstanding: u32,
    /// Host-approved profile identifier, qualifying the native claim pool.
    pub profile_id: String,
}

impl ChildJobSpec {
    /// Validates a bounded descriptor before a backend begins a mutation.
    /// # Errors
    /// Rejects an equal parent/child ID, a missing or non-object descriptor,
    /// or an oversized encoded descriptor.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.parent_session_id == self.child_session_id
            || !self.descriptor.is_object()
            || !(1..=128).contains(&self.max_outstanding)
            || self.profile_id.is_empty()
            || self.profile_id.len() > 64
            || !self
                .profile_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(StoreError::Backend("invalid child dispatch binding".into()));
        }
        let bytes =
            serde_json::to_vec(&self.descriptor).map_err(|e| StoreError::Backend(e.to_string()))?;
        if bytes.len() > MAX_CHILD_DESCRIPTOR_BYTES {
            return Err(StoreError::Backend(
                "child descriptor exceeds size limit".into(),
            ));
        }
        Ok(())
    }

    /// Unambiguous parent-scoped pool identifier. Length prefixes prevent
    /// delimiter collisions across tenant and parent IDs.
    /// # Errors
    /// Returns an invalid-identifier error as a backend error if construction fails.
    pub fn pool_name(&self) -> Result<PoolName, StoreError> {
        let t = self.tenant_id.as_str();
        let p = self.parent_session_id.as_str();
        PoolName::try_new(format!(
            "allen:child:{}:{t}:{}:{p}:{}:{}",
            t.len(),
            p.len(),
            self.profile_id.len(),
            self.profile_id
        ))
        .map_err(|e| StoreError::Backend(e.to_string()))
    }

    /// Encodes the original immutable binding in the child's first session entry.
    /// # Errors
    /// Returns a serialization error if the descriptor cannot be encoded.
    pub fn payload(&self) -> Result<SessionEntryPayload, StoreError> {
        Ok(SessionEntryPayload::Custom {
            custom_type: CHILD_JOB_ENTRY.into(),
            payload: serde_json::to_value(self).map_err(|e| StoreError::Backend(e.to_string()))?,
        })
    }

    /// Decodes only the reserved native child descriptor tag.
    /// # Errors
    /// Rejects unrelated entries or invalid encoded bindings.
    pub fn from_payload(payload: &SessionEntryPayload) -> Result<Self, StoreError> {
        match payload {
            SessionEntryPayload::Custom {
                custom_type,
                payload,
            } if custom_type == CHILD_JOB_ENTRY => {
                let spec: Self = serde_json::from_value(payload.clone())
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
                spec.validate()?;
                Ok(spec)
            }
            _ => Err(StoreError::Backend("not a native child descriptor".into())),
        }
    }
}

/// Snapshot of the native run state and exact session revision/leaf. A completed
/// status alone is not proof of correct substantive work.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChildJobSnapshot {
    /// Immutable dispatch descriptor.
    pub spec: ChildJobSpec,
    /// Authoritative native run status at read time.
    pub status: RunStatus,
    /// Exact native terminal summary code, when recorded.
    pub summary_code: Option<String>,
    /// Child session revision at read time.
    pub revision: SessionRevision,
    /// Exact active leaf for source-bound readback of the child session.
    pub active_leaf: Option<EntryId>,
}

/// Durable terminal child notification. Acknowledgement means the host
/// consumed this event, not that the parent approved or reviewed the result.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChildResultEvent {
    /// Monotonic store-wide outbox sequence (cursor within the parent scope).
    pub sequence: u64,
    /// Stable terminal event ID (one event per original run).
    pub run_id: RunId,
    /// Child session owning the exact terminal result.
    pub child_session_id: SessionId,
    /// Native terminal status.
    pub status: RunStatus,
    /// Exact persisted stop reason or reconciliation code.
    pub summary_code: Option<String>,
    /// Child session revision at settlement.
    pub revision: SessionRevision,
    /// Exact active leaf at settlement.
    pub active_leaf: Option<EntryId>,
    /// Host acknowledgement; independent of substantive approval.
    pub acknowledged: bool,
    /// Whether a host has reserved this event for a single parent wake.
    pub wake_reserved: bool,
    /// Host abandoned a provably undelivered reserved wake; no synthesis implied.
    pub wake_abandoned: bool,
}

/// Stable host wake command identity derived from the exact scoped event.
/// # Errors
/// Returns encoding or invalid ID failure.
pub fn child_wake_command_id(
    tenant: &TenantId,
    parent: &SessionId,
    sequence: u64,
    run: &RunId,
) -> Result<CommandId, StoreError> {
    let encoded = serde_json::to_vec(&(tenant, parent, sequence, run))
        .map_err(|e| StoreError::Backend(e.to_string()))?;
    CommandId::try_new(format!(
        "child-wake:{}",
        allen_types::text::sha256_hex(&encoded)
    ))
    .map_err(|e| StoreError::Backend(e.to_string()))
}
/// Verify the final substantive entry of a managed child run.
/// A command's completed settlement is not evidence of a complete answer.
/// # Errors
/// Returns a stable explicit incomplete reason for a missing, interrupted,
/// truncated, blank or tool-bearing final answer; never falls back to an
/// earlier assistant entry.
pub fn complete_child_answer<'a>(
    branch: &'a [SessionEntry],
    run: &RunId,
) -> Result<&'a SessionEntry, &'static str> {
    let entry = branch
        .iter()
        .rev()
        .find(|entry| {
            matches!(
                entry.payload,
                SessionEntryPayload::UserMessage { .. }
                    | SessionEntryPayload::AssistantTurn { .. }
                    | SessionEntryPayload::ToolResult { .. }
                    | SessionEntryPayload::CompactionSummary { .. }
            )
        })
        .ok_or("child_output_missing")?;
    if entry.run_id.as_ref() != Some(run) {
        return Err("child_output_wrong_run");
    }
    let SessionEntryPayload::AssistantTurn {
        blocks,
        stop_reason,
        ..
    } = &entry.payload
    else {
        return Err("child_output_missing");
    };
    match stop_reason.as_str() {
        "Stop" => {}
        "Length" => return Err("child_output_length"),
        "Aborted" => return Err("child_output_aborted"),
        "ToolUse" => return Err("child_output_tool_use"),
        _ => return Err("child_output_unknown_stop"),
    }
    if blocks
        .iter()
        .any(|b| matches!(b, ContentBlock::ToolCall { .. }))
    {
        return Err("child_output_tool_use");
    }
    if !blocks
        .iter()
        .any(|b| matches!(b,ContentBlock::Text{text} if !text.trim().is_empty()))
    {
        return Err("child_output_blank");
    }
    Ok(entry)
}

/// Optional extension to the native store. No new method is required of
/// existing custom AgentStore implementations.
pub trait ChildJobStore: Send + Sync {
    /// Atomically creates one linked child, its immutable first entry and one
    /// native queued run. Exact replay returns the current snapshot; changed
    /// binding or conflicting ID fails without writes.
    /// # Errors
    /// Rejects missing/foreign parents, invalid descriptors and ID collisions.
    fn enqueue_child<'a>(
        &'a self,
        spec: &'a ChildJobSpec,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>>;

    /// Reads one job only within its tenant and parent scope.
    /// # Errors
    /// Refuses unknown or foreign jobs.
    fn child_job<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>>;

    /// Enumerates native child jobs in stable run-ID order, excluding the cursor.
    /// Limit must be in 1..=100, and the parent must belong to the tenant.
    /// # Errors
    /// Rejects foreign parents, invalid limits and corrupt descriptors.
    fn list_child_jobs<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        after: Option<&'a RunId>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<ChildJobSnapshot>, StoreError>>;

    /// Reads a bounded page of unacknowledged terminal events after the
    /// optional sequence cursor. Restart with None to recover all unacknowledged items.
    /// # Errors
    /// Rejects foreign parents or invalid page limits.
    fn child_result_events<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        after: Option<u64>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<ChildResultEvent>, StoreError>>;

    /// Exact terminal event including acknowledged history.
    /// # Errors
    /// Refuses foreign or nonterminal jobs.
    fn child_terminal_event<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>>;
    /// Atomically abandon only an undelivered reserved wake. Parent must be
    /// closed, no matching receipt or peer-origin input may exist. Host must
    /// reconcile uncertain parent/provider state before invoking.
    /// # Errors
    /// Refuses active parents, consumed events or possible delivery.
    fn abandon_child_wake<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
        command: &'a CommandId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>>;
    /// Reserves one unacknowledged event for a parent wake, atomically
    /// refusing multiple outstanding wake reservations or repeat dispatch.
    /// Recovery checks the durable parent command receipt before acknowledging.
    /// # Errors
    /// Rejects foreign, acknowledged, reserved or competing pending events.
    fn reserve_child_wake<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>>;

    /// Idempotently acknowledges one exact scoped event by sequence and run ID.
    /// # Errors
    /// Rejects foreign or mismatched event identity.
    fn acknowledge_child_event<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
        reserved_wake: bool,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>>;

    /// Atomically cancels a still-queued child, with idempotent replay for an
    /// already cancelled child. Running jobs require the runtime cancel handle.
    /// # Errors
    /// Refuses unknown/foreign or non-queued/non-cancelled jobs.
    fn cancel_queued_child<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>>;
}

impl<T: ChildJobStore + ?Sized> ChildJobStore for std::sync::Arc<T> {
    fn enqueue_child<'a>(
        &'a self,
        spec: &'a ChildJobSpec,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>> {
        (**self).enqueue_child(spec)
    }
    fn child_job<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>> {
        (**self).child_job(tenant, parent, run)
    }
    fn list_child_jobs<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        after: Option<&'a RunId>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<ChildJobSnapshot>, StoreError>> {
        (**self).list_child_jobs(tenant, parent, after, limit)
    }
    fn child_result_events<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        after: Option<u64>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<ChildResultEvent>, StoreError>> {
        (**self).child_result_events(tenant, parent, after, limit)
    }
    fn child_terminal_event<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        (**self).child_terminal_event(tenant, parent, run)
    }
    fn abandon_child_wake<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
        command: &'a CommandId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        (**self).abandon_child_wake(tenant, parent, sequence, run, command)
    }
    fn reserve_child_wake<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        (**self).reserve_child_wake(tenant, parent, sequence, run)
    }
    fn acknowledge_child_event<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
        reserved_wake: bool,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        (**self).acknowledge_child_event(tenant, parent, sequence, run, reserved_wake)
    }
    fn cancel_queued_child<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>> {
        (**self).cancel_queued_child(tenant, parent, run)
    }
}
