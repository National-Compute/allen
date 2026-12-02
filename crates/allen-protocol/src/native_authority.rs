//! Host-only authority messages exchanged between the server and captured native workers.
//!
//! Client socket requests never mint or inject these messages; they travel only on the
//! host-owned worker pipe to fence effect grants, delegate enrollment, approvals, and
//! completion observations.
use crate::contracts::*;
use serde::{Deserialize, Serialize};

/// Session ownership context authenticating a captured worker to the host authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WorkerContext {
    /// Wire protocol version negotiated for this worker.
    pub version: ProtocolVersion,
    /// Session owned by the worker.
    pub session_id: SessionId,
    /// Fenced owner lease held by the server for this session.
    pub owner: OwnerLease,
    /// Original durable `OpenSession` claim identifier (not a receipt lookup or OS PID).
    pub worker_claim_id: String,
}

/// Physical or logical resource touched by a requested native effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum NativeResource {
    /// Filesystem path accessed for reading or writing.
    Filesystem {
        /// Target filesystem path.
        path: String,
        /// Whether the effect writes to `path`.
        write: bool,
    },
    /// Logical named lock or resource key.
    Named {
        /// Resource identifier string.
        key: String,
        /// Whether access requires exclusive ownership.
        exclusive: bool,
    },
    /// Opaque action that cannot prove independence from other physical actions.
    Unknown,
}

/// Durable journal position attached to an effect request or completion observation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeJournalEvidence {
    /// Native session identifier recorded in the worker journal.
    pub session_id: String,
    /// Worker-assigned identifier for the operation.
    pub operation_id: String,
    /// SHA-256 digest of the operation's canonical inputs.
    pub input_digest: Digest,
    /// Monotonic journal revision counter.
    pub revision: Counter,
    /// Optional checkpoint identifier written before or after the operation.
    pub checkpoint_id: Option<String>,
}

/// Request by a parent worker to enroll a delegated child worker under its lease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeDelegateRegistration {
    /// Host ownership context of the parent worker.
    pub context: WorkerContext,
    /// Unique registration identifier for this enrollment request.
    pub request_id: String,
    /// Parent worker operation that spawned the delegate.
    pub parent_operation_id: String,
    /// Effect claim authorizing the parent operation.
    pub parent_claim_id: String,
    /// Logical resource identifier assigned to the delegated worker.
    pub resource_id: String,
    /// Monotonic process epoch counter for this delegated worker instance.
    pub process_epoch: Counter,
    /// Unique launch token distinguishing this spawn from retries.
    pub launch_id: String,
}

/// Compact identity binding a delegated worker to its enrolled registration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeDelegateBinding {
    /// Registration identifier returned when the delegate was enrolled.
    pub registration_id: String,
    /// Logical resource identifier of the delegate.
    pub resource_id: String,
    /// Process epoch counter for the delegate.
    pub process_epoch: Counter,
    /// Unique launch token for this delegate instance.
    pub launch_id: String,
}

impl NativeDelegateRegistration {
    /// Extracts the compact [`NativeDelegateBinding`] corresponding to this registration.
    pub fn binding(&self) -> NativeDelegateBinding {
        NativeDelegateBinding {
            registration_id: self.request_id.clone(),
            resource_id: self.resource_id.clone(),
            process_epoch: self.process_epoch,
            launch_id: self.launch_id.clone(),
        }
    }
}

/// Classification of an inference effect requested by a native worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NativeOperationKind {
    /// Main conversational model turn.
    PrimaryInference,
    /// Secondary model call such as compaction or summary generation.
    AuxiliaryInference,
}

/// Terminal outcome reported by a worker for a granted native effect.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum NativeObservationOutcome {
    /// The operation finished and produced completion evidence.
    Completed {
        /// Evidence identifier proving completion.
        evidence_id: String,
    },
    /// The operation failed before performing any external side effect.
    FailedBeforeDispatch {
        /// Evidence identifier proving dispatch never occurred.
        evidence_id: String,
    },
    /// The worker could not prove whether the operation succeeded or failed.
    Unknown {
        /// Human-readable reason the outcome is unknown.
        reason: String,
    },
    /// An inference call was cancelled cleanly before completion.
    CancelledInference {
        /// Evidence identifier recording the cancellation.
        evidence_id: String,
    },
}

/// Request from a worker asking the authority to prepare and grant one native effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeEffectRequest {
    /// Worker ownership context for the session.
    pub context: WorkerContext,
    /// Present when a delegated child worker originates the request.
    pub delegate: Option<NativeDelegateBinding>,
    /// Worker-assigned unique identifier for this operation.
    pub operation_id: String,
    /// Optional inference classification when the effect is a model call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_kind: Option<NativeOperationKind>,
    /// Active run identifier grouping operations in one turn.
    pub run_id: String,
    /// Observed native session scope at the time of the request.
    pub native_scope: NativeStateView,
    /// SHA-256 digest of the canonical action descriptor.
    pub action_digest: Digest,
    /// SHA-256 digest of the operation's inputs.
    pub input_digest: Digest,
    /// SHA-256 digest of the active policy ceiling.
    pub policy_digest: Digest,
    /// Resources the operation intends to read or modify.
    pub resources: Vec<NativeResource>,
    /// Journal checkpoint evidence associated with the request.
    pub journal: NativeJournalEvidence,
}

/// Authority grant authorizing a worker to execute one prepared [`NativeEffectRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeEffectGrant {
    /// Original effect request approved by the authority.
    pub request: NativeEffectRequest,
    /// Canonical SHA-256 digest of `request`.
    pub request_digest: Digest,
    /// Unique durable claim identifier bound to this grant.
    pub claim_id: String,
}

/// Report from a worker recording the outcome of a previously granted effect.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeEffectObservation {
    /// Operation identifier matching the original [`NativeEffectRequest`].
    pub operation_id: String,
    /// Claim identifier returned in [`NativeEffectGrant::claim_id`].
    pub claim_id: String,
    /// Worker ownership context for the session.
    pub context: WorkerContext,
    /// Terminal or cancellation outcome observed by the worker.
    pub outcome: NativeObservationOutcome,
    /// Journal checkpoint evidence captured after the operation settled.
    pub journal: NativeJournalEvidence,
}

/// Request from a worker pausing a tool call until a human approves or denies it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeApprovalRequest {
    /// Worker ownership context for the session.
    pub context: WorkerContext,
    /// Present when a delegated child worker requested approval.
    pub delegate: Option<NativeDelegateBinding>,
    /// Unique identifier for this approval prompt.
    pub request_id: String,
    /// Active run identifier containing the paused tool call.
    pub run_id: String,
    /// Model-assigned tool call identifier awaiting approval.
    pub tool_call_id: String,
    /// Observed native session scope when the tool call paused.
    pub native_scope: NativeStateView,
    /// SHA-256 digest of the proposed tool action.
    pub action_digest: Digest,
    /// SHA-256 digest of the active policy ceiling.
    pub policy_digest: Digest,
}

/// Reply sent from the host authority to a native worker over stdin.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum NativeAuthorityReply {
    /// Acknowledges command dispatch start under a durable claim.
    BeginCommand {
        /// Worker ownership context.
        context: WorkerContext,
        /// Admitted command identifier.
        command_id: CommandId,
        /// Durable claim identifier authorizing this command.
        claim_id: String,
    },
    /// Confirms enrollment of a delegated child worker.
    DelegateEnrolled {
        /// Accepted delegate registration.
        registration: NativeDelegateRegistration,
        /// SHA-256 digest of the registration record.
        registration_digest: Digest,
    },
    /// Confirms revocation of a delegated child worker.
    DelegateRevoked {
        /// Revoked delegate binding.
        binding: NativeDelegateBinding,
    },
    /// Authorizes execution of a prepared effect.
    Grant(NativeEffectGrant),
    /// Refuses a requested effect without issuing a claim.
    Refused {
        /// Operation identifier that was refused.
        operation_id: String,
        /// Human-readable reason for refusal.
        reason: String,
    },
    /// Delivers the human's [`Decision`] for a pending [`NativeApprovalRequest`].
    Approval {
        /// Original approval request being resolved.
        request: NativeApprovalRequest,
        /// Human decision (`Allow` or `Deny`).
        decision: Decision,
    },
    /// Signals that the worker's lease was fenced or cut off and must stop executing effects.
    Cutoff {
        /// Worker context whose authority has been revoked.
        context: WorkerContext,
    },
    /// Acknowledges durable persistence of a [`NativeEffectObservation`].
    Observed {
        /// Operation identifier whose observation was recorded.
        operation_id: String,
        /// SHA-256 digest of the persisted observation.
        observation_digest: Digest,
    },
}

/// Event emitted from a native worker to the host authority over stdout.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum NativeAuthorityEvent {
    /// Requests enrollment of a newly spawned delegated worker.
    EnrollDelegate {
        /// Delegate registration metadata.
        registration: NativeDelegateRegistration,
    },
    /// Requests revocation of an enrolled delegated worker.
    RevokeDelegate {
        /// Parent worker ownership context.
        context: WorkerContext,
        /// Delegate binding to revoke.
        binding: NativeDelegateBinding,
    },
    /// Requests an authority grant before executing a physical effect.
    Prepare(NativeEffectRequest),
    /// Reports the observed outcome of a previously granted effect.
    Observed(NativeEffectObservation),
    /// Requests human approval for a guarded tool action.
    Approval {
        /// Approval metadata binding the action and policy digests.
        request: NativeApprovalRequest,
        /// Human-readable summary presented in the approval dialog.
        summary: PublicText,
    },
}
