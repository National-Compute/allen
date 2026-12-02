//! Closed core wire protocol envelopes with a generic extension payload for client sockets,
//! loopback HTTP, and worker pipes.
//!
//! [`ProtocolSchema`] is the single source of truth exported by a host server to generate
//! TypeScript wire types.
use crate::chat_upload::{ChatUploadKey, ChatUploadRequest, ChatUploadResult};
use crate::contracts::*;
use crate::native_authority::{NativeAuthorityEvent, NativeAuthorityReply, WorkerContext};
use crate::native_history::{NativeHistoryPage, NativeHistoryQuery};
use crate::workspace_browse::{WorkspaceBrowseRequest, WorkspaceBrowseResult};
use serde::{Deserialize, Serialize};

/// Maximum newline-delimited JSON frame size accepted on client sockets and HTTP bodies (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
/// Base bounded mailbox depth for per-session actor channels and client writer queues.
pub const MAILBOX_CAPACITY: usize = 8;
/// Number of recent [`Delta`] frames retained in memory per session for cursor replay.
pub const RETAINED_DELTAS: usize = 64;
/// Maximum number of simultaneous client connections accepted on the private Unix socket.
pub const MAX_CLIENTS: usize = 32;

/// Request frame sent by a client over the private Unix socket or mapped from loopback HTTP.
///
/// The type parameter `Ext` supplies the payload carried in [`Request::Extension`] and
/// defaults to untyped [`serde_json::Value`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schemars",
    derive(schemars::JsonSchema),
    schemars(rename = "Request")
)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields,
    bound(
        serialize = "Ext: Serialize",
        deserialize = "Ext: serde::de::DeserializeOwned"
    )
)]
pub enum Request<Ext = serde_json::Value> {
    /// First handshake frame identifying the client and protocol version.
    Hello(ClientHello),
    /// Lists catalog entries for all sessions known to this authority.
    Catalog,
    /// Creates a new session bound to an approved workspace.
    Create {
        /// Registered workspace identifier selected from startup configuration.
        workspace_id: WorkspaceId,
        /// Initial human-readable session title.
        title: String,
        /// Initial unsent draft text persisted with the new session.
        draft: String,
        /// Optional relative directory inside the approved workspace in which the
        /// session runs (no `..` escapes permitted).
        #[serde(default)]
        folder: Option<String>,
        /// Optional organization ID selecting `<agent_dir>/orgs/<org_id>/`
        /// as this session's isolated runtime profile.
        #[serde(default)]
        org_id: Option<String>,
        /// Optional user ID selecting `<profile_dir>/users/<user_id>/`
        /// for personal skills and MCP declarations.
        #[serde(default)]
        user_id: Option<String>,
        /// Seeds monotonic `tainted_by_untrusted_input` on turn 0 when created
        /// by an automation consuming untrusted external input.
        #[serde(default)]
        initially_tainted: bool,
    },
    /// Fetches a full [`Snapshot`] of `session_id`.
    Snapshot {
        /// Target session identifier.
        session_id: SessionId,
    },
    /// Subscribes the connection to live [`Delta`] frames for `session_id`, optionally replaying
    /// from `cursor`.
    Subscribe {
        /// Target session identifier.
        session_id: SessionId,
        /// Optional cursor from a prior subscription to resume incrementally.
        cursor: Option<ReplayCursor>,
    },
    /// Submits a guarded mutating command to a session actor.
    Command(Box<CommandEnvelope>),
    /// Queries a previously recorded [`WireCommandReceipt`] by `(session_id, command_id)`.
    Receipt {
        /// Target session identifier.
        session_id: SessionId,
        /// Command identifier to look up.
        command_id: CommandId,
    },
    /// Reads one paginated slice of committed transcript history.
    NativeHistory(NativeHistoryQuery),
    /// Uploads an attachment to a Chat-mode session over the private Unix socket.
    ChatUpload(ChatUploadRequest),
    /// Queries whether a prior [`ChatUploadKey`] was saved for a Chat-mode session.
    ChatUploadStatus(ChatUploadKey),
    /// Lists, previews, or streams files from an approved workspace over the private Unix socket.
    WorkspaceBrowse(WorkspaceBrowseRequest),
    /// Dispatches a domain-specific extension request payload.
    Extension(Box<Ext>),
    /// Lists models available in the profile's local model catalog.
    ModelCatalog {
        /// Optional organization ID selecting an isolated org profile catalog.
        #[serde(default)]
        org_id: Option<String>,
    },
    /// Refreshes model catalog entries from configured upstream providers.
    SyncModelCatalog {
        /// Optional single provider name to sync instead of all configured providers.
        #[serde(default)]
        provider: Option<String>,
        /// Optional organization ID selecting an isolated org profile catalog.
        #[serde(default)]
        org_id: Option<String>,
    },
    /// Lightweight liveness probe answered with [`Response::Pong`].
    Ping,
    /// Initiates graceful server shutdown and drains running sessions.
    Shutdown,
}

/// Response or streamed event frame emitted by the server to a client.
///
/// The type parameter `Ext` supplies the payload carried in [`Response::Extension`] and
/// defaults to untyped [`serde_json::Value`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schemars",
    derive(schemars::JsonSchema),
    schemars(rename = "Response")
)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields,
    bound(
        serialize = "Ext: Serialize",
        deserialize = "Ext: serde::de::DeserializeOwned"
    )
)]
#[allow(clippy::large_enum_variant)]
pub enum Response<Ext = serde_json::Value> {
    /// Handshake acknowledgment advertising server protocol version, capabilities, and limits.
    Welcome(ServerWelcome),
    /// List of session catalog entries returned for [`Request::Catalog`].
    Catalog(Vec<SessionCatalogEntry>),
    /// Initial [`Snapshot`] returned immediately after [`Request::Create`].
    Created(Box<Snapshot>),
    /// Full session [`Snapshot`] returned for [`Request::Snapshot`].
    Snapshot(Box<Snapshot>),
    /// Incremental state update streamed to subscribed clients.
    Delta(Box<Delta>),
    /// Notification that a subscriber must discard local state and fetch a fresh [`Snapshot`].
    Reset(Reset),
    /// Durable receipt returned for [`Request::Command`] or [`Request::Receipt`].
    Receipt(WireCommandReceipt),
    /// Structured protocol or authorization error frame.
    Error {
        /// Machine-readable error category (such as `"backpressure"`, `"not_found"`, or `"refused"`).
        code: String,
        /// Human-readable diagnostic message.
        message: String,
        /// Whether retrying the same request later may succeed.
        retryable: bool,
    },
    /// Paginated committed transcript slice returned for [`Request::NativeHistory`].
    NativeHistory(NativeHistoryPage),
    /// Upload confirmation or status returned for [`Request::ChatUpload`] or [`Request::ChatUploadStatus`].
    ChatUpload(ChatUploadResult),
    /// Directory listing, file preview, or raw chunk returned for [`Request::WorkspaceBrowse`].
    WorkspaceBrowse(WorkspaceBrowseResult),
    /// Domain-specific extension result payload returned for [`Request::Extension`].
    Extension(Box<Ext>),
    /// Current model catalog entries returned for [`Request::ModelCatalog`].
    ModelCatalog(ModelCatalogView),
    /// Per-provider sync results and updated catalog returned for [`Request::SyncModelCatalog`].
    ModelCatalogSynced(ModelCatalogSyncResult),
    /// Reply to [`Request::Ping`].
    Pong,
    /// Final reply to [`Request::Shutdown`] indicating whether all actors confirmed clean exit.
    Goodbye {
        /// `true` when every running session actor drained and confirmed cleanup before shutdown.
        cleanup_confirmed: bool,
    },
}

/// Host-to-worker request frame sent only on a captured child's stdin, never accepted over the client socket.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[allow(clippy::large_enum_variant)]
pub enum WorkerRequest {
    /// Initializes a freshly spawned worker with its starting snapshot, context, and paths.
    Init {
        /// Initial session snapshot.
        snapshot: Box<Snapshot>,
        /// Host ownership context fencing the worker.
        context: WorkerContext,
        /// Canonical session working directory path.
        cwd: String,
        /// Path to the session journal file.
        session_file: String,
        /// Absolute path to the profile directory.
        agent_dir: String,
    },
    /// Dispatches one admitted command to the worker under a durable effect claim.
    Dispatch {
        /// Admitted command envelope.
        command: Box<CommandEnvelope>,
        /// Durable effect identifier tracking this dispatch.
        effect_id: EffectId,
        /// Unique outbox claim identifier.
        claim_id: String,
        /// Native approval identifier if resolving a pending approval.
        native_approval_id: Option<String>,
        /// Optional expected native state view for staleness checking.
        native_expected: Option<NativeStateView>,
    },
    /// Dispatches a priority stop command to cancel an in-flight worker turn.
    Stop {
        /// Priority stop command envelope.
        command: Box<CommandEnvelope>,
        /// Durable effect identifier for the cancellation.
        effect_id: EffectId,
        /// Unique outbox claim identifier.
        claim_id: String,
        /// Optional expected native state view for staleness checking.
        native_expected: Option<NativeStateView>,
    },
    /// Delivers a host [`NativeAuthorityReply`] in response to a prior worker event.
    NativeReply(NativeAuthorityReply),
    /// Requests a page of transcript history from the worker.
    NativeHistory {
        /// Correlation identifier echoed in [`WorkerEvent::NativeHistory`] or [`WorkerEvent::NativeReadFailed`].
        request_id: String,
        /// Pagination parameters.
        query: NativeHistoryQuery,
    },
    /// Instructs the worker to flush state and exit cleanly.
    Shutdown,
}

/// Worker-to-host event frame emitted over a captured child's stdout.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WorkerEvent {
    /// Authority protocol event requesting grants, delegate changes, approvals, or observations.
    NativeAuthority(NativeAuthorityEvent),
    /// Successful reply to [`WorkerRequest::NativeHistory`].
    NativeHistory {
        /// Correlation identifier matching the request.
        request_id: String,
        /// Requested page of transcript entries.
        page: NativeHistoryPage,
    },
    /// Failure reply to [`WorkerRequest::NativeHistory`].
    NativeReadFailed {
        /// Correlation identifier matching the request.
        request_id: String,
        /// Human-readable reason the read failed.
        reason: String,
    },
    /// Signals that worker initialization finished and supplies baseline facts and capabilities.
    Ready {
        /// Initial facts published by the worker.
        facts: Vec<FactRecord>,
        /// Capabilities advertised by the worker.
        capabilities: Vec<Capability>,
        /// Whether the worker starts in a settled idle state.
        native_settled: bool,
    },
    /// Incremental fact upserts and removals emitted during a running turn.
    Update {
        /// Facts added or replaced by this update.
        facts: Vec<FactRecord>,
        /// Fact IDs explicitly removed by this update.
        removed_fact_ids: Vec<String>,
    },
    /// Pauses execution until the human decides an approval request.
    Approval {
        /// Worker-assigned identifier for the paused approval.
        native_id: String,
        /// Human-readable summary of the proposed action.
        summary: PublicText,
        /// SHA-256 digest of the canonical action descriptor.
        action_digest: Digest,
    },
    /// Reports terminal completion of a dispatched command together with final fact updates.
    Completed {
        /// Command identifier that finished.
        command_id: CommandId,
        /// Terminal outcome reported by the worker.
        outcome: WorkerOutcome,
        /// Final fact upserts emitted by the command.
        facts: Vec<FactRecord>,
        /// Fact IDs removed when the command settled.
        removed_fact_ids: Vec<String>,
        /// Whether the worker is settled and ready for further work.
        native_settled: bool,
    },
    /// Signals that the worker has shut down.
    Closed {
        /// Whether the worker confirmed cleanup of all external resources.
        cleanup_confirmed: bool,
    },
    /// Unrecoverable worker failure diagnostic.
    Failed {
        /// Human-readable description of the worker failure.
        reason: String,
    },
}

/// Terminal outcome attached to [`WorkerEvent::Completed`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WorkerOutcome {
    /// The command completed and produced terminal evidence.
    Completed {
        /// Evidence identifier proving completion.
        evidence_id: String,
    },
    /// The command failed before performing any physical side effect.
    FailedBeforeDispatch {
        /// Evidence identifier proving dispatch never occurred.
        evidence_id: String,
    },
    /// The worker could not prove whether the command took effect.
    Unknown {
        /// Human-readable reason the outcome is unknown.
        reason: String,
    },
}

/// Root schema container exported by a host server for TypeScript client generation.
#[cfg(feature = "schemars")]
#[cfg_attr(docsrs, doc(cfg(feature = "schemars")))]
#[derive(Serialize, schemars::JsonSchema)]
#[schemars(rename = "ProtocolSchema")]
pub struct ProtocolSchema<ExtReq = serde_json::Value, ExtRes = serde_json::Value> {
    /// Client-to-server request envelope schema.
    pub request: Request<ExtReq>,
    /// Server-to-client response envelope schema.
    pub response: Response<ExtRes>,
    /// Host-to-worker request envelope schema.
    pub worker_request: WorkerRequest,
    /// Worker-to-host event envelope schema.
    pub worker_event: WorkerEvent,
}

/// Generates the JSON Schema for [`ProtocolSchema`] with untyped [`serde_json::Value`]
/// extension payloads.
///
/// # Examples
///
/// ```
/// use allen_protocol::protocol::protocol_schema;
///
/// let schema = protocol_schema();
/// let value = serde_json::to_value(&schema).expect("schema serializes to JSON");
/// assert_eq!(value["title"], "ProtocolSchema");
/// ```
#[cfg(feature = "schemars")]
#[cfg_attr(docsrs, doc(cfg(feature = "schemars")))]
pub fn protocol_schema() -> schemars::Schema {
    protocol_schema_for::<serde_json::Value, serde_json::Value>()
}

/// Generates the JSON Schema for [`ProtocolSchema`] parameterized by typed request and response
/// extension payloads (`ExtReq` and `ExtRes`).
///
/// # Examples
///
/// ```
/// use allen_protocol::protocol::protocol_schema_for;
/// use schemars::JsonSchema;
/// use serde::Serialize;
///
/// #[derive(Serialize, JsonSchema)]
/// #[serde(tag = "kind", content = "data", rename_all = "snake_case")]
/// enum AppRequest {
///     Echo { text: String },
/// }
///
/// #[derive(Serialize, JsonSchema)]
/// #[serde(tag = "kind", content = "data", rename_all = "snake_case")]
/// enum AppResponse {
///     Echoed { text: String },
/// }
///
/// let schema = protocol_schema_for::<AppRequest, AppResponse>();
/// let value = serde_json::to_value(&schema).expect("schema serializes to JSON");
/// assert_eq!(value["title"], "ProtocolSchema");
/// ```
#[cfg(feature = "schemars")]
#[cfg_attr(docsrs, doc(cfg(feature = "schemars")))]
pub fn protocol_schema_for<ExtReq: schemars::JsonSchema, ExtRes: schemars::JsonSchema>()
-> schemars::Schema {
    schemars::schema_for!(ProtocolSchema<ExtReq, ExtRes>)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(
        tag = "kind",
        content = "data",
        rename_all = "snake_case",
        deny_unknown_fields
    )]
    enum SampleReq {
        Echo { text: String },
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(
        tag = "kind",
        content = "data",
        rename_all = "snake_case",
        deny_unknown_fields
    )]
    enum SampleRes {
        Echoed { text: String },
    }

    #[test]
    fn default_extension_round_trip() {
        let req = Request::Extension(Box::new(serde_json::json!({ "action": "status" })));
        let req_json = serde_json::to_value(&req).unwrap();
        assert_eq!(req_json["type"], "extension");
        assert_eq!(req_json["data"]["action"], "status");
        let parsed: Request = serde_json::from_value(req_json).unwrap();
        assert!(matches!(parsed, Request::Extension(v) if v["action"] == "status"));

        let res = Response::Extension(Box::new(serde_json::json!({ "healthy": true })));
        let res_json = serde_json::to_value(&res).unwrap();
        assert_eq!(res_json["type"], "extension");
        let parsed_res: Response = serde_json::from_value(res_json).unwrap();
        assert!(matches!(parsed_res, Response::Extension(v) if v["healthy"] == true));
    }

    #[test]
    fn typed_extension_round_trip_and_unknown_field_rejection() {
        let req: Request<SampleReq> = Request::Extension(Box::new(SampleReq::Echo {
            text: "hello".to_owned(),
        }));
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["type"], "extension");
        let parsed: Request<SampleReq> = serde_json::from_value(json).unwrap();
        assert!(matches!(
            parsed,
            Request::Extension(ext) if *ext == SampleReq::Echo { text: "hello".to_owned() }
        ));

        let res: Response<SampleRes> = Response::Extension(Box::new(SampleRes::Echoed {
            text: "world".to_owned(),
        }));
        let res_json = serde_json::to_value(&res).unwrap();
        let parsed_res: Response<SampleRes> = serde_json::from_value(res_json).unwrap();
        assert!(matches!(
            parsed_res,
            Response::Extension(ext) if *ext == SampleRes::Echoed { text: "world".to_owned() }
        ));

        let bad_req = serde_json::json!({
            "type": "ping",
            "extra": true
        });
        assert!(serde_json::from_value::<Request<SampleReq>>(bad_req).is_err());
    }
}
