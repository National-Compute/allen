//! Command admission types, preflight checks, and trigger ingress traits.
//!
//! [`preflight`] validates a caller's [`AuthenticatedClient`] identity, protocol version,
//! capability flags, and optimistic concurrency guards against [`CurrentAuthority`] before
//! `allen_store_sqlite::durable` commits a receipt.
use crate::contracts::*;

/// Verified caller identity attached by the transport or gateway ACL.
///
/// The server constructs [`AuthenticatedClient`] from the authenticated transport channel
/// or verified HTTP gateway headers and never deserializes it from a client command body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedClient {
    client_id: ClientId,
    tenant_id: TenantId,
    subject: SubjectId,
    display_name: String,
    session_id: SessionId,
    may_command: bool,
}

impl AuthenticatedClient {
    /// Creates a local-owner principal for `session_id` using the default `"local-owner"` client ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the built-in identifier validation fails.
    pub fn for_local_owner(session_id: SessionId) -> Result<Self, String> {
        Self::for_local_owner_with_client(ClientId::new("local-owner")?, session_id)
    }

    /// Creates a local-owner principal for `session_id` with a caller-specified `client_id`.
    ///
    /// # Errors
    ///
    /// Returns an error if the built-in tenant or subject identifier fails validation.
    pub fn for_local_owner_with_client(
        client_id: ClientId,
        session_id: SessionId,
    ) -> Result<Self, String> {
        Ok(Self {
            client_id,
            tenant_id: TenantId::new("local")?,
            subject: SubjectId::new("local-owner")?,
            display_name: "Local Owner".to_owned(),
            session_id,
            may_command: true,
        })
    }

    /// Creates a principal for an authenticated organization user scoped to `(tenant_id, session_id)`.
    ///
    /// Blank `display_name` values fall back to `subject.as_str()`.
    pub fn for_authenticated_user(
        client_id: ClientId,
        tenant_id: TenantId,
        subject: SubjectId,
        display_name: impl Into<String>,
        session_id: SessionId,
        may_command: bool,
    ) -> Self {
        let raw_display = display_name.into();
        let trimmed = raw_display.trim();
        let display_name = if trimmed.is_empty() {
            subject.as_str().to_owned()
        } else {
            trimmed.to_owned()
        };
        Self {
            client_id,
            tenant_id,
            subject,
            display_name,
            session_id,
            may_command,
        }
    }

    /// Returns the authenticated client connection identifier.
    #[must_use]
    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    /// Returns the tenant identifier authorized for this caller.
    #[must_use]
    pub fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Returns the authenticated user or subject identifier.
    #[must_use]
    pub fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// Returns the caller's display name for attribution in transcript entries.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// Returns the session identifier this principal is authorized to target.
    #[must_use]
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Reports whether this principal may issue mutating commands against the session.
    #[must_use]
    pub const fn may_command(&self) -> bool {
        self.may_command
    }

    /// Builds a human [`allen_types::session::MessageOrigin`] attributed to this principal.
    #[must_use]
    pub fn message_origin(&self) -> allen_types::session::MessageOrigin {
        allen_types::session::MessageOrigin::Human {
            user_id: self.subject.as_str().to_owned(),
            display_name: self.display_name.clone(),
        }
    }
}

/// Snapshot of mutable session authority state checked during [`preflight`].
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CurrentAuthority {
    /// Current scope, owner lease, revision, selected leaf, and policy digest.
    pub guard: CommandGuard,
    /// Names of capabilities currently enabled on this session.
    pub capabilities: Vec<String>,
    /// Active approval request awaiting a decision, if any.
    pub approval: Option<WireApprovalBinding>,
    /// Active question dialog and its question definitions, if any.
    pub dialog: Option<(DialogBinding, Vec<Question>)>,
    /// Current SHA-256 digest of the profile's `settings.json`.
    pub settings_revision: Digest,
    /// Monotonic counter incremented on every saved draft edit.
    pub draft_revision: Counter,
    /// Command ID of the currently active user turn, if a turn is running.
    #[serde(default)]
    pub user_run_id: Option<CommandId>,
    /// Whether a priority stop has already been requested for the active turn.
    pub stop_requested: bool,
    /// Current execution phase of the session runtime.
    pub phase: RuntimePhase,
}

/// Admission priority assigned by [`preflight`] to an accepted command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionClass {
    /// Standard command queued and processed in revision order.
    Ordinary,
    /// Cancellation command that bypasses queued ordinary work.
    PriorityStop,
}

/// Reason why [`preflight`] rejected a [`CommandEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Caller lacks command permission or targeted a different tenant or session.
    Forbidden,
    /// Command protocol version does not equal [`VERSION`].
    Version,
    /// Session does not currently expose the capability required by the command body.
    Capability,
    /// Command's expected [`Scope`] no longer matches [`CurrentAuthority::guard`].
    StaleScope,
    /// Command's expected [`OwnerLease`] no longer matches the active session owner.
    StaleOwner,
    /// Command's expected [`CommandGuard`] revision, leaf, or policy digest is stale.
    Revision,
    /// Approval decision does not match the active approval binding or a stop was requested.
    StaleApproval,
    /// Dialog answer does not match the active dialog binding or a stop was requested.
    StaleDialog,
    /// Setting update carried an outdated `settings_revision` digest.
    SettingsRevision,
    /// Draft save carried an outdated `draft_revision` counter.
    DraftRevision,
    /// Dialog answers omitted a question, duplicated a question ID, or chose a disallowed option.
    InvalidAnswers,
    /// Priority stop targeted a session whose runtime phase is [`RuntimePhase::Idle`].
    NotRunning,
    /// Priority stop named a `expected_user_run_id` that does not match [`CurrentAuthority::user_run_id`].
    StaleUserRun,
}

/// Returns `true` for commands that must succeed during live streaming without
/// demanding exact per-token `revision` or `selected_leaf` equality.
fn is_revision_tolerant_command(body: &CommandBody) -> bool {
    matches!(
        body,
        CommandBody::Submit {
            behavior: WireInputBehavior::Steer | WireInputBehavior::FollowUp,
            ..
        } | CommandBody::TakeControl
            | CommandBody::ReleaseControl
            | CommandBody::AppendNote { .. }
            | CommandBody::NativeControl(NativeControl::ClearQueue)
    )
}

/// Validates authorization, protocol version, capabilities, and optimistic guards for `command`.
///
/// Passing [`preflight`] does not durably admit the command; the persistence layer repeats
/// all mutable checks inside its own atomic SQLite transaction before issuing a receipt.
///
/// # Errors
///
/// Returns the specific [`Refusal`] variant explaining which guard or permission failed.
///
/// # Examples
///
/// ```
/// use allen_protocol::contracts::*;
/// use allen_protocol::sha256_digest;
/// use allen_protocol::admission::{AdmissionClass, AuthenticatedClient, CurrentAuthority, preflight};
///
/// let session_id = SessionId::new("sess-1").unwrap();
/// let principal = AuthenticatedClient::for_local_owner(session_id.clone()).unwrap();
/// let guard = CommandGuard {
///     scope: Scope {
///         tenant_id: TenantId::new("local").unwrap(),
///         instance_id: InstanceId::new("inst-1").unwrap(),
///         session_id,
///         branch_epoch: BranchEpoch::new("b-1").unwrap(),
///         activity_epoch: ActivityEpoch::new("a-1").unwrap(),
///         work_id: None,
///     },
///     owner: OwnerLease {
///         owner_id: OwnerId::new("owner-1").unwrap(),
///         lease_id: LeaseId::new("lease-1").unwrap(),
///         fence: Counter(1),
///     },
///     revision: Counter(1),
///     selected_leaf: None,
///     policy_digest: sha256_digest(b"policy"),
/// };
/// let authority = CurrentAuthority {
///     guard: guard.clone(),
///     capabilities: vec!["submit".to_owned()],
///     approval: None,
///     dialog: None,
///     settings_revision: sha256_digest(b"{}"),
///     draft_revision: Counter(0),
///     user_run_id: None,
///     stop_requested: false,
///     phase: RuntimePhase::Idle,
/// };
/// let envelope = CommandEnvelope {
///     version: VERSION,
///     client_id: ClientId::new("cli-1").unwrap(),
///     command_id: CommandId::new("cmd-1").unwrap(),
///     expected: guard,
///     body: CommandBody::Submit {
///         text: "Run unit tests".to_owned(),
///         behavior: WireInputBehavior::Start,
///     },
/// };
/// assert_eq!(preflight(&principal, &envelope, &authority), Ok(AdmissionClass::Ordinary));
/// ```
pub fn preflight(
    principal: &AuthenticatedClient,
    command: &CommandEnvelope,
    current: &CurrentAuthority,
) -> Result<AdmissionClass, Refusal> {
    if !principal.may_command()
        || principal.tenant_id() != &current.guard.scope.tenant_id
        || principal.session_id() != &current.guard.scope.session_id
    {
        return Err(Refusal::Forbidden);
    }
    if command.version != VERSION {
        return Err(Refusal::Version);
    }
    let revision_tolerant = is_revision_tolerant_command(&command.body);
    if revision_tolerant {
        if command.expected.scope.tenant_id != current.guard.scope.tenant_id
            || command.expected.scope.session_id != current.guard.scope.session_id
        {
            return Err(Refusal::StaleScope);
        }
        if command.expected.owner.fence != current.guard.owner.fence {
            return Err(Refusal::StaleOwner);
        }
    } else {
        if command.expected.scope != current.guard.scope {
            return Err(Refusal::StaleScope);
        }
        if command.expected.owner != current.guard.owner {
            return Err(Refusal::StaleOwner);
        }
    }
    let required: &[&str] = match &command.body {
        CommandBody::OpenSession => &["session_open"],
        CommandBody::PriorityStop { .. } => &["priority_stop"],
        CommandBody::DecideApproval { .. } => &["approval"],
        CommandBody::AnswerDialog { .. } => &["dialogs"],
        // Two honest channels apply a setting: the authority's profile resolver
        // (`settings`, true before any worker exists) and a bound native console
        // (`native_controls`). Either one admits the control.
        CommandBody::NativeControl(NativeControl::Setting { .. }) => {
            &["settings", "native_controls"]
        }
        CommandBody::NativeControl(_) => &["native_controls"],
        CommandBody::SaveDraft { .. } => &["durable_drafts"],
        CommandBody::Submit { .. }
        | CommandBody::TakeControl
        | CommandBody::ReleaseControl
        | CommandBody::AppendNote { .. } => &["submit"],
        CommandBody::CloseSession => &["session_close"],
    };
    if !required.is_empty()
        && !required
            .iter()
            .any(|name| current.capabilities.iter().any(|held| held == name))
    {
        return Err(Refusal::Capability);
    }
    if let CommandBody::PriorityStop {
        expected_user_run_id,
    } = &command.body
    {
        if expected_user_run_id != &current.user_run_id {
            return Err(Refusal::StaleUserRun);
        }
        if matches!(current.phase, RuntimePhase::Idle) {
            return Err(Refusal::NotRunning);
        }
        // Still exact scope/owner; output-only revisions do not delay cancellation.
        return Ok(AdmissionClass::PriorityStop);
    }
    if !revision_tolerant && command.expected != current.guard {
        return Err(Refusal::Revision);
    }
    match &command.body {
        CommandBody::DecideApproval { binding, .. } => {
            if current.stop_requested
                || current.approval.as_ref() != Some(binding)
                || binding.guard.scope != current.guard.scope
                || binding.guard.owner != current.guard.owner
                || binding.guard.policy_digest != current.guard.policy_digest
            {
                return Err(Refusal::StaleApproval);
            }
        }
        CommandBody::AnswerDialog { binding, answers } => {
            let Some((expected, questions)) = &current.dialog else {
                return Err(Refusal::StaleDialog);
            };
            if current.stop_requested
                || binding != expected
                || binding.guard.scope != current.guard.scope
                || binding.guard.owner != current.guard.owner
                || binding.guard.policy_digest != current.guard.policy_digest
            {
                return Err(Refusal::StaleDialog);
            }
            if answers.len() != questions.len()
                || questions.iter().any(|q| {
                    let matching: Vec<_> =
                        answers.iter().filter(|a| a.question_id == q.id).collect();
                    matching.len() != 1
                        || (!q.allow_other && !q.options.contains(&matching[0].value))
                })
            {
                return Err(Refusal::InvalidAnswers);
            }
        }
        CommandBody::NativeControl(NativeControl::Setting {
            settings_revision, ..
        }) if *settings_revision != current.settings_revision => {
            return Err(Refusal::SettingsRevision);
        }
        CommandBody::SaveDraft { draft_revision, .. }
            if *draft_revision != current.draft_revision =>
        {
            return Err(Refusal::DraftRevision);
        }
        _ => {}
    }
    Ok(AdmissionClass::Ordinary)
}

/// Authenticated trigger payload requesting headless session work without a live human client.
#[derive(Clone, Debug)]
pub struct HeadlessTrigger {
    /// Unique identifier for this trigger event.
    pub trigger_id: TriggerId,
    /// Tenant owning the target workspace.
    pub tenant_id: TenantId,
    /// Approved workspace identifier where the triggered work runs.
    pub workspace_id: WorkspaceId,
    /// SHA-256 digest of the immutable trigger request payload.
    pub immutable_request_digest: Digest,
    /// SHA-256 digest of the policy ceiling governing the triggered session.
    pub policy_digest: Digest,
}

/// Ingress port that authenticates and prepares [`HeadlessTrigger`] requests.
///
/// Trigger sources authenticate independently; plain text from a trigger payload never
/// mints a human approval or dialog answer.
pub trait TriggerIngress: Send + Sync {
    /// Records an authenticated [`HeadlessTrigger`] and returns its [`WireCommandReceipt`].
    ///
    /// # Errors
    ///
    /// Returns an error string if the trigger fails authentication, policy checks, or persistence.
    fn prepare(&self, trigger: HeadlessTrigger) -> Result<WireCommandReceipt, String>;
}

/// Reports whether a session runtime has both settled natively and confirmed cleanup of all effects.
///
/// Individual stream signals such as turn completion, abort acknowledgment, or socket close
/// do not satisfy this predicate while [`RuntimeView::unresolved_effects`] is non-empty or
/// [`RuntimeView::cleanup_confirmed`] is `false`.
pub fn can_report_complete(runtime: &RuntimeView) -> bool {
    runtime.native_settled && runtime.cleanup_confirmed && runtime.unresolved_effects.is_empty()
}
