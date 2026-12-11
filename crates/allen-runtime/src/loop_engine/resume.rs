//! Durable run resumption from committed store state and background lease heartbeats.

use super::SessionRuntime;
use super::helpers::{
    AbortOnDrop, LiveQueues, QueuedSubmission, SessionState, ToolFailureTracker,
    committed_tokens_for_run, latest_allowed_tools_from_branch, latest_model_from_branch,
    latest_substantive_tail, latest_thinking_from_branch, parse_persisted_stop_reason,
    terminal_status_for_stop_reason, trailing_unresolved_tool_calls_with_args,
    turns_since_latest_user_message,
};
use crate::events::{RunOutcome, RuntimeEvent};
use crate::hooks::AnswerCheckVerdict;
use crate::options::{LeaseHeartbeat, PromptPrefix, RuntimeOptions};
use crate::turn_fsm::TurnStopReason;
use allen_model::provider::CompletionResponse;
use allen_store::{AgentStore, LeaseToken, LoadedBranch, StoreError, TerminalRunStatus};
use allen_types::lifecycle::{SessionLifecycleState, TurnState};
use allen_types::session::{ContentBlock, SessionCommand, SessionEntryPayload};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

impl<S: AgentStore + 'static> SessionRuntime<S> {
    /// Resumes an interrupted durable run directly from committed [`AgentStore`] state without
    /// duplicating the triggering `UserMessage`.
    ///
    /// After a worker crashes mid-run and another replica reclaims the lease (for example via
    /// [`allen_store::LeaseStore::reclaim_expired_run`] or
    /// [`allen_store::LeaseStore::recover_expired_run`]), `resume_from_store`:
    ///
    /// 1. Loads the committed session branch and run spend from `store`.
    /// 2. Fails closed with [`StoreError::Backend`] if any `EffectState::Unknown` or
    ///    `EffectState::Claimed` effects remain unreconciled for `lease.run_id()`, or if the
    ///    session branch is empty.
    /// 3. Hydrates `model_id`, `thinking_level`, allowed tools, committed spend/tokens, and
    ///    `turns_completed` since the latest `UserMessage`.
    /// 4. Inspects the tail of the committed branch:
    ///    - If the last `AssistantTurn` has unresolved `ToolCall` blocks (and zero `Unknown`
    ///      effects remain), executes only those missing tool calls and continues the turn loop.
    ///    - If the last substantive entry is a complete `AssistantTurn` with no pending tool
    ///      calls that passes [`FinalAnswerCheck`](crate::hooks::FinalAnswerCheck) (when configured), finalizes the run and
    ///      returns [`TurnStopReason::Completed`] without making another model call.
    ///    - Otherwise (`UserMessage` or `ToolResult` tail), continues directly at the next model
    ///      turn.
    /// 5. Preserves [`allen_types::ids::OwnerFence`] checks on every `commit_step`, optional
    ///    [`crate::LeaseHeartbeat`], and final [`allen_store::LeaseStore::finish_run`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] when unreconciled `Unknown` or `Claimed` effects exist or
    /// the session branch is empty, [`StoreError::StaleFence`] if `lease` was superseded, or any
    /// underlying persistence [`StoreError`].
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_model::provider::{CompletionResponse, ScriptedProvider, StopReason, WireProtocol};
    /// use allen_policy::policy::{Allowlist, EffectClass, ExecutionRole, PolicyCeiling, StaticPolicyGate};
    /// use allen_runtime::turn_fsm::TurnStopReason;
    /// use allen_runtime::{PromptPrefix, RuntimeOptions, SessionRuntime};
    /// use allen_runtime::tools::StaticToolRegistry;
    /// use allen_store::{CommandStore, InMemoryStore, LeaseStore, OwnerId, SessionStore, StepCommit};
    /// use allen_types::ids::{EntryId, SessionId, SessionRevision, TenantId};
    /// use allen_types::money::TokenUsage;
    /// use allen_types::session::{ContentBlock, SessionEntry, SessionEntryPayload};
    /// use std::sync::Arc;
    /// use std::time::Duration;
    /// use tokio::sync::watch;
    ///
    /// # tokio::runtime::Runtime::new().unwrap().block_on(async {
    /// let store = Arc::new(InMemoryStore::new());
    /// let tenant = TenantId::try_new("org:demo").unwrap();
    /// let session = SessionId::try_new("sess:resume-doc").unwrap();
    /// store.create_session(&tenant, &session, None).await.unwrap();
    ///
    /// // Worker A commits a UserMessage and dies before calling the model.
    /// let lease_a = store
    ///     .acquire_session_lease(&tenant, &session, &OwnerId::try_new("w-a").unwrap(), Duration::from_secs(30))
    ///     .await
    ///     .unwrap();
    /// let mut step = StepCommit::empty(SessionRevision::INITIAL);
    /// step.entries.push(SessionEntry {
    ///     tenant_id: tenant.clone(),
    ///     session_id: session.clone(),
    ///     entry_id: EntryId::try_new("entry:u1").unwrap(),
    ///     parent_entry_id: None,
    ///     run_id: Some(lease_a.run_id().clone()),
    ///     created_at_ms: 1_000,
    ///     payload: SessionEntryPayload::UserMessage {
    ///         blocks: vec![ContentBlock::text("Continue the audit.")],
    ///         origin: None,
    ///         delivery: None,
    ///     },
    /// });
    /// store.commit_step(&lease_a, step).await.unwrap();
    ///
    /// // Worker B takes over the run and resumes from durable state.
    /// let lease_b = store
    ///     .force_recover_run(&tenant, lease_a.run_id(), &OwnerId::try_new("w-b").unwrap(), Duration::from_secs(30))
    ///     .await
    ///     .unwrap();
    /// let provider = Arc::new(ScriptedProvider::new());
    /// provider.push_response(CompletionResponse {
    ///     content: vec![ContentBlock::text("Audit resumed and complete.")],
    ///     stop_reason: StopReason::Stop,
    ///     usage: TokenUsage::default(),
    ///     reported_cost: None,
    ///     answering_provider: Some("anthropic".into()),
    ///     model_id: "claude-sonnet-4-5".into(),
    /// });
    /// let ceiling = PolicyCeiling::try_new(
    ///     ExecutionRole::Auditor,
    ///     vec![EffectClass::ReadFs],
    ///     Allowlist::deny_all(),
    ///     Allowlist::Any,
    ///     Allowlist::deny_all(),
    ///     None,
    ///     0,
    /// )
    /// .unwrap();
    /// let runtime = SessionRuntime::builder(
    ///     Arc::clone(&store),
    ///     provider,
    ///     Arc::new(StaticPolicyGate::new(ceiling, 1)),
    ///     Arc::new(StaticToolRegistry::try_new(vec![]).unwrap()),
    /// )
    /// .build();
    ///
    /// let (_tx, cancel) = watch::channel(false);
    /// let out = runtime
    ///     .resume_from_store(
    ///         lease_b,
    ///         PromptPrefix::stable_only("You are an auditor."),
    ///         RuntimeOptions::new("claude-sonnet-4-5", WireProtocol::AnthropicMessages),
    ///         cancel,
    ///     )
    ///     .await
    ///     .unwrap();
    /// assert_eq!(out.stop_reason, TurnStopReason::Completed);
    /// assert_eq!(out.turns, 1);
    /// # });
    /// ```
    #[tracing::instrument(
        name = "allen_runtime.resume_from_store",
        skip_all,
        fields(tenant = lease.tenant_id().as_str(), session = lease.session_id().as_str(), run = lease.run_id().as_str())
    )]
    pub async fn resume_from_store(
        &self,
        lease: LeaseToken,
        prompt: PromptPrefix,
        options: RuntimeOptions,
        cancel: watch::Receiver<bool>,
    ) -> Result<RunOutcome, StoreError> {
        let LoadedBranch {
            revision,
            epochs,
            entries: branch,
        } = self
            .store
            .load_branch(lease.tenant_id(), lease.session_id(), None)
            .await?;
        let committed_cost = self
            .store
            .sum_run_spend(lease.tenant_id(), lease.run_id())
            .await?;

        // Fail closed until every Unknown (or Claimed) effect for this run is reconciled.
        let unknown_effects = self
            .store
            .list_unknown_effects(lease.tenant_id(), lease.run_id())
            .await?;
        if !unknown_effects.is_empty() {
            return Err(StoreError::Backend(format!(
                "cannot resume run {}: {} unreconciled Unknown effect(s) remain",
                lease.run_id(),
                unknown_effects.len()
            )));
        }
        let claimed_effects = self
            .store
            .list_claimed_effects(lease.tenant_id(), lease.run_id())
            .await?;
        if !claimed_effects.is_empty() {
            return Err(StoreError::Backend(format!(
                "cannot resume run {}: {} unreconciled Claimed effect(s) remain",
                lease.run_id(),
                claimed_effects.len()
            )));
        }
        if branch.is_empty() {
            return Err(StoreError::Backend(format!(
                "cannot resume run {}: session branch has no committed entries",
                lease.run_id()
            )));
        }

        let turns_completed = turns_since_latest_user_message(&branch);
        let committed_tokens = committed_tokens_for_run(&branch, lease.run_id());
        let branch_tainted = super::helpers::is_untrusted_tainted_from_branch(&branch);

        let mut state = SessionState {
            session_id: lease.session_id().clone(),
            lifecycle: SessionLifecycleState::Ready(TurnState::Running),
            revision,
            epochs,
            branch,
            model_id: options.model_id.clone(),
            thinking_level: options.thinking_level,
            committed_cost,
            committed_tokens,
            last_outcome: None,
            tool_failures: ToolFailureTracker::default(),
            tainted_by_untrusted_input: options.initially_tainted || branch_tainted,
        };

        if let Some(ref ledger) = options.external_spend {
            ledger.sync_session_committed_for(
                state.session_id.as_str(),
                state.committed_cost,
                state.committed_tokens,
            );
        }

        if let Some(model_id) = latest_model_from_branch(&state.branch) {
            state.model_id = model_id;
        }
        if let Some(level) = latest_thinking_from_branch(&state.branch) {
            state.thinking_level = level;
        }
        if self.tools.allowed_names().is_none()
            && let Some(allowed) = latest_allowed_tools_from_branch(&state.branch)
        {
            self.tools.set_allowed_names(Some(allowed));
        }

        let (effective_cancel, _bg_guard) =
            self.spawn_lease_heartbeat(&lease, options.lease_heartbeat, cancel);

        let pending_tool_calls = trailing_unresolved_tool_calls_with_args(&state.branch);
        if pending_tool_calls.is_empty()
            && let Some(SessionEntryPayload::AssistantTurn {
                model_id,
                provider,
                blocks,
                stop_reason,
                usage,
                cost,
                ..
            }) = latest_substantive_tail(&state.branch)
        {
            let resp = CompletionResponse {
                content: blocks.clone(),
                stop_reason: parse_persisted_stop_reason(stop_reason),
                usage: *usage,
                reported_cost: Some(*cost),
                answering_provider: provider.clone(),
                model_id: model_id.clone(),
            };
            let retry_prompt = match &self.final_check {
                Some(check) => match check.check(&resp) {
                    AnswerCheckVerdict::Complete => None,
                    AnswerCheckVerdict::RetryWithPrompt(msg) => Some(msg),
                },
                None => None,
            };
            if let Some(msg) = retry_prompt {
                self.append_user_message(
                    &lease,
                    &mut state,
                    vec![ContentBlock::text(msg)],
                    None,
                    None,
                )
                .await?;
            } else {
                let final_budget =
                    state.budget_snapshot(options.limits, options.external_spend.as_deref());
                self.store
                    .finish_run(&lease, TerminalRunStatus::Completed, None)
                    .await?;
                self.events.emit(RuntimeEvent::RunCompleted {
                    stop_reason: TurnStopReason::Completed,
                    turns: turns_completed,
                    budget: final_budget,
                });
                return Ok(RunOutcome {
                    stop_reason: TurnStopReason::Completed,
                    final_response: Some(resp),
                    budget: final_budget,
                    turns: turns_completed,
                    blank_restarts: 0,
                });
            }
        }

        let (_tx, mut commands) = mpsc::channel::<SessionCommand>(1);
        let mut deferred_commands: VecDeque<SessionCommand> = VecDeque::new();
        let mut pending_followups: VecDeque<QueuedSubmission> = VecDeque::new();
        let mut live = LiveQueues {
            pending_steers: VecDeque::new(),
            pending_followups: &mut pending_followups,
            pending_stop_commands: Vec::new(),
            pending_clear_commands: Vec::new(),
            queued_rejections: Vec::new(),
        };

        let res = self
            .run_turn_loop_body(
                &lease,
                &prompt,
                &options,
                &mut state,
                turns_completed,
                pending_tool_calls,
                &mut commands,
                &mut deferred_commands,
                &mut live,
                &effective_cancel,
            )
            .await?;

        let final_budget = state.budget_snapshot(options.limits, options.external_spend.as_deref());
        let final_status = terminal_status_for_stop_reason(res.stop_reason);
        self.store.finish_run(&lease, final_status, None).await?;
        self.events.emit(RuntimeEvent::RunCompleted {
            stop_reason: res.stop_reason,
            turns: res.turns_completed,
            budget: final_budget,
        });

        Ok(RunOutcome {
            stop_reason: res.stop_reason,
            final_response: res.last_response,
            budget: final_budget,
            turns: res.turns_completed,
            blank_restarts: res.blank_restarts,
        })
    }

    pub(super) fn spawn_lease_heartbeat(
        &self,
        lease: &LeaseToken,
        heartbeat: Option<LeaseHeartbeat>,
        cancel: watch::Receiver<bool>,
    ) -> (watch::Receiver<bool>, AbortOnDrop) {
        let mut bg_tasks = Vec::new();
        let effective_cancel = if let Some(heartbeat) = heartbeat {
            let (merged_tx, merged_rx) = watch::channel(*cancel.borrow());
            let mut ext_rx = cancel.clone();
            let fwd_tx = merged_tx.clone();
            bg_tasks.push(tokio::spawn(async move {
                while ext_rx.changed().await.is_ok() {
                    if *ext_rx.borrow() {
                        let _ = fwd_tx.send(true);
                        break;
                    }
                }
            }));
            let store_hb = Arc::clone(&self.store);
            let lease_hb = lease.clone();
            let interval_hb = heartbeat.interval().get();
            let ttl_hb = heartbeat.ttl().get();
            bg_tasks.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval_hb);
                ticker.tick().await; // skip immediate tick
                loop {
                    ticker.tick().await;
                    if let Err(StoreError::StaleFence { .. }) =
                        store_hb.renew_lease(&lease_hb, ttl_hb).await
                    {
                        let _ = merged_tx.send(true);
                        break;
                    }
                }
            }));
            merged_rx
        } else {
            cancel
        };
        (effective_cancel, AbortOnDrop(bg_tasks))
    }
}
