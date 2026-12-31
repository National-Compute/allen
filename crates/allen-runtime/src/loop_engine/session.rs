//! Interactive session actor loop (`serve_session`) and single-shot runner (`run_once`).

use super::SessionRuntime;
use super::helpers::{
    QueuedSubmission, SessionState, ToolFailureTracker, UNTRUSTED_TAINT_CUSTOM_TYPE,
    committed_tokens_for_run, is_untrusted_tainted_from_branch, latest_allowed_tools_from_branch,
    latest_model_from_branch, latest_thinking_from_branch, now_ms, terminal_status_for_stop_reason,
    trailing_unresolved_tool_calls, try_next_command_id, try_next_entry_id,
};
use crate::events::{RunOutcome, RuntimeEvent};
use crate::options::{PromptPrefix, RuntimeOptions};
use crate::turn_fsm::TurnStopReason;
use allen_model::provider::{CachePolicy, CacheWarmingMode};
use allen_model::transports::{CacheWarmDecision, evaluate_cache_warm};
use allen_policy::spend::BudgetSnapshot;
use allen_store::{
    AgentStore, EffectTransition, LeaseToken, LoadedBranch, PendingCommandReceipt, StepCommit,
    StoreError, TerminalRunStatus,
};
use allen_types::journal::EffectEvent;
use allen_types::lifecycle::{
    CommandSettlement, SessionLifecycleEvent, SessionLifecycleState, SteerPolicy, SubmitAdmission,
    TurnState, classify_submit, transition_session_lifecycle,
};
use allen_types::money::MicroUsd;
use allen_types::session::{
    ContentBlock, ControlAction, InputBehavior, SessionCommand, SessionCommandBody, SessionEntry,
    SessionEntryPayload,
};
use std::collections::VecDeque;
use std::time::Instant;
use tokio::sync::{mpsc, watch};

impl<S: AgentStore + 'static> SessionRuntime<S> {
    /// Runs the interactive session actor loop until the `commands` channel closes or a
    /// [`SessionCommandBody::Close`] command settles, discarding the final [`RunOutcome`].
    ///
    /// Delegates directly to [`Self::serve_session_with_outcome`].
    ///
    /// # Errors
    ///
    /// Returns any [`StoreError`] raised while loading the branch, running startup crash
    /// recovery, looking up command receipts, committing steps, or finishing the run (including
    /// [`StoreError::StaleFence`] if another worker acquires the session lease).
    pub async fn serve_session(
        &self,
        lease: LeaseToken,
        prompt: PromptPrefix,
        options: RuntimeOptions,
        commands: mpsc::Receiver<SessionCommand>,
        cancel: watch::Receiver<bool>,
    ) -> Result<(), StoreError> {
        let _ = self
            .serve_session_with_outcome(lease, prompt, options, commands, cancel)
            .await?;
        Ok(())
    }

    /// Runs the interactive session actor loop and returns the last [`RunOutcome`] produced by
    /// a submitted turn, or `None` if no turn ran before the channel closed or closed cleanly.
    ///
    /// On startup, this method loads the active branch and run spend, replays durable
    /// `ModelChange`, `ThinkingChange`, and `allen:allowed_tools:v1` entries, reconciles any
    /// orphaned `Claimed` effects into `Unknown` alongside synthetic `ToolResult` entries for
    /// trailing unresolved `ToolCall`s, and starts the optional [`crate::LeaseHeartbeat`]
    /// background task. While serving commands, it deduplicates
    /// [`CommandId`](allen_types::ids::CommandId) receipts, enforces optional
    /// [`SessionRevision`](allen_types::ids::SessionRevision) compare-and-swap checks, routes live
    /// `Steer`/`FollowUp`/`PriorityStop`/`ClearQueue` commands during turns, handles
    /// `DecideApproval` and `AnswerDialog` human pauses, and warms idle prompt caches when
    /// [`crate::IdleCacheWarm`] is configured.
    ///
    /// # Errors
    ///
    /// Returns any [`StoreError`] raised by the backing [`AgentStore`] during branch load,
    /// spend summation, crash recovery, receipt lookup, step commit, or run finalization
    /// (including [`StoreError::StaleFence`] when the lease fence is superseded).
    #[tracing::instrument(
        name = "allen_runtime.serve_session",
        skip_all,
        fields(tenant = lease.tenant_id().as_str(), session = lease.session_id().as_str(), run = lease.run_id().as_str())
    )]
    pub async fn serve_session_with_outcome(
        &self,
        lease: LeaseToken,
        prompt: PromptPrefix,
        options: RuntimeOptions,
        mut commands: mpsc::Receiver<SessionCommand>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Option<RunOutcome>, StoreError> {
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

        let initial_lifecycle = if branch.is_empty() {
            SessionLifecycleState::Draft
        } else {
            SessionLifecycleState::Ready(TurnState::Idle)
        };
        let committed_tokens = committed_tokens_for_run(&branch, lease.run_id());
        let branch_tainted = is_untrusted_tainted_from_branch(&branch);
        let mut state = SessionState {
            session_id: lease.session_id().clone(),
            lifecycle: initial_lifecycle,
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

        // Replay durable model, thinking, and tool allowlist state so restarted or recycled
        // runtimes preserve exact session configuration.
        let initial_allowed_tools = self.tools.allowed_names();
        if let Some(model_id) = latest_model_from_branch(&state.branch) {
            state.model_id = model_id;
        }
        if let Some(level) = latest_thinking_from_branch(&state.branch) {
            state.thinking_level = level;
        }
        if initial_allowed_tools.is_none()
            && let Some(allowed) = latest_allowed_tools_from_branch(&state.branch)
        {
            self.tools.set_allowed_names(Some(allowed));
        }

        // Reconcile any pre-crash orphaned `Claimed` effects into `Unknown` AND pair any trailing
        // unresolved `ToolCall`s with synthetic error `ToolResult` entries atomically before admitting commands.
        let orphaned = self
            .store
            .list_claimed_effects(lease.tenant_id(), lease.run_id())
            .await?;
        let unresolved_calls = trailing_unresolved_tool_calls(&state.branch);
        if !orphaned.is_empty() || !unresolved_calls.is_empty() {
            let mut rec_step = StepCommit::empty(state.revision);
            let mut ids = Vec::with_capacity(orphaned.len());
            for eff in orphaned {
                ids.push(eff.effect_id.as_str().to_owned());
                rec_step.effect_transitions.push(EffectTransition {
                    effect_id: eff.effect_id,
                    event: EffectEvent::RecoverCrash,
                    result_digest: Some("reconciled_on_startup".to_owned()),
                });
            }
            let mut parent = state.last_entry_id();
            let mut recovered_entries = Vec::new();
            let mut unresolved_ids = Vec::with_capacity(unresolved_calls.len());
            for (call_id, tool_name) in unresolved_calls {
                unresolved_ids.push(call_id.clone());
                let entry = SessionEntry {
                    tenant_id: lease.tenant_id().clone(),
                    session_id: lease.session_id().clone(),
                    entry_id: try_next_entry_id()?,
                    parent_entry_id: parent,
                    run_id: Some(lease.run_id().clone()),
                    created_at_ms: now_ms(),
                    payload: SessionEntryPayload::ToolResult {
                        call_id,
                        tool_name,
                        output_text:
                            "tool interrupted by runtime crash or restart before completion"
                                .to_owned(),
                        is_error: true,
                        truncated: false,
                    },
                };
                parent = Some(entry.entry_id.clone());
                rec_step.entries.push(entry.clone());
                recovered_entries.push(entry);
            }
            let audit_entry = SessionEntry {
                tenant_id: lease.tenant_id().clone(),
                session_id: lease.session_id().clone(),
                entry_id: try_next_entry_id()?,
                parent_entry_id: parent,
                run_id: Some(lease.run_id().clone()),
                created_at_ms: now_ms(),
                payload: SessionEntryPayload::Custom {
                    custom_type: "allen:crash_recovery:v1".to_owned(),
                    payload: serde_json::json!({
                        "reconciled_effects": ids,
                        "reconciled_tool_calls": unresolved_ids,
                    }),
                },
            };
            rec_step.entries.push(audit_entry.clone());
            recovered_entries.push(audit_entry);
            let committed = self.store.commit_step(&lease, rec_step).await?;
            state.revision = committed.new_revision;
            state.epochs = committed.epochs;
            state.branch.extend(recovered_entries);
            state.tainted_by_untrusted_input =
                options.initially_tainted || is_untrusted_tainted_from_branch(&state.branch);
        }

        if options.initially_tainted && !branch_tainted {
            let mut taint_step = StepCommit::empty(state.revision);
            let taint_entry = SessionEntry {
                tenant_id: lease.tenant_id().clone(),
                session_id: lease.session_id().clone(),
                entry_id: try_next_entry_id()?,
                parent_entry_id: state.last_entry_id(),
                run_id: Some(lease.run_id().clone()),
                created_at_ms: now_ms(),
                payload: SessionEntryPayload::Custom {
                    custom_type: UNTRUSTED_TAINT_CUSTOM_TYPE.to_owned(),
                    payload: serde_json::json!({
                        "tainted": true,
                        "source": "initial_context",
                    }),
                },
            };
            taint_step.entries.push(taint_entry.clone());
            let committed = self.store.commit_step(&lease, taint_step).await?;
            state.revision = committed.new_revision;
            state.epochs = committed.epochs;
            state.branch.push(taint_entry);
        }

        // Optional scoped background lease-renewal heartbeat that cancels active work immediately on StaleFence.
        let (effective_cancel, _bg_guard) =
            self.spawn_lease_heartbeat(&lease, options.lease_heartbeat, cancel);

        let mut deferred_commands: VecDeque<SessionCommand> = VecDeque::new();
        let mut pending_followups: VecDeque<QueuedSubmission> = VecDeque::new();
        let mut last_activity = Instant::now();

        loop {
            let idle_warm = options.idle_cache_warm.as_ref().filter(|_| {
                matches!(
                    options.provider_policy.cache,
                    CachePolicy::Enabled {
                        warming: CacheWarmingMode::Idle,
                        ..
                    }
                )
            });
            let cmd = if let Some(c) = deferred_commands.pop_front() {
                c
            } else if let Some(warm) = idle_warm {
                let mut warm_timer = tokio::time::interval(warm.poll_interval.get());
                warm_timer.tick().await;
                loop {
                    tokio::select! {
                        maybe_cmd = commands.recv() => {
                            match maybe_cmd {
                                Some(c) => break c,
                                None => return Ok(state.last_outcome),
                            }
                        }
                        _ = warm_timer.tick() => {
                            if state.lifecycle == SessionLifecycleState::Ready(TurnState::Idle)
                                && evaluate_cache_warm(
                                    options.provider_policy.cache,
                                    last_activity.elapsed(),
                                    false,
                                ) == CacheWarmDecision::WarmNow
                            {
                                warm.hook.on_warm(lease.session_id(), &state.model_id).await;
                                last_activity = Instant::now();
                            }
                        }
                    }
                }
            } else {
                match commands.recv().await {
                    Some(c) => c,
                    None => break,
                }
            };
            last_activity = Instant::now();

            // Idempotent receipt deduplication: if this CommandId was already committed, emit its receipt and skip.
            if let Some(existing) = self
                .store
                .lookup_receipt(lease.tenant_id(), lease.session_id(), &cmd.command_id)
                .await?
            {
                self.events.emit(RuntimeEvent::CommandSettled {
                    command_id: existing.command_id,
                    settlement: existing.settlement,
                    revision: existing.resulting_revision,
                });
                continue;
            }

            // Optional client optimistic CAS check.
            if let Some(expected) = cmd.expected_revision
                && expected != state.revision
            {
                let payload = serde_json::json!({
                    "error": "revision_conflict",
                    "expected": expected.as_u64(),
                    "actual": state.revision.as_u64()
                });
                self.commit_rejection(&lease, &mut state, cmd.command_id, payload)
                    .await?;
                continue;
            }

            match cmd.body {
                SessionCommandBody::OpenAndConfigure { controls } => {
                    if state.lifecycle == SessionLifecycleState::Closed {
                        self.commit_rejection(
                            &lease,
                            &mut state,
                            cmd.command_id,
                            serde_json::json!({"error": "session_closed"}),
                        )
                        .await?;
                        continue;
                    }
                    if state.lifecycle == SessionLifecycleState::Draft {
                        state.lifecycle = transition_session_lifecycle(
                            state.lifecycle,
                            SessionLifecycleEvent::BeginOpen,
                        )
                        .map_err(|e| StoreError::Backend(e.to_string()))?;
                        self.emit_lifecycle(&state);
                        state.lifecycle = transition_session_lifecycle(
                            state.lifecycle,
                            SessionLifecycleEvent::OpenSucceeded,
                        )
                        .map_err(|e| StoreError::Backend(e.to_string()))?;
                    }

                    let mut step = StepCommit::empty(state.revision);
                    let mut parent = state.last_entry_id();
                    for control in controls {
                        if let Some(entry) = self
                            .apply_control_action(
                                &lease,
                                &mut state,
                                &options,
                                control,
                                parent.clone(),
                            )
                            .await?
                        {
                            parent = Some(entry.entry_id.clone());
                            step.entries.push(entry);
                        }
                    }
                    step.receipt = Some(PendingCommandReceipt {
                        command_id: cmd.command_id.clone(),
                        settlement: CommandSettlement::Completed,
                        payload_json: serde_json::json!({"opened": true}),
                    });

                    let committed = self.store.commit_step(&lease, step.clone()).await?;
                    state.revision = committed.new_revision;
                    state.epochs = committed.epochs;
                    state.branch.extend(step.entries);
                    self.emit_lifecycle(&state);
                    self.events.emit(RuntimeEvent::CommandSettled {
                        command_id: cmd.command_id,
                        settlement: CommandSettlement::Completed,
                        revision: state.revision,
                    });
                }

                SessionCommandBody::ApplyControl { control } => {
                    let prev = state.lifecycle;
                    if prev != SessionLifecycleState::Ready(TurnState::Idle) {
                        self.commit_rejection(
                            &lease,
                            &mut state,
                            cmd.command_id,
                            serde_json::json!({"error": "session_not_idle"}),
                        )
                        .await?;
                        continue;
                    }
                    state.lifecycle = transition_session_lifecycle(
                        state.lifecycle,
                        SessionLifecycleEvent::BeginControl,
                    )
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
                    self.emit_lifecycle(&state);

                    let is_compact = matches!(control, ControlAction::Compact { .. });
                    let mut step = StepCommit::empty(state.revision);
                    let parent = state.last_entry_id();
                    let compacted = if let Some(entry) = self
                        .apply_control_action(&lease, &mut state, &options, control, parent)
                        .await?
                    {
                        step.entries.push(entry);
                        is_compact
                    } else {
                        false
                    };
                    let payload_json = if is_compact {
                        serde_json::json!({"applied": true, "compacted": compacted})
                    } else {
                        serde_json::json!({"applied": true})
                    };
                    step.receipt = Some(PendingCommandReceipt {
                        command_id: cmd.command_id.clone(),
                        settlement: CommandSettlement::Completed,
                        payload_json,
                    });
                    let committed = self.store.commit_step(&lease, step.clone()).await?;
                    state.revision = committed.new_revision;
                    state.epochs = committed.epochs;
                    state.branch.extend(step.entries);

                    state.lifecycle = transition_session_lifecycle(
                        state.lifecycle,
                        SessionLifecycleEvent::ControlSettled,
                    )
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
                    self.emit_lifecycle(&state);
                    self.events.emit(RuntimeEvent::CommandSettled {
                        command_id: cmd.command_id,
                        settlement: CommandSettlement::Completed,
                        revision: state.revision,
                    });
                }

                SessionCommandBody::SwitchLeaf { target_entry_id } => {
                    if state.lifecycle != SessionLifecycleState::Ready(TurnState::Idle) {
                        self.commit_rejection(
                            &lease,
                            &mut state,
                            cmd.command_id,
                            serde_json::json!({"error": "session_not_idle"}),
                        )
                        .await?;
                        continue;
                    }
                    let mut step = StepCommit::empty(state.revision);
                    step.new_leaf = Some(target_entry_id);
                    step.bump_branch_epoch = true;
                    step.receipt = Some(PendingCommandReceipt {
                        command_id: cmd.command_id.clone(),
                        settlement: CommandSettlement::Completed,
                        payload_json: serde_json::json!({"switched": true}),
                    });
                    let committed = self.store.commit_step(&lease, step).await?;
                    let LoadedBranch {
                        revision: rev,
                        epochs,
                        entries: reloaded,
                    } = self
                        .store
                        .load_branch(lease.tenant_id(), lease.session_id(), None)
                        .await?;
                    state.revision = committed.new_revision.max(rev);
                    state.epochs = epochs;
                    state.branch = reloaded;
                    state.tool_failures = ToolFailureTracker::default();
                    state.tainted_by_untrusted_input = options.initially_tainted
                        || is_untrusted_tainted_from_branch(&state.branch);
                    state.model_id = latest_model_from_branch(&state.branch)
                        .unwrap_or_else(|| options.model_id.clone());
                    state.thinking_level = latest_thinking_from_branch(&state.branch)
                        .unwrap_or(options.thinking_level);
                    self.tools
                        .set_allowed_names(if initial_allowed_tools.is_some() {
                            initial_allowed_tools.clone()
                        } else {
                            latest_allowed_tools_from_branch(&state.branch)
                        });
                    self.emit_lifecycle(&state);
                    self.events.emit(RuntimeEvent::CommandSettled {
                        command_id: cmd.command_id,
                        settlement: CommandSettlement::Completed,
                        revision: state.revision,
                    });
                }

                SessionCommandBody::DecideApproval { actor_id, .. }
                | SessionCommandBody::AnswerDialog { actor_id, .. } => {
                    // Outside an active turn the session is never in `TurnState::Waiting`.
                    let payload = if actor_id.trim().is_empty() {
                        serde_json::json!({"error": "empty_actor_id"})
                    } else {
                        serde_json::json!({
                            "error": "not_waiting_for_human",
                            "lifecycle": state.lifecycle
                        })
                    };
                    self.commit_rejection(&lease, &mut state, cmd.command_id, payload)
                        .await?;
                }

                SessionCommandBody::ClearQueue => {
                    if state.lifecycle == SessionLifecycleState::Closed {
                        self.commit_rejection(
                            &lease,
                            &mut state,
                            cmd.command_id,
                            serde_json::json!({"error": "session_closed"}),
                        )
                        .await?;
                        continue;
                    }
                    let cleared_followups = pending_followups.len();
                    for sub in pending_followups.drain(..) {
                        self.commit_rejection(
                            &lease,
                            &mut state,
                            sub.command_id,
                            serde_json::json!({"error": "queue_cleared"}),
                        )
                        .await?;
                    }
                    self.commit_clear_queue_receipt(
                        &lease,
                        &mut state,
                        cmd.command_id,
                        0,
                        cleared_followups,
                    )
                    .await?;
                }

                SessionCommandBody::Submit { behavior, blocks } => {
                    let steer_policy = match behavior {
                        InputBehavior::Start => SteerPolicy::Disallow,
                        InputBehavior::Steer | InputBehavior::FollowUp => SteerPolicy::Allow,
                    };
                    match classify_submit(state.lifecycle, steer_policy) {
                        SubmitAdmission::StartTurn => {
                            state.tool_failures = ToolFailureTracker::default();
                            let outcome = self
                                .execute_turn_loop(
                                    &lease,
                                    &prompt,
                                    &options,
                                    &mut state,
                                    cmd.command_id,
                                    cmd.origin,
                                    behavior,
                                    blocks,
                                    &mut commands,
                                    &mut deferred_commands,
                                    &mut pending_followups,
                                    &effective_cancel,
                                )
                                .await?;
                            state.last_outcome = Some(outcome);

                            // Automatically execute any queued FollowUp turns after clean completion.
                            while matches!(
                                state.last_outcome.as_ref().map(|o| o.stop_reason),
                                Some(
                                    TurnStopReason::Completed
                                        | TurnStopReason::CompletedAfterFinalTurn
                                )
                            ) && !*effective_cancel.borrow()
                            {
                                let Some(followup) = pending_followups.pop_front() else {
                                    break;
                                };
                                if let Some(existing) = self
                                    .store
                                    .lookup_receipt(
                                        lease.tenant_id(),
                                        lease.session_id(),
                                        &followup.command_id,
                                    )
                                    .await?
                                {
                                    self.events.emit(RuntimeEvent::CommandSettled {
                                        command_id: existing.command_id,
                                        settlement: existing.settlement,
                                        revision: existing.resulting_revision,
                                    });
                                    continue;
                                }
                                if let Some(expected) = followup.expected_revision
                                    && expected != state.revision
                                {
                                    let payload = serde_json::json!({
                                        "error": "revision_conflict",
                                        "expected": expected.as_u64(),
                                        "actual": state.revision.as_u64()
                                    });
                                    self.commit_rejection(
                                        &lease,
                                        &mut state,
                                        followup.command_id,
                                        payload,
                                    )
                                    .await?;
                                    continue;
                                }
                                let next_outcome = self
                                    .execute_turn_loop(
                                        &lease,
                                        &prompt,
                                        &options,
                                        &mut state,
                                        followup.command_id,
                                        followup.origin,
                                        InputBehavior::FollowUp,
                                        followup.blocks,
                                        &mut commands,
                                        &mut deferred_commands,
                                        &mut pending_followups,
                                        &effective_cancel,
                                    )
                                    .await?;
                                state.last_outcome = Some(next_outcome);
                            }
                            // Drain and reject any queued FollowUps left behind after an abnormal
                            // turn exit (ProviderFatalError, MaxTurns, HardBudgetLimit, WallClockLimit,
                            // or cancel) so they never strand in Prepared or fire as zombie turns later.
                            while let Some(dropped) = pending_followups.pop_front() {
                                let payload = serde_json::json!({
                                    "error": "followup_aborted_after_turn_failure",
                                    "stop_reason": format!(
                                        "{:?}",
                                        state.last_outcome.as_ref().map(|o| o.stop_reason)
                                    ),
                                });
                                self.commit_rejection(
                                    &lease,
                                    &mut state,
                                    dropped.command_id,
                                    payload,
                                )
                                .await?;
                            }
                        }
                        SubmitAdmission::WaitForLifecycleSettlement
                        | SubmitAdmission::RejectBusy
                        | SubmitAdmission::RejectClosed
                        | SubmitAdmission::SteerActiveTurn => {
                            let payload = serde_json::json!({
                                "error": "submit_refused",
                                "lifecycle": state.lifecycle
                            });
                            self.commit_rejection(&lease, &mut state, cmd.command_id, payload)
                                .await?;
                        }
                    }
                }

                SessionCommandBody::PriorityStop { .. } => {
                    for sub in pending_followups.drain(..) {
                        self.commit_rejection(
                            &lease,
                            &mut state,
                            sub.command_id,
                            serde_json::json!({"error": "cancelled"}),
                        )
                        .await?;
                    }
                    let mut step = StepCommit::empty(state.revision);
                    step.receipt = Some(PendingCommandReceipt {
                        command_id: cmd.command_id.clone(),
                        settlement: CommandSettlement::Completed,
                        payload_json: serde_json::json!({"stopped": true}),
                    });
                    let committed = self.store.commit_step(&lease, step).await?;
                    state.revision = committed.new_revision;
                    state.epochs = committed.epochs;
                    self.events.emit(RuntimeEvent::CommandSettled {
                        command_id: cmd.command_id,
                        settlement: CommandSettlement::Completed,
                        revision: state.revision,
                    });
                }

                SessionCommandBody::Close => {
                    for sub in pending_followups.drain(..) {
                        self.commit_rejection(
                            &lease,
                            &mut state,
                            sub.command_id,
                            serde_json::json!({"error": "session_closed"}),
                        )
                        .await?;
                    }
                    if matches!(
                        state.lifecycle,
                        SessionLifecycleState::Draft
                            | SessionLifecycleState::Ready(TurnState::Idle)
                    ) {
                        state.lifecycle = transition_session_lifecycle(
                            state.lifecycle,
                            SessionLifecycleEvent::Close,
                        )
                        .map_err(|e| StoreError::Backend(e.to_string()))?;
                    }
                    let (mut final_status, mut summary_code) = state.last_outcome.as_ref().map_or(
                        (TerminalRunStatus::Completed, None),
                        |o| {
                            (
                                terminal_status_for_stop_reason(o.stop_reason),
                                Some(o.stop_reason.as_str()),
                            )
                        },
                    );
                    // A managed child is a bounded independent result, not just
                    // a successfully processed Submit command. Preserve the
                    // exact final assistant entry and classify its terminal
                    // event before the store atomically settles the lease.
                    if state.branch.first().is_some_and(|e|matches!(&e.payload,SessionEntryPayload::Custom{custom_type,..} if custom_type==allen_store::children::CHILD_JOB_ENTRY)){
                        match state.last_outcome.as_ref().map(|o|o.stop_reason){
                            Some(TurnStopReason::Completed|TurnStopReason::CompletedAfterFinalTurn)=>{
                                if let Err(reason)=allen_store::children::complete_child_answer(&state.branch,lease.run_id()){
                                    final_status=TerminalRunStatus::Failed;
                                    summary_code=Some(reason);
                                }
                            }
                            Some(TurnStopReason::HardBudgetLimit|TurnStopReason::WallClockLimit|TurnStopReason::MaxTurns)=>final_status=TerminalRunStatus::Parked,
                            None=>{final_status=TerminalRunStatus::Failed;summary_code=Some("child_output_missing");}
                            _=>{}
                        }
                    }
                    self.store
                        .finish_run(&lease, final_status, summary_code)
                        .await?;
                    self.emit_lifecycle(&state);
                    self.events.emit(RuntimeEvent::CommandSettled {
                        command_id: cmd.command_id,
                        settlement: CommandSettlement::Completed,
                        revision: state.revision,
                    });
                    break;
                }
            }
        }

        Ok(state.last_outcome)
    }

    /// Executes a single-shot batch prompt on a leased session and closes the run cleanly.
    ///
    /// Internally enqueues `OpenAndConfigure`, `Submit { behavior: InputBehavior::Start, .. }`,
    /// and `Close` commands into [`Self::serve_session_with_outcome`], returning the resulting
    /// [`RunOutcome`]. If `cancel` is already set before the turn starts, returns a cancelled
    /// [`RunOutcome`] with zero turns.
    ///
    /// # Errors
    ///
    /// Returns any [`StoreError`] propagated from [`Self::serve_session_with_outcome`] (such as
    /// [`StoreError::StaleFence`] or backend persistence errors).
    #[tracing::instrument(
        name = "allen_runtime.run_once",
        skip_all,
        fields(
            tenant = lease.tenant_id().as_str(),
            session = lease.session_id().as_str(),
            run = lease.run_id().as_str(),
            model = %options.model_id,
            protocol = ?options.protocol
        )
    )]
    pub async fn run_once(
        &self,
        lease: LeaseToken,
        prompt: PromptPrefix,
        initial_prompt: Vec<ContentBlock>,
        options: RuntimeOptions,
        cancel: watch::Receiver<bool>,
    ) -> Result<RunOutcome, StoreError> {
        let (tx, rx) = mpsc::channel(8);
        tx.send(SessionCommand {
            command_id: try_next_command_id("cmd-open")?,
            expected_revision: None,
            origin: None,
            body: SessionCommandBody::OpenAndConfigure {
                controls: Vec::new(),
            },
        })
        .await
        .map_err(|_| StoreError::Backend("command channel closed".to_owned()))?;
        tx.send(SessionCommand {
            command_id: try_next_command_id("cmd-submit")?,
            expected_revision: None,
            origin: None,
            body: SessionCommandBody::Submit {
                behavior: InputBehavior::Start,
                blocks: initial_prompt,
            },
        })
        .await
        .map_err(|_| StoreError::Backend("command channel closed".to_owned()))?;
        tx.send(SessionCommand {
            command_id: try_next_command_id("cmd-close")?,
            expected_revision: None,
            origin: None,
            body: SessionCommandBody::Close,
        })
        .await
        .map_err(|_| StoreError::Backend("command channel closed".to_owned()))?;
        drop(tx);

        let outcome = self
            .serve_session_with_outcome(lease, prompt, options.clone(), rx, cancel)
            .await?;
        Ok(outcome.unwrap_or_else(|| {
            let (cost, tokens) = options
                .external_spend
                .as_ref()
                .map_or((MicroUsd::ZERO, 0), |l| l.totals());
            RunOutcome {
                stop_reason: TurnStopReason::Cancelled,
                final_response: None,
                budget: BudgetSnapshot::evaluate(cost, MicroUsd::ZERO, tokens, options.limits),
                turns: 0,
                blank_restarts: 0,
            }
        }))
    }
}
