//! Human approval/dialog pauses and parallel/sequential tool batch execution.

use super::SessionRuntime;
use super::helpers::{
    LOOP_GUARD_CUSTOM_TYPE, LiveQueues, QueuedSubmission, SessionState,
    UNTRUSTED_TAINT_CUSTOM_TYPE, is_untrusted_source_tool, next_id, now_ms, try_next_effect_id,
    try_next_entry_id,
};
use crate::events::RuntimeEvent;
use crate::hooks::{ToolCallContext, ToolLoopGuardContext, ToolResultContext};
use crate::options::{LoopGuardAction, RuntimeOptions};
use crate::tools::{ExecutionMode, ToolOutput};
use allen_policy::policy::EffectClass;
use allen_store::{
    AgentStore, EffectTransition, LeaseToken, NewEffect, PendingCommandReceipt, StepCommit,
    StoreError,
};
use allen_types::ids::EffectId;
use allen_types::journal::EffectEvent;
use allen_types::lifecycle::{
    CommandSettlement, SessionLifecycleEvent, transition_session_lifecycle,
};
use allen_types::session::{
    ApprovalBinding, InputBehavior, SessionCommand, SessionCommandBody, SessionEntry,
    SessionEntryPayload,
};
use futures_util::future::join_all;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

pub(super) struct ToolBatchOutcome {
    pub(super) loop_guard_triggered: Option<(LoopGuardAction, String)>,
}

impl<S: AgentStore + 'static> SessionRuntime<S> {
    #[allow(clippy::too_many_arguments)]
    async fn wait_for_approval(
        &self,
        lease: &LeaseToken,
        state: &mut SessionState,
        binding: ApprovalBinding,
        summary: String,
        commands: &mut mpsc::Receiver<SessionCommand>,
        deferred_commands: &mut VecDeque<SessionCommand>,
        cancel_watch: &mut watch::Receiver<bool>,
        stop_requested: &mut bool,
        turn_cancel_tx: &watch::Sender<bool>,
        live: &mut LiveQueues<'_>,
    ) -> Result<bool, StoreError> {
        state.lifecycle =
            transition_session_lifecycle(state.lifecycle, SessionLifecycleEvent::AwaitHuman)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        self.emit_lifecycle(state);
        self.events.emit(RuntimeEvent::ApprovalRequested {
            binding: binding.clone(),
            summary,
        });

        let mut cancel_closed = false;
        loop {
            tokio::select! {
                biased;
                changed = cancel_watch.changed(), if !cancel_closed => {
                    match changed {
                        Ok(()) if *cancel_watch.borrow() => {
                            *stop_requested = true;
                            let _ = turn_cancel_tx.send(true);
                            self.transition_to_stopping(state)?;
                            return Ok(false);
                        }
                        Ok(()) => {}
                        Err(_) => cancel_closed = true,
                    }
                }
                maybe_cmd = commands.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        *stop_requested = true;
                        let _ = turn_cancel_tx.send(true);
                        self.transition_to_stopping(state)?;
                        return Ok(false);
                    };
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
                    if let Some(expected) = cmd.expected_revision
                        && expected != state.revision
                    {
                        let payload = serde_json::json!({
                            "error": "revision_conflict",
                            "expected": expected.as_u64(),
                            "actual": state.revision.as_u64()
                        });
                        self.commit_rejection(lease, state, cmd.command_id, payload)
                            .await?;
                        continue;
                    }
                    match cmd.body {
                        SessionCommandBody::DecideApproval {
                            binding: got,
                            actor_id,
                            approved,
                            note,
                        } => {
                            if actor_id.trim().is_empty() {
                                self.commit_rejection(
                                    lease,
                                    state,
                                    cmd.command_id,
                                    serde_json::json!({"error": "empty_actor_id"}),
                                )
                                .await?;
                                continue;
                            }
                            if got.approval_id != binding.approval_id
                                || got.action_sha256 != binding.action_sha256
                            {
                                self.commit_rejection(
                                    lease,
                                    state,
                                    cmd.command_id,
                                    serde_json::json!({"error": "approval_binding_mismatch"}),
                                )
                                .await?;
                                continue;
                            }
                            let entry = SessionEntry {
                                tenant_id: lease.tenant_id().clone(),
                                session_id: lease.session_id().clone(),
                                entry_id: try_next_entry_id()?,
                                parent_entry_id: state.last_entry_id(),
                                run_id: Some(lease.run_id().clone()),
                                created_at_ms: now_ms(),
                                payload: SessionEntryPayload::HumanApproval {
                                    binding: got,
                                    actor_id,
                                    approved,
                                    note,
                                },
                            };
                            let mut step = StepCommit::empty(state.revision);
                            step.entries.push(entry.clone());
                            step.receipt = Some(PendingCommandReceipt {
                                command_id: cmd.command_id.clone(),
                                settlement: CommandSettlement::Completed,
                                payload_json: serde_json::json!({"approved": approved}),
                            });
                            let committed = self.store.commit_step(lease, step).await?;
                            state.revision = committed.new_revision;
                            state.epochs = committed.epochs;
                            state.branch.push(entry);
                            state.lifecycle = transition_session_lifecycle(
                                state.lifecycle,
                                SessionLifecycleEvent::HumanResponded,
                            )
                            .map_err(|e| StoreError::Backend(e.to_string()))?;
                            self.emit_lifecycle(state);
                            self.events.emit(RuntimeEvent::CommandSettled {
                                command_id: cmd.command_id,
                                settlement: CommandSettlement::Completed,
                                revision: state.revision,
                            });
                            return Ok(approved);
                        }
                        SessionCommandBody::AnswerDialog { actor_id, .. } => {
                            let payload = if actor_id.trim().is_empty() {
                                serde_json::json!({"error": "empty_actor_id"})
                            } else {
                                serde_json::json!({"error": "not_waiting_for_dialog"})
                            };
                            self.commit_rejection(lease, state, cmd.command_id, payload)
                                .await?;
                        }
                        SessionCommandBody::PriorityStop { .. } => {
                            *stop_requested = true;
                            let _ = turn_cancel_tx.send(true);
                            live.pending_stop_commands.push(cmd.command_id);
                            self.transition_to_stopping(state)?;
                            return Ok(false);
                        }
                        SessionCommandBody::ClearQueue => {
                            let cleared_steers = live.pending_steers.len();
                            let cleared_followups = live.pending_followups.len();
                            for sub in live.pending_steers.drain(..) {
                                self.commit_rejection(
                                    lease,
                                    state,
                                    sub.command_id,
                                    serde_json::json!({"error": "queue_cleared"}),
                                )
                                .await?;
                            }
                            for sub in live.pending_followups.drain(..) {
                                self.commit_rejection(
                                    lease,
                                    state,
                                    sub.command_id,
                                    serde_json::json!({"error": "queue_cleared"}),
                                )
                                .await?;
                            }
                            self.commit_clear_queue_receipt(
                                lease,
                                state,
                                cmd.command_id,
                                cleared_steers,
                                cleared_followups,
                            )
                            .await?;
                        }
                        SessionCommandBody::Submit { behavior, blocks } => match behavior {
                            InputBehavior::Start => {
                                self.commit_rejection(
                                    lease,
                                    state,
                                    cmd.command_id,
                                    serde_json::json!({
                                        "error": "submit_refused",
                                        "lifecycle": state.lifecycle
                                    }),
                                )
                                .await?;
                            }
                            InputBehavior::Steer => {
                                live.pending_steers.push_back(QueuedSubmission {
                                    command_id: cmd.command_id,
                                    expected_revision: cmd.expected_revision,
                                    origin: cmd.origin,
                                    blocks,
                                });
                            }
                            InputBehavior::FollowUp => {
                                live.pending_followups.push_back(QueuedSubmission {
                                    command_id: cmd.command_id,
                                    expected_revision: cmd.expected_revision,
                                    origin: cmd.origin,
                                    blocks,
                                });
                            }
                        },
                        _ => deferred_commands.push_back(cmd),
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn wait_for_dialog(
        &self,
        lease: &LeaseToken,
        state: &mut SessionState,
        dialog_id: String,
        payload: serde_json::Value,
        commands: &mut mpsc::Receiver<SessionCommand>,
        deferred_commands: &mut VecDeque<SessionCommand>,
        cancel_watch: &mut watch::Receiver<bool>,
        stop_requested: &mut bool,
        turn_cancel_tx: &watch::Sender<bool>,
        live: &mut LiveQueues<'_>,
    ) -> Result<Option<serde_json::Value>, StoreError> {
        let prompt_entry = SessionEntry {
            tenant_id: lease.tenant_id().clone(),
            session_id: lease.session_id().clone(),
            entry_id: try_next_entry_id()?,
            parent_entry_id: state.last_entry_id(),
            run_id: Some(lease.run_id().clone()),
            created_at_ms: now_ms(),
            payload: SessionEntryPayload::DialogPrompt {
                dialog_id: dialog_id.clone(),
                payload: payload.clone(),
            },
        };
        let mut pstep = StepCommit::empty(state.revision);
        pstep.entries.push(prompt_entry.clone());
        let committed = self.store.commit_step(lease, pstep).await?;
        state.revision = committed.new_revision;
        state.epochs = committed.epochs;
        state.branch.push(prompt_entry);

        state.lifecycle =
            transition_session_lifecycle(state.lifecycle, SessionLifecycleEvent::AwaitHuman)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        self.emit_lifecycle(state);
        self.events.emit(RuntimeEvent::DialogRequested {
            dialog_id: dialog_id.clone(),
            payload,
        });

        let mut cancel_closed = false;
        loop {
            tokio::select! {
                biased;
                changed = cancel_watch.changed(), if !cancel_closed => {
                    match changed {
                        Ok(()) if *cancel_watch.borrow() => {
                            *stop_requested = true;
                            let _ = turn_cancel_tx.send(true);
                            self.transition_to_stopping(state)?;
                            return Ok(None);
                        }
                        Ok(()) => {}
                        Err(_) => cancel_closed = true,
                    }
                }
                maybe_cmd = commands.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        *stop_requested = true;
                        let _ = turn_cancel_tx.send(true);
                        self.transition_to_stopping(state)?;
                        return Ok(None);
                    };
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
                    if let Some(expected) = cmd.expected_revision
                        && expected != state.revision
                    {
                        let payload = serde_json::json!({
                            "error": "revision_conflict",
                            "expected": expected.as_u64(),
                            "actual": state.revision.as_u64()
                        });
                        self.commit_rejection(lease, state, cmd.command_id, payload)
                            .await?;
                        continue;
                    }
                    match cmd.body {
                        SessionCommandBody::AnswerDialog {
                            dialog_id: got_id,
                            actor_id,
                            payload: answer,
                        } => {
                            if actor_id.trim().is_empty() {
                                self.commit_rejection(
                                    lease,
                                    state,
                                    cmd.command_id,
                                    serde_json::json!({"error": "empty_actor_id"}),
                                )
                                .await?;
                                continue;
                            }
                            if got_id != dialog_id {
                                self.commit_rejection(
                                    lease,
                                    state,
                                    cmd.command_id,
                                    serde_json::json!({"error": "dialog_id_mismatch"}),
                                )
                                .await?;
                                continue;
                            }
                            let entry = SessionEntry {
                                tenant_id: lease.tenant_id().clone(),
                                session_id: lease.session_id().clone(),
                                entry_id: try_next_entry_id()?,
                                parent_entry_id: state.last_entry_id(),
                                run_id: Some(lease.run_id().clone()),
                                created_at_ms: now_ms(),
                                payload: SessionEntryPayload::DialogAnswer {
                                    dialog_id: got_id,
                                    actor_id,
                                    payload: answer.clone(),
                                },
                            };
                            let mut step = StepCommit::empty(state.revision);
                            step.entries.push(entry.clone());
                            step.receipt = Some(PendingCommandReceipt {
                                command_id: cmd.command_id.clone(),
                                settlement: CommandSettlement::Completed,
                                payload_json: serde_json::json!({"answered": true}),
                            });
                            let committed = self.store.commit_step(lease, step).await?;
                            state.revision = committed.new_revision;
                            state.epochs = committed.epochs;
                            state.branch.push(entry);
                            state.lifecycle = transition_session_lifecycle(
                                state.lifecycle,
                                SessionLifecycleEvent::HumanResponded,
                            )
                            .map_err(|e| StoreError::Backend(e.to_string()))?;
                            self.emit_lifecycle(state);
                            self.events.emit(RuntimeEvent::CommandSettled {
                                command_id: cmd.command_id,
                                settlement: CommandSettlement::Completed,
                                revision: state.revision,
                            });
                            return Ok(Some(answer));
                        }
                        SessionCommandBody::DecideApproval { actor_id, .. } => {
                            let payload = if actor_id.trim().is_empty() {
                                serde_json::json!({"error": "empty_actor_id"})
                            } else {
                                serde_json::json!({"error": "not_waiting_for_approval"})
                            };
                            self.commit_rejection(lease, state, cmd.command_id, payload)
                                .await?;
                        }
                        SessionCommandBody::PriorityStop { .. } => {
                            *stop_requested = true;
                            let _ = turn_cancel_tx.send(true);
                            live.pending_stop_commands.push(cmd.command_id);
                            self.transition_to_stopping(state)?;
                            return Ok(None);
                        }
                        SessionCommandBody::ClearQueue => {
                            let cleared_steers = live.pending_steers.len();
                            let cleared_followups = live.pending_followups.len();
                            for sub in live.pending_steers.drain(..) {
                                self.commit_rejection(
                                    lease,
                                    state,
                                    sub.command_id,
                                    serde_json::json!({"error": "queue_cleared"}),
                                )
                                .await?;
                            }
                            for sub in live.pending_followups.drain(..) {
                                self.commit_rejection(
                                    lease,
                                    state,
                                    sub.command_id,
                                    serde_json::json!({"error": "queue_cleared"}),
                                )
                                .await?;
                            }
                            self.commit_clear_queue_receipt(
                                lease,
                                state,
                                cmd.command_id,
                                cleared_steers,
                                cleared_followups,
                            )
                            .await?;
                        }
                        SessionCommandBody::Submit { behavior, blocks } => match behavior {
                            InputBehavior::Start => {
                                self.commit_rejection(
                                    lease,
                                    state,
                                    cmd.command_id,
                                    serde_json::json!({
                                        "error": "submit_refused",
                                        "lifecycle": state.lifecycle
                                    }),
                                )
                                .await?;
                            }
                            InputBehavior::Steer => {
                                live.pending_steers.push_back(QueuedSubmission {
                                    command_id: cmd.command_id,
                                    expected_revision: cmd.expected_revision,
                                    origin: cmd.origin,
                                    blocks,
                                });
                            }
                            InputBehavior::FollowUp => {
                                live.pending_followups.push_back(QueuedSubmission {
                                    command_id: cmd.command_id,
                                    expected_revision: cmd.expected_revision,
                                    origin: cmd.origin,
                                    blocks,
                                });
                            }
                        },
                        _ => deferred_commands.push_back(cmd),
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(
        name = "allen_runtime.execute_tool_batch",
        skip_all,
        fields(session = lease.session_id().as_str(), batch_len = tool_calls.len())
    )]
    pub(super) async fn execute_tool_batch(
        &self,
        lease: &LeaseToken,
        options: &RuntimeOptions,
        state: &mut SessionState,
        tool_calls: &[(String, String, serde_json::Value)],
        commands: &mut mpsc::Receiver<SessionCommand>,
        deferred_commands: &mut VecDeque<SessionCommand>,
        cancel_watch: &mut watch::Receiver<bool>,
        stop_requested: &mut bool,
        turn_cancel_tx: &watch::Sender<bool>,
        turn_cancel_rx: &watch::Receiver<bool>,
        live: &mut LiveQueues<'_>,
    ) -> Result<ToolBatchOutcome, StoreError> {
        // Prepare and claim effects before executing tools; skip remaining unstarted calls
        // immediately if a user Steer is already pending.
        let mut prepared = Vec::with_capacity(tool_calls.len());
        let mut immediate_outputs: Vec<(String, String, ToolOutput)> = Vec::new();
        let mut effective_tainted = state.tainted_by_untrusted_input;
        let mut batch_introduces_taint = false;

        for (idx, (call_id, tool_name, args)) in tool_calls.iter().enumerate() {
            if !live.pending_steers.is_empty() {
                immediate_outputs.push((
                    call_id.clone(),
                    tool_name.clone(),
                    ToolOutput::err("skipped due to user steer"),
                ));
                continue;
            }

            // Optional structured human dialog tool (`Running -> Waiting -> Running`).
            if options.dialog_tool_name.as_deref() == Some(tool_name.as_str()) {
                let Some(tool) = self.tools.lookup(tool_name) else {
                    immediate_outputs.push((
                        call_id.clone(),
                        tool_name.clone(),
                        ToolOutput::err(format!("unknown or disallowed tool: {tool_name}")),
                    ));
                    continue;
                };
                match tool.describe(args) {
                    Ok(action) => {
                        if let Err(err) = self.gate.authorize(&action) {
                            immediate_outputs.push((
                                call_id.clone(),
                                tool_name.clone(),
                                ToolOutput::err(format!("policy denied: {err}")),
                            ));
                            continue;
                        }
                    }
                    Err(err) => {
                        immediate_outputs.push((
                            call_id.clone(),
                            tool_name.clone(),
                            ToolOutput::err(format!("invalid arguments: {err}")),
                        ));
                        continue;
                    }
                }
                if !options.runtime_hooks.is_empty() {
                    let hook_ctx = ToolCallContext {
                        session_id: lease.session_id(),
                        call_id,
                        tool_name,
                        arguments: args,
                    };
                    for hook in &options.runtime_hooks {
                        hook.on_before_tool_call(&hook_ctx);
                    }
                }
                let dialog_id = next_id("dlg");
                let answer = self
                    .wait_for_dialog(
                        lease,
                        state,
                        dialog_id,
                        args.clone(),
                        commands,
                        deferred_commands,
                        cancel_watch,
                        stop_requested,
                        turn_cancel_tx,
                        live,
                    )
                    .await?;
                let out = match answer {
                    Some(v) => ToolOutput::ok(v.to_string(), false),
                    None => ToolOutput::err(
                        "dialog_unavailable: No answer was received (the question dialog was cancelled or timed out). Do not assume the user declined; report the open question clearly instead of retrying.",
                    ),
                };
                immediate_outputs.push((call_id.clone(), tool_name.clone(), out));
                if *stop_requested {
                    // Drain any already-prepared (not yet claimed) and remaining unstarted calls
                    // into immediate_outputs so every ToolCall receives a durable ToolResult.
                    for (p_call_id, p_tool_name, _, _, _) in prepared.drain(..) {
                        immediate_outputs.push((
                            p_call_id,
                            p_tool_name,
                            ToolOutput::err("tool skipped: cancelled"),
                        ));
                    }
                    for (rem_call_id, rem_tool_name, _) in &tool_calls[idx + 1..] {
                        immediate_outputs.push((
                            rem_call_id.clone(),
                            rem_tool_name.clone(),
                            ToolOutput::err("tool skipped: cancelled"),
                        ));
                    }
                    break;
                }
                continue;
            }

            let eff_id = try_next_effect_id()?;
            let tool_opt = self.tools.lookup(tool_name);
            let mut auth_result = if !args.is_object() {
                Err("invalid arguments: tool arguments must be a valid JSON object".to_owned())
            } else {
                match tool_opt {
                    None => Err(format!("unknown or disallowed tool: {tool_name}")),
                    Some(ref tool) => match tool.describe(args) {
                        Ok(action) => match self.gate.authorize(&action) {
                            Ok(permit) => Ok((Arc::clone(tool), action, permit)),
                            Err(err) => Err(format!("policy denied: {err}")),
                        },
                        Err(err) => Err(format!("invalid arguments: {err}")),
                    },
                }
            };

            // Optional mid-turn human approval gate (`Running -> Waiting -> Running`) plus
            // mandatory monotonic untrusted-input taint escalation on `EffectClass::NetworkWrite`.
            //
            // Evaluate this call against `effective_tainted` *before* letting an authorized
            // untrusted source tool taint subsequent calls in the same batch; an `mcp__*` write
            // call on a clean turn must not retroactively taint itself pre-execution.
            if let Ok((_, ref action, _)) = auth_result {
                let introduces_taint = is_untrusted_source_tool(tool_name, Some(action.effect()));
                let approval_summary = if options
                    .require_approval_for_effects
                    .contains(&action.effect())
                {
                    Some(format!(
                        "Approve {:?} via tool `{}` on {:?}",
                        action.effect(),
                        tool_name,
                        action.targets()
                    ))
                } else {
                    options
                        .approval_hook
                        .as_ref()
                        .and_then(|hook| {
                            hook.requires_approval_with_context(action, effective_tainted)
                        })
                        .or_else(|| {
                            if effective_tainted && action.effect() == EffectClass::NetworkWrite {
                                Some(format!(
                                    "Untrusted-input taint requires human approval for {:?} via tool `{}` on {:?}",
                                    action.effect(),
                                    tool_name,
                                    action.targets()
                                ))
                            } else {
                                None
                            }
                        })
                };
                if let Some(summary) = approval_summary {
                    let binding = ApprovalBinding {
                        approval_id: next_id("appr"),
                        request_revision: state.revision,
                        action_sha256: action.action_sha256().to_owned(),
                    };
                    let approved = self
                        .wait_for_approval(
                            lease,
                            state,
                            binding,
                            summary,
                            commands,
                            deferred_commands,
                            cancel_watch,
                            stop_requested,
                            turn_cancel_tx,
                            live,
                        )
                        .await?;
                    if *stop_requested {
                        for (p_call_id, p_tool_name, _, _, _) in prepared.drain(..) {
                            immediate_outputs.push((
                                p_call_id,
                                p_tool_name,
                                ToolOutput::err("tool skipped: cancelled"),
                            ));
                        }
                        immediate_outputs.push((
                            call_id.clone(),
                            tool_name.clone(),
                            ToolOutput::err("approval cancelled by stop"),
                        ));
                        for (rem_call_id, rem_tool_name, _) in &tool_calls[idx + 1..] {
                            immediate_outputs.push((
                                rem_call_id.clone(),
                                rem_tool_name.clone(),
                                ToolOutput::err("tool skipped: cancelled"),
                            ));
                        }
                        break;
                    }
                    if !approved {
                        auth_result = Err("approval denied by human".to_owned());
                    }
                }
                if auth_result.is_ok() && introduces_taint {
                    effective_tainted = true;
                    batch_introduces_taint = true;
                }
            }

            prepared.push((
                call_id.clone(),
                tool_name.clone(),
                args.clone(),
                eff_id,
                auth_result,
            ));
        }

        if !prepared.is_empty() {
            let mut claim_step = StepCommit::empty(state.revision);
            for (call_id, tool_name, _, eff_id, auth_result) in &prepared {
                let action_sha = match auth_result {
                    Ok((_, action, _)) => action.action_sha256().to_owned(),
                    Err(_) => format!("denied:{tool_name}:{call_id}"),
                };
                claim_step.prepare_effects.push(NewEffect {
                    effect_id: eff_id.clone(),
                    idempotency_key: format!("{}:{}:{call_id}", lease.run_id(), eff_id),
                    action_sha256: action_sha,
                });
                if auth_result.is_ok() {
                    claim_step.effect_transitions.push(EffectTransition {
                        effect_id: eff_id.clone(),
                        event: EffectEvent::Claim,
                        result_digest: None,
                    });
                } else {
                    claim_step.effect_transitions.push(EffectTransition {
                        effect_id: eff_id.clone(),
                        event: EffectEvent::FailBeforeDispatch,
                        result_digest: None,
                    });
                }
            }
            let committed_claim = self.store.commit_step(lease, claim_step).await?;
            state.revision = committed_claim.new_revision;
            state.epochs = committed_claim.epochs;
        }

        // Execute parallel-safe tools concurrently and sequential tools one-by-one,
        // checking for pending Steer / PriorityStop at every tool boundary so unstarted
        // tools are skipped cleanly on Steer while FollowUp never interrupts tool execution.
        let all_parallel = !batch_introduces_taint
            && prepared.iter().all(|(_, _, _, _, auth)| match auth {
                Ok((t, _, _)) => t.mode() == ExecutionMode::Parallel,
                Err(_) => true,
            });

        let outputs: Vec<(String, String, EffectId, bool, bool, ToolOutput)> = if all_parallel {
            if !live.pending_steers.is_empty() {
                prepared
                    .into_iter()
                    .map(|(call_id, tool_name, _, eff_id, auth)| {
                        (
                            call_id,
                            tool_name,
                            eff_id,
                            auth.is_ok(),
                            true,
                            ToolOutput::err("skipped due to user steer"),
                        )
                    })
                    .collect()
            } else {
                let gate_ref = Arc::clone(&self.gate);
                let events_ref = Arc::clone(&self.events);
                let hooks_ref = options.runtime_hooks.clone();
                let session_id_ref = lease.session_id().clone();
                let cancel_for_tools = turn_cancel_rx.clone();
                let run_tools_fut = async move {
                    let futs =
                        prepared
                            .into_iter()
                            .map(|(call_id, tool_name, args, eff_id, auth)| {
                                let gate = Arc::clone(&gate_ref);
                                let cancel_rx = cancel_for_tools.clone();
                                let events = Arc::clone(&events_ref);
                                let hooks = hooks_ref.clone();
                                let session_id = session_id_ref.clone();
                                async move {
                                    events.emit(RuntimeEvent::ToolStarted {
                                        call_id: call_id.clone(),
                                        tool_name: tool_name.clone(),
                                        input: args.clone(),
                                    });
                                    if !hooks.is_empty() {
                                        let hook_ctx = ToolCallContext {
                                            session_id: &session_id,
                                            call_id: &call_id,
                                            tool_name: &tool_name,
                                            arguments: &args,
                                        };
                                        for hook in &hooks {
                                            hook.on_before_tool_call(&hook_ctx);
                                        }
                                    }
                                    let (was_claimed, out) = match auth {
                                        Ok((tool, _, permit)) => (
                                            true,
                                            tracing::Instrument::instrument(
                                                tool.execute(args, permit, gate, cancel_rx),
                                                tracing::info_span!(
                                                    "allen_runtime.tool_call",
                                                    tool_name = %tool_name,
                                                    call_id = %call_id,
                                                    parallel = true
                                                ),
                                            )
                                            .await,
                                        ),
                                        Err(msg) => (false, ToolOutput::err(msg)),
                                    };
                                    events.emit(RuntimeEvent::ToolFinished {
                                        call_id: call_id.clone(),
                                        tool_name: tool_name.clone(),
                                        is_error: out.is_error(),
                                        output_text: out.text().to_owned(),
                                    });
                                    (call_id, tool_name, eff_id, was_claimed, false, out)
                                }
                            });
                    join_all(futs).await
                };

                tokio::pin!(run_tools_fut);
                let mut tool_cmds_closed = false;
                let mut tool_cancel_closed = false;
                loop {
                    tokio::select! {
                        biased;
                        res = &mut run_tools_fut => break res,
                        changed = cancel_watch.changed(), if !tool_cancel_closed => {
                            match changed {
                                Ok(()) if *cancel_watch.borrow() => {
                                    *stop_requested = true;
                                    let _ = turn_cancel_tx.send(true);
                                    self.transition_to_stopping(state)?;
                                }
                                Ok(()) => {}
                                Err(_) => tool_cancel_closed = true,
                            }
                        }
                        maybe_cmd = commands.recv(), if !tool_cmds_closed => {
                            match maybe_cmd {
                                Some(live_cmd) => {
                                    self.route_live_command(
                                        live_cmd,
                                        state,
                                        stop_requested,
                                        turn_cancel_tx,
                                        live,
                                        deferred_commands,
                                    )?;
                                }
                                None => tool_cmds_closed = true,
                            }
                        }
                    }
                }
            }
        } else {
            let mut results = Vec::with_capacity(prepared.len());
            for (call_id, tool_name, args, eff_id, auth) in prepared {
                while let Ok(live_cmd) = commands.try_recv() {
                    self.route_live_command(
                        live_cmd,
                        state,
                        stop_requested,
                        turn_cancel_tx,
                        live,
                        deferred_commands,
                    )?;
                }
                if *stop_requested {
                    results.push((
                        call_id,
                        tool_name,
                        eff_id,
                        auth.is_ok(),
                        true,
                        ToolOutput::err("tool skipped: cancelled"),
                    ));
                    continue;
                }
                if !live.pending_steers.is_empty() {
                    results.push((
                        call_id,
                        tool_name,
                        eff_id,
                        auth.is_ok(),
                        true,
                        ToolOutput::err("skipped due to user steer"),
                    ));
                    continue;
                }

                self.events.emit(RuntimeEvent::ToolStarted {
                    call_id: call_id.clone(),
                    tool_name: tool_name.clone(),
                    input: args.clone(),
                });
                if !options.runtime_hooks.is_empty() {
                    let hook_ctx = ToolCallContext {
                        session_id: lease.session_id(),
                        call_id: &call_id,
                        tool_name: &tool_name,
                        arguments: &args,
                    };
                    for hook in &options.runtime_hooks {
                        hook.on_before_tool_call(&hook_ctx);
                    }
                }
                let (was_claimed, out) = match auth {
                    Ok((tool, _, permit)) => {
                        let tool_fut = tracing::Instrument::instrument(
                            tool.execute(
                                args,
                                permit,
                                Arc::clone(&self.gate),
                                turn_cancel_rx.clone(),
                            ),
                            tracing::info_span!(
                                "allen_runtime.tool_call",
                                tool_name = %tool_name,
                                call_id = %call_id,
                                parallel = false
                            ),
                        );
                        tokio::pin!(tool_fut);
                        let mut tool_cmds_closed = false;
                        let mut tool_cancel_closed = false;
                        let out = loop {
                            tokio::select! {
                                biased;
                                res = &mut tool_fut => break res,
                                changed = cancel_watch.changed(), if !tool_cancel_closed => {
                                    match changed {
                                        Ok(()) if *cancel_watch.borrow() => {
                                            *stop_requested = true;
                                            let _ = turn_cancel_tx.send(true);
                                            self.transition_to_stopping(state)?;
                                        }
                                        Ok(()) => {}
                                        Err(_) => tool_cancel_closed = true,
                                    }
                                }
                                maybe_cmd = commands.recv(), if !tool_cmds_closed => {
                                    match maybe_cmd {
                                        Some(live_cmd) => {
                                            self.route_live_command(
                                                live_cmd,
                                                state,
                                                stop_requested,
                                                turn_cancel_tx,
                                                live,
                                                deferred_commands,
                                            )?;
                                        }
                                        None => tool_cmds_closed = true,
                                    }
                                }
                            }
                        };
                        (true, out)
                    }
                    Err(msg) => (false, ToolOutput::err(msg)),
                };
                self.events.emit(RuntimeEvent::ToolFinished {
                    call_id: call_id.clone(),
                    tool_name: tool_name.clone(),
                    is_error: out.is_error(),
                    output_text: out.text().to_owned(),
                });
                results.push((call_id, tool_name, eff_id, was_claimed, false, out));
            }
            results
        };

        // Drain any trailing live commands sent just as the tool batch completed.
        while let Ok(live_cmd) = commands.try_recv() {
            self.route_live_command(
                live_cmd,
                state,
                stop_requested,
                turn_cancel_tx,
                live,
                deferred_commands,
            )?;
        }

        // Commit all ToolResult entries (including dialog answers & skipped tools) and effect transitions atomically.
        let args_by_call_id: std::collections::HashMap<&str, &serde_json::Value> = tool_calls
            .iter()
            .map(|(cid, _, args)| (cid.as_str(), args))
            .collect();
        let empty_args = serde_json::Value::Null;
        let mut observe_step = StepCommit::empty(state.revision);
        let mut parent = state.last_entry_id();
        let mut loop_guard_triggered: Option<(LoopGuardAction, String)> = None;
        let mut loop_guard_entry_payload: Option<serde_json::Value> = None;
        for (call_id, tool_name, out) in immediate_outputs {
            let is_error = out.is_error();
            let truncated = out.truncated();
            let mut output_text = out.into_text();
            let is_skip = output_text == "skipped due to user steer"
                || output_text == "tool skipped: cancelled"
                || output_text == "approval cancelled by stop";
            if !is_skip {
                let args = args_by_call_id
                    .get(call_id.as_str())
                    .copied()
                    .unwrap_or(&empty_args);
                let obs = state.tool_failures.observe_with_guard(
                    &tool_name,
                    args,
                    is_error,
                    &output_text,
                    options.tool_loop_guard,
                );
                if let Some(hint) = obs.hint {
                    output_text.push_str(&hint);
                }
                if let Some(reason) = obs.tripped_reason
                    && loop_guard_triggered.is_none()
                {
                    let action = options.tool_loop_guard.action;
                    if !options.runtime_hooks.is_empty() {
                        let guard_ctx = ToolLoopGuardContext {
                            session_id: lease.session_id(),
                            tool_name: &tool_name,
                            reason: &reason,
                            action,
                            snapshot: obs.snapshot,
                        };
                        for hook in &options.runtime_hooks {
                            hook.on_tool_loop_guard(&guard_ctx);
                        }
                    }
                    loop_guard_entry_payload = Some(serde_json::json!({
                        "tool_name": tool_name,
                        "reason": reason,
                        "action": action,
                        "failure_class": obs.snapshot.failure_class,
                        "consecutive_errors": obs.snapshot.consecutive_errors,
                        "consecutive_same_call": obs.snapshot.consecutive_same_call,
                        "window_boundary_denials": obs.snapshot.window_boundary_denials,
                        "window_same_tool_class_failures": obs.snapshot.window_same_tool_class_failures,
                    }));
                    loop_guard_triggered = Some((action, reason));
                }
                if !options.runtime_hooks.is_empty() {
                    let mut hook_ctx = ToolResultContext {
                        session_id: lease.session_id(),
                        call_id: &call_id,
                        tool_name: &tool_name,
                        arguments: args,
                        output_text: &mut output_text,
                        is_error,
                        truncated,
                    };
                    for hook in &options.runtime_hooks {
                        hook.on_after_tool_call(&mut hook_ctx);
                    }
                }
            }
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
                    output_text,
                    is_error,
                    truncated,
                },
            };
            parent = Some(entry.entry_id.clone());
            observe_step.entries.push(entry);
        }
        let mut newly_tainted_source: Option<String> = None;
        for (call_id, tool_name, eff_id, was_claimed, skipped_before_dispatch, out) in outputs {
            if was_claimed
                && !skipped_before_dispatch
                && !state.tainted_by_untrusted_input
                && newly_tainted_source.is_none()
            {
                let tool_effect = self.tools.lookup(&tool_name).map(|t| t.effect_class());
                if is_untrusted_source_tool(&tool_name, tool_effect) {
                    newly_tainted_source = Some(tool_name.clone());
                }
            }
            if was_claimed {
                if skipped_before_dispatch {
                    observe_step.effect_transitions.push(EffectTransition {
                        effect_id: eff_id,
                        event: EffectEvent::FailBeforeDispatch,
                        result_digest: Some("skipped_before_dispatch".to_owned()),
                    });
                } else {
                    observe_step.effect_transitions.push(EffectTransition {
                        effect_id: eff_id,
                        event: EffectEvent::Observe,
                        result_digest: Some(format!("len:{}", out.text().len())),
                    });
                }
            }
            let is_error = out.is_error();
            let truncated = out.truncated();
            let mut output_text = out.into_text();
            if !skipped_before_dispatch {
                let args = args_by_call_id
                    .get(call_id.as_str())
                    .copied()
                    .unwrap_or(&empty_args);
                let obs = state.tool_failures.observe_with_guard(
                    &tool_name,
                    args,
                    is_error,
                    &output_text,
                    options.tool_loop_guard,
                );
                if let Some(hint) = obs.hint {
                    output_text.push_str(&hint);
                }
                if let Some(reason) = obs.tripped_reason
                    && loop_guard_triggered.is_none()
                {
                    let action = options.tool_loop_guard.action;
                    if !options.runtime_hooks.is_empty() {
                        let guard_ctx = ToolLoopGuardContext {
                            session_id: lease.session_id(),
                            tool_name: &tool_name,
                            reason: &reason,
                            action,
                            snapshot: obs.snapshot,
                        };
                        for hook in &options.runtime_hooks {
                            hook.on_tool_loop_guard(&guard_ctx);
                        }
                    }
                    loop_guard_entry_payload = Some(serde_json::json!({
                        "tool_name": tool_name,
                        "reason": reason,
                        "action": action,
                        "failure_class": obs.snapshot.failure_class,
                        "consecutive_errors": obs.snapshot.consecutive_errors,
                        "consecutive_same_call": obs.snapshot.consecutive_same_call,
                        "window_boundary_denials": obs.snapshot.window_boundary_denials,
                        "window_same_tool_class_failures": obs.snapshot.window_same_tool_class_failures,
                    }));
                    loop_guard_triggered = Some((action, reason));
                }
                if !options.runtime_hooks.is_empty() {
                    let mut hook_ctx = ToolResultContext {
                        session_id: lease.session_id(),
                        call_id: &call_id,
                        tool_name: &tool_name,
                        arguments: args,
                        output_text: &mut output_text,
                        is_error,
                        truncated,
                    };
                    for hook in &options.runtime_hooks {
                        hook.on_after_tool_call(&mut hook_ctx);
                    }
                }
            }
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
                    output_text,
                    is_error,
                    truncated,
                },
            };
            parent = Some(entry.entry_id.clone());
            observe_step.entries.push(entry);
        }
        if let Some(source_tool) = newly_tainted_source {
            state.tainted_by_untrusted_input = true;
            let taint_entry = SessionEntry {
                tenant_id: lease.tenant_id().clone(),
                session_id: lease.session_id().clone(),
                entry_id: try_next_entry_id()?,
                parent_entry_id: parent,
                run_id: Some(lease.run_id().clone()),
                created_at_ms: now_ms(),
                payload: SessionEntryPayload::Custom {
                    custom_type: UNTRUSTED_TAINT_CUSTOM_TYPE.to_owned(),
                    payload: serde_json::json!({
                        "tainted": true,
                        "source_tool": source_tool,
                    }),
                },
            };
            parent = Some(taint_entry.entry_id.clone());
            observe_step.entries.push(taint_entry);
        }
        if let Some(guard_payload) = loop_guard_entry_payload {
            let guard_entry = SessionEntry {
                tenant_id: lease.tenant_id().clone(),
                session_id: lease.session_id().clone(),
                entry_id: try_next_entry_id()?,
                parent_entry_id: parent,
                run_id: Some(lease.run_id().clone()),
                created_at_ms: now_ms(),
                payload: SessionEntryPayload::Custom {
                    custom_type: LOOP_GUARD_CUSTOM_TYPE.to_owned(),
                    payload: guard_payload,
                },
            };
            observe_step.entries.push(guard_entry);
        }
        if !observe_step.entries.is_empty() || !observe_step.effect_transitions.is_empty() {
            let committed_obs = self.store.commit_step(lease, observe_step.clone()).await?;
            state.revision = committed_obs.new_revision;
            state.epochs = committed_obs.epochs;
            state.branch.extend(observe_step.entries);
        }
        Ok(ToolBatchOutcome {
            loop_guard_triggered,
        })
    }
}
