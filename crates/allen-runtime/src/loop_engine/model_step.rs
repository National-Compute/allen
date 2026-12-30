//! Model turn loop execution, streaming response handling, retries, and budget checks.

use super::SessionRuntime;
use super::helpers::{
    LiveQueues, QueuedSubmission, SessionState, TurnLoopResult, apply_external_soft_stop, next_id,
    now_ms, try_next_entry_id,
};
use crate::compaction::CompactionMode;
use crate::events::{RunOutcome, RuntimeEvent};
use crate::hooks::{
    AfterModelCallContext, AnswerCheckVerdict, ModelCallContext, UsageMetricSample,
};
use crate::options::{LoopGuardAction, PromptPrefix, RuntimeOptions, SteerInterruptPolicy};
use crate::turn_fsm::{
    FinalTurnState, LastModelOutcome, RunInterrupt, TurnDecision, TurnStepInput, TurnStopReason,
    decide_next_step,
};
use allen_model::provider::{
    CompletionRequest, CompletionResponse, Message, ProviderErrorKind, Role, StopReason,
    StreamEvent,
};
use allen_policy::spend::SpendVerdict;
use allen_store::{
    AgentStore, LeaseToken, NewSpendEntry, PendingCommandReceipt, StepCommit, StoreError,
};
use allen_types::ids::CommandId;
use allen_types::lifecycle::{
    CommandSettlement, SessionLifecycleEvent, SessionLifecycleState, TurnState,
    transition_session_lifecycle,
};
use allen_types::money::{BPS_SCALE, MicroUsd, SpendCategory};
use allen_types::session::{
    ContentBlock, InputBehavior, MessageOrigin, SessionCommand, SessionEntry, SessionEntryPayload,
};
use futures_util::StreamExt;
use std::collections::VecDeque;
use std::time::Instant;
use tokio::sync::{mpsc, watch};

impl<S: AgentStore + 'static> SessionRuntime<S> {
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(
        name = "allen_runtime.execute_turn_loop",
        skip_all,
        fields(session = lease.session_id().as_str(), run = lease.run_id().as_str(), delivery = ?initial_behavior)
    )]
    pub(super) async fn execute_turn_loop(
        &self,
        lease: &LeaseToken,
        prompt: &PromptPrefix,
        options: &RuntimeOptions,
        state: &mut SessionState,
        submit_command_id: CommandId,
        initial_origin: Option<MessageOrigin>,
        initial_behavior: InputBehavior,
        initial_blocks: Vec<ContentBlock>,
        commands: &mut mpsc::Receiver<SessionCommand>,
        deferred_commands: &mut VecDeque<SessionCommand>,
        pending_followups: &mut VecDeque<QueuedSubmission>,
        cancel: &watch::Receiver<bool>,
    ) -> Result<RunOutcome, StoreError> {
        state.lifecycle =
            transition_session_lifecycle(state.lifecycle, SessionLifecycleEvent::SubmitTurn)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        state.tool_failures.reset_for_submission();

        // Persist user prompt (with multiplayer origin & delivery) and bump activity_epoch atomically.
        let user_entry = SessionEntry {
            tenant_id: lease.tenant_id().clone(),
            session_id: lease.session_id().clone(),
            entry_id: try_next_entry_id()?,
            parent_entry_id: state.last_entry_id(),
            run_id: Some(lease.run_id().clone()),
            created_at_ms: now_ms(),
            payload: SessionEntryPayload::UserMessage {
                blocks: initial_blocks,
                origin: initial_origin,
                delivery: Some(initial_behavior),
            },
        };
        let mut init_step = StepCommit::empty(state.revision);
        init_step.entries.push(user_entry.clone());
        init_step.bump_activity_epoch = true;
        let committed = self.store.commit_step(lease, init_step).await?;
        state.revision = committed.new_revision;
        state.epochs = committed.epochs;
        state.branch.push(user_entry);
        self.emit_lifecycle(state);
        if initial_behavior != InputBehavior::Start {
            self.events.emit(RuntimeEvent::CommandSettled {
                command_id: submit_command_id.clone(),
                settlement: CommandSettlement::Admitted,
                revision: state.revision,
            });
        }

        let mut live = LiveQueues {
            pending_steers: VecDeque::new(),
            pending_followups,
            pending_stop_commands: Vec::new(),
            pending_clear_commands: Vec::new(),
            queued_rejections: Vec::new(),
        };
        let TurnLoopResult {
            stop_reason,
            last_response,
            turns_completed,
            blank_restarts,
            last_provider_error,
            stop_requested,
            retry_count,
        } = self
            .run_turn_loop_body(
                lease,
                prompt,
                options,
                state,
                0,
                Vec::new(),
                commands,
                deferred_commands,
                &mut live,
                cancel,
            )
            .await?;

        // Drain any leftover uninjected steers (or follow-ups on cancellation) so no caller hangs.
        let leftover_reason = if stop_requested {
            serde_json::json!({"error": "cancelled"})
        } else {
            serde_json::json!({"error": "turn_ended"})
        };
        for sub in live.pending_steers.drain(..) {
            live.queued_rejections
                .push((sub.command_id, leftover_reason.clone()));
        }
        if stop_requested {
            for sub in live.pending_followups.drain(..) {
                live.queued_rejections
                    .push((sub.command_id, serde_json::json!({"error": "cancelled"})));
            }
        }

        // Transition lifecycle back to Idle and commit final receipt for the Submit command.
        if stop_requested
            && matches!(
                state.lifecycle,
                SessionLifecycleState::Ready(TurnState::Running | TurnState::Waiting)
            )
        {
            self.transition_to_stopping(state)?;
        }
        state.lifecycle =
            transition_session_lifecycle(state.lifecycle, SessionLifecycleEvent::TurnSettled)
                .map_err(|e| StoreError::Backend(e.to_string()))?;

        let final_budget = state.budget_snapshot(options.limits, options.external_spend.as_deref());
        let mut finish_step = StepCommit::empty(state.revision);
        let mut receipt_payload = serde_json::json!({
            "stop_reason": stop_reason,
            "turns": turns_completed,
            "blank_restarts": blank_restarts,
            "retry_count": retry_count
        });
        if let Some(ref err_msg) = last_provider_error {
            receipt_payload["error"] = serde_json::Value::String(err_msg.clone());
        }
        let submit_settlement = if matches!(stop_reason, TurnStopReason::ProviderFatalError)
            || last_provider_error.is_some()
        {
            CommandSettlement::Rejected
        } else {
            CommandSettlement::Completed
        };
        finish_step.receipt = Some(PendingCommandReceipt {
            command_id: submit_command_id.clone(),
            settlement: submit_settlement,
            payload_json: receipt_payload,
        });
        let committed = self.store.commit_step(lease, finish_step).await?;
        state.revision = committed.new_revision;
        state.epochs = committed.epochs;

        self.events.emit(RuntimeEvent::CommandSettled {
            command_id: submit_command_id,
            settlement: submit_settlement,
            revision: state.revision,
        });
        self.emit_lifecycle(state);

        self.flush_live_control_and_rejections(lease, state, &mut live)
            .await?;

        for stop_cmd_id in live.pending_stop_commands {
            let mut stop_step = StepCommit::empty(state.revision);
            stop_step.receipt = Some(PendingCommandReceipt {
                command_id: stop_cmd_id.clone(),
                settlement: CommandSettlement::Completed,
                payload_json: serde_json::json!({"stopped": true}),
            });
            let committed_stop = self.store.commit_step(lease, stop_step).await?;
            state.revision = committed_stop.new_revision;
            state.epochs = committed_stop.epochs;
            self.events.emit(RuntimeEvent::CommandSettled {
                command_id: stop_cmd_id,
                settlement: CommandSettlement::Completed,
                revision: state.revision,
            });
        }

        self.events.emit(RuntimeEvent::RunCompleted {
            stop_reason,
            turns: turns_completed,
            budget: final_budget,
        });

        Ok(RunOutcome {
            stop_reason,
            final_response: last_response,
            budget: final_budget,
            turns: turns_completed,
            blank_restarts,
        })
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(
        name = "allen_runtime.turn_loop_body",
        skip_all,
        fields(
            session = lease.session_id().as_str(),
            run = lease.run_id().as_str(),
            initial_turns = initial_turns_completed,
            pending_tools = initial_pending_tool_calls.len()
        )
    )]
    pub(super) async fn run_turn_loop_body(
        &self,
        lease: &LeaseToken,
        prompt: &PromptPrefix,
        options: &RuntimeOptions,
        state: &mut SessionState,
        initial_turns_completed: u32,
        initial_pending_tool_calls: Vec<(String, String, serde_json::Value)>,
        commands: &mut mpsc::Receiver<SessionCommand>,
        deferred_commands: &mut VecDeque<SessionCommand>,
        live: &mut LiveQueues<'_>,
        cancel: &watch::Receiver<bool>,
    ) -> Result<TurnLoopResult, StoreError> {
        let started_at = Instant::now();
        let mut turns_completed: u32 = initial_turns_completed;
        let mut blank_restarts: u8 = 0;
        let mut final_turn_used = false;
        let mut next_is_final_turn = false;
        let mut loop_guard_final_prompt: Option<String> = None;
        let mut max_turns_synthesis_active = false;
        let has_final_turn_prompt = options
            .final_turn_prompt
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let mut retry_count: u32 = 0;
        let mut last_response: Option<CompletionResponse> = None;
        let mut last_provider_error: Option<String> = None;
        let mut last_provider_error_kind: Option<ProviderErrorKind> = None;
        let mut stop_requested = *cancel.borrow();
        let (turn_cancel_tx, turn_cancel_rx) = watch::channel(stop_requested);
        let mut cancel_watch = cancel.clone();

        if !initial_pending_tool_calls.is_empty() {
            if *cancel_watch.borrow() || stop_requested {
                stop_requested = true;
                let _ = turn_cancel_tx.send(true);
                return Ok(TurnLoopResult {
                    stop_reason: TurnStopReason::Cancelled,
                    last_response,
                    turns_completed,
                    blank_restarts,
                    last_provider_error,
                    stop_requested,
                    retry_count,
                });
            }
            let pre_budget =
                state.budget_snapshot(options.limits, options.external_spend.as_deref());
            if matches!(
                pre_budget.verdict,
                SpendVerdict::DenyHardLimit | SpendVerdict::FailClosed
            ) {
                return Ok(TurnLoopResult {
                    stop_reason: TurnStopReason::HardBudgetLimit,
                    last_response,
                    turns_completed,
                    blank_restarts,
                    last_provider_error,
                    stop_requested,
                    retry_count,
                });
            }
            if options
                .limits
                .max_wall_clock
                .is_some_and(|max| started_at.elapsed() >= max)
            {
                return Ok(TurnLoopResult {
                    stop_reason: TurnStopReason::WallClockLimit,
                    last_response,
                    turns_completed,
                    blank_restarts,
                    last_provider_error,
                    stop_requested,
                    retry_count,
                });
            }
            let pre_budget_eff = apply_external_soft_stop(pre_budget, options, final_turn_used);
            if !final_turn_used && pre_budget_eff.verdict == SpendVerdict::SoftStopForFinalTurn {
                self.commit_unresolved_tool_results(
                    lease,
                    state,
                    &initial_pending_tool_calls,
                    "Skipped tool execution: soft budget limit reached; proceeding to final synthesis turn.",
                )
                .await?;
                next_is_final_turn = true;
            } else if turns_completed >= options.max_turns.get() {
                if !final_turn_used && has_final_turn_prompt {
                    self.commit_unresolved_tool_results(
                        lease,
                        state,
                        &initial_pending_tool_calls,
                        "Skipped tool execution: max_turns limit reached; proceeding to final synthesis turn.",
                    )
                    .await?;
                    next_is_final_turn = true;
                    max_turns_synthesis_active = true;
                } else {
                    self.commit_unresolved_tool_results(
                        lease,
                        state,
                        &initial_pending_tool_calls,
                        "Skipped tool execution: max_turns limit reached.",
                    )
                    .await?;
                    return Ok(TurnLoopResult {
                        stop_reason: TurnStopReason::MaxTurns,
                        last_response,
                        turns_completed,
                        blank_restarts,
                        last_provider_error,
                        stop_requested,
                        retry_count,
                    });
                }
            } else {
                let batch_outcome = self
                    .execute_tool_batch(
                        lease,
                        options,
                        state,
                        &initial_pending_tool_calls,
                        commands,
                        deferred_commands,
                        &mut cancel_watch,
                        &mut stop_requested,
                        &turn_cancel_tx,
                        &turn_cancel_rx,
                        live,
                    )
                    .await?;
                self.flush_live_control_and_rejections(lease, state, live)
                    .await?;
                if *cancel_watch.borrow() || stop_requested {
                    stop_requested = true;
                    let _ = turn_cancel_tx.send(true);
                    return Ok(TurnLoopResult {
                        stop_reason: TurnStopReason::Cancelled,
                        last_response,
                        turns_completed,
                        blank_restarts,
                        last_provider_error,
                        stop_requested,
                        retry_count,
                    });
                }
                if !live.pending_steers.is_empty() {
                    state.tool_failures.reset_for_submission();
                }
                self.flush_pending_steers(lease, state, &mut live.pending_steers)
                    .await?;
                if let Some((action, reason)) = batch_outcome.loop_guard_triggered {
                    match action {
                        LoopGuardAction::HintOnly => {}
                        LoopGuardAction::CancelTurn => {
                            return Ok(TurnLoopResult {
                                stop_reason: TurnStopReason::Cancelled,
                                last_response,
                                turns_completed,
                                blank_restarts,
                                last_provider_error,
                                stop_requested,
                                retry_count,
                            });
                        }
                        LoopGuardAction::SoftStopForFinalTurn => {
                            next_is_final_turn = true;
                            loop_guard_final_prompt = Some(format!(
                                "The tool loop guard stopped repeated failing tool calls ({reason}). Do not probe or retry the blocked action; summarize what succeeded, what is blocked, and what remains without calling more tools."
                            ));
                        }
                    }
                }
            }
        }

        let stop_reason = 'turn_loop: loop {
            if *cancel_watch.borrow() || stop_requested {
                stop_requested = true;
                let _ = turn_cancel_tx.send(true);
                break TurnStopReason::Cancelled;
            }
            let pre_step_budget = apply_external_soft_stop(
                state.budget_snapshot(options.limits, options.external_spend.as_deref()),
                options,
                final_turn_used,
            );
            if matches!(
                pre_step_budget.verdict,
                SpendVerdict::DenyHardLimit | SpendVerdict::FailClosed
            ) {
                break TurnStopReason::HardBudgetLimit;
            }
            let wall_exceeded = options
                .limits
                .max_wall_clock
                .is_some_and(|max| started_at.elapsed() >= max);
            if wall_exceeded {
                break TurnStopReason::WallClockLimit;
            }
            if !final_turn_used && pre_step_budget.verdict == SpendVerdict::SoftStopForFinalTurn {
                next_is_final_turn = true;
            }
            if !next_is_final_turn && turns_completed >= options.max_turns.get() {
                if !final_turn_used && has_final_turn_prompt {
                    next_is_final_turn = true;
                    max_turns_synthesis_active = true;
                } else {
                    break TurnStopReason::MaxTurns;
                }
            }

            let active_tools = if next_is_final_turn {
                Vec::new()
            } else {
                self.tools
                    .active_tools()
                    .into_iter()
                    .map(|t| t.declaration().clone())
                    .collect()
            };

            // Model invocation with bounded transient retry and one context-length compaction retry.
            let turn_started = Instant::now();
            let mut turn_resp: Option<CompletionResponse> = None;
            let mut compacted_for_overflow = false;
            let mut attempt: u8 = 0;
            let mut steer_aborted_stream = false;

            loop {
                let mut messages = state.build_messages(prompt);
                if next_is_final_turn {
                    final_turn_used = true;
                    let synth_prompt = loop_guard_final_prompt
                        .as_deref()
                        .or(options.final_turn_prompt.as_deref());
                    if let Some(synth_prompt) = synth_prompt {
                        messages.push(Message {
                            role: Role::User,
                            content: vec![ContentBlock::text(synth_prompt.to_owned())],
                        });
                    }
                }

                let mut req = CompletionRequest {
                    request_id: next_id("req"),
                    session_id: Some(lease.session_id().as_str().to_owned()),
                    model_id: state.model_id.clone(),
                    protocol: options.protocol,
                    messages,
                    tools: active_tools.clone(),
                    max_output_tokens: options.max_output_tokens,
                    temperature: options.temperature,
                    thinking_level: state.thinking_level,
                    response_format: options.response_format.clone(),
                    policy: options.provider_policy.clone(),
                };
                if !options.runtime_hooks.is_empty() {
                    let mut hook_ctx = ModelCallContext {
                        session_id: lease.session_id(),
                        turn: turns_completed + 1,
                        request: &mut req,
                    };
                    for hook in &options.runtime_hooks {
                        hook.on_before_model_call(&mut hook_ctx);
                    }
                }

                let mut stream = self.provider.stream(req);
                let mut attempt_resp: Option<CompletionResponse> = None;
                let mut attempt_err: Option<allen_model::provider::ProviderError> = None;
                let mut commands_closed = false;
                let mut cancel_closed = false;

                loop {
                    tokio::select! {
                        biased;
                        changed = cancel_watch.changed(), if !cancel_closed => {
                            match changed {
                                Ok(()) if *cancel_watch.borrow() => {
                                    stop_requested = true;
                                    let _ = turn_cancel_tx.send(true);
                                    self.transition_to_stopping(state)?;
                                    break;
                                }
                                Ok(()) => {}
                                Err(_) => cancel_closed = true,
                            }
                        }
                        maybe_cmd = commands.recv(), if !commands_closed => {
                            match maybe_cmd {
                                Some(live_cmd) => {
                                    self.route_live_command(
                                        live_cmd,
                                        state,
                                        &mut stop_requested,
                                        &turn_cancel_tx,
                                        live,
                                        deferred_commands,
                                    )?;
                                    if stop_requested {
                                        break;
                                    }
                                    if options.steer_interrupt_policy
                                        == SteerInterruptPolicy::AbortModelStream
                                        && !live.pending_steers.is_empty()
                                    {
                                        steer_aborted_stream = true;
                                        break;
                                    }
                                }
                                None => commands_closed = true,
                            }
                        }
                        maybe_ev = stream.next() => {
                            let Some(ev) = maybe_ev else { break; };
                            match ev {
                                StreamEvent::Start | StreamEvent::ToolCallDelta { .. } => {}
                                StreamEvent::TextDelta(delta) => {
                                    self.events.emit(RuntimeEvent::TextDelta { delta });
                                }
                                StreamEvent::ThinkingDelta(delta) => {
                                    self.events.emit(RuntimeEvent::ThinkingDelta { delta });
                                }
                                StreamEvent::Done(resp) => {
                                    attempt_resp = Some(resp);
                                    break;
                                }
                                StreamEvent::Error(err) => {
                                    attempt_err = Some(err);
                                    break;
                                }
                            }
                        }
                    }
                }

                if stop_requested {
                    break;
                }
                if steer_aborted_stream {
                    self.events.emit(RuntimeEvent::StreamReset);
                    self.flush_live_control_and_rejections(lease, state, live)
                        .await?;
                    state.tool_failures.reset_for_submission();
                    self.flush_pending_steers(lease, state, &mut live.pending_steers)
                        .await?;
                    // Clear any final-turn consumption triggered before the aborted stream completed.
                    if next_is_final_turn {
                        final_turn_used = false;
                        next_is_final_turn = false;
                        loop_guard_final_prompt = None;
                    }
                    continue 'turn_loop;
                }
                if let Some(resp) = attempt_resp {
                    turn_resp = Some(resp);
                    break;
                }
                let err = attempt_err.unwrap_or_else(|| allen_model::provider::ProviderError {
                    kind: ProviderErrorKind::TransientUpstream,
                    http_status: None,
                    retry_after: None,
                    safe_message: "provider stream ended unexpectedly before completion".to_owned(),
                });

                let remaining_wall = options
                    .limits
                    .max_wall_clock
                    .map(|max_wall| max_wall.saturating_sub(started_at.elapsed()));
                let wall_allows_retry = remaining_wall.is_none_or(|r| !r.is_zero());
                if err.is_retryable() && attempt < options.max_provider_retries && wall_allows_retry
                {
                    let shift = u32::from(attempt.min(4));
                    let jitter_permille = {
                        use std::hash::{Hash as _, Hasher as _};
                        let mut hasher = std::collections::hash_map::DefaultHasher::new();
                        lease.session_id().as_str().hash(&mut hasher);
                        turns_completed.hash(&mut hasher);
                        attempt.hash(&mut hasher);
                        now_ms().hash(&mut hasher);
                        hasher.finish()
                    };
                    let raw_delay = match err.retry_after {
                        Some(server_wait) => {
                            // Never undercut an explicit server Retry-After; add 0..=25% positive jitter.
                            let bonus_bps = (jitter_permille % 251) as u32;
                            server_wait
                                .saturating_add(server_wait.saturating_mul(bonus_bps) / 1_000)
                        }
                        None => {
                            let exp = options
                                .retry_base_backoff
                                .get()
                                .saturating_mul(1u32 << shift);
                            // Symmetric bounded jitter [0.75x, 1.25x].
                            let factor_permille = 750u32 + ((jitter_permille % 501) as u32);
                            let jittered = exp.saturating_mul(factor_permille) / 1_000;
                            if jittered.is_zero() && !exp.is_zero() {
                                std::time::Duration::from_millis(1)
                            } else {
                                jittered
                            }
                        }
                    };
                    let mut delay = raw_delay.min(std::time::Duration::from_secs(30));
                    if let Some(remaining) = remaining_wall {
                        delay = delay.min(remaining);
                    }
                    attempt += 1;
                    retry_count = retry_count.saturating_add(1);
                    let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
                    let safe_retry_msg: String =
                        err.safe_message.trim().chars().take(240).collect();
                    let retry_entry = SessionEntry {
                        tenant_id: lease.tenant_id().clone(),
                        session_id: lease.session_id().clone(),
                        entry_id: try_next_entry_id()?,
                        parent_entry_id: state.last_entry_id(),
                        run_id: Some(lease.run_id().clone()),
                        created_at_ms: now_ms(),
                        payload: SessionEntryPayload::Custom {
                            custom_type: "allen:provider_retry:v1".to_owned(),
                            payload: serde_json::json!({
                                "attempt": attempt,
                                "max_retries": options.max_provider_retries,
                                "kind": format!("{:?}", err.kind),
                                "http_status": err.http_status,
                                "delay_ms": delay_ms,
                                "model_id": state.model_id,
                                "message": safe_retry_msg,
                            }),
                        },
                    };
                    let mut retry_step = StepCommit::empty(state.revision);
                    retry_step.entries.push(retry_entry.clone());
                    let committed_retry = self.store.commit_step(lease, retry_step).await?;
                    state.revision = committed_retry.new_revision;
                    state.epochs = committed_retry.epochs;
                    state.branch.push(retry_entry);

                    self.events.emit(RuntimeEvent::StreamReset);
                    let sleep = tokio::time::sleep(delay);
                    tokio::pin!(sleep);
                    let mut sleep_cmds_closed = false;
                    let mut sleep_cancel_closed = false;
                    loop {
                        tokio::select! {
                            biased;
                            changed = cancel_watch.changed(), if !sleep_cancel_closed => {
                                match changed {
                                    Ok(()) if *cancel_watch.borrow() => {
                                        stop_requested = true;
                                        let _ = turn_cancel_tx.send(true);
                                        self.transition_to_stopping(state)?;
                                        break;
                                    }
                                    Ok(()) => {}
                                    Err(_) => sleep_cancel_closed = true,
                                }
                            }
                            maybe_cmd = commands.recv(), if !sleep_cmds_closed => {
                                match maybe_cmd {
                                    Some(live_cmd) => {
                                        self.route_live_command(
                                            live_cmd,
                                            state,
                                            &mut stop_requested,
                                            &turn_cancel_tx,
                                            live,
                                            deferred_commands,
                                        )?;
                                        if stop_requested {
                                            break;
                                        }
                                        if !live.pending_steers.is_empty() {
                                            steer_aborted_stream = true;
                                            break;
                                        }
                                    }
                                    None => sleep_cmds_closed = true,
                                }
                            }
                            () = &mut sleep => break,
                        }
                    }
                    if stop_requested {
                        break;
                    }
                    if steer_aborted_stream {
                        self.flush_live_control_and_rejections(lease, state, live)
                            .await?;
                        state.tool_failures.reset_for_submission();
                        self.flush_pending_steers(lease, state, &mut live.pending_steers)
                            .await?;
                        if next_is_final_turn {
                            final_turn_used = false;
                            next_is_final_turn = false;
                            loop_guard_final_prompt = None;
                        }
                        continue 'turn_loop;
                    }
                    continue;
                }

                if err.kind == ProviderErrorKind::ContextLengthExceeded && !compacted_for_overflow {
                    compacted_for_overflow = true;
                    if self
                        .compact_branch(lease, state, options, CompactionMode::Overflow, None)
                        .await?
                    {
                        self.events.emit(RuntimeEvent::StreamReset);
                        continue;
                    }
                }

                let safe_msg = {
                    let trimmed = err.safe_message.trim();
                    let base = if trimmed.is_empty() {
                        format!("provider error ({:?})", err.kind)
                    } else {
                        trimmed.to_owned()
                    };
                    base.chars().take(400).collect::<String>()
                };
                eprintln!(
                    "allen-runtime provider error (session={}, model={}, kind={:?}, status={:?}): {}",
                    lease.session_id(),
                    state.model_id,
                    err.kind,
                    err.http_status,
                    safe_msg
                );
                let err_entry = SessionEntry {
                    tenant_id: lease.tenant_id().clone(),
                    session_id: lease.session_id().clone(),
                    entry_id: try_next_entry_id()?,
                    parent_entry_id: state.last_entry_id(),
                    run_id: Some(lease.run_id().clone()),
                    created_at_ms: now_ms(),
                    payload: SessionEntryPayload::Custom {
                        custom_type: "allen:provider_error:v1".to_owned(),
                        payload: serde_json::json!({
                            "kind": format!("{:?}", err.kind),
                            "http_status": err.http_status,
                            "model_id": state.model_id,
                            "message": safe_msg,
                        }),
                    },
                };
                let mut err_step = StepCommit::empty(state.revision);
                err_step.entries.push(err_entry.clone());
                let committed_err = self.store.commit_step(lease, err_step).await?;
                state.revision = committed_err.new_revision;
                state.epochs = committed_err.epochs;
                state.branch.push(err_entry);
                self.events.emit(RuntimeEvent::ProviderError {
                    message: safe_msg.clone(),
                });
                last_provider_error_kind = Some(err.kind.clone());
                last_provider_error = Some(safe_msg);
                break;
            }

            // Flush any rejections and ClearQueue commands collected while streaming.
            self.flush_live_control_and_rejections(lease, state, live)
                .await?;

            if stop_requested {
                break TurnStopReason::Cancelled;
            }
            let Some(resp) = turn_resp else {
                if let Some(sink) = options.usage_metrics_sink.as_ref() {
                    sink.record_usage(
                        "allen.runtime",
                        &UsageMetricSample {
                            tenant_scope: lease.tenant_id().as_str(),
                            project_id: options.telemetry_project_id.as_deref(),
                            user_id: options.telemetry_user_id.as_deref(),
                            source_kind: &options.telemetry_source_kind,
                            provider: "unknown",
                            model_id: &state.model_id,
                            role: &options.telemetry_role,
                            usage: allen_types::money::TokenUsage::default(),
                            cost: MicroUsd::ZERO,
                            basis: allen_types::money::CostBasis::WorstCaseUnsettled,
                            duration_ms: turn_started.elapsed().as_millis() as u64,
                            succeeded: false,
                        },
                    );
                }
                if matches!(
                    last_provider_error_kind,
                    Some(ProviderErrorKind::BudgetExhausted)
                ) {
                    break TurnStopReason::HardBudgetLimit;
                }
                break TurnStopReason::ProviderFatalError;
            };
            let is_blank = resp.is_blank();

            let settled = options
                .pricing
                .settle(&resp.model_id, resp.usage, resp.reported_cost);
            let turn_duration_ms = turn_started.elapsed().as_millis() as u64;
            if let Some(sink) = options.usage_metrics_sink.as_ref() {
                sink.record_usage(
                    "allen.runtime",
                    &UsageMetricSample {
                        tenant_scope: lease.tenant_id().as_str(),
                        project_id: options.telemetry_project_id.as_deref(),
                        user_id: options.telemetry_user_id.as_deref(),
                        source_kind: &options.telemetry_source_kind,
                        provider: resp.answering_provider.as_deref().unwrap_or("unknown"),
                        model_id: &resp.model_id,
                        role: &options.telemetry_role,
                        usage: resp.usage,
                        cost: settled.amount,
                        basis: settled.basis,
                        duration_ms: turn_duration_ms,
                        succeeded: true,
                    },
                );
            }
            if !options.runtime_hooks.is_empty() {
                let hook_ctx = AfterModelCallContext {
                    session_id: lease.session_id(),
                    turn: turns_completed + 1,
                    response: &resp,
                    cost: settled.amount,
                    duration_ms: turn_duration_ms,
                };
                for hook in &options.runtime_hooks {
                    hook.on_after_model_call(&hook_ctx);
                }
            }
            state.committed_cost = state.committed_cost.saturating_add(settled.amount);
            state.committed_tokens = state.committed_tokens.saturating_add(resp.usage.total());
            let budget = state.budget_snapshot(options.limits, options.external_spend.as_deref());
            self.events.emit(RuntimeEvent::BudgetUpdated { budget });

            // Blank-first-reply restart check before counting a completed turn.
            if turns_completed == 0 && is_blank && blank_restarts < options.max_blank_first_restarts
            {
                let dec = decide_next_step(TurnStepInput {
                    turns_completed,
                    max_turns: options.max_turns.get(),
                    blank_restarts,
                    max_blank_first_restarts: options.max_blank_first_restarts,
                    interrupt: RunInterrupt::None,
                    last_outcome: LastModelOutcome::Blank,
                    final_turn: if final_turn_used {
                        FinalTurnState::AlreadyUsed
                    } else {
                        FinalTurnState::Available
                    },
                    budget,
                });
                if let TurnDecision::CallModel {
                    blank_restart_count,
                    ..
                } = dec
                {
                    if settled.amount > MicroUsd::ZERO || resp.usage.total() > 0 {
                        let mut spend_step = StepCommit::empty(state.revision);
                        spend_step.spend.push(NewSpendEntry {
                            billing_class: options.billing_class,
                            category: SpendCategory::Inference {
                                provider: resp.answering_provider.clone(),
                                model_id: resp.model_id.clone(),
                                usage: resp.usage,
                            },
                            cost: settled.amount,
                            basis: settled.basis,
                            recorded_at_ms: now_ms(),
                        });
                        let committed_spend = self.store.commit_step(lease, spend_step).await?;
                        state.revision = committed_spend.new_revision;
                        state.epochs = committed_spend.epochs;
                    }
                    blank_restarts = blank_restart_count;
                    continue;
                }
            }

            turns_completed += 1;

            // Commit AssistantTurn + NewSpendEntry atomically at turn boundary.
            let assistant_entry = SessionEntry {
                tenant_id: lease.tenant_id().clone(),
                session_id: lease.session_id().clone(),
                entry_id: try_next_entry_id()?,
                parent_entry_id: state.last_entry_id(),
                run_id: Some(lease.run_id().clone()),
                created_at_ms: now_ms(),
                payload: SessionEntryPayload::AssistantTurn {
                    model_id: resp.model_id.clone(),
                    provider: resp.answering_provider.clone(),
                    blocks: resp.content.clone(),
                    stop_reason: format!("{:?}", resp.stop_reason),
                    usage: resp.usage,
                    cost: settled.amount,
                    cost_basis: settled.basis,
                },
            };
            let mut turn_commit = StepCommit::empty(state.revision);
            turn_commit.entries.push(assistant_entry.clone());
            turn_commit.spend.push(NewSpendEntry {
                billing_class: options.billing_class,
                category: SpendCategory::Inference {
                    provider: resp.answering_provider.clone(),
                    model_id: resp.model_id.clone(),
                    usage: resp.usage,
                },
                cost: settled.amount,
                basis: settled.basis,
                recorded_at_ms: now_ms(),
            });
            let committed = self.store.commit_step(lease, turn_commit).await?;
            state.revision = committed.new_revision;
            state.epochs = committed.epochs;
            state.branch.push(assistant_entry);
            self.events.emit(RuntimeEvent::TurnCompleted {
                turn: turns_completed,
                budget,
            });

            let prompt_tokens = resp
                .usage
                .input_tokens
                .saturating_add(resp.usage.cache_read_tokens)
                .saturating_add(resp.usage.cache_write_tokens);
            let should_auto_compact = options.compaction.as_ref().is_some_and(|compaction| {
                let threshold = (u128::from(compaction.context_window_tokens.get())
                    .saturating_mul(u128::from(compaction.threshold_bps.as_u16()))
                    / BPS_SCALE) as u64;
                prompt_tokens > 0 && prompt_tokens >= threshold
            });

            // Collect tool calls from assistant response.
            let tool_calls: Vec<(String, String, serde_json::Value)> = resp
                .content
                .iter()
                .filter_map(|b| match b {
                    ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                    } => Some((id.clone(), name.clone(), arguments.clone())),
                    _ => None,
                })
                .collect();
            let has_tool_calls = !tool_calls.is_empty()
                && !matches!(resp.stop_reason, StopReason::Aborted | StopReason::Length);
            last_response = Some(resp.clone());

            // When no tools will run for this turn, auto-compact cleanly at the turn boundary.
            if !has_tool_calls && should_auto_compact {
                let _ = self
                    .compact_branch(lease, state, options, CompactionMode::Automatic, None)
                    .await?;
            }

            // Drain any non-blocking commands queued on the channel right after the turn completed.
            while let Ok(live_cmd) = commands.try_recv() {
                self.route_live_command(
                    live_cmd,
                    state,
                    &mut stop_requested,
                    &turn_cancel_tx,
                    live,
                    deferred_commands,
                )?;
            }
            self.flush_live_control_and_rejections(lease, state, live)
                .await?;

            // Optional FinalAnswerCheck when no tool calls remain.
            let mut retry_prompt: Option<String> = None;
            let final_answer_complete = if has_tool_calls {
                true
            } else if let Some(ref check) = self.final_check {
                match check.check(&resp) {
                    AnswerCheckVerdict::Complete => true,
                    AnswerCheckVerdict::RetryWithPrompt(msg) => {
                        retry_prompt = Some(msg);
                        false
                    }
                }
            } else {
                true
            };

            let interrupt = if *cancel_watch.borrow() || stop_requested {
                RunInterrupt::Cancelled
            } else if options
                .limits
                .max_wall_clock
                .is_some_and(|max| started_at.elapsed() >= max)
            {
                RunInterrupt::WallClockExceeded
            } else {
                RunInterrupt::None
            };

            // Only `pending_steers` (never `pending_followups`) continues the active turn.
            let last_outcome = if has_tool_calls {
                LastModelOutcome::ToolCalls
            } else if !live.pending_steers.is_empty() || !final_answer_complete {
                LastModelOutcome::IncompleteOrPendingSteer
            } else if is_blank {
                LastModelOutcome::Blank
            } else {
                LastModelOutcome::CompleteAnswer
            };

            let decision_budget = apply_external_soft_stop(budget, options, final_turn_used);
            let decision = decide_next_step(TurnStepInput {
                turns_completed,
                max_turns: options.max_turns.get(),
                blank_restarts,
                max_blank_first_restarts: options.max_blank_first_restarts,
                interrupt,
                last_outcome,
                final_turn: if final_turn_used {
                    FinalTurnState::AlreadyUsed
                } else {
                    FinalTurnState::Available
                },
                budget: decision_budget,
            });

            match decision {
                TurnDecision::RunTools => {
                    let batch_outcome = self
                        .execute_tool_batch(
                            lease,
                            options,
                            state,
                            &tool_calls,
                            commands,
                            deferred_commands,
                            &mut cancel_watch,
                            &mut stop_requested,
                            &turn_cancel_tx,
                            &turn_cancel_rx,
                            live,
                        )
                        .await?;
                    self.flush_live_control_and_rejections(lease, state, live)
                        .await?;
                    if *cancel_watch.borrow() || stop_requested {
                        stop_requested = true;
                        let _ = turn_cancel_tx.send(true);
                        break TurnStopReason::Cancelled;
                    }
                    // Run threshold-triggered auto-compaction AFTER tool results commit so
                    // just-executed ToolResults are never orphaned or silently dropped.
                    if should_auto_compact {
                        let _ = self
                            .compact_branch(lease, state, options, CompactionMode::Automatic, None)
                            .await?;
                    }
                    // Inject only pending steers at the tool boundary (FollowUps wait for turn completion).
                    let had_steers = !live.pending_steers.is_empty();
                    if had_steers {
                        state.tool_failures.reset_for_submission();
                    }
                    self.flush_pending_steers(lease, state, &mut live.pending_steers)
                        .await?;
                    if !had_steers
                        && let Some((action, reason)) = batch_outcome.loop_guard_triggered
                    {
                        match action {
                            LoopGuardAction::HintOnly => {}
                            LoopGuardAction::CancelTurn => break TurnStopReason::Cancelled,
                            LoopGuardAction::SoftStopForFinalTurn => {
                                if final_turn_used {
                                    break TurnStopReason::CompletedAfterFinalTurn;
                                }
                                next_is_final_turn = true;
                                loop_guard_final_prompt = Some(format!(
                                    "The tool loop guard stopped repeated failing tool calls ({reason}). Do not probe or retry the blocked action; summarize what succeeded, what is blocked, and what remains without calling more tools."
                                ));
                                continue;
                            }
                        }
                    }
                    let post_tool_budget = apply_external_soft_stop(
                        state.budget_snapshot(options.limits, options.external_spend.as_deref()),
                        options,
                        final_turn_used,
                    );
                    if matches!(
                        post_tool_budget.verdict,
                        SpendVerdict::DenyHardLimit | SpendVerdict::FailClosed
                    ) {
                        break TurnStopReason::HardBudgetLimit;
                    }
                    if options
                        .limits
                        .max_wall_clock
                        .is_some_and(|max| started_at.elapsed() >= max)
                    {
                        break TurnStopReason::WallClockLimit;
                    }
                    next_is_final_turn = !final_turn_used
                        && post_tool_budget.verdict == SpendVerdict::SoftStopForFinalTurn;
                }
                TurnDecision::CallModel { final_turn, .. } => {
                    if !tool_calls.is_empty() {
                        let reason = if final_turn {
                            "tool skipped: run reached limit before execution (final synthesis turn)"
                        } else {
                            "tool skipped: turn did not execute tools"
                        };
                        self.commit_unresolved_tool_results(lease, state, &tool_calls, reason)
                            .await?;
                        if has_tool_calls && should_auto_compact {
                            let _ = self
                                .compact_branch(
                                    lease,
                                    state,
                                    options,
                                    CompactionMode::Automatic,
                                    None,
                                )
                                .await?;
                        }
                    }
                    self.flush_pending_steers(lease, state, &mut live.pending_steers)
                        .await?;
                    if let Some(msg) = retry_prompt {
                        self.append_user_message(
                            lease,
                            state,
                            vec![ContentBlock::text(msg)],
                            None,
                            None,
                        )
                        .await?;
                    }
                    next_is_final_turn = final_turn;
                }
                TurnDecision::ParkForHuman => {
                    if !tool_calls.is_empty() {
                        self.commit_unresolved_tool_results(
                            lease,
                            state,
                            &tool_calls,
                            "tool skipped: run parked waiting for human input",
                        )
                        .await?;
                    }
                    break TurnStopReason::WaitingApproval;
                }
                TurnDecision::Finish(reason) => {
                    if reason == TurnStopReason::MaxTurns
                        && !final_turn_used
                        && has_final_turn_prompt
                    {
                        if !tool_calls.is_empty() {
                            self.commit_unresolved_tool_results(
                                lease,
                                state,
                                &tool_calls,
                                "tool skipped: max_turns limit reached; proceeding to final synthesis turn",
                            )
                            .await?;
                            if has_tool_calls && should_auto_compact {
                                let _ = self
                                    .compact_branch(
                                        lease,
                                        state,
                                        options,
                                        CompactionMode::Automatic,
                                        None,
                                    )
                                    .await?;
                            }
                        }
                        self.flush_pending_steers(lease, state, &mut live.pending_steers)
                            .await?;
                        if let Some(msg) = retry_prompt {
                            self.append_user_message(
                                lease,
                                state,
                                vec![ContentBlock::text(msg)],
                                None,
                                None,
                            )
                            .await?;
                        }
                        next_is_final_turn = true;
                        max_turns_synthesis_active = true;
                    } else if reason == TurnStopReason::CompletedAfterFinalTurn
                        && max_turns_synthesis_active
                    {
                        if !tool_calls.is_empty() {
                            self.commit_unresolved_tool_results(
                                lease,
                                state,
                                &tool_calls,
                                "tool skipped: run stopped after final synthesis turn (MaxTurns)",
                            )
                            .await?;
                        }
                        break TurnStopReason::MaxTurns;
                    } else {
                        if !tool_calls.is_empty() {
                            self.commit_unresolved_tool_results(
                                lease,
                                state,
                                &tool_calls,
                                &format!("tool skipped: run stopped before execution ({reason:?})"),
                            )
                            .await?;
                        }
                        break reason;
                    }
                }
            }
        };

        Ok(TurnLoopResult {
            stop_reason,
            last_response,
            turns_completed,
            blank_restarts,
            last_provider_error,
            stop_requested,
            retry_count,
        })
    }
}
