//! Atomic step commits, command receipts, control actions, and live queue routing.

use super::SessionRuntime;
use super::helpers::{LiveQueues, QueuedSubmission, SessionState, now_ms, try_next_entry_id};
use crate::compaction::CompactionMode;
use crate::events::RuntimeEvent;
use crate::options::RuntimeOptions;
use allen_store::{AgentStore, LeaseToken, PendingCommandReceipt, StepCommit, StoreError};
use allen_types::ids::{CommandId, EntryId};
use allen_types::lifecycle::{
    CommandSettlement, SessionLifecycleEvent, SessionLifecycleState, SteerPolicy, SubmitAdmission,
    TurnState, classify_submit, transition_session_lifecycle,
};
use allen_types::session::{
    ContentBlock, ControlAction, InputBehavior, MessageOrigin, SessionCommand, SessionCommandBody,
    SessionEntry, SessionEntryPayload,
};
use std::collections::VecDeque;
use tokio::sync::watch;

impl<S: AgentStore + 'static> SessionRuntime<S> {
    pub(super) fn emit_lifecycle(&self, state: &SessionState) {
        self.events.emit(RuntimeEvent::LifecycleChanged {
            state: state.lifecycle,
            revision: state.revision,
            epochs: state.epochs,
        });
    }

    pub(super) async fn commit_rejection(
        &self,
        lease: &LeaseToken,
        state: &mut SessionState,
        command_id: CommandId,
        payload_json: serde_json::Value,
    ) -> Result<(), StoreError> {
        if let Some(existing) = self
            .store
            .lookup_receipt(lease.tenant_id(), lease.session_id(), &command_id)
            .await?
        {
            self.events.emit(RuntimeEvent::CommandSettled {
                command_id: existing.command_id,
                settlement: existing.settlement,
                revision: existing.resulting_revision,
            });
            return Ok(());
        }
        let mut step = StepCommit::empty(state.revision);
        step.receipt = Some(PendingCommandReceipt {
            command_id: command_id.clone(),
            settlement: CommandSettlement::Rejected,
            payload_json,
        });
        let committed = self.store.commit_step(lease, step).await?;
        state.revision = committed.new_revision;
        state.epochs = committed.epochs;
        self.events.emit(RuntimeEvent::CommandSettled {
            command_id,
            settlement: CommandSettlement::Rejected,
            revision: state.revision,
        });
        Ok(())
    }

    pub(super) async fn commit_clear_queue_receipt(
        &self,
        lease: &LeaseToken,
        state: &mut SessionState,
        command_id: CommandId,
        cleared_steers: usize,
        cleared_followups: usize,
    ) -> Result<(), StoreError> {
        let mut step = StepCommit::empty(state.revision);
        step.receipt = Some(PendingCommandReceipt {
            command_id: command_id.clone(),
            settlement: CommandSettlement::Completed,
            payload_json: serde_json::json!({
                "cleared_steers": cleared_steers,
                "cleared_followups": cleared_followups
            }),
        });
        let committed = self.store.commit_step(lease, step).await?;
        state.revision = committed.new_revision;
        state.epochs = committed.epochs;
        self.events.emit(RuntimeEvent::CommandSettled {
            command_id,
            settlement: CommandSettlement::Completed,
            revision: state.revision,
        });
        Ok(())
    }

    #[tracing::instrument(
        name = "allen_runtime.apply_control",
        skip_all,
        fields(session = lease.session_id().as_str())
    )]
    pub(super) async fn apply_control_action(
        &self,
        lease: &LeaseToken,
        state: &mut SessionState,
        options: &RuntimeOptions,
        control: ControlAction,
        parent: Option<EntryId>,
    ) -> Result<Option<SessionEntry>, StoreError> {
        let payload = match control {
            ControlAction::SetModel { provider, model_id } => {
                state.model_id.clone_from(&model_id);
                Some(SessionEntryPayload::ModelChange { provider, model_id })
            }
            ControlAction::SetThinking { level } => {
                state.thinking_level = level;
                Some(SessionEntryPayload::ThinkingChange { level })
            }
            ControlAction::SetAllowedTools { tools } => {
                self.tools.set_allowed_names(Some(tools));
                let effective: Vec<String> = self
                    .tools
                    .active_tools()
                    .into_iter()
                    .map(|t| t.declaration().name.clone())
                    .collect();
                Some(SessionEntryPayload::Custom {
                    custom_type: "allen:allowed_tools:v1".to_owned(),
                    payload: serde_json::json!({ "tools": effective }),
                })
            }
            ControlAction::SetSetting { key, value } => Some(SessionEntryPayload::Custom {
                custom_type: "allen:setting:v1".to_owned(),
                payload: serde_json::json!({ "key": key, "value": value }),
            }),
            ControlAction::Reload => None,
            ControlAction::Compact {
                custom_instructions,
            } => {
                return Ok(self
                    .build_compaction_entry(
                        lease,
                        state,
                        options,
                        CompactionMode::Manual,
                        custom_instructions.as_deref(),
                        parent,
                    )
                    .await);
            }
        };
        payload
            .map(|p| {
                Ok(SessionEntry {
                    tenant_id: lease.tenant_id().clone(),
                    session_id: lease.session_id().clone(),
                    entry_id: try_next_entry_id()?,
                    parent_entry_id: parent,
                    run_id: Some(lease.run_id().clone()),
                    created_at_ms: now_ms(),
                    payload: p,
                })
            })
            .transpose()
    }

    pub(super) fn transition_to_stopping(
        &self,
        state: &mut SessionState,
    ) -> Result<(), StoreError> {
        if matches!(
            state.lifecycle,
            SessionLifecycleState::Ready(TurnState::Running | TurnState::Waiting)
        ) {
            state.lifecycle =
                transition_session_lifecycle(state.lifecycle, SessionLifecycleEvent::RequestStop)
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
            self.emit_lifecycle(state);
        }
        Ok(())
    }

    pub(super) fn route_live_command(
        &self,
        live_cmd: SessionCommand,
        state: &mut SessionState,
        stop_requested: &mut bool,
        turn_cancel_tx: &watch::Sender<bool>,
        live: &mut LiveQueues<'_>,
        deferred_commands: &mut VecDeque<SessionCommand>,
    ) -> Result<(), StoreError> {
        match live_cmd.body {
            SessionCommandBody::PriorityStop { .. } => {
                *stop_requested = true;
                let _ = turn_cancel_tx.send(true);
                live.pending_stop_commands.push(live_cmd.command_id);
                self.transition_to_stopping(state)?;
            }
            SessionCommandBody::ClearQueue => {
                let cleared_steers = live.pending_steers.len();
                let cleared_followups = live.pending_followups.len();
                for sub in live.pending_steers.drain(..) {
                    live.queued_rejections.push((
                        sub.command_id,
                        serde_json::json!({"error": "queue_cleared"}),
                    ));
                }
                for sub in live.pending_followups.drain(..) {
                    live.queued_rejections.push((
                        sub.command_id,
                        serde_json::json!({"error": "queue_cleared"}),
                    ));
                }
                live.pending_clear_commands.push((
                    live_cmd.command_id,
                    live_cmd.expected_revision,
                    cleared_steers,
                    cleared_followups,
                ));
            }
            SessionCommandBody::Submit { behavior, blocks } => match behavior {
                InputBehavior::Start => {
                    let _ = classify_submit(state.lifecycle, SteerPolicy::Disallow);
                    live.queued_rejections.push((
                        live_cmd.command_id,
                        serde_json::json!({
                            "error": "submit_refused",
                            "lifecycle": state.lifecycle
                        }),
                    ));
                }
                InputBehavior::Steer => {
                    let admitted =
                        if state.lifecycle == SessionLifecycleState::Ready(TurnState::Waiting) {
                            true
                        } else if classify_submit(state.lifecycle, SteerPolicy::Allow)
                            == SubmitAdmission::SteerActiveTurn
                        {
                            state.lifecycle = transition_session_lifecycle(
                                state.lifecycle,
                                SessionLifecycleEvent::SteerTurn,
                            )
                            .map_err(|e| StoreError::Backend(e.to_string()))?;
                            true
                        } else {
                            false
                        };
                    if admitted {
                        live.pending_steers.push_back(QueuedSubmission {
                            command_id: live_cmd.command_id,
                            expected_revision: live_cmd.expected_revision,
                            origin: live_cmd.origin,
                            blocks,
                        });
                    } else {
                        live.queued_rejections.push((
                            live_cmd.command_id,
                            serde_json::json!({
                                "error": "submit_refused",
                                "lifecycle": state.lifecycle
                            }),
                        ));
                    }
                }
                InputBehavior::FollowUp => {
                    let admitted = state.lifecycle
                        == SessionLifecycleState::Ready(TurnState::Waiting)
                        || classify_submit(state.lifecycle, SteerPolicy::Allow)
                            == SubmitAdmission::SteerActiveTurn;
                    if admitted {
                        live.pending_followups.push_back(QueuedSubmission {
                            command_id: live_cmd.command_id,
                            expected_revision: live_cmd.expected_revision,
                            origin: live_cmd.origin,
                            blocks,
                        });
                    } else {
                        live.queued_rejections.push((
                            live_cmd.command_id,
                            serde_json::json!({
                                "error": "submit_refused",
                                "lifecycle": state.lifecycle
                            }),
                        ));
                    }
                }
            },
            SessionCommandBody::DecideApproval { actor_id, .. }
            | SessionCommandBody::AnswerDialog { actor_id, .. } => {
                let payload = if actor_id.trim().is_empty() {
                    serde_json::json!({"error": "empty_actor_id"})
                } else {
                    serde_json::json!({
                        "error": "not_waiting_for_human",
                        "lifecycle": state.lifecycle
                    })
                };
                live.queued_rejections.push((live_cmd.command_id, payload));
            }
            _ => deferred_commands.push_back(live_cmd),
        }
        Ok(())
    }

    pub(super) async fn flush_live_control_and_rejections(
        &self,
        lease: &LeaseToken,
        state: &mut SessionState,
        live: &mut LiveQueues<'_>,
    ) -> Result<(), StoreError> {
        for (rej_id, payload) in live.queued_rejections.drain(..) {
            if let Some(existing) = self
                .store
                .lookup_receipt(lease.tenant_id(), lease.session_id(), &rej_id)
                .await?
            {
                self.events.emit(RuntimeEvent::CommandSettled {
                    command_id: existing.command_id,
                    settlement: existing.settlement,
                    revision: existing.resulting_revision,
                });
                continue;
            }
            self.commit_rejection(lease, state, rej_id, payload).await?;
        }

        for (cmd_id, expected_rev, cleared_steers, cleared_followups) in
            live.pending_clear_commands.drain(..)
        {
            if let Some(existing) = self
                .store
                .lookup_receipt(lease.tenant_id(), lease.session_id(), &cmd_id)
                .await?
            {
                self.events.emit(RuntimeEvent::CommandSettled {
                    command_id: existing.command_id,
                    settlement: existing.settlement,
                    revision: existing.resulting_revision,
                });
                continue;
            }
            if let Some(expected) = expected_rev
                && expected != state.revision
            {
                let payload = serde_json::json!({
                    "error": "revision_conflict",
                    "expected": expected.as_u64(),
                    "actual": state.revision.as_u64()
                });
                self.commit_rejection(lease, state, cmd_id, payload).await?;
                continue;
            }
            self.commit_clear_queue_receipt(
                lease,
                state,
                cmd_id,
                cleared_steers,
                cleared_followups,
            )
            .await?;
        }
        Ok(())
    }

    #[tracing::instrument(
        name = "allen_runtime.flush_steers",
        skip_all,
        fields(session = lease.session_id().as_str(), pending = pending_steers.len())
    )]
    pub(super) async fn flush_pending_steers(
        &self,
        lease: &LeaseToken,
        state: &mut SessionState,
        pending_steers: &mut VecDeque<QueuedSubmission>,
    ) -> Result<(), StoreError> {
        while let Some(sub) = pending_steers.pop_front() {
            if let Some(existing) = self
                .store
                .lookup_receipt(lease.tenant_id(), lease.session_id(), &sub.command_id)
                .await?
            {
                self.events.emit(RuntimeEvent::CommandSettled {
                    command_id: existing.command_id,
                    settlement: existing.settlement,
                    revision: existing.resulting_revision,
                });
                continue;
            }
            if let Some(expected) = sub.expected_revision
                && expected != state.revision
            {
                let payload = serde_json::json!({
                    "error": "revision_conflict",
                    "expected": expected.as_u64(),
                    "actual": state.revision.as_u64()
                });
                self.commit_rejection(lease, state, sub.command_id, payload)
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
                payload: SessionEntryPayload::UserMessage {
                    blocks: sub.blocks,
                    origin: sub.origin,
                    delivery: Some(InputBehavior::Steer),
                },
            };
            let mut step = StepCommit::empty(state.revision);
            step.entries.push(entry.clone());
            step.receipt = Some(PendingCommandReceipt {
                command_id: sub.command_id.clone(),
                settlement: CommandSettlement::Completed,
                payload_json: serde_json::json!({"steered": InputBehavior::Steer}),
            });
            let committed = self.store.commit_step(lease, step).await?;
            state.revision = committed.new_revision;
            state.epochs = committed.epochs;
            state.branch.push(entry);
            self.events.emit(RuntimeEvent::CommandSettled {
                command_id: sub.command_id,
                settlement: CommandSettlement::Completed,
                revision: state.revision,
            });
        }
        Ok(())
    }

    #[tracing::instrument(
        name = "allen_runtime.commit_unresolved_tools",
        skip_all,
        fields(session = lease.session_id().as_str(), count = tool_calls.len(), reason)
    )]
    pub(super) async fn commit_unresolved_tool_results(
        &self,
        lease: &LeaseToken,
        state: &mut SessionState,
        tool_calls: &[(String, String, serde_json::Value)],
        reason: &str,
    ) -> Result<(), StoreError> {
        if tool_calls.is_empty() {
            return Ok(());
        }
        let mut step = StepCommit::empty(state.revision);
        let mut parent = state.last_entry_id();
        for (call_id, tool_name, _) in tool_calls {
            let entry = SessionEntry {
                tenant_id: lease.tenant_id().clone(),
                session_id: lease.session_id().clone(),
                entry_id: try_next_entry_id()?,
                parent_entry_id: parent,
                run_id: Some(lease.run_id().clone()),
                created_at_ms: now_ms(),
                payload: SessionEntryPayload::ToolResult {
                    call_id: call_id.clone(),
                    tool_name: tool_name.clone(),
                    output_text: reason.to_owned(),
                    is_error: true,
                    truncated: false,
                },
            };
            parent = Some(entry.entry_id.clone());
            step.entries.push(entry);
        }
        let committed = self.store.commit_step(lease, step.clone()).await?;
        state.revision = committed.new_revision;
        state.epochs = committed.epochs;
        state.branch.extend(step.entries);
        Ok(())
    }

    #[tracing::instrument(
        name = "allen_runtime.append_user_message",
        skip_all,
        fields(session = lease.session_id().as_str(), delivery = ?delivery)
    )]
    pub(super) async fn append_user_message(
        &self,
        lease: &LeaseToken,
        state: &mut SessionState,
        blocks: Vec<ContentBlock>,
        origin: Option<MessageOrigin>,
        delivery: Option<InputBehavior>,
    ) -> Result<(), StoreError> {
        let entry = SessionEntry {
            tenant_id: lease.tenant_id().clone(),
            session_id: lease.session_id().clone(),
            entry_id: try_next_entry_id()?,
            parent_entry_id: state.last_entry_id(),
            run_id: Some(lease.run_id().clone()),
            created_at_ms: now_ms(),
            payload: SessionEntryPayload::UserMessage {
                blocks,
                origin,
                delivery,
            },
        };
        let mut step = StepCommit::empty(state.revision);
        step.entries.push(entry.clone());
        let committed = self.store.commit_step(lease, step).await?;
        state.revision = committed.new_revision;
        state.epochs = committed.epochs;
        state.branch.push(entry);
        Ok(())
    }
}
