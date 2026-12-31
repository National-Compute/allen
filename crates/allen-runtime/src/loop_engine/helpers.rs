//! Branch query helpers, ID generation, and session loop state structs.

use crate::compaction::project_branch_messages;
use crate::events::RunOutcome;
use crate::hooks::ToolFailureSnapshot;
use crate::options::{
    LoopGuardAction, PromptPrefix, RuntimeOptions, ToolFailureClass, ToolLoopGuardConfig,
};
use crate::turn_fsm::TurnStopReason;
use allen_model::provider::{CompletionResponse, Message, StopReason};
use allen_policy::policy::EffectClass;
use allen_policy::spend::{BudgetLimits, BudgetSnapshot, SpendVerdict};
use allen_store::{StoreError, TerminalRunStatus};
use allen_types::ids::{CommandId, EffectId, EntryId, RunId, ScopeEpochs, SessionRevision};
use allen_types::lifecycle::SessionLifecycleState;
use allen_types::money::MicroUsd;
use allen_types::session::{
    ContentBlock, MessageOrigin, SessionEntry, SessionEntryPayload, ThinkingLevel,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a globally unique ID across process restarts and concurrent workers so
/// durable `entry_id` / `effect_id` primary keys never collide with prior runs.
pub(super) fn next_id(prefix: &str) -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_ok() {
        let mut out = String::with_capacity(prefix.len() + 1 + 32);
        out.push_str(prefix);
        out.push(':');
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        return out;
    }
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}:{}:{seq}", now_ms())
}

pub(crate) fn try_next_entry_id() -> Result<EntryId, StoreError> {
    EntryId::try_new(next_id("entry")).map_err(|e| StoreError::Backend(e.to_string()))
}

pub(super) fn try_next_effect_id() -> Result<EffectId, StoreError> {
    EffectId::try_new(next_id("eff")).map_err(|e| StoreError::Backend(e.to_string()))
}

pub(super) fn try_next_command_id(prefix: &str) -> Result<CommandId, StoreError> {
    CommandId::try_new(next_id(prefix)).map_err(|e| StoreError::Backend(e.to_string()))
}

pub(super) fn latest_allowed_tools_from_branch(entries: &[SessionEntry]) -> Option<Vec<String>> {
    entries.iter().rev().find_map(|entry| {
        if let SessionEntryPayload::Custom {
            custom_type,
            payload,
        } = &entry.payload
            && custom_type == "allen:allowed_tools:v1"
            && let Some(arr) = payload.get("tools").and_then(|v| v.as_array())
        {
            return Some(
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect(),
            );
        }
        None
    })
}

pub(super) fn latest_model_from_branch(entries: &[SessionEntry]) -> Option<String> {
    entries.iter().rev().find_map(|entry| match &entry.payload {
        SessionEntryPayload::ModelChange { model_id, .. } => Some(model_id.clone()),
        _ => None,
    })
}

pub(super) fn latest_thinking_from_branch(entries: &[SessionEntry]) -> Option<ThinkingLevel> {
    entries.iter().rev().find_map(|entry| match &entry.payload {
        SessionEntryPayload::ThinkingChange { level } => Some(*level),
        _ => None,
    })
}

/// Finds any trailing `ToolCall`s from the most recent unresolved `AssistantTurn` on a branch
/// so startup crash recovery can pair them with synthetic error `ToolResult` entries.
pub(super) fn trailing_unresolved_tool_calls(entries: &[SessionEntry]) -> Vec<(String, String)> {
    trailing_unresolved_tool_calls_with_args(entries)
        .into_iter()
        .map(|(id, name, _)| (id, name))
        .collect()
}

/// Finds any trailing `ToolCall`s (including their JSON arguments) from the most recent
/// `AssistantTurn` that have no matching `ToolResult` on `entries`.
pub(super) fn trailing_unresolved_tool_calls_with_args(
    entries: &[SessionEntry],
) -> Vec<(String, String, serde_json::Value)> {
    let mut pending: Vec<(String, String, serde_json::Value)> = Vec::new();
    for entry in entries {
        match &entry.payload {
            SessionEntryPayload::AssistantTurn {
                blocks,
                stop_reason,
                ..
            } => {
                pending.clear();
                if matches!(
                    parse_persisted_stop_reason(stop_reason),
                    StopReason::Aborted | StopReason::Length
                ) {
                    continue;
                }
                for b in blocks {
                    if let ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                    } = b
                    {
                        pending.push((id.clone(), name.clone(), arguments.clone()));
                    }
                }
            }
            SessionEntryPayload::ToolResult { call_id, .. } => {
                pending.retain(|(id, _, _)| id != call_id);
            }
            SessionEntryPayload::UserMessage { .. }
            | SessionEntryPayload::CompactionSummary { .. } => {
                pending.clear();
            }
            _ => {}
        }
    }
    pending
}

pub(super) fn parse_persisted_stop_reason(raw: &str) -> StopReason {
    match raw {
        "ToolUse" | "tool_use" | "tool_calls" => StopReason::ToolUse,
        "Length" | "length" | "max_tokens" => StopReason::Length,
        "Aborted" | "aborted" => StopReason::Aborted,
        _ => StopReason::Stop,
    }
}

/// Counts committed `AssistantTurn` entries since the latest `UserMessage` on `entries`.
pub(super) fn turns_since_latest_user_message(entries: &[SessionEntry]) -> u32 {
    let start = entries
        .iter()
        .rposition(|e| matches!(e.payload, SessionEntryPayload::UserMessage { .. }))
        .map_or(0, |idx| idx + 1);
    let mut count: u32 = 0;
    for entry in &entries[start..] {
        if matches!(entry.payload, SessionEntryPayload::AssistantTurn { .. }) {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Sums committed tokens across `AssistantTurn` entries belonging to `run_id`, falling back to
/// turns since the latest `UserMessage` when entries omit `run_id`.
pub(super) fn committed_tokens_for_run(entries: &[SessionEntry], run_id: &RunId) -> u64 {
    let mut run_tokens: u64 = 0;
    let mut saw_run_entry = false;
    for entry in entries {
        if entry.run_id.as_ref() == Some(run_id)
            && let SessionEntryPayload::AssistantTurn { usage, .. } = &entry.payload
        {
            saw_run_entry = true;
            run_tokens = run_tokens.saturating_add(usage.total());
        }
    }
    if saw_run_entry {
        return run_tokens;
    }
    let start = entries
        .iter()
        .rposition(|e| matches!(e.payload, SessionEntryPayload::UserMessage { .. }))
        .map_or(0, |idx| idx + 1);
    entries[start..]
        .iter()
        .fold(0u64, |acc, entry| match &entry.payload {
            SessionEntryPayload::AssistantTurn { usage, .. } => acc.saturating_add(usage.total()),
            _ => acc,
        })
}

/// Returns the last substantive conversation entry (`UserMessage`, `AssistantTurn`, `ToolResult`,
/// or `CompactionSummary`) on `entries`, ignoring metadata checkpoints.
pub(super) fn latest_substantive_tail(entries: &[SessionEntry]) -> Option<&SessionEntryPayload> {
    entries.iter().rev().find_map(|e| match &e.payload {
        SessionEntryPayload::UserMessage { .. }
        | SessionEntryPayload::AssistantTurn { .. }
        | SessionEntryPayload::ToolResult { .. }
        | SessionEntryPayload::CompactionSummary { .. } => Some(&e.payload),
        _ => None,
    })
}

/// Overrides `SpendVerdict::Allow` to `SpendVerdict::SoftStopForFinalTurn` when
/// [`RuntimeOptions::external_soft_stop`] is asserted and the final synthesis turn is still
/// available, never downgrading `DenyHardLimit` or `FailClosed`.
pub(super) fn apply_external_soft_stop(
    mut budget: BudgetSnapshot,
    options: &RuntimeOptions,
    final_turn_used: bool,
) -> BudgetSnapshot {
    if !final_turn_used
        && budget.verdict == SpendVerdict::Allow
        && options
            .external_soft_stop
            .as_ref()
            .is_some_and(|rx| *rx.borrow())
    {
        budget.verdict = SpendVerdict::SoftStopForFinalTurn;
    }
    budget
}

pub(super) fn terminal_status_for_stop_reason(stop_reason: TurnStopReason) -> TerminalRunStatus {
    match stop_reason {
        TurnStopReason::Cancelled => TerminalRunStatus::Cancelled,
        TurnStopReason::WaitingApproval => TerminalRunStatus::Parked,
        TurnStopReason::ProviderFatalError => TerminalRunStatus::Failed,
        TurnStopReason::Completed
        | TurnStopReason::CompletedAfterFinalTurn
        | TurnStopReason::HardBudgetLimit
        | TurnStopReason::WallClockLimit
        | TurnStopReason::MaxTurns => TerminalRunStatus::Completed,
    }
}

pub(super) struct TurnLoopResult {
    pub(super) stop_reason: TurnStopReason,
    pub(super) last_response: Option<CompletionResponse>,
    pub(super) turns_completed: u32,
    pub(super) blank_restarts: u8,
    pub(super) last_provider_error: Option<String>,
    pub(super) stop_requested: bool,
    pub(super) retry_count: u32,
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub(super) struct AbortOnDrop(pub(super) Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

pub(super) const LOOP_GUARD_CUSTOM_TYPE: &str = "allen:loop_guard_triggered:v1";

pub(crate) fn classify_tool_failure(output_text: &str) -> ToolFailureClass {
    let lower = output_text.to_ascii_lowercase();
    let is_boundary = lower.contains("operation not permitted")
        || lower.contains("permission denied")
        || lower.contains("eperm")
        || lower.contains("eacces")
        || lower.contains("policy denied")
        || lower.contains("approval denied")
        || lower.contains("not allowed by policy")
        || lower.contains("outside the workspace")
        || lower.contains("outside workspace")
        || lower.contains("escapes root")
        || lower.contains("escapes workspace")
        || lower.contains("read-only")
        || lower.contains("readonly")
        || lower.contains("access denied")
        || lower.contains("forbidden")
        || lower.contains("unauthorized")
        || (lower.contains("sandbox")
            && (lower.contains("denied")
                || lower.contains("blocked")
                || lower.contains("not permitted")
                || lower.contains("refused")))
        || (lower.contains("credential")
            && (lower.contains("denied")
                || lower.contains("blocked")
                || lower.contains("forbidden")
                || lower.contains("not permitted")));
    if is_boundary {
        return ToolFailureClass::PermissionOrBoundary;
    }
    if lower.contains("no such file or directory")
        || lower.contains("enoent")
        || lower.contains("command not found")
        || lower.contains("does not exist")
        || lower.contains("not found")
    {
        return ToolFailureClass::NotFound;
    }
    if lower.contains("invalid argument")
        || lower.contains("invalid input")
        || lower.contains("missing field")
        || lower.contains("missing required")
        || lower.contains("failed to parse")
        || lower.contains("schema")
    {
        return ToolFailureClass::InvalidInput;
    }
    ToolFailureClass::Other
}

pub(crate) struct ToolFailureObservation {
    pub(crate) hint: Option<String>,
    pub(crate) snapshot: ToolFailureSnapshot,
    pub(crate) tripped_reason: Option<String>,
}

#[derive(Default)]
pub(crate) struct ToolFailureTracker {
    last_failed_signature: Option<(String, String)>,
    consecutive_same_failures: u32,
    consecutive_errors: u32,
    recent: VecDeque<(String, Option<ToolFailureClass>)>,
}

impl ToolFailureTracker {
    pub(crate) fn reset_for_submission(&mut self) {
        self.last_failed_signature = None;
        self.consecutive_same_failures = 0;
        self.consecutive_errors = 0;
        self.recent.clear();
    }

    #[cfg(test)]
    pub(crate) fn observe(
        &mut self,
        tool_name: &str,
        args: &serde_json::Value,
        is_error: bool,
    ) -> Option<String> {
        self.observe_with_guard(
            tool_name,
            args,
            is_error,
            "",
            ToolLoopGuardConfig::hint_only(),
        )
        .hint
    }

    pub(crate) fn observe_with_guard(
        &mut self,
        tool_name: &str,
        args: &serde_json::Value,
        is_error: bool,
        output_text: &str,
        guard: ToolLoopGuardConfig,
    ) -> ToolFailureObservation {
        let window_cap = guard.window_size.max(1);
        while self.recent.len() >= window_cap {
            self.recent.pop_front();
        }
        if !is_error {
            self.last_failed_signature = None;
            self.consecutive_same_failures = 0;
            self.consecutive_errors = 0;
            self.recent.push_back((tool_name.to_owned(), None));
            let window_boundary_denials = self.count_window_boundary_denials();
            return ToolFailureObservation {
                hint: None,
                snapshot: ToolFailureSnapshot {
                    failure_class: None,
                    consecutive_errors: 0,
                    consecutive_same_call: 0,
                    window_boundary_denials,
                    window_same_tool_class_failures: 0,
                },
                tripped_reason: None,
            };
        }

        let class = classify_tool_failure(output_text);
        self.consecutive_errors = self.consecutive_errors.saturating_add(1);
        let sig = (
            tool_name.to_owned(),
            serde_json::to_string(args).unwrap_or_default(),
        );
        if self.last_failed_signature.as_ref() == Some(&sig) {
            self.consecutive_same_failures = self.consecutive_same_failures.saturating_add(1);
        } else {
            self.last_failed_signature = Some(sig);
            self.consecutive_same_failures = 1;
        }
        self.recent.push_back((tool_name.to_owned(), Some(class)));

        let window_boundary_denials = self.count_window_boundary_denials();
        let window_same_tool_class_failures = self.count_window_tool_class(tool_name, class);
        let snapshot = ToolFailureSnapshot {
            failure_class: Some(class),
            consecutive_errors: self.consecutive_errors,
            consecutive_same_call: self.consecutive_same_failures,
            window_boundary_denials,
            window_same_tool_class_failures,
        };

        let hint = if class == ToolFailureClass::PermissionOrBoundary
            && (window_boundary_denials >= 2 || self.consecutive_same_failures >= 2)
        {
            Some(format!(
                "\n[boundary: {window_boundary_denials} permission, sandbox, or policy denials in recent tool calls — do not probe, inspect, or work around restricted paths or credentials; stop retrying this boundary and continue with authorized paths or report the blocker.]"
            ))
        } else if self.consecutive_same_failures >= 2 {
            Some(
                "\n[hint: repeated identical failing tool call detected — do not retry the exact same arguments; inspect the actual file or workspace state with read/ls/grep or try a different approach.]"
                    .to_owned(),
            )
        } else if self.consecutive_errors >= 3 {
            Some(format!(
                "\n[hint: {} consecutive tool errors — pause, inspect the workspace state with read/ls/grep, and verify paths and assumptions before retrying.]",
                self.consecutive_errors
            ))
        } else if class != ToolFailureClass::Other && window_same_tool_class_failures >= 3 {
            Some(format!(
                "\n[hint: {window_same_tool_class_failures} recent {class:?} failures on `{tool_name}` across varied arguments — change approach or report the blocker instead of retrying variations.]"
            ))
        } else {
            None
        };

        let tripped_reason = if guard.action == LoopGuardAction::HintOnly {
            None
        } else if let Some(max_b) = guard.max_boundary_denials
            && max_b > 0
            && window_boundary_denials >= max_b
        {
            Some(format!(
                "{window_boundary_denials} permission/boundary denials within the last {} tool calls (limit {max_b})",
                self.recent.len()
            ))
        } else if let Some(max_tc) = guard.max_same_tool_class_failures
            && max_tc > 0
            && window_same_tool_class_failures >= max_tc
        {
            Some(format!(
                "{window_same_tool_class_failures} {class:?} failures on `{tool_name}` within the last {} tool calls (limit {max_tc})",
                self.recent.len()
            ))
        } else if let Some(max_ce) = guard.max_consecutive_errors
            && max_ce > 0
            && self.consecutive_errors >= max_ce
        {
            Some(format!(
                "{} consecutive tool errors (limit {max_ce})",
                self.consecutive_errors
            ))
        } else {
            None
        };

        ToolFailureObservation {
            hint,
            snapshot,
            tripped_reason,
        }
    }

    fn count_window_boundary_denials(&self) -> u32 {
        u32::try_from(
            self.recent
                .iter()
                .filter(|(_, c)| *c == Some(ToolFailureClass::PermissionOrBoundary))
                .count(),
        )
        .unwrap_or(u32::MAX)
    }

    fn count_window_tool_class(&self, tool_name: &str, class: ToolFailureClass) -> u32 {
        u32::try_from(
            self.recent
                .iter()
                .filter(|(name, c)| name == tool_name && *c == Some(class))
                .count(),
        )
        .unwrap_or(u32::MAX)
    }
}

pub(super) const UNTRUSTED_TAINT_CUSTOM_TYPE: &str = "allen:untrusted_taint:v1";

pub(super) fn is_untrusted_source_tool(tool_name: &str, effect: Option<EffectClass>) -> bool {
    matches!(tool_name, "web_fetch" | "web_search" | "child_result")
        || tool_name.starts_with("mcp__")
        || matches!(effect, Some(EffectClass::NetworkRead))
}

pub(super) fn is_untrusted_tainted_from_branch(entries: &[SessionEntry]) -> bool {
    entries.iter().any(|entry| match &entry.payload {
        SessionEntryPayload::Custom {
            custom_type,
            payload,
        } if custom_type == UNTRUSTED_TAINT_CUSTOM_TYPE => {
            payload.get("tainted").and_then(|v| v.as_bool()) == Some(true)
        }
        SessionEntryPayload::ToolResult {
            tool_name,
            output_text,
            ..
        } => {
            is_untrusted_source_tool(tool_name, None)
                && !output_text.starts_with("skipped due to user steer")
                && !output_text.starts_with("tool skipped:")
                && !output_text.starts_with("approval cancelled by stop")
                && !output_text.starts_with("policy denied:")
                && !output_text.starts_with("approval denied by human")
        }
        _ => false,
    })
}

pub(crate) struct SessionState {
    pub(crate) session_id: allen_types::ids::SessionId,
    pub(crate) lifecycle: SessionLifecycleState,
    pub(crate) revision: SessionRevision,
    pub(crate) epochs: ScopeEpochs,
    pub(crate) branch: Vec<SessionEntry>,
    pub(crate) model_id: String,
    pub(crate) thinking_level: ThinkingLevel,
    pub(crate) committed_cost: MicroUsd,
    pub(crate) committed_tokens: u64,
    pub(crate) last_outcome: Option<RunOutcome>,
    pub(crate) tool_failures: ToolFailureTracker,
    pub(crate) tainted_by_untrusted_input: bool,
}

pub(super) struct QueuedSubmission {
    pub(super) command_id: CommandId,
    pub(super) expected_revision: Option<SessionRevision>,
    pub(super) origin: Option<MessageOrigin>,
    pub(super) blocks: Vec<ContentBlock>,
}

pub(super) struct LiveQueues<'a> {
    pub(super) pending_steers: VecDeque<QueuedSubmission>,
    pub(super) pending_followups: &'a mut VecDeque<QueuedSubmission>,
    pub(super) pending_stop_commands: Vec<CommandId>,
    pub(super) pending_clear_commands: Vec<(CommandId, Option<SessionRevision>, usize, usize)>,
    pub(super) queued_rejections: Vec<(CommandId, serde_json::Value)>,
}

impl SessionState {
    pub(super) fn last_entry_id(&self) -> Option<EntryId> {
        self.branch.last().map(|e| e.entry_id.clone())
    }

    pub(super) fn budget_snapshot(
        &self,
        limits: BudgetLimits,
        external_spend: Option<&crate::decide::SharedSpendLedger>,
    ) -> BudgetSnapshot {
        let Some(ledger) = external_spend else {
            return BudgetSnapshot::evaluate(
                self.committed_cost,
                MicroUsd::ZERO,
                self.committed_tokens,
                limits,
            );
        };
        ledger.sync_session_committed_for(
            self.session_id.as_str(),
            self.committed_cost,
            self.committed_tokens,
        );
        let (checked_cost, checked_tokens) = ledger.checked_totals();
        let inflight = ledger.inflight_reserved();
        let (Some(total_cost), Some(total_tokens)) = (checked_cost, checked_tokens) else {
            let (fallback_cost, fallback_tokens) = ledger.totals();
            return BudgetSnapshot {
                committed_cost: fallback_cost,
                reserved_in_flight: inflight,
                committed_tokens: fallback_tokens,
                verdict: SpendVerdict::FailClosed,
            };
        };
        BudgetSnapshot::evaluate(total_cost, inflight, total_tokens, limits)
    }

    pub(crate) fn build_messages(&self, prompt: &PromptPrefix) -> Vec<Message> {
        project_branch_messages(&self.branch, prompt)
    }
}
