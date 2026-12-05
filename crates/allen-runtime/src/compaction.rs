//! Context compaction and message-boundary projection for durable session branches.
//!
//! This module implements two invariants enforced by [`SessionRuntime`](crate::SessionRuntime):
//!
//! - **Tool-call batch integrity:** Compaction never slices between an `AssistantTurn` carrying
//!   `ToolCall` blocks and its matching `ToolResult` entries (including across intervening
//!   `HumanApproval`, `DialogPrompt`, and `DialogAnswer` entries).
//! - **Provider message boundaries:** Projecting a branch into provider [`Message`]s always
//!   pairs every `ToolCall` with a `ToolResult`, skips orphaned `ToolResult` entries, and inserts
//!   a synthetic `User` continuation turn after a `CompactionSummary` when the suffix would
//!   otherwise be empty or begin with an assistant message.

pub use crate::hooks::{CompactionSummarizer, DeterministicCompactionSummarizer};
pub use crate::options::CompactionConfig;

use crate::loop_engine::{now_ms, try_next_entry_id};
use crate::options::{PromptPrefix, RuntimeOptions};
use allen_model::provider::{Message, Role};
use allen_store::LeaseToken;
use allen_types::ids::EntryId;
use allen_types::session::{ContentBlock, SessionEntry, SessionEntryPayload};

pub(crate) const DEFAULT_KEEP_RECENT_ON_COMPACT: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompactionMode {
    /// Automatic threshold-triggered compaction: preserves `keep_recent` entries and skips
    /// compaction entirely when at most `keep_recent` uncompacted entries remain.
    Automatic,
    /// Explicit user-requested `/compact`: preserves `keep_recent` when more entries exist,
    /// or compacts all uncompacted entries if `<= keep_recent`.
    Manual,
    /// Overflow recovery on `ContextLengthExceeded`: compacts all uncompacted entries.
    Overflow,
}

/// Projects `branch` and `prompt` into provider-ready [`Message`]s while honoring the latest
/// [`SessionEntryPayload::CompactionSummary`], enforcing `ToolCall`/`ToolResult` pairing, and
/// ensuring providers never receive an empty or assistant-leading post-compaction transcript.
#[tracing::instrument(
    name = "allen_runtime.project_branch",
    skip_all,
    fields(entry_count = branch.len())
)]
pub(crate) fn project_branch_messages(
    branch: &[SessionEntry],
    prompt: &PromptPrefix,
) -> Vec<Message> {
    let mut msgs = prompt.system_messages();
    let latest_compaction = branch.iter().enumerate().rev().find_map(|(idx, e)| {
        if let SessionEntryPayload::CompactionSummary {
            summarizes_up_to,
            summary_text,
        } = &e.payload
        {
            Some((idx, summarizes_up_to, summary_text))
        } else {
            None
        }
    });

    let start_idx = if let Some((comp_idx, summarizes_up_to, summary_text)) = latest_compaction {
        msgs.push(Message {
            role: Role::System,
            content: vec![ContentBlock::text(summary_text.clone())],
        });
        branch
            .iter()
            .position(|e| &e.entry_id == summarizes_up_to)
            .map_or(comp_idx + 1, |pos| pos + 1)
    } else {
        0
    };

    let mut pending_call_ids: Vec<String> = Vec::new();
    let flush_missing_results = |msgs: &mut Vec<Message>, pending: &mut Vec<String>| {
        for call_id in pending.drain(..) {
            msgs.push(Message {
                role: Role::Tool,
                content: vec![ContentBlock::ToolResult {
                    call_id,
                    content: "tool interrupted before a result was recorded".to_owned(),
                    is_error: true,
                }],
            });
        }
    };
    for entry in &branch[start_idx..] {
        match &entry.payload {
            SessionEntryPayload::UserMessage { blocks, .. } => {
                flush_missing_results(&mut msgs, &mut pending_call_ids);
                msgs.push(Message {
                    role: Role::User,
                    content: blocks.clone(),
                });
            }
            SessionEntryPayload::AssistantTurn { blocks, .. } => {
                flush_missing_results(&mut msgs, &mut pending_call_ids);
                for b in blocks {
                    if let ContentBlock::ToolCall { id, .. } = b {
                        pending_call_ids.push(id.clone());
                    }
                }
                msgs.push(Message {
                    role: Role::Assistant,
                    content: blocks.clone(),
                });
            }
            SessionEntryPayload::ToolResult {
                call_id,
                output_text,
                is_error,
                ..
            } => {
                // Never emit an orphaned ToolResult whose call_id is absent from the
                // preceding AssistantTurn; providers reject HTTP 400 on unpaired tool results.
                let Some(pos) = pending_call_ids.iter().position(|id| id == call_id) else {
                    continue;
                };
                pending_call_ids.remove(pos);
                msgs.push(Message {
                    role: Role::Tool,
                    content: vec![ContentBlock::ToolResult {
                        call_id: call_id.clone(),
                        content: output_text.clone(),
                        is_error: *is_error,
                    }],
                });
            }
            SessionEntryPayload::Custom {
                custom_type,
                payload,
            } if custom_type == "allen:allowed_tools:v1" => {
                if let Some(arr) = payload.get("tools").and_then(|v| v.as_array()) {
                    let names: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
                    let notice = if names.is_empty() {
                        "Runtime capabilities updated. No runtime tools are currently enabled for this session."
                            .to_owned()
                    } else {
                        format!(
                            "Runtime capabilities updated. Enabled tools currently available for this session: {}.",
                            names.join(", ")
                        )
                    };
                    msgs.push(Message {
                        role: Role::System,
                        content: vec![ContentBlock::text(notice)],
                    });
                }
            }
            _ => {}
        }
    }
    flush_missing_results(&mut msgs, &mut pending_call_ids);
    // Anthropic and Google require the first non-system message to have role `user`
    // (never empty `messages: []` and never starting directly with `assistant`/`model`).
    if latest_compaction.is_some() {
        let continuation = Message {
            role: Role::User,
            content: vec![ContentBlock::text(
                "Continue from the compacted conversation summary above.",
            )],
        };
        match msgs.iter().position(|m| m.role != Role::System) {
            None => msgs.push(continuation),
            Some(first_non_sys) if msgs[first_non_sys].role != Role::User => {
                msgs.insert(first_non_sys, continuation);
            }
            Some(_) => {}
        }
    }
    msgs
}

/// Builds a non-destructive [`SessionEntryPayload::CompactionSummary`] entry for `branch`
/// according to `mode`, preserving tool-call batch boundaries and folding forward any earlier
/// summary text.
#[tracing::instrument(
    name = "allen_runtime.compact_branch",
    skip_all,
    fields(session = lease.session_id().as_str(), entry_count = branch.len(), mode = ?mode)
)]
pub(crate) async fn build_compaction_entry(
    lease: &LeaseToken,
    branch: &[SessionEntry],
    options: &RuntimeOptions,
    mode: CompactionMode,
    custom_instructions: Option<&str>,
    parent_override: Option<EntryId>,
) -> Option<SessionEntry> {
    let last_id = branch.last()?.entry_id.clone();
    let prev_summary = branch.iter().rev().find_map(|e| match &e.payload {
        SessionEntryPayload::CompactionSummary {
            summarizes_up_to,
            summary_text,
        } => Some((summarizes_up_to, summary_text.as_str())),
        _ => None,
    });
    let start_idx = prev_summary
        .and_then(|(id, _)| branch.iter().position(|e| &e.entry_id == id))
        .map_or(0, |idx| idx + 1);
    let uncompacted: Vec<SessionEntry> = branch[start_idx..]
        .iter()
        .filter(|e| !matches!(e.payload, SessionEntryPayload::CompactionSummary { .. }))
        .cloned()
        .collect();
    if uncompacted.is_empty() {
        return None;
    }

    let keep_recent = match mode {
        CompactionMode::Overflow => 0,
        CompactionMode::Automatic | CompactionMode::Manual => options
            .compaction
            .as_ref()
            .map_or(DEFAULT_KEEP_RECENT_ON_COMPACT, |c| c.keep_recent_entries),
    };
    let mut compact_count = if uncompacted.len() > keep_recent {
        uncompacted.len() - keep_recent
    } else {
        match mode {
            CompactionMode::Automatic => return None,
            CompactionMode::Manual | CompactionMode::Overflow => uncompacted.len(),
        }
    };
    // Never slice compaction between an AssistantTurn(ToolCall) and its ToolResult(s),
    // including across intervening HumanApproval / DialogPrompt / DialogAnswer entries.
    if mode != CompactionMode::Overflow && compact_count > 0 && compact_count < uncompacted.len() {
        let is_tool_batch_continuation = |p: &SessionEntryPayload| {
            matches!(
                p,
                SessionEntryPayload::ToolResult { .. }
                    | SessionEntryPayload::HumanApproval { .. }
                    | SessionEntryPayload::DialogPrompt { .. }
                    | SessionEntryPayload::DialogAnswer { .. }
            )
        };
        let splits_tool_pair = |split_at: usize| -> bool {
            let mut compacted_call_ids = std::collections::HashSet::new();
            for e in &uncompacted[..split_at] {
                if let SessionEntryPayload::AssistantTurn { blocks, .. } = &e.payload {
                    for b in blocks {
                        if let ContentBlock::ToolCall { id, .. } = b {
                            compacted_call_ids.insert(id.as_str());
                        }
                    }
                }
            }
            uncompacted[split_at..].iter().any(|e| match &e.payload {
                SessionEntryPayload::ToolResult { call_id, .. } => {
                    compacted_call_ids.contains(call_id.as_str())
                }
                _ => false,
            })
        };
        while compact_count > 0
            && (is_tool_batch_continuation(&uncompacted[compact_count].payload)
                || splits_tool_pair(compact_count))
        {
            compact_count -= 1;
        }
        // Prefer aligning the kept suffix onto a UserMessage boundary when one exists
        // strictly after index 0, so multi-turn compactions start cleanly on a user turn.
        if compact_count > 0
            && !matches!(
                uncompacted[compact_count].payload,
                SessionEntryPayload::UserMessage { .. }
            )
            && let Some(user_boundary) = (1..compact_count).rev().find(|&idx| {
                matches!(
                    uncompacted[idx].payload,
                    SessionEntryPayload::UserMessage { .. }
                ) && !splits_tool_pair(idx)
            })
        {
            compact_count = user_boundary;
        }
        // If stepping back retreated all the way to 0 (the entire suffix is one tool batch),
        // advance past the tool batch only for Manual compaction; Automatic skips safely.
        if compact_count == 0 {
            if mode == CompactionMode::Automatic {
                return None;
            }
            let mut forward = uncompacted.len() - keep_recent;
            while forward < uncompacted.len()
                && (is_tool_batch_continuation(&uncompacted[forward].payload)
                    || splits_tool_pair(forward))
            {
                forward += 1;
            }
            compact_count = forward;
        }
    }
    if compact_count == 0 {
        return None;
    }
    let to_summarize = &uncompacted[..compact_count];
    let summarizes_up_to = to_summarize
        .last()
        .map_or_else(|| last_id.clone(), |e| e.entry_id.clone());

    let base_summary = if let Some(custom) = options
        .compaction
        .as_ref()
        .and_then(|c| c.summarizer.as_ref())
    {
        custom.summarize(to_summarize).await
    } else {
        DeterministicCompactionSummarizer
            .summarize(to_summarize)
            .await
    };
    // Fold any previous compaction summary forward so repeated compactions never erase
    // facts captured in earlier summaries.
    let combined_summary = match prev_summary
        .map(|(_, text)| text.trim())
        .filter(|s| !s.is_empty())
    {
        Some(prev_text) => {
            let bounded_prev: String = prev_text.chars().take(16_000).collect();
            format!("[prior compacted history]\n{bounded_prev}\n\n{base_summary}")
        }
        None => base_summary,
    };
    let summary_text = match custom_instructions.map(str::trim).filter(|s| !s.is_empty()) {
        Some(instructions) => {
            format!("[compaction instructions: {instructions}]\n{combined_summary}")
        }
        None => combined_summary,
    };

    Some(SessionEntry {
        tenant_id: lease.tenant_id().clone(),
        session_id: lease.session_id().clone(),
        entry_id: try_next_entry_id().ok()?,
        parent_entry_id: parent_override.or(Some(last_id)),
        run_id: Some(lease.run_id().clone()),
        created_at_ms: now_ms(),
        payload: SessionEntryPayload::CompactionSummary {
            summarizes_up_to,
            summary_text,
        },
    })
}
