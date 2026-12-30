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
use allen_model::provider::{CompletionRequest, Message, Role};
use allen_store::LeaseToken;
use allen_types::ids::EntryId;
use allen_types::session::{ContentBlock, SessionEntry, SessionEntryPayload};
use allen_types::tool::ToolDeclaration;

pub(crate) const DEFAULT_KEEP_RECENT_ON_COMPACT: usize = 2;

/// Maximum characters of prior compacted history retained when folding summaries forward across
/// repeated compactions (tail-biased so newer corrections always survive older superseded text).
pub const MAX_PRIOR_COMPACTION_SUMMARY_CHARS: usize = 16_000;

/// Maximum characters retained from a single newly generated compaction summary segment.
pub const MAX_COMPACTION_BASE_SUMMARY_CHARS: usize = 32_000;

/// Hard upper bound on any finalized [`SessionEntryPayload::CompactionSummary`] text.
const MAX_FINAL_COMPACTION_SUMMARY_CHARS: usize =
    MAX_PRIOR_COMPACTION_SUMMARY_CHARS + MAX_COMPACTION_BASE_SUMMARY_CHARS + 1_024;

fn strip_nested_compaction_wrappers(mut text: &str) -> &str {
    loop {
        let trimmed = text.trim_start();
        if let Some(rest) = trimmed.strip_prefix("[compaction instructions:") {
            if let Some(nl) = rest.find('\n') {
                text = &rest[nl + 1..];
                continue;
            }
            return "";
        }
        if let Some(rest) = trimmed.strip_prefix("[prior compacted history]") {
            text = rest.strip_prefix('\n').unwrap_or(rest);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("[earlier compacted history truncated]") {
            text = rest.strip_prefix('\n').unwrap_or(rest);
            continue;
        }
        return trimmed.trim_end();
    }
}

fn keep_recent_chars(text: &str, max_chars: usize, truncation_marker: &str) -> String {
    let total = text.chars().count();
    if total <= max_chars {
        return text.to_owned();
    }
    let skip = total - max_chars;
    let tail: String = text.chars().skip(skip).collect();
    // Advance past a split line when a newline occurs near the front so the preserved tail
    // starts cleanly on a line boundary without sacrificing recent content.
    let aligned = tail
        .find('\n')
        .filter(|&pos| pos < 160 && pos + 1 < tail.len())
        .map_or(tail.as_str(), |pos| &tail[pos + 1..]);
    format!("{truncation_marker}\n{aligned}")
}

/// Folds `prior_summary` and a newly produced `base_summary` into a single bounded compaction
/// summary without nesting wrapper headers or dropping recent corrections.
///
/// When `prior_summary` exceeds [`MAX_PRIOR_COMPACTION_SUMMARY_CHARS`], the **most recent tail**
/// is retained (evicting the oldest superseded head) and marked with
/// `[earlier compacted history truncated]`. Repeated compactions strip redundant outer
/// `[prior compacted history]` and `[compaction instructions: ...]` wrappers before folding.
#[must_use]
pub fn fold_compaction_summary(
    prior_summary: Option<&str>,
    base_summary: &str,
    custom_instructions: Option<&str>,
) -> String {
    let clean_base = base_summary.trim();
    let bounded_base = keep_recent_chars(
        clean_base,
        MAX_COMPACTION_BASE_SUMMARY_CHARS,
        "[earlier summary segment truncated]",
    );
    let combined = match prior_summary
        .map(strip_nested_compaction_wrappers)
        .filter(|s| !s.is_empty())
    {
        Some(prev_clean) => {
            let bounded_prev = keep_recent_chars(
                prev_clean,
                MAX_PRIOR_COMPACTION_SUMMARY_CHARS,
                "[earlier compacted history truncated]",
            );
            if bounded_base.is_empty() {
                format!("[prior compacted history]\n{bounded_prev}")
            } else {
                format!("[prior compacted history]\n{bounded_prev}\n\n{bounded_base}")
            }
        }
        None => bounded_base,
    };
    match custom_instructions
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
    {
        Some(instructions) => format!("[compaction instructions: {instructions}]\n{combined}"),
        None => combined,
    }
}

fn format_allowed_tools_notice(payload: &serde_json::Value) -> Option<String> {
    let arr = payload.get("tools").and_then(|v| v.as_array())?;
    let names: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
    Some(if names.is_empty() {
        "Runtime capabilities updated. No runtime tools are currently enabled for this session."
            .to_owned()
    } else {
        format!(
            "Runtime capabilities updated. Enabled tools currently available for this session: {}.",
            names.join(", ")
        )
    })
}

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
        let next_idx = branch
            .iter()
            .position(|e| &e.entry_id == summarizes_up_to)
            .map_or(comp_idx + 1, |pos| pos + 1);
        // Preserve the latest runtime tool-allowlist notice across compaction when no newer
        // notice appears in the uncompacted suffix.
        let suffix_has_allowed_tools = branch[next_idx..].iter().any(|e| {
            matches!(
                &e.payload,
                SessionEntryPayload::Custom {
                    custom_type,
                    payload,
                } if custom_type == "allen:allowed_tools:v1"
                    && format_allowed_tools_notice(payload).is_some()
            )
        });
        if !suffix_has_allowed_tools
            && let Some(notice) = branch[..next_idx]
                .iter()
                .rev()
                .find_map(|e| match &e.payload {
                    SessionEntryPayload::Custom {
                        custom_type,
                        payload,
                    } if custom_type == "allen:allowed_tools:v1" => {
                        format_allowed_tools_notice(payload)
                    }
                    _ => None,
                })
        {
            msgs.push(Message {
                role: Role::System,
                content: vec![ContentBlock::text(notice)],
            });
        }
        next_idx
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
            SessionEntryPayload::AssistantTurn {
                blocks,
                stop_reason,
                ..
            } => {
                flush_missing_results(&mut msgs, &mut pending_call_ids);
                if !matches!(stop_reason.as_str(), "Aborted" | "Length") {
                    for b in blocks {
                        if let ContentBlock::ToolCall { id, .. } = b {
                            pending_call_ids.push(id.clone());
                        }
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
                if let Some(notice) = format_allowed_tools_notice(payload) {
                    flush_missing_results(&mut msgs, &mut pending_call_ids);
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
    let prev_summary = branch
        .iter()
        .enumerate()
        .rev()
        .find_map(|(idx, e)| match &e.payload {
            SessionEntryPayload::CompactionSummary {
                summarizes_up_to,
                summary_text,
            } => Some((idx, summarizes_up_to, summary_text.as_str())),
            _ => None,
        });
    let start_idx = prev_summary.map_or(0, |(comp_idx, id, _)| {
        branch
            .iter()
            .position(|e| &e.entry_id == id)
            .map_or(comp_idx + 1, |idx| idx + 1)
    });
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
    // In Automatic mode with keep_recent == 0, never compact away an active trailing ToolResult
    // batch before the model gets a turn to inspect those results.
    if mode == CompactionMode::Automatic
        && keep_recent == 0
        && compact_count == uncompacted.len()
        && matches!(
            uncompacted.last().map(|e| &e.payload),
            Some(
                SessionEntryPayload::ToolResult { .. }
                    | SessionEntryPayload::HumanApproval { .. }
                    | SessionEntryPayload::DialogPrompt { .. }
                    | SessionEntryPayload::DialogAnswer { .. }
            )
        )
    {
        compact_count = uncompacted.len().saturating_sub(1);
    }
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

    let prev_text = prev_summary.map(|(_, _, text)| text);
    let mut raw_summary = if let Some(custom) = options
        .compaction
        .as_ref()
        .and_then(|c| c.summarizer.as_ref())
    {
        custom
            .summarize_with_context(to_summarize, prev_text, custom_instructions)
            .await
    } else {
        DeterministicCompactionSummarizer
            .summarize_with_context(to_summarize, prev_text, custom_instructions)
            .await
    };
    if raw_summary.trim().is_empty() {
        raw_summary = DeterministicCompactionSummarizer
            .summarize_with_context(to_summarize, prev_text, custom_instructions)
            .await;
    }
    let summary_text = keep_recent_chars(
        raw_summary.trim(),
        MAX_FINAL_COMPACTION_SUMMARY_CHARS,
        "[earlier compacted history truncated]",
    );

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

/// Configuration for [`assert_prefix_stable_with_options`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrefixStabilityOptions {
    /// Number of trailing volatile messages excluded from the immutable cacheable prefix on each
    /// turn (for example `1` when middleware appends a single turn meter at the tail).
    pub trailing_volatile_messages: usize,
    /// When `true`, allows epoch resets when branch compaction inserts or updates a
    /// `CompactionSummary` (`Role::System` after the base system prompt), while enforcing strict
    /// byte identity within each epoch.
    pub allow_compaction_epochs: bool,
}

/// Digest and epoch summary produced by [`assert_prefix_stable`] and
/// [`assert_prefix_stable_with_options`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixStabilitySummary {
    /// Number of model requests checked.
    pub request_count: usize,
    /// Number of cache epochs observed (`1` when no compaction epoch reset occurred).
    pub epoch_count: usize,
    /// Canonical lowercase-hex SHA-256 digest of `(tools, prefix_messages)` for each turn.
    pub prefix_sha256s: Vec<String>,
}

fn canonical_prefix_bytes(
    messages: &[Message],
    tools: &[ToolDeclaration],
) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&(tools, messages))
}

fn canonical_prefix_bytes_or_panic(
    messages: &[Message],
    tools: &[ToolDeclaration],
    turn: usize,
) -> Vec<u8> {
    match canonical_prefix_bytes(messages, tools) {
        Ok(bytes) => bytes,
        Err(err) => panic!("failed to serialize prefix bytes for turn {turn}: {err}"),
    }
}

fn canonical_tools_bytes_or_panic(tools: &[ToolDeclaration], turn: usize) -> Vec<u8> {
    match serde_json::to_vec(tools) {
        Ok(bytes) => bytes,
        Err(err) => panic!("failed to serialize tool declarations for turn {turn}: {err}"),
    }
}

fn is_valid_compaction_transition(prev_prefix: &[Message], cur_prefix: &[Message]) -> bool {
    let (Some(prev_head), Some(cur_head)) = (prev_prefix.first(), cur_prefix.first()) else {
        return false;
    };
    let Ok(prev_head_bytes) = serde_json::to_vec(prev_head) else {
        return false;
    };
    let Ok(cur_head_bytes) = serde_json::to_vec(cur_head) else {
        return false;
    };
    // When no base system prompt was present, compaction inserts its Role::System summary at index 0.
    if prev_head.role != Role::System {
        return cur_head.role == Role::System;
    }
    if prev_head_bytes != cur_head_bytes {
        // Also allow updating an index-0 compaction summary when no base system prompt exists
        // (prev_head was itself a compaction summary rather than an immutable base system prompt).
        let is_summary_text = |msg: &Message| {
            msg.content.iter().any(|b| {
                matches!(
                    b,
                    ContentBlock::Text { text }
                        if text.starts_with("[compacted ")
                            || text.starts_with("[prior compacted history]")
                            || text.starts_with("[compaction instructions:")
                            || text.starts_with("[earlier compacted history truncated]")
                )
            })
        };
        return cur_head.role == Role::System
            && is_summary_text(prev_head)
            && is_summary_text(cur_head);
    }
    cur_prefix.iter().enumerate().skip(1).any(|(idx, msg)| {
        if msg.role != Role::System {
            return false;
        }
        match prev_prefix.get(idx) {
            Some(prev_msg) => serde_json::to_vec(prev_msg).ok() != serde_json::to_vec(msg).ok(),
            None => true,
        }
    })
}

/// Computes the canonical lowercase-hex SHA-256 digest (`prefix_sha256`) over serialized
/// `(tools, messages)`.
///
/// # Errors
///
/// Returns [`serde_json::Error`] if `tools` or `messages` fail JSON serialization.
pub fn prefix_sha256(
    messages: &[Message],
    tools: &[ToolDeclaration],
) -> Result<String, serde_json::Error> {
    let bytes = canonical_prefix_bytes(messages, tools)?;
    Ok(allen_types::text::sha256_hex(&bytes))
}

/// Asserts that every request in `requests` preserves the exact serialized prefix bytes
/// (`prefix_sha256`) and tool declarations from all prior turns in the run.
///
/// # Panics
///
/// Panics if any turn alters tool declarations, shrinks the message list, or mutates any message
/// in an earlier prefix.
pub fn assert_prefix_stable(requests: &[CompletionRequest]) -> PrefixStabilitySummary {
    assert_prefix_stable_with_options(requests, PrefixStabilityOptions::default())
}

/// Asserts prompt-prefix cache stability across `requests` using `options`.
///
/// # Panics
///
/// Panics if `requests[t]` has fewer messages than `options.trailing_volatile_messages`, changes
/// tool declarations across turns, or alters earlier serialized prefix bytes (`prefix_sha256`)
/// without an authorized compaction epoch boundary when `options.allow_compaction_epochs` is set.
pub fn assert_prefix_stable_with_options(
    requests: &[CompletionRequest],
    options: PrefixStabilityOptions,
) -> PrefixStabilitySummary {
    if requests.is_empty() {
        return PrefixStabilitySummary {
            request_count: 0,
            epoch_count: 0,
            prefix_sha256s: Vec::new(),
        };
    }

    let baseline_tools = canonical_tools_bytes_or_panic(&requests[0].tools, 0);
    let mut prev_stable_len = requests[0]
        .messages
        .len()
        .checked_sub(options.trailing_volatile_messages)
        .unwrap_or_else(|| {
            panic!(
                "turn 0 has {} messages, fewer than trailing_volatile_messages={}",
                requests[0].messages.len(),
                options.trailing_volatile_messages
            )
        });

    let first_bytes = canonical_prefix_bytes_or_panic(
        &requests[0].messages[..prev_stable_len],
        &requests[0].tools,
        0,
    );
    let mut prefix_sha256s = Vec::with_capacity(requests.len());
    prefix_sha256s.push(allen_types::text::sha256_hex(&first_bytes));
    let mut epoch_count: usize = 1;

    for (turn, req) in requests.iter().enumerate().skip(1) {
        let cur_tools = canonical_tools_bytes_or_panic(&req.tools, turn);
        assert_eq!(
            cur_tools, baseline_tools,
            "turn {turn} altered tool declarations across prefix cache turns"
        );

        let cur_stable_len = req
            .messages
            .len()
            .checked_sub(options.trailing_volatile_messages)
            .unwrap_or_else(|| {
                panic!(
                    "turn {turn} has {} messages, fewer than trailing_volatile_messages={}",
                    req.messages.len(),
                    options.trailing_volatile_messages
                )
            });

        let cur_full_bytes =
            canonical_prefix_bytes_or_panic(&req.messages[..cur_stable_len], &req.tools, turn);
        prefix_sha256s.push(allen_types::text::sha256_hex(&cur_full_bytes));

        let prev_req = &requests[turn - 1];
        if cur_stable_len >= prev_stable_len {
            let prev_bytes = canonical_prefix_bytes_or_panic(
                &prev_req.messages[..prev_stable_len],
                &prev_req.tools,
                turn - 1,
            );
            let cur_prefix_bytes =
                canonical_prefix_bytes_or_panic(&req.messages[..prev_stable_len], &req.tools, turn);
            if cur_prefix_bytes != prev_bytes {
                if options.allow_compaction_epochs
                    && is_valid_compaction_transition(
                        &prev_req.messages[..prev_stable_len],
                        &req.messages[..cur_stable_len],
                    )
                {
                    epoch_count += 1;
                } else {
                    let prev_sha = allen_types::text::sha256_hex(&prev_bytes);
                    let cur_sha = allen_types::text::sha256_hex(&cur_prefix_bytes);
                    panic!(
                        "turn {turn} mutated earlier prefix bytes: prev_sha256={prev_sha}, cur_sha256={cur_sha}"
                    );
                }
            }
        } else if options.allow_compaction_epochs
            && is_valid_compaction_transition(
                &prev_req.messages[..prev_stable_len],
                &req.messages[..cur_stable_len],
            )
        {
            epoch_count += 1;
        } else {
            panic!(
                "turn {turn} shrank prefix from {prev_stable_len} to {cur_stable_len} messages without a compaction epoch boundary"
            );
        }

        prev_stable_len = cur_stable_len;
    }

    PrefixStabilitySummary {
        request_count: requests.len(),
        epoch_count,
        prefix_sha256s,
    }
}
