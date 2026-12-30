//! Scoped active-branch session history lookup tool (`session_history`).
//!
//! [`SessionHistoryTool`] allows an agent (or host harness) to search and retrieve durable
//! entries from the active branch of its own `(tenant_id, session_id)` after context compaction
//! has summarized older turns or tool outputs.
//!
//! # Security & Isolation Invariants
//!
//! - **Tenant and session scoping:** Every query reads exclusively through
//!   [`SessionStore::load_branch`] for the tool's fixed `(tenant_id, session_id)` pair; entries
//!   belonging to other tenants or sessions are unreachable.
//! - **Active-branch parent-chain ordering:** Results reflect the active parent chain returned by
//!   `load_branch` (handling same-millisecond timestamp ties deterministically and excluding
//!   abandoned `/tree` forks).
//! - **No private reasoning leakage:** [`ContentBlock::Thinking`] blocks are stripped from all
//!   `search` and `read` outputs.

use crate::tools::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_store::SessionStore;
use allen_types::ids::{SessionId, TenantId};
use allen_types::session::{ContentBlock, SessionEntry, SessionEntryPayload};
use allen_types::text::truncate_utf8_prefix;
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::sync::Arc;
use tokio::sync::watch;

/// Canonical tool name for [`SessionHistoryTool`].
pub const SESSION_HISTORY_TOOL_NAME: &str = "session_history";

const MAX_HISTORY_OUTPUT_BYTES: usize = 32 * 1024;
const DEFAULT_SEARCH_LIMIT: usize = 10;
const MAX_SEARCH_LIMIT: usize = 50;
const MAX_RANGE_ENTRIES: usize = 25;

/// Read-only tool that inspects the active durable branch of one `(tenant_id, session_id)` so
/// compacted entries and tool outputs remain recoverable without exposing other sessions,
/// abandoned branches, or hidden reasoning blocks.
pub struct SessionHistoryTool<S: SessionStore + 'static> {
    store: Arc<S>,
    tenant_id: TenantId,
    session_id: SessionId,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl<S: SessionStore + 'static> SessionHistoryTool<S> {
    /// Creates a [`SessionHistoryTool`] strictly confined to `(tenant_id, session_id)` in `store`.
    #[must_use]
    pub fn new(store: Arc<S>, tenant_id: TenantId, session_id: SessionId) -> Self {
        let decl = ToolDeclaration {
            name: SESSION_HISTORY_TOOL_NAME.to_owned(),
            description: "Search or read entries from this session's durable active branch, including earlier turns and tool outputs that context compaction summarized. Scoped strictly to the current session's active branch; excludes hidden reasoning.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["info", "search", "read"],
                        "description": "Operation: 'info' returns branch counts, 'search' finds matching entries newest-first, 'read' fetches full entry text by entry_id, call_id, or index range."
                    },
                    "query": {
                        "type": "string",
                        "description": "Case-insensitive substring query (required for action='search')."
                    },
                    "kind": {
                        "type": "string",
                        "description": "Optional filter for action='search': 'user', 'assistant', 'tool', 'tool:<name>', 'approval', 'dialog', or 'compaction'."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "description": "Maximum search matches to return (default 10, max 50)."
                    },
                    "entry_id": {
                        "type": "string",
                        "description": "Exact durable entry_id from the active branch (for action='read')."
                    },
                    "call_id": {
                        "type": "string",
                        "description": "Exact tool call_id from the active branch (for action='read')."
                    },
                    "from": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Inclusive 0-based active-branch index start (for action='read')."
                    },
                    "to": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Inclusive 0-based active-branch index end (for action='read')."
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = ToolIdentity {
            name: decl.name.clone(),
            implementation_id: "allen-runtime::history_tool::session_history".to_owned(),
            schema_sha256: decl.schema_sha256(),
        };
        Self {
            store,
            tenant_id,
            session_id,
            decl,
            ident,
        }
    }
}

enum HistoryAction {
    Info,
    Search {
        query: String,
        kind: Option<String>,
        limit: usize,
    },
    ReadByEntryId(String),
    ReadByCallId(String),
    ReadRange {
        from: usize,
        to: usize,
    },
}

fn parse_action(args: &Value) -> Result<HistoryAction, ToolDescribeError> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ToolDescribeError::MissingArgument("action"))?;
    match action {
        "info" => Ok(HistoryAction::Info),
        "search" => {
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(ToolDescribeError::MissingArgument("query"))?
                .to_owned();
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase);
            let limit = match args.get("limit") {
                None | Some(Value::Null) => DEFAULT_SEARCH_LIMIT,
                Some(v) => {
                    let n = v
                        .as_u64()
                        .ok_or_else(|| ToolDescribeError::InvalidArgument {
                            name: "limit",
                            reason: "expected positive integer".to_owned(),
                        })?;
                    if n == 0 {
                        return Err(ToolDescribeError::InvalidArgument {
                            name: "limit",
                            reason: "must be >= 1".to_owned(),
                        });
                    }
                    usize::try_from(n)
                        .unwrap_or(MAX_SEARCH_LIMIT)
                        .min(MAX_SEARCH_LIMIT)
                }
            };
            Ok(HistoryAction::Search { query, kind, limit })
        }
        "read" => {
            if let Some(entry_id) = args
                .get("entry_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Ok(HistoryAction::ReadByEntryId(entry_id.to_owned()));
            }
            if let Some(call_id) = args
                .get("call_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Ok(HistoryAction::ReadByCallId(call_id.to_owned()));
            }
            let from = args.get("from").and_then(Value::as_u64).ok_or_else(|| {
                ToolDescribeError::InvalidArgument {
                    name: "read",
                    reason: "specify 'entry_id', 'call_id', or 'from' index".to_owned(),
                }
            })?;
            let from = usize::try_from(from).map_err(|_| ToolDescribeError::InvalidArgument {
                name: "from",
                reason: "index out of range".to_owned(),
            })?;
            let to = match args.get("to") {
                None | Some(Value::Null) => from,
                Some(v) => {
                    let n = v
                        .as_u64()
                        .ok_or_else(|| ToolDescribeError::InvalidArgument {
                            name: "to",
                            reason: "expected non-negative integer".to_owned(),
                        })?;
                    usize::try_from(n).map_err(|_| ToolDescribeError::InvalidArgument {
                        name: "to",
                        reason: "index out of range".to_owned(),
                    })?
                }
            };
            if to < from {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "to",
                    reason: "'to' must be >= 'from'".to_owned(),
                });
            }
            Ok(HistoryAction::ReadRange { from, to })
        }
        other => Err(ToolDescribeError::InvalidArgument {
            name: "action",
            reason: format!("unsupported action '{other}' (expected info, search, or read)"),
        }),
    }
}

fn public_entry_text(entry: &SessionEntry) -> Option<(String, String)> {
    match &entry.payload {
        SessionEntryPayload::UserMessage { blocks, .. } => {
            let text = blocks
                .iter()
                .filter_map(|b| match b {
                    ContentBlock::Text { text } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            Some(("user".to_owned(), text))
        }
        SessionEntryPayload::AssistantTurn { blocks, .. } => {
            // Deliberately omits ContentBlock::Thinking so private reasoning is never exposed.
            let mut parts = Vec::new();
            for b in blocks {
                match b {
                    ContentBlock::Text { text } if !text.is_empty() => parts.push(text.clone()),
                    ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                    } => {
                        parts.push(format!("[tool_call {name} call:{id} args:{arguments}]"));
                    }
                    _ => {}
                }
            }
            Some(("assistant".to_owned(), parts.join("\n")))
        }
        SessionEntryPayload::ToolResult {
            call_id,
            tool_name,
            output_text,
            is_error,
            ..
        } => {
            let status = if *is_error { "error" } else { "ok" };
            Some((
                format!("tool:{tool_name}"),
                format!("tool({tool_name}) call:{call_id} ({status}):\n{output_text}"),
            ))
        }
        SessionEntryPayload::HumanApproval {
            actor_id,
            approved,
            note,
            ..
        } => {
            let decision = if *approved { "approved" } else { "denied" };
            let detail = note
                .as_deref()
                .filter(|r| !r.trim().is_empty())
                .map_or_else(String::new, |r| format!(": {r}"));
            Some((
                "approval".to_owned(),
                format!("approval({decision}) by {actor_id}{detail}"),
            ))
        }
        SessionEntryPayload::DialogAnswer {
            dialog_id,
            actor_id,
            payload,
        } => Some((
            "dialog".to_owned(),
            format!("dialog_answer({dialog_id}) by {actor_id}: {payload}"),
        )),
        SessionEntryPayload::CompactionSummary {
            summarizes_up_to,
            summary_text,
        } => Some((
            "compaction".to_owned(),
            format!("[compaction up_to:{summarizes_up_to}]\n{summary_text}"),
        )),
        _ => None,
    }
}

fn matches_kind(entry_kind: &str, filter: &str) -> bool {
    if filter == "tool" {
        entry_kind.starts_with("tool:")
    } else {
        entry_kind.eq_ignore_ascii_case(filter)
    }
}

fn format_entry_record(idx: usize, entry: &SessionEntry, kind: &str, body: &str) -> String {
    format!(
        "[#{idx} entry:{} kind:{kind}]\n{body}",
        entry.entry_id.as_str()
    )
}

fn cap_output(raw: String) -> ToolOutput {
    let (prefix, truncated) = truncate_utf8_prefix(&raw, MAX_HISTORY_OUTPUT_BYTES);
    if truncated {
        ToolOutput::ok(format!("{prefix}\n\n[truncated]"), true)
    } else {
        ToolOutput::ok(raw, false)
    }
}

impl<S: SessionStore + 'static> Tool for SessionHistoryTool<S> {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ReadFs
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let parsed = parse_action(arguments)?;
        let target = match &parsed {
            HistoryAction::Info => format!("session:{}/info", self.session_id.as_str()),
            HistoryAction::Search { .. } => format!("session:{}/search", self.session_id.as_str()),
            HistoryAction::ReadByEntryId(id) => {
                format!("session:{}/entry/{id}", self.session_id.as_str())
            }
            HistoryAction::ReadByCallId(id) => {
                format!("session:{}/call/{id}", self.session_id.as_str())
            }
            HistoryAction::ReadRange { from, to } => {
                format!("session:{}/range/{from}..={to}", self.session_id.as_str())
            }
        };
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![target],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action_desc = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action_desc) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let parsed = match parse_action(&arguments) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        let store = Arc::clone(&self.store);
        let tenant_id = self.tenant_id.clone();
        let session_id = self.session_id.clone();

        Box::pin(tracing::Instrument::instrument(
            async move {
                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }
                let loaded = match store.load_branch(&tenant_id, &session_id, None).await {
                    Ok(b) => b,
                    Err(e) => {
                        return ToolOutput::err(format!("failed to load session history: {e}"));
                    }
                };
                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }
                let entries = loaded.entries;
                match parsed {
                    HistoryAction::Info => {
                        let compactions = entries
                            .iter()
                            .filter(|e| {
                                matches!(e.payload, SessionEntryPayload::CompactionSummary { .. })
                            })
                            .count();
                        let leaf = entries.last().map_or("none", |e| e.entry_id.as_str());
                        ToolOutput::ok(
                            format!(
                                "session={} active_entries={} compactions={} active_leaf={leaf}",
                                session_id.as_str(),
                                entries.len(),
                                compactions
                            ),
                            false,
                        )
                    }
                    HistoryAction::Search { query, kind, limit } => {
                        let q_lower = query.to_lowercase();
                        let mut out = String::new();
                        let mut matched = 0usize;
                        // Iterate newest-first along the active parent chain so the latest
                        // authoritative correction always appears before superseded entries.
                        for (idx, entry) in entries.iter().enumerate().rev() {
                            let Some((entry_kind, body)) = public_entry_text(entry) else {
                                continue;
                            };
                            if let Some(ref f) = kind
                                && !matches_kind(&entry_kind, f)
                            {
                                continue;
                            }
                            if !body.to_lowercase().contains(&q_lower) {
                                continue;
                            }
                            if !out.is_empty() {
                                out.push_str("\n\n---\n\n");
                            }
                            out.push_str(&format_entry_record(idx, entry, &entry_kind, &body));
                            matched += 1;
                            if matched >= limit {
                                break;
                            }
                        }
                        if matched == 0 {
                            ToolOutput::ok(
                                "No matching entries on the active session branch.",
                                false,
                            )
                        } else {
                            cap_output(out)
                        }
                    }
                    HistoryAction::ReadByEntryId(target_id) => {
                        let Some((idx, entry)) = entries
                            .iter()
                            .enumerate()
                            .find(|(_, e)| e.entry_id.as_str() == target_id)
                        else {
                            return ToolOutput::err(format!(
                                "entry '{target_id}' was not found on this session's active branch"
                            ));
                        };
                        match public_entry_text(entry) {
                            Some((kind, body)) => {
                                cap_output(format_entry_record(idx, entry, &kind, &body))
                            }
                            None => ToolOutput::err(format!(
                                "entry '{target_id}' has no public text payload"
                            )),
                        }
                    }
                    HistoryAction::ReadByCallId(target_call) => {
                        let mut out = String::new();
                        for (idx, entry) in entries.iter().enumerate() {
                            let is_match = match &entry.payload {
                                SessionEntryPayload::ToolResult { call_id, .. } => {
                                    call_id == &target_call
                                }
                                SessionEntryPayload::AssistantTurn { blocks, .. } => {
                                    blocks.iter().any(|b| {
                                        matches!(b, ContentBlock::ToolCall { id, .. } if id == &target_call)
                                    })
                                }
                                _ => false,
                            };
                            if is_match && let Some((kind, body)) = public_entry_text(entry) {
                                if !out.is_empty() {
                                    out.push_str("\n\n---\n\n");
                                }
                                out.push_str(&format_entry_record(idx, entry, &kind, &body));
                            }
                        }
                        if out.is_empty() {
                            ToolOutput::err(format!(
                                "call_id '{target_call}' was not found on this session's active branch"
                            ))
                        } else {
                            cap_output(out)
                        }
                    }
                    HistoryAction::ReadRange { from, to } => {
                        if entries.is_empty() {
                            return ToolOutput::ok("Active session branch is empty.", false);
                        }
                        if from >= entries.len() {
                            return ToolOutput::err(format!(
                                "index {from} exceeds active branch length ({})",
                                entries.len()
                            ));
                        }
                        let capped_to = to
                            .min(entries.len() - 1)
                            .min(from.saturating_add(MAX_RANGE_ENTRIES - 1));
                        let mut out = String::new();
                        for (idx, entry) in
                            entries.iter().enumerate().take(capped_to + 1).skip(from)
                        {
                            let Some((kind, body)) = public_entry_text(entry) else {
                                continue;
                            };
                            if !out.is_empty() {
                                out.push_str("\n\n---\n\n");
                            }
                            out.push_str(&format_entry_record(idx, entry, &kind, &body));
                        }
                        if !out.is_empty() && capped_to < to.min(entries.len() - 1) {
                            let _ = write!(
                                out,
                                "\n\n[Showing indices {from}..={capped_to} of {}]",
                                entries.len()
                            );
                        }
                        if out.is_empty() {
                            ToolOutput::ok("No public entries in requested range.", false)
                        } else {
                            cap_output(out)
                        }
                    }
                }
            },
            tracing::info_span!("allen_runtime.session_history_tool"),
        ))
    }
}
