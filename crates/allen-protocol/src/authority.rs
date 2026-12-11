//! Pure session authority state, capability derivation, entry projections, and storage port.
//!
//! This module contains zero SQL drivers and zero async runtimes so `allen-store-sqlite`,
//! `allen-harness`, terminal clients, and host authority daemons share one canonical `SessionState`,
//! `project_core_entry`, `project_history_entry`, and [`SessionAuthorityPort`] contract.

use crate::admission::{AdmissionClass, AuthenticatedClient, CurrentAuthority};
use crate::chat_upload::{ChatUploadKey, ChatUploadOutcome};
use crate::contracts::{
    Capability, CommandEnvelope, CommandId, Counter, Digest, EntryId, Fact, FactRecord,
    MessageRole, NativeStateView, ProjectionId, PublicText, ReceiptPhase, ReplayCursor,
    RuntimeView, SessionCatalogEntry, SessionLifecycle, Snapshot, StreamEpoch, TextFormat,
    TranscriptEntry, VERSION, WireCommandReceipt, WireContentBlock, WireInputBehavior,
};
use crate::native_console::{NativeId, NativeJson, NativeNullable, NativeText};
use crate::native_history::{NativeHistoryEntry, NativeHistoryPage, NativeHistoryQuery};
use allen_types::ids::{SessionId as CoreSessionId, TenantId as CoreTenantId};
use allen_types::session::{
    ContentBlock as CoreBlock, InputBehavior as CoreInputBehavior, SessionEntryPayload,
};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

/// Boxed `Send` future returned by dyn-compatible [`SessionAuthorityPort`] methods.
pub type AuthorityFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Returns the default set of server-level [`Capability`] entries advertised in `ServerWelcome`.
#[must_use]
pub fn default_capabilities() -> Vec<Capability> {
    [
        "session_open",
        "session_close",
        "submit",
        "priority_stop",
        "approval",
        "dialogs",
        "settings",
        "durable_drafts",
        "native_controls",
        "model_catalog",
    ]
    .into_iter()
    .map(|name| Capability {
        name: name.to_owned(),
        version: 1,
        available: true,
        reason: None,
    })
    .collect()
}

/// Derives per-session [`Capability`] availability from lifecycle state, native startup status,
/// and pending approval or dialog gates.
#[must_use]
pub fn derive_capabilities(
    lifecycle: &SessionLifecycle,
    native_started: bool,
    has_approval: bool,
    has_dialog: bool,
) -> Vec<Capability> {
    let is_closed = *lifecycle == SessionLifecycle::Closed;
    let cap = |name: &str, available: bool, reason: Option<&str>| Capability {
        name: name.to_owned(),
        version: 1,
        available,
        reason: if available {
            None
        } else {
            reason.map(str::to_owned)
        },
    };
    vec![
        cap(
            "session_open",
            !is_closed && !native_started,
            Some(if is_closed {
                "Session is closed."
            } else {
                "Session is already open."
            }),
        ),
        cap(
            "session_close",
            !is_closed,
            Some("Session is already closed."),
        ),
        cap("submit", !is_closed, Some("Session is closed.")),
        cap("priority_stop", !is_closed, Some("Session is closed.")),
        cap(
            "approval",
            !is_closed && has_approval,
            Some(if is_closed {
                "Session is closed."
            } else {
                "No approval request is pending."
            }),
        ),
        cap(
            "dialogs",
            !is_closed && has_dialog,
            Some(if is_closed {
                "Session is closed."
            } else {
                "No dialog is active."
            }),
        ),
        cap("settings", true, None),
        cap("durable_drafts", !is_closed, Some("Session is closed.")),
        cap("native_controls", !is_closed, Some("Session is closed.")),
        cap("model_catalog", true, None),
    ]
}

/// In-memory projection of one session's durable wire authority state.
#[derive(Clone, Debug)]
pub struct SessionState {
    /// Catalog summary row published in [`crate::protocol::Response::Catalog`].
    pub catalog: SessionCatalogEntry,
    /// Canonical working directory bound to this session's sandbox.
    pub cwd: PathBuf,
    /// Optional organization ID scoping this session's profile and credentials.
    pub org_id: Option<String>,
    /// Optional user ID scoping personal skills and MCP declarations.
    pub user_id: Option<String>,
    /// Current command-admission guards, pending approval/dialog bindings, and revisions.
    pub authority: CurrentAuthority,
    /// Current runtime execution phase, settlement flags, and unresolved effects.
    pub runtime: RuntimeView,
    /// Whether the underlying `allen_runtime::SessionRuntime` has been started for this session.
    pub native_started: bool,
    /// Observed native runtime identity, branch epoch, and selected transcript leaf.
    pub native_state: NativeStateView,
    /// Stream epoch identifying the current server process instance for cursor validation.
    pub stream_epoch: StreamEpoch,
    /// Monotonic publication sequence counter incremented on every emitted [`crate::contracts::Delta`].
    pub sequence: Counter,
    /// Map of all active projected [`FactRecord`] values keyed by typed fact ID.
    pub facts: BTreeMap<String, FactRecord>,
}

impl SessionState {
    /// Returns the validated `allen_types` tenant ID (`org_id` or `"local"`).
    #[must_use]
    pub fn core_tenant_id(&self) -> CoreTenantId {
        CoreTenantId::try_new(self.org_id.as_deref().unwrap_or("local"))
            .expect("validated org_id or 'local' is a valid core tenant id")
    }

    /// Returns the validated `allen_types` session ID corresponding to this session.
    #[must_use]
    pub fn core_session_id(&self) -> CoreSessionId {
        CoreSessionId::try_new(self.catalog.session_id.as_str())
            .expect("validated session_id is a valid core session id")
    }

    /// Clones this session's current [`SessionCatalogEntry`].
    #[must_use]
    pub fn catalog_entry(&self) -> SessionCatalogEntry {
        self.catalog.clone()
    }

    /// Returns the current [`ReplayCursor`] for the main session projection.
    #[must_use]
    pub fn cursor(&self) -> ReplayCursor {
        ReplayCursor {
            projection_id: ProjectionId::new("session:main").expect("valid projection id"),
            scope: self.authority.guard.scope.clone(),
            epoch: self.stream_epoch.clone(),
            after_sequence: self.sequence,
        }
    }

    /// Computes the current [`Capability`] list for this session's lifecycle and pending gates.
    #[must_use]
    pub fn current_capabilities(&self) -> Vec<Capability> {
        derive_capabilities(
            &self.catalog.lifecycle,
            self.native_started,
            self.authority.approval.is_some(),
            self.authority.dialog.is_some(),
        )
    }

    /// Synchronizes `authority.capabilities` with [`Self::current_capabilities`].
    pub fn sync_authority_capabilities(&mut self) {
        self.authority.capabilities = self
            .current_capabilities()
            .into_iter()
            .filter(|c| c.available)
            .map(|c| c.name)
            .collect();
    }

    /// Builds a complete wire [`Snapshot`] from the current guard, cursor, capabilities, and facts.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            version: VERSION,
            guard: self.authority.guard.clone(),
            cursor: self.cursor(),
            capabilities: self.current_capabilities(),
            facts: self.facts.values().cloned().collect(),
        }
    }

    /// Inserts or replaces a projected [`FactRecord`] by its typed ID.
    pub fn upsert_fact(&mut self, record: FactRecord) {
        self.facts.insert(record.id.clone(), record);
    }

    /// Removes a projected [`FactRecord`] by its typed ID, if present.
    pub fn remove_fact(&mut self, id: &str) {
        self.facts.remove(id);
    }

    /// Advances the publication sequence number by one and returns the updated [`ReplayCursor`].
    pub fn bump_sequence(&mut self) -> ReplayCursor {
        self.sequence = Counter(self.sequence.0 + 1);
        self.cursor()
    }
}

/// Result tuple returned by [`SessionAuthorityPort::admit_command`]: `(receipt, already_existed, admission_class)`.
pub type AdmittedCommand = (WireCommandReceipt, bool, Option<AdmissionClass>);

/// Dyn-compatible persistence port bridging a session actor and durable index storage.
pub trait SessionAuthorityPort: Send + Sync {
    /// Returns a shared reference to the in-memory [`SessionState`].
    fn state(&self) -> &SessionState;

    /// Returns a mutable reference to the in-memory [`SessionState`].
    fn state_mut(&mut self) -> &mut SessionState;

    /// Increments the durable session revision, updates timestamps, and persists the new revision.
    fn bump_revision(&mut self) -> AuthorityFuture<'_, Result<Counter, String>>;

    /// Updates and persists the session's [`SessionLifecycle`].
    fn persist_lifecycle(
        &mut self,
        lifecycle: SessionLifecycle,
    ) -> AuthorityFuture<'_, Result<(), String>>;

    /// Updates and persists the session's display title.
    fn persist_title(&mut self, title: String) -> AuthorityFuture<'_, Result<(), String>>;

    /// Saves `text` as the unsent draft, increments `draft_revision`, and persists both.
    fn persist_draft(&mut self, text: String) -> AuthorityFuture<'_, Result<Counter, String>>;

    /// Persists the latest observed profile `settings.json` SHA-256 digest for this session.
    fn persist_settings_revision(&mut self, rev: Digest)
    -> AuthorityFuture<'_, Result<(), String>>;

    /// Fetches a durable [`WireCommandReceipt`] for `id`, returning `Ok(None)` if not recorded.
    fn receipt(
        &mut self,
        id: &CommandId,
    ) -> AuthorityFuture<'_, Result<Option<WireCommandReceipt>, String>>;

    /// Admits a client command idempotently after running [`crate::admission::preflight`].
    fn admit_command<'a>(
        &'a mut self,
        principal: &'a AuthenticatedClient,
        command: &'a CommandEnvelope,
    ) -> AuthorityFuture<'a, Result<AdmittedCommand, String>>;

    /// Updates `receipt.phase`, appends an optional `evidence_id`, and persists the receipt.
    fn update_receipt_phase<'a>(
        &'a mut self,
        receipt: &'a mut WireCommandReceipt,
        phase: ReceiptPhase,
        evidence_id: Option<String>,
    ) -> AuthorityFuture<'a, Result<(), String>>;

    /// Looks up a previously persisted chat upload receipt for `(session_id, upload_id)`.
    fn lookup_chat_upload<'a>(
        &'a self,
        key: &'a ChatUploadKey,
    ) -> AuthorityFuture<'a, Result<Option<ChatUploadOutcome>, String>>;

    /// Records a newly saved chat upload receipt in the durable index.
    fn record_chat_upload<'a>(
        &'a self,
        key: &'a ChatUploadKey,
        name: &'a str,
        size: u32,
    ) -> AuthorityFuture<'a, Result<(), String>>;

    /// Loads a paginated slice of committed transcript entries from the session store.
    fn load_native_history<'a>(
        &'a self,
        query: &'a NativeHistoryQuery,
    ) -> AuthorityFuture<'a, Result<NativeHistoryPage, String>>;
}

/// Projects a persisted `allen_types::session::SessionEntry` into a wire [`FactRecord`]
/// (`entry:<id>`), returning `None` for non-transcript metadata entries.
pub fn project_core_entry(entry: &allen_types::session::SessionEntry) -> Option<FactRecord> {
    let entry_id = EntryId::new(entry.entry_id.as_str()).ok()?;
    let parent_id = entry
        .parent_entry_id
        .as_ref()
        .and_then(|p| EntryId::new(p.as_str()).ok());
    let (role, content, origin, delivery) = match &entry.payload {
        SessionEntryPayload::UserMessage {
            blocks,
            origin,
            delivery,
        } => (
            MessageRole::User,
            map_core_blocks(blocks, &entry_id),
            origin.clone(),
            delivery.map(|d| match d {
                CoreInputBehavior::Start => WireInputBehavior::Start,
                CoreInputBehavior::Steer => WireInputBehavior::Steer,
                CoreInputBehavior::FollowUp => WireInputBehavior::FollowUp,
            }),
        ),
        SessionEntryPayload::AssistantTurn { blocks, .. } => (
            MessageRole::Assistant,
            map_core_blocks(blocks, &entry_id),
            None,
            None,
        ),
        SessionEntryPayload::ToolResult {
            call_id,
            output_text,
            ..
        } => (
            MessageRole::Tool,
            vec![
                WireContentBlock::Tool {
                    invocation_id: call_id.clone(),
                },
                WireContentBlock::Text {
                    format: TextFormat::Plain,
                    text: PublicText(output_text.clone()),
                },
            ],
            None,
            None,
        ),
        SessionEntryPayload::CompactionSummary { summary_text, .. } => (
            MessageRole::Custom,
            vec![WireContentBlock::Text {
                format: TextFormat::Markdown,
                text: PublicText(summary_text.clone()),
            }],
            None,
            None,
        ),
        SessionEntryPayload::Custom {
            custom_type,
            payload,
        } if custom_type == "allen:provider_error:v1" => {
            let msg = payload
                .get("message")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("request failed");
            (
                MessageRole::Custom,
                vec![WireContentBlock::Text {
                    format: TextFormat::Plain,
                    text: PublicText(format!("Model provider error: {msg}")),
                }],
                Some(allen_types::session::MessageOrigin::System {
                    label: "Provider error".to_owned(),
                }),
                None,
            )
        }
        SessionEntryPayload::Custom {
            custom_type,
            payload,
        } => (
            MessageRole::Custom,
            vec![WireContentBlock::Text {
                format: TextFormat::Plain,
                text: PublicText(format!("[{custom_type}] {payload}")),
            }],
            None,
            None,
        ),
        SessionEntryPayload::HumanApproval {
            actor_id, approved, ..
        } => (
            MessageRole::Custom,
            vec![WireContentBlock::Text {
                format: TextFormat::Plain,
                text: PublicText(format!(
                    "Approval {} by {actor_id}",
                    if *approved { "granted" } else { "denied" }
                )),
            }],
            None,
            None,
        ),
        SessionEntryPayload::DialogPrompt { dialog_id, .. } => (
            MessageRole::Custom,
            vec![WireContentBlock::Text {
                format: TextFormat::Plain,
                text: PublicText(format!("Dialog prompt {dialog_id}")),
            }],
            None,
            None,
        ),
        SessionEntryPayload::DialogAnswer {
            dialog_id,
            actor_id,
            ..
        } => (
            MessageRole::Custom,
            vec![WireContentBlock::Text {
                format: TextFormat::Plain,
                text: PublicText(format!("Dialog {dialog_id} answered by {actor_id}")),
            }],
            None,
            None,
        ),
        SessionEntryPayload::ModelChange { provider, model_id } => (
            MessageRole::Custom,
            vec![WireContentBlock::Text {
                format: TextFormat::Plain,
                text: PublicText(format!("Model changed to {provider}/{model_id}")),
            }],
            None,
            None,
        ),
        SessionEntryPayload::ThinkingChange { level } => (
            MessageRole::Custom,
            vec![WireContentBlock::Text {
                format: TextFormat::Plain,
                text: PublicText(format!("Thinking level changed to {level:?}")),
            }],
            None,
            None,
        ),
    };
    Some(FactRecord {
        id: format!("entry:{}", entry.entry_id.as_str()),
        fact: Fact::Entry(TranscriptEntry {
            id: entry_id,
            parent_id,
            role,
            content,
            origin,
            delivery,
        }),
    })
}

fn map_core_blocks(blocks: &[CoreBlock], entry_id: &EntryId) -> Vec<WireContentBlock> {
    blocks
        .iter()
        .map(|b| match b {
            CoreBlock::Text { text } => WireContentBlock::Text {
                format: TextFormat::Markdown,
                text: PublicText(text.clone()),
            },
            CoreBlock::Thinking {
                thinking, redacted, ..
            } => {
                if *redacted || thinking.trim().is_empty() {
                    WireContentBlock::Unsupported {
                        native_kind: "private_reasoning".to_owned(),
                    }
                } else {
                    WireContentBlock::PublicThinkingSummary {
                        text: PublicText(thinking.clone()),
                        source: entry_id.clone(),
                    }
                }
            }
            CoreBlock::ToolCall { id, .. } => WireContentBlock::Tool {
                invocation_id: id.clone(),
            },
            CoreBlock::ToolResult {
                call_id, content, ..
            } => WireContentBlock::Text {
                format: TextFormat::Plain,
                text: PublicText(format!("[tool:{call_id}] {content}")),
            },
            CoreBlock::Image { .. } => WireContentBlock::Unsupported {
                native_kind: "image".to_owned(),
            },
            CoreBlock::Attachment { .. } => WireContentBlock::Unsupported {
                native_kind: "attachment".to_owned(),
            },
        })
        .collect()
}

fn to_native_json(val: serde_json::Value) -> Option<NativeJson> {
    serde_json::from_value(val).ok()
}

fn project_history_blocks(blocks: &[CoreBlock]) -> Vec<serde_json::Value> {
    blocks
        .iter()
        .map(|b| match b {
            CoreBlock::Text { text } => serde_json::json!({
                "type": "text",
                "text": text,
            }),
            CoreBlock::Thinking {
                thinking, redacted, ..
            } => {
                // Never emit raw provider signatures onto the browser wire; expose
                // non-redacted reasoning as `summary` matching Dialogue.tsx.
                if *redacted || thinking.trim().is_empty() {
                    serde_json::json!({
                        "type": "thinking",
                        "redacted": true,
                    })
                } else {
                    serde_json::json!({
                        "type": "thinking",
                        "summary": thinking,
                        "redacted": false,
                    })
                }
            }
            CoreBlock::ToolCall {
                id,
                name,
                arguments,
            } => serde_json::json!({
                "type": "toolCall",
                "id": id,
                "name": name,
                "arguments": arguments,
            }),
            CoreBlock::ToolResult {
                call_id,
                content,
                is_error,
            } => serde_json::json!({
                "type": "toolResult",
                "toolCallId": call_id,
                "content": content,
                "isError": is_error,
            }),
            CoreBlock::Image {
                media_type,
                data_ref,
            } => serde_json::json!({
                "type": "image",
                "mimeType": media_type,
                "data": data_ref,
            }),
            CoreBlock::Attachment {
                name,
                media_type,
                data_ref,
            } => serde_json::json!({
                "type": "attachment",
                "name": name,
                "mimeType": media_type,
                "data": data_ref,
            }),
        })
        .collect()
}

/// Projects a persisted `allen_types::session::SessionEntry` into a paginated [`NativeHistoryEntry`].
pub fn project_history_entry(
    entry: &allen_types::session::SessionEntry,
) -> Option<NativeHistoryEntry> {
    let id = NativeId::try_from(entry.entry_id.as_str().to_owned()).ok()?;
    let parent_id = match &entry.parent_entry_id {
        Some(p) => NativeNullable::Value(NativeId::try_from(p.as_str().to_owned()).ok()?),
        None => NativeNullable::Null,
    };
    let ts = NativeText::try_from(entry.created_at_ms.to_string()).ok()?;
    match &entry.payload {
        SessionEntryPayload::UserMessage {
            blocks,
            origin,
            delivery,
        } => {
            let mut msg = serde_json::json!({
                "role": "user",
                "content": project_history_blocks(blocks),
            });
            if let Some(origin) = origin
                && let Ok(val) = serde_json::to_value(origin)
            {
                msg["origin"] = val;
            }
            if let Some(delivery) = delivery {
                msg["deliveryBehavior"] = serde_json::json!(match delivery {
                    CoreInputBehavior::Start => "start",
                    CoreInputBehavior::Steer => "steer",
                    CoreInputBehavior::FollowUp => "follow_up",
                });
            }
            Some(NativeHistoryEntry {
                id,
                parent_id,
                entry_type: NativeText::try_from("message".to_owned()).ok()?,
                timestamp: ts,
                message: to_native_json(msg),
                summary: None,
                custom_type: None,
                data: None,
                name: None,
                label: None,
                provider: None,
                model_id: None,
                thinking_level: None,
            })
        }
        SessionEntryPayload::AssistantTurn { blocks, .. } => Some(NativeHistoryEntry {
            id,
            parent_id,
            entry_type: NativeText::try_from("message".to_owned()).ok()?,
            timestamp: ts,
            message: to_native_json(serde_json::json!({
                "role": "assistant",
                "content": project_history_blocks(blocks),
            })),
            summary: None,
            custom_type: None,
            data: None,
            name: None,
            label: None,
            provider: None,
            model_id: None,
            thinking_level: None,
        }),
        SessionEntryPayload::ToolResult {
            call_id,
            tool_name,
            output_text,
            is_error,
            ..
        } => Some(NativeHistoryEntry {
            id,
            parent_id,
            entry_type: NativeText::try_from("message".to_owned()).ok()?,
            timestamp: ts,
            message: to_native_json(serde_json::json!({
                "role": "toolResult",
                "toolCallId": call_id,
                "toolName": tool_name,
                "isError": is_error,
                "content": [{ "type": "text", "text": output_text }],
            })),
            summary: None,
            custom_type: None,
            data: None,
            name: None,
            label: None,
            provider: None,
            model_id: None,
            thinking_level: None,
        }),
        SessionEntryPayload::CompactionSummary { summary_text, .. } => Some(NativeHistoryEntry {
            id,
            parent_id,
            entry_type: NativeText::try_from("compaction".to_owned()).ok()?,
            timestamp: ts,
            message: None,
            summary: NativeText::try_from(summary_text.clone()).ok(),
            custom_type: None,
            data: None,
            name: None,
            label: None,
            provider: None,
            model_id: None,
            thinking_level: None,
        }),
        SessionEntryPayload::Custom {
            custom_type,
            payload,
        } if custom_type == "allen:provider_error:v1" => {
            let msg = payload
                .get("message")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("request failed");
            Some(NativeHistoryEntry {
                id,
                parent_id,
                entry_type: NativeText::try_from("message".to_owned()).ok()?,
                timestamp: ts,
                message: to_native_json(serde_json::json!({
                    "role": "custom",
                    "origin": { "kind": "system", "label": "Error" },
                    "content": [{ "type": "text", "text": format!("Model provider error: {msg}") }],
                })),
                summary: None,
                custom_type: NativeText::try_from(custom_type.clone()).ok(),
                data: to_native_json(payload.clone()),
                name: None,
                label: None,
                provider: None,
                model_id: None,
                thinking_level: None,
            })
        }
        SessionEntryPayload::Custom {
            custom_type,
            payload,
        } => Some(NativeHistoryEntry {
            id,
            parent_id,
            entry_type: NativeText::try_from("custom".to_owned()).ok()?,
            timestamp: ts,
            message: None,
            summary: None,
            custom_type: NativeText::try_from(custom_type.clone()).ok(),
            data: to_native_json(payload.clone()),
            name: None,
            label: None,
            provider: None,
            model_id: None,
            thinking_level: None,
        }),
        SessionEntryPayload::ModelChange { provider, model_id } => Some(NativeHistoryEntry {
            id,
            parent_id,
            entry_type: NativeText::try_from("model_change".to_owned()).ok()?,
            timestamp: ts,
            message: None,
            summary: None,
            custom_type: None,
            data: None,
            name: None,
            label: None,
            provider: NativeText::try_from(provider.clone()).ok(),
            model_id: NativeText::try_from(model_id.clone()).ok(),
            thinking_level: None,
        }),
        SessionEntryPayload::ThinkingChange { level } => Some(NativeHistoryEntry {
            id,
            parent_id,
            entry_type: NativeText::try_from("thinking_level_change".to_owned()).ok()?,
            timestamp: ts,
            message: None,
            summary: None,
            custom_type: None,
            data: None,
            name: None,
            label: None,
            provider: None,
            model_id: None,
            thinking_level: NativeText::try_from(format!("{level:?}").to_ascii_lowercase()).ok(),
        }),
        SessionEntryPayload::HumanApproval {
            binding,
            actor_id,
            approved,
            note,
        } => Some(NativeHistoryEntry {
            id,
            parent_id,
            entry_type: NativeText::try_from("custom".to_owned()).ok()?,
            timestamp: ts,
            message: None,
            summary: None,
            custom_type: NativeText::try_from("human_approval".to_owned()).ok(),
            data: to_native_json(serde_json::json!({
                "approvalId": binding.approval_id,
                "actorId": actor_id,
                "approved": approved,
                "note": note,
            })),
            name: None,
            label: None,
            provider: None,
            model_id: None,
            thinking_level: None,
        }),
        SessionEntryPayload::DialogPrompt { dialog_id, payload } => Some(NativeHistoryEntry {
            id,
            parent_id,
            entry_type: NativeText::try_from("custom".to_owned()).ok()?,
            timestamp: ts,
            message: None,
            summary: None,
            custom_type: NativeText::try_from("dialog_prompt".to_owned()).ok(),
            data: to_native_json(serde_json::json!({
                "dialogId": dialog_id,
                "payload": payload,
            })),
            name: None,
            label: None,
            provider: None,
            model_id: None,
            thinking_level: None,
        }),
        SessionEntryPayload::DialogAnswer {
            dialog_id,
            actor_id,
            payload,
        } => Some(NativeHistoryEntry {
            id,
            parent_id,
            entry_type: NativeText::try_from("custom".to_owned()).ok()?,
            timestamp: ts,
            message: None,
            summary: None,
            custom_type: NativeText::try_from("dialog_answer".to_owned()).ok(),
            data: to_native_json(serde_json::json!({
                "dialogId": dialog_id,
                "actorId": actor_id,
                "payload": payload,
            })),
            name: None,
            label: None,
            provider: None,
            model_id: None,
            thinking_level: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_core_blocks_maps_redacted_and_empty_thinking_to_private_reasoning_without_leaking_signature()
     {
        let entry_id = EntryId::new("entry:redacted-test").unwrap();
        let blocks = vec![
            CoreBlock::Thinking {
                thinking: String::new(),
                signature: Some("TOP_SECRET_ANTHROPIC_SIG_123".to_owned()),
                redacted: true,
            },
            CoreBlock::Thinking {
                thinking: "   ".to_owned(),
                signature: Some("EMPTY_THINK_SIG".to_owned()),
                redacted: false,
            },
            CoreBlock::Thinking {
                thinking: "Visible summary".to_owned(),
                signature: Some("PUBLIC_SIG_SHOULD_NOT_APPEAR".to_owned()),
                redacted: false,
            },
        ];
        let projected = map_core_blocks(&blocks, &entry_id);
        assert_eq!(projected.len(), 3);
        assert!(matches!(
            &projected[0],
            WireContentBlock::Unsupported { native_kind } if native_kind == "private_reasoning"
        ));
        assert!(matches!(
            &projected[1],
            WireContentBlock::Unsupported { native_kind } if native_kind == "private_reasoning"
        ));
        assert!(matches!(
            &projected[2],
            WireContentBlock::PublicThinkingSummary { text, .. } if text.0 == "Visible summary"
        ));
        let serialized = serde_json::to_string(&projected).unwrap();
        assert!(!serialized.contains("TOP_SECRET_ANTHROPIC_SIG_123"));
        assert!(!serialized.contains("PUBLIC_SIG_SHOULD_NOT_APPEAR"));
    }
}
