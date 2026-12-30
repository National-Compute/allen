//! Export durable [`SessionEntry`] branches into Harbor ATIF-v1.8 JSON trajectories with
//! automatic secret token redaction.
//!
//! Putting ATIF export in `allen-runtime` lets terminal clients, web servers, evaluation
//! harnesses, and standalone library callers emit schema-valid ATIF-v1.8 transcripts directly
//! from [`allen_store::SessionStore::load_branch`] without duplicating trajectory assembly or
//! credential scrubbing.

use allen_types::money::MicroUsd;
use allen_types::session::{ContentBlock, SessionEntry, SessionEntryPayload};
use std::collections::{BTreeMap, VecDeque};

/// Metadata supplied when exporting a durable [`SessionEntry`] branch to Harbor ATIF-v1.8 JSON.
#[derive(Clone, Debug, PartialEq)]
pub struct AtifExportOptions<'a> {
    /// Session identifier written to the top-level `"session_id"` field.
    pub session_id: &'a str,
    /// Agent implementation name written to `"agent.name"` (for example `"allen"`).
    pub agent_name: &'a str,
    /// Agent semantic version string written to `"agent.version"`.
    pub agent_version: &'a str,
    /// Optional model identifier written to `"agent.model_name"` and used as a fallback on steps
    /// whose turn entry has an empty model identifier. When `None`, the exporter infers the model
    /// from the latest `AssistantTurn` or `ModelChange` entry in the branch.
    pub model_name: Option<&'a str>,
    /// Optional OpenAI-style function tool definitions written to `"agent.tool_definitions"`.
    pub tool_definitions: Option<Vec<serde_json::Value>>,
    /// Terminal or current run status written to `"final_metrics.extra.status"` (for example
    /// `"completed"`, `"cancelled"`, or `"failed"`).
    pub status: &'a str,
}

/// Scrubs known API key prefixes, JWTs, PEM private keys, embedded URL credentials, and
/// `Bearer`/`Basic` authorization tokens from `input`.
///
/// Redacts tokens starting with `sk-or-v1-`, `sk-ant-`, `sk-proj-`, `sk-`, `AIza`, `AKIA`,
/// `ASIA`, `github_pat_`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `glpat-`, `gsk_`, `xoxb-`,
/// `xoxp-`, `xoxa-`, `xoxr-`, and `rt_` into `"[REDACTED]"`, and case-insensitive
/// `Bearer <token>` / `Basic <token>` into `"Bearer [REDACTED]"` / `"Basic [REDACTED]"` when
/// the token suffix is at least 12 characters long. Shorter tokens are left untouched so
/// ordinary identifiers are not corrupted.
///
/// # Examples
///
/// ```rust
/// use allen_runtime::atif::redact_secret_tokens;
///
/// let raw = "Authorization: Bearer supersecretvalue12345 key=sk-ant-api03-abcdefghijklmnop";
/// let scrubbed = redact_secret_tokens(raw);
/// assert_eq!(
///     scrubbed,
///     "Authorization: Bearer [REDACTED] key=[REDACTED]"
/// );
/// ```
#[must_use]
pub fn redact_secret_tokens(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "sk-or-v1-",
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "AIza",
        "AKIA",
        "ASIA",
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "glpat-",
        "gsk_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "rt_",
    ];
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest = &input[i..];
        let mut matched = false;
        // Scrub PEM private key blocks (both closed with matching END label and truncated/unclosed).
        if rest.starts_with("-----BEGIN ")
            && let Some(header_end) = rest.find("PRIVATE KEY-----")
            && header_end < 48
        {
            let label = &rest["-----BEGIN ".len()..header_end + "PRIVATE KEY".len()];
            let after_hdr_offset = header_end + "PRIVATE KEY-----".len();
            let after_hdr = &rest[after_hdr_offset..];
            let expected_end = format!("-----END {label}-----");
            if let Some(end_pos) = after_hdr.find(&expected_end) {
                out.push_str("[REDACTED_PRIVATE_KEY]");
                i += after_hdr_offset + end_pos + expected_end.len();
                matched = true;
            } else {
                // Truncated/unclosed PEM private key: consume following base64/whitespace key lines.
                let mut consumed = 0usize;
                for line in after_hdr.split_inclusive('\n') {
                    let trimmed = line.trim();
                    let is_pem_body = trimmed.is_empty()
                        || trimmed.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-')
                        });
                    if is_pem_body {
                        consumed += line.len();
                    } else {
                        break;
                    }
                }
                out.push_str("[REDACTED_PRIVATE_KEY]");
                i += after_hdr_offset + consumed;
                matched = true;
            }
        }
        // Scrub embedded URL credentials (`scheme://user:pass@host`).
        if !matched {
            for scheme in [
                "https://",
                "http://",
                "ssh://",
                "git://",
                "postgres://",
                "postgresql://",
                "redis://",
            ] {
                if rest
                    .get(..scheme.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
                {
                    let after = &rest[scheme.len()..];
                    let authority_end = after
                        .find(|c: char| {
                            c.is_whitespace()
                                || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | '>' | ']')
                        })
                        .unwrap_or(after.len());
                    let authority = &after[..authority_end];
                    if let Some(at_pos) = authority.rfind('@')
                        && at_pos > 0
                    {
                        out.push_str(&rest[..scheme.len()]);
                        out.push_str("[REDACTED]@");
                        out.push_str(&authority[at_pos + 1..]);
                        i += scheme.len() + authority_end;
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched {
            for prefix in PREFIXES {
                if let Some(tail) = rest.strip_prefix(prefix) {
                    let tok_len = tail
                        .bytes()
                        .take_while(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(*b, b'-' | b'_' | b'/' | b'+' | b'=')
                        })
                        .count();
                    if tok_len >= 12 {
                        out.push_str("[REDACTED]");
                        i += prefix.len() + tok_len;
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched && rest.starts_with("eyJ") {
            let tok_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'.')
                .count();
            let candidate = &rest[..tok_len];
            if tok_len >= 40 && candidate.bytes().filter(|&b| b == b'.').count() == 2 {
                out.push_str("[REDACTED]");
                i += tok_len;
                matched = true;
            }
        }
        if !matched {
            for (scheme, canonical) in [("bearer", "Bearer"), ("basic", "Basic")] {
                if rest
                    .get(..scheme.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
                {
                    let after_scheme = &rest[scheme.len()..];
                    let ws_len = after_scheme
                        .bytes()
                        .take_while(|b| matches!(*b, b' ' | b'\t'))
                        .count();
                    if ws_len > 0 {
                        let tail = &after_scheme[ws_len..];
                        let tok_len = tail
                            .bytes()
                            .take_while(|b| !b.is_ascii_whitespace() && *b != b'"' && *b != b'\'')
                            .count();
                        if tok_len >= 12 {
                            out.push_str(canonical);
                            out.push_str(" [REDACTED]");
                            i += scheme.len() + ws_len + tok_len;
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }
        if !matched {
            let Some(ch) = rest.chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Recursively applies [`redact_secret_tokens`] to every string value and object key inside `val`.
pub fn redact_json_secrets(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => {
            let redacted = redact_secret_tokens(s);
            if redacted != *s {
                *s = redacted;
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                redact_json_secrets(item);
            }
        }
        serde_json::Value::Object(map) => {
            let needs_key_redaction = map.keys().any(|k| redact_secret_tokens(k) != *k);
            if needs_key_redaction {
                let entries = std::mem::take(map);
                for (k, mut v) in entries {
                    redact_json_secrets(&mut v);
                    map.insert(redact_secret_tokens(&k), v);
                }
            } else {
                for item in map.values_mut() {
                    redact_json_secrets(item);
                }
            }
        }
        _ => {}
    }
}

struct ToolResultRecord<'a> {
    tool_name: &'a str,
    output_text: &'a str,
    is_error: bool,
    truncated: bool,
}

/// Reconstructs chronological order from `parent_entry_id` links while preserving slice order
/// for roots, siblings, and any entries whose parent is outside `entries`.
fn chronological_indices(entries: &[SessionEntry]) -> Vec<usize> {
    let mut children_by_parent: BTreeMap<Option<&str>, Vec<usize>> = BTreeMap::new();
    let known_ids: BTreeMap<&str, usize> = entries
        .iter()
        .enumerate()
        .map(|(idx, e)| (e.entry_id.as_str(), idx))
        .collect();

    for (idx, entry) in entries.iter().enumerate() {
        let parent_key = entry
            .parent_entry_id
            .as_ref()
            .map(|p| p.as_str())
            .filter(|id| known_ids.contains_key(id));
        children_by_parent.entry(parent_key).or_default().push(idx);
    }

    let mut ordered = Vec::with_capacity(entries.len());
    let mut visited = vec![false; entries.len()];
    let mut stack: Vec<usize> = children_by_parent
        .get(&None)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .rev()
        .collect();

    while let Some(idx) = stack.pop() {
        if visited[idx] {
            continue;
        }
        visited[idx] = true;
        ordered.push(idx);
        let id_str = entries[idx].entry_id.as_str();
        if let Some(kids) = children_by_parent.get(&Some(id_str)) {
            for &kid in kids.iter().rev() {
                if !visited[kid] {
                    stack.push(kid);
                }
            }
        }
    }

    for (idx, was_visited) in visited.iter().enumerate() {
        if !was_visited {
            ordered.push(idx);
        }
    }
    ordered
}

/// Exports a slice of durable [`SessionEntry`] nodes into a secret-scrubbed Harbor ATIF-v1.8
/// JSON trajectory.
///
/// The exporter reconstructs chronological order via `parent_entry_id` links, pairs each
/// [`ContentBlock::ToolCall`] inside an `AssistantTurn` with its matching
/// [`SessionEntryPayload::ToolResult`], aggregates token usage, cost, and tool counts into
/// `"final_metrics"`, and runs [`redact_json_secrets`] across the entire document before
/// returning.
///
/// # Examples
///
/// ```rust
/// use allen_runtime::atif::{AtifExportOptions, export_entries_to_atif_json};
/// use allen_types::ids::{EntryId, SessionId, TenantId};
/// use allen_types::money::{CostBasis, MicroUsd, TokenUsage};
/// use allen_types::session::{ContentBlock, SessionEntry, SessionEntryPayload};
/// use serde_json::json;
///
/// let tenant = TenantId::try_new("org:demo").unwrap();
/// let session = SessionId::try_new("sess:atif-1").unwrap();
/// let e1 = EntryId::try_new("e1").unwrap();
/// let e2 = EntryId::try_new("e2").unwrap();
/// let e3 = EntryId::try_new("e3").unwrap();
///
/// let entries = vec![
///     SessionEntry {
///         tenant_id: tenant.clone(),
///         session_id: session.clone(),
///         entry_id: e1.clone(),
///         parent_entry_id: None,
///         run_id: None,
///         created_at_ms: 1_000,
///         payload: SessionEntryPayload::UserMessage {
///             blocks: vec![ContentBlock::text("Read README.md")],
///             origin: None,
///             delivery: None,
///         },
///     },
///     SessionEntry {
///         tenant_id: tenant.clone(),
///         session_id: session.clone(),
///         entry_id: e2.clone(),
///         parent_entry_id: Some(e1),
///         run_id: None,
///         created_at_ms: 2_000,
///         payload: SessionEntryPayload::AssistantTurn {
///             model_id: "claude-sonnet-4-5".to_owned(),
///             provider: Some("anthropic".to_owned()),
///             blocks: vec![ContentBlock::ToolCall {
///                 id: "call_1".to_owned(),
///                 name: "read".to_owned(),
///                 arguments: json!({ "path": "README.md" }),
///             }],
///             stop_reason: "ToolUse".to_owned(),
///             usage: TokenUsage {
///                 input_tokens: 120,
///                 output_tokens: 30,
///                 cache_read_tokens: 10,
///                 cache_write_tokens: 0,
///             },
///             cost: MicroUsd::try_from_micros(2_500).unwrap(),
///             cost_basis: CostBasis::ProviderReported,
///         },
///     },
///     SessionEntry {
///         tenant_id: tenant,
///         session_id: session,
///         entry_id: e3,
///         parent_entry_id: Some(e2),
///         run_id: None,
///         created_at_ms: 3_000,
///         payload: SessionEntryPayload::ToolResult {
///             call_id: "call_1".to_owned(),
///             tool_name: "read".to_owned(),
///             output_text: "Token: sk-ant-api03-abcdefghijklmnop".to_owned(),
///             is_error: false,
///             truncated: false,
///         },
///     },
/// ];
///
/// let doc = export_entries_to_atif_json(
///     &entries,
///     &AtifExportOptions {
///         session_id: "sess:atif-1",
///         agent_name: "allen",
///         agent_version: "0.1.0",
///         model_name: None,
///         tool_definitions: None,
///         status: "completed",
///     },
/// );
///
/// assert_eq!(doc["schema_version"], "ATIF-v1.8");
/// assert_eq!(doc["agent"]["model_name"], "claude-sonnet-4-5");
/// assert_eq!(doc["steps"].as_array().unwrap().len(), 2);
/// assert_eq!(
///     doc["steps"][1]["observation"]["results"][0]["content"],
///     "Token: [REDACTED]"
/// );
/// assert_eq!(doc["final_metrics"]["total_prompt_tokens"], 120);
/// assert_eq!(doc["final_metrics"]["extra"]["tool_call_count"], 1);
/// ```
#[must_use]
pub fn export_entries_to_atif_json(
    entries: &[SessionEntry],
    opts: &AtifExportOptions<'_>,
) -> serde_json::Value {
    let ordered_indices = chronological_indices(entries);

    let mut tool_results: BTreeMap<&str, VecDeque<ToolResultRecord<'_>>> = BTreeMap::new();
    let mut inferred_model: Option<&str> = None;

    for &idx in &ordered_indices {
        match &entries[idx].payload {
            SessionEntryPayload::ToolResult {
                call_id,
                tool_name,
                output_text,
                is_error,
                truncated,
            } => {
                tool_results
                    .entry(call_id.as_str())
                    .or_default()
                    .push_back(ToolResultRecord {
                        tool_name: tool_name.as_str(),
                        output_text: output_text.as_str(),
                        is_error: *is_error,
                        truncated: *truncated,
                    });
            }
            SessionEntryPayload::AssistantTurn { model_id, .. }
            | SessionEntryPayload::ModelChange { model_id, .. }
                if !model_id.is_empty() =>
            {
                inferred_model = Some(model_id.as_str());
            }
            _ => {}
        }
    }

    let resolved_model_name = opts
        .model_name
        .filter(|m| !m.is_empty())
        .or(inferred_model)
        .map(str::to_owned);

    let mut steps: Vec<serde_json::Value> = Vec::new();
    let mut step_id: u64 = 0;
    let mut total_prompt_tokens: u64 = 0;
    let mut total_completion_tokens: u64 = 0;
    let mut total_cached_tokens: u64 = 0;
    let mut total_cache_write_tokens: u64 = 0;
    let mut total_cost_micros: u64 = 0;
    let mut saw_assistant_turn = false;
    let mut total_tool_calls: u64 = 0;
    let mut total_tool_errors: u64 = 0;
    let mut total_retry_count: u64 = 0;
    let mut pending_step_retries: u64 = 0;
    let mut provider_retries: Vec<serde_json::Value> = Vec::new();
    let mut terminal_provider_error: Option<(String, String)> = None;

    for idx in ordered_indices {
        let entry = &entries[idx];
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
                step_id += 1;
                steps.push(serde_json::json!({
                    "step_id": step_id,
                    "source": "user",
                    "message": text,
                }));
            }
            SessionEntryPayload::AssistantTurn {
                model_id,
                blocks,
                usage,
                cost,
                ..
            } => {
                saw_assistant_turn = true;
                terminal_provider_error = None;
                total_prompt_tokens = total_prompt_tokens.saturating_add(usage.input_tokens);
                total_completion_tokens =
                    total_completion_tokens.saturating_add(usage.output_tokens);
                total_cached_tokens = total_cached_tokens.saturating_add(usage.cache_read_tokens);
                total_cache_write_tokens =
                    total_cache_write_tokens.saturating_add(usage.cache_write_tokens);
                total_cost_micros = total_cost_micros.saturating_add(cost.as_micros());

                let mut text_parts: Vec<&str> = Vec::new();
                let mut reasoning_parts: Vec<&str> = Vec::new();
                let mut tool_calls_json: Vec<serde_json::Value> = Vec::new();
                let mut obs_results: Vec<serde_json::Value> = Vec::new();

                for block in blocks {
                    match block {
                        ContentBlock::Text { text } => text_parts.push(text.as_str()),
                        ContentBlock::Thinking {
                            thinking, redacted, ..
                        } if !*redacted && !thinking.is_empty() => {
                            reasoning_parts.push(thinking.as_str());
                        }
                        ContentBlock::ToolCall {
                            id,
                            name,
                            arguments,
                        } => {
                            total_tool_calls += 1;
                            let args_obj = match arguments {
                                serde_json::Value::Object(m) => {
                                    serde_json::Value::Object(m.clone())
                                }
                                other => serde_json::json!({ "_raw": other }),
                            };
                            tool_calls_json.push(serde_json::json!({
                                "tool_call_id": id,
                                "function_name": name,
                                "arguments": args_obj,
                            }));
                            if let Some(tr) = tool_results
                                .get_mut(id.as_str())
                                .and_then(VecDeque::pop_front)
                            {
                                if tr.is_error {
                                    total_tool_errors += 1;
                                }
                                obs_results.push(serde_json::json!({
                                    "source_call_id": id,
                                    "content": tr.output_text,
                                    "extra": {
                                        "is_error": tr.is_error,
                                        "tool_name": tr.tool_name,
                                        "truncated": tr.truncated,
                                    },
                                }));
                            }
                        }
                        _ => {}
                    }
                }

                step_id += 1;
                let mut step_obj = serde_json::Map::new();
                step_obj.insert("step_id".to_owned(), serde_json::json!(step_id));
                step_obj.insert("source".to_owned(), serde_json::json!("agent"));
                let step_model = if !model_id.is_empty() {
                    Some(model_id.as_str())
                } else {
                    resolved_model_name.as_deref()
                };
                if let Some(m) = step_model {
                    step_obj.insert("model_name".to_owned(), serde_json::json!(m));
                }
                step_obj.insert("message".to_owned(), serde_json::json!(text_parts.join("")));
                if !reasoning_parts.is_empty() {
                    step_obj.insert(
                        "reasoning_content".to_owned(),
                        serde_json::json!(reasoning_parts.join("\n")),
                    );
                }
                if !tool_calls_json.is_empty() {
                    step_obj.insert(
                        "tool_calls".to_owned(),
                        serde_json::Value::Array(tool_calls_json),
                    );
                }
                if !obs_results.is_empty() {
                    step_obj.insert(
                        "observation".to_owned(),
                        serde_json::json!({ "results": obs_results }),
                    );
                }
                let step_retries = std::mem::take(&mut pending_step_retries);
                if step_retries > 0 {
                    step_obj.insert(
                        "extra".to_owned(),
                        serde_json::json!({ "retry_count": step_retries }),
                    );
                }
                steps.push(serde_json::Value::Object(step_obj));
            }
            SessionEntryPayload::Custom {
                custom_type,
                payload,
            } if custom_type == "allen:provider_retry:v1" => {
                total_retry_count = total_retry_count.saturating_add(1);
                pending_step_retries = pending_step_retries.saturating_add(1);
                if provider_retries.len() < 64 {
                    provider_retries.push(serde_json::json!({
                        "attempt": payload.get("attempt").cloned().unwrap_or(serde_json::Value::Null),
                        "kind": payload.get("kind").cloned().unwrap_or(serde_json::Value::Null),
                        "http_status": payload.get("http_status").cloned().unwrap_or(serde_json::Value::Null),
                        "delay_ms": payload.get("delay_ms").cloned().unwrap_or(serde_json::Value::Null),
                    }));
                }
            }
            SessionEntryPayload::Custom {
                custom_type,
                payload,
            } if custom_type == "allen:provider_error:v1" => {
                let kind = payload
                    .get("kind")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("provider_error")
                    .to_owned();
                let message = payload
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("model provider request failed")
                    .to_owned();
                terminal_provider_error = Some((kind, message));
            }
            _ => {}
        }
    }

    let mut agent_obj = serde_json::Map::new();
    agent_obj.insert("name".to_owned(), serde_json::json!(opts.agent_name));
    agent_obj.insert("version".to_owned(), serde_json::json!(opts.agent_version));
    if let Some(ref m) = resolved_model_name {
        agent_obj.insert("model_name".to_owned(), serde_json::json!(m));
    }
    if let Some(ref defs) = opts.tool_definitions {
        agent_obj.insert(
            "tool_definitions".to_owned(),
            serde_json::Value::Array(defs.clone()),
        );
    }

    let mut final_metrics = serde_json::Map::new();
    if saw_assistant_turn {
        final_metrics.insert(
            "total_prompt_tokens".to_owned(),
            serde_json::json!(total_prompt_tokens),
        );
        final_metrics.insert(
            "total_completion_tokens".to_owned(),
            serde_json::json!(total_completion_tokens),
        );
        final_metrics.insert(
            "total_cached_tokens".to_owned(),
            serde_json::json!(total_cached_tokens),
        );
        let cost_usd = MicroUsd::try_from_micros(total_cost_micros)
            .map_or(total_cost_micros as f64 / 1_000_000.0, MicroUsd::to_usd);
        final_metrics.insert("total_cost_usd".to_owned(), serde_json::json!(cost_usd));
    }
    final_metrics.insert("total_steps".to_owned(), serde_json::json!(steps.len()));
    let effective_status = if terminal_provider_error.is_some() && opts.status == "completed" {
        "error"
    } else {
        opts.status
    };
    let mut extra_obj = serde_json::Map::new();
    extra_obj.insert("status".to_owned(), serde_json::json!(effective_status));
    extra_obj.insert(
        "tool_call_count".to_owned(),
        serde_json::json!(total_tool_calls),
    );
    extra_obj.insert(
        "tool_error_count".to_owned(),
        serde_json::json!(total_tool_errors),
    );
    extra_obj.insert(
        "retry_count".to_owned(),
        serde_json::json!(total_retry_count),
    );
    extra_obj.insert(
        "provider_retry_count".to_owned(),
        serde_json::json!(total_retry_count),
    );
    if total_cache_write_tokens > 0 {
        extra_obj.insert(
            "total_cache_write_tokens".to_owned(),
            serde_json::json!(total_cache_write_tokens),
        );
    }
    if !provider_retries.is_empty() {
        extra_obj.insert(
            "provider_retries".to_owned(),
            serde_json::Value::Array(provider_retries),
        );
    }
    if let Some((kind, message)) = terminal_provider_error {
        extra_obj.insert("error_kind".to_owned(), serde_json::json!(kind));
        extra_obj.insert("error_message".to_owned(), serde_json::json!(message));
    }
    final_metrics.insert("extra".to_owned(), serde_json::Value::Object(extra_obj));

    let mut doc = serde_json::json!({
        "schema_version": "ATIF-v1.8",
        "session_id": opts.session_id,
        "agent": serde_json::Value::Object(agent_obj),
        "steps": steps,
        "final_metrics": serde_json::Value::Object(final_metrics),
    });
    redact_json_secrets(&mut doc);
    doc
}
