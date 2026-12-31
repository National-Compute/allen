//! Anthropic Messages API request builder and SSE/JSON response parsers.

use super::openai_responses::is_openai_output;
use super::{
    ProviderStreamEvent, ProviderStreamMachine, SseFrameDecoder, classify_inline_sse_error,
    next_chunk_or_closed, parse_sse_frames, parse_tool_arguments_json, record_residency_halt,
    replay_tool_arguments_object, validate_live_stream_completion, validate_stream_completion,
};
use crate::provider::{
    CompletionRequest, CompletionResponse, ProviderError, ProviderErrorKind, ProviderRegistry,
    Role, StopReason, StreamEvent,
};
use allen_http::HttpResponseStream;
use allen_types::money::TokenUsage;
use allen_types::session::{ContentBlock, ThinkingLevel};
use rust_fsm::StateMachine;
use std::collections::BTreeMap;
use std::sync::Mutex;
use tokio::sync::mpsc;

/// A stream can contain multiple message_delta events. Usage-only deltas
/// do not change a previously observed terminal reason; conflicting or
/// malformed explicit reasons cannot revive an aborted response.
#[derive(Default)]
struct AnthropicFinish(Option<StopReason>);

impl AnthropicFinish {
    fn observe(&mut self, value: &serde_json::Value) {
        if let Some(reason) = value.pointer("/delta/stop_reason").filter(|v| !v.is_null()) {
            let observed = match reason.as_str() {
                Some("end_turn" | "stop_sequence") => StopReason::Stop,
                Some("tool_use") => StopReason::ToolUse,
                Some("max_tokens") => StopReason::Length,
                _ => StopReason::Aborted,
            };
            self.0 = Some(match self.0 {
                Some(previous) if previous != observed => StopReason::Aborted,
                _ => observed,
            });
        }
    }

    fn resolve(&self) -> StopReason {
        self.0.unwrap_or(StopReason::Aborted)
    }
}

pub(super) async fn stream_anthropic_live(
    provider_name: &str,
    residency_registry: &ProviderRegistry,
    residency_halt: &Mutex<Option<String>>,
    request: &CompletionRequest,
    resp_stream: &mut HttpResponseStream,
    tx: &mpsc::Sender<StreamEvent>,
) {
    if let Err(err) = request
        .policy
        .verify_answering_provider_with_registry(Some(provider_name), residency_registry)
        .map_err(ProviderError::from)
    {
        record_residency_halt(residency_halt, &err.safe_message);
        let _ = tx.send(StreamEvent::Error(err)).await;
        return;
    }
    enum ActiveBlock {
        Text(String),
        Thinking {
            text: String,
            signature: String,
        },
        RedactedThinking {
            data: String,
        },
        ToolUse {
            id: String,
            name: String,
            json: String,
        },
    }

    let mut fsm = StateMachine::<ProviderStreamMachine>::new();
    let _ = fsm.consume(&ProviderStreamEvent::Begin);
    if tx.send(StreamEvent::Start).await.is_err() {
        return;
    }
    let mut decoder = SseFrameDecoder::new();
    let mut blocks: BTreeMap<u32, ActiveBlock> = BTreeMap::new();
    let mut usage = TokenUsage::default();
    let mut finish = AnthropicFinish::default();
    let mut model_id = request.model_id.clone();
    let mut done_seen = false;

    while !done_seen {
        let Some(chunk_res) = next_chunk_or_closed(resp_stream, tx).await else {
            return;
        };
        let frames = match chunk_res {
            Ok(Some(bytes)) => match decoder.push_bytes(&bytes) {
                Ok(frames) => frames,
                Err(err) => {
                    let _ = tx.send(StreamEvent::Error(err)).await;
                    return;
                }
            },
            Ok(None) => {
                let tail = decoder.finish();
                if tail.is_empty() {
                    break;
                }
                tail
            }
            Err(msg) => {
                let _ = tx
                    .send(StreamEvent::Error(ProviderError {
                        kind: ProviderErrorKind::TransientUpstream,
                        http_status: None,
                        retry_after: None,
                        safe_message: msg,
                    }))
                    .await;
                return;
            }
        };

        for (ev_name, data) in frames {
            let val: serde_json::Value = match serde_json::from_str(&data) {
                Ok(v) => v,
                Err(e) => {
                    let _ = tx
                        .send(StreamEvent::Error(ProviderError {
                            kind: ProviderErrorKind::MalformedResponse,
                            http_status: None,
                            retry_after: None,
                            safe_message: format!("invalid Anthropic SSE chunk: {e}"),
                        }))
                        .await;
                    return;
                }
            };
            let event_type = ev_name
                .as_deref()
                .or_else(|| val.get("type").and_then(|v| v.as_str()))
                .unwrap_or("");
            match event_type {
                "message_start" => {
                    let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                    if let Some(m) = val.pointer("/message/model").and_then(|v| v.as_str()) {
                        model_id = m.to_owned();
                    }
                    if let Some(u) = val.pointer("/message/usage") {
                        usage = TokenUsage::from_exclusive_prompt(
                            u.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                            usage.output_tokens,
                            u.get("cache_read_input_tokens")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0),
                            u.get("cache_creation_input_tokens")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0),
                        );
                    }
                }
                "content_block_start" => {
                    let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                    let idx = val.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let cb = val.get("content_block");
                    let kind = cb.and_then(|c| c.get("type")).and_then(|v| v.as_str());
                    match kind {
                        Some("thinking") => {
                            blocks.insert(
                                idx,
                                ActiveBlock::Thinking {
                                    text: String::new(),
                                    signature: String::new(),
                                },
                            );
                        }
                        Some("redacted_thinking") => {
                            let data = cb
                                .and_then(|c| c.get("data"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_owned();
                            blocks.insert(idx, ActiveBlock::RedactedThinking { data });
                        }
                        Some("tool_use") => {
                            let id = cb
                                .and_then(|c| c.get("id"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("toolu_0")
                                .to_owned();
                            let name = cb
                                .and_then(|c| c.get("name"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_owned();
                            blocks.insert(
                                idx,
                                ActiveBlock::ToolUse {
                                    id,
                                    name,
                                    json: String::new(),
                                },
                            );
                        }
                        _ => {
                            blocks.insert(idx, ActiveBlock::Text(String::new()));
                        }
                    }
                }
                "content_block_delta" => {
                    let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                    let idx = val.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    if let Some(delta) = val.get("delta") {
                        match delta.get("type").and_then(|v| v.as_str()) {
                            Some("text_delta") => {
                                if let Some(t) = delta.get("text").and_then(|v| v.as_str()) {
                                    if let Some(ActiveBlock::Text(acc)) = blocks.get_mut(&idx) {
                                        acc.push_str(t);
                                    }
                                    if tx.send(StreamEvent::TextDelta(t.to_owned())).await.is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                            Some("thinking_delta") => {
                                if let Some(t) = delta.get("thinking").and_then(|v| v.as_str()) {
                                    if let Some(ActiveBlock::Thinking { text, .. }) =
                                        blocks.get_mut(&idx)
                                    {
                                        text.push_str(t);
                                    }
                                    if tx
                                        .send(StreamEvent::ThinkingDelta(t.to_owned()))
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                            Some("signature_delta") => {
                                if let Some(sig) = delta.get("signature").and_then(|v| v.as_str())
                                    && let Some(ActiveBlock::Thinking { signature, .. }) =
                                        blocks.get_mut(&idx)
                                {
                                    signature.push_str(sig);
                                }
                            }
                            Some("input_json_delta") => {
                                if let Some(part) =
                                    delta.get("partial_json").and_then(|v| v.as_str())
                                    && let Some(ActiveBlock::ToolUse { id, name, json }) =
                                        blocks.get_mut(&idx)
                                {
                                    json.push_str(part);
                                    if tx
                                        .send(StreamEvent::ToolCallDelta {
                                            index: idx,
                                            id: Some(id.clone()),
                                            name: Some(name.clone()),
                                            arguments_delta: part.to_owned(),
                                        })
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "message_delta" => {
                    let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                    finish.observe(&val);
                    if let Some(out) = val.pointer("/usage/output_tokens").and_then(|v| v.as_u64())
                    {
                        usage.output_tokens = out;
                    }
                }
                "message_stop" => {
                    let _ = fsm.consume(&ProviderStreamEvent::Complete);
                    done_seen = true;
                }
                "error" => {
                    let err_obj = val.get("error").filter(|v| !v.is_null()).unwrap_or(&val);
                    let _ = tx
                        .send(StreamEvent::Error(classify_inline_sse_error(
                            "Anthropic",
                            err_obj,
                        )))
                        .await;
                    return;
                }
                _ => {
                    let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                }
            }
        }
    }

    if let Err(err) = validate_live_stream_completion(&fsm) {
        let _ = tx.send(StreamEvent::Error(err)).await;
        return;
    }
    let resolved_provider = Some(provider_name.to_owned());
    if let Err(err) = request
        .policy
        .verify_answering_provider_with_registry(resolved_provider.as_deref(), residency_registry)
        .map_err(ProviderError::from)
    {
        record_residency_halt(residency_halt, &err.safe_message);
        let _ = tx.send(StreamEvent::Error(err)).await;
        return;
    }
    let mut content = Vec::new();
    for (_idx, blk) in blocks {
        match blk {
            ActiveBlock::Text(text) => {
                if !text.is_empty() {
                    content.push(ContentBlock::Text { text });
                }
            }
            ActiveBlock::Thinking { text, signature } => {
                content.push(ContentBlock::Thinking {
                    thinking: text,
                    signature: (!signature.is_empty()).then_some(signature),
                    redacted: false,
                });
            }
            ActiveBlock::RedactedThinking { data } => {
                content.push(ContentBlock::Thinking {
                    thinking: String::new(),
                    signature: (!data.is_empty()).then_some(data),
                    redacted: true,
                });
            }
            ActiveBlock::ToolUse { id, name, json } => {
                let arguments = parse_tool_arguments_json(&json);
                content.push(ContentBlock::ToolCall {
                    id,
                    name,
                    arguments,
                });
            }
        }
    }
    let _ = tx
        .send(StreamEvent::Done(CompletionResponse {
            content,
            stop_reason: finish.resolve(),
            usage,
            reported_cost: None,
            answering_provider: resolved_provider,
            model_id,
        }))
        .await;
}

pub(super) fn build_anthropic_messages_body(
    request: &CompletionRequest,
    stream: bool,
) -> serde_json::Value {
    let mut system_blocks = Vec::new();
    let mut messages: Vec<(String, Vec<serde_json::Value>)> = Vec::new();
    for m in &request.messages {
        if m.role == Role::System {
            for b in &m.content {
                if let ContentBlock::Text { text } = b {
                    system_blocks.push(serde_json::json!({ "type": "text", "text": text }));
                }
            }
            continue;
        }
        let role = match m.role {
            Role::Assistant => "assistant",
            _ => "user",
        };
        let mut content = Vec::new();
        for b in &m.content {
            match b {
                ContentBlock::Text { text } => {
                    content.push(serde_json::json!({ "type": "text", "text": text }));
                }
                ContentBlock::Thinking {
                    thinking,
                    signature,
                    redacted,
                } => {
                    let signature = signature
                        .as_deref()
                        .filter(|s| !s.is_empty() && !is_openai_output(s));
                    // Anthropic requires either `redacted_thinking` with opaque `data`, or
                    // `thinking` with a valid cryptographic `signature`. Unsigned thinking blocks
                    // (e.g. from another provider) must be omitted to avoid HTTP 400 on replay.
                    if *redacted {
                        if let Some(data) = signature {
                            content.push(serde_json::json!({
                                "type": "redacted_thinking",
                                "data": data,
                            }));
                        }
                    } else if let Some(sig) = signature {
                        content.push(serde_json::json!({
                            "type": "thinking",
                            "thinking": thinking,
                            "signature": sig,
                        }));
                    }
                }
                ContentBlock::ToolCall {
                    id,
                    name,
                    arguments,
                } => {
                    content.push(serde_json::json!({
                        "type": "tool_use",
                        "id": id,
                        "name": name,
                        "input": replay_tool_arguments_object(arguments),
                    }));
                }
                ContentBlock::ToolResult {
                    call_id,
                    content: text,
                    is_error,
                } => {
                    content.push(serde_json::json!({
                        "type": "tool_result",
                        "tool_use_id": call_id,
                        "content": text,
                        "is_error": is_error,
                    }));
                }
                _ => {}
            }
        }
        if content.is_empty() {
            continue;
        }
        // Anthropic requires strict user/assistant alternation: coalesce consecutive
        // same-role messages (e.g., multiple parallel Role::Tool results or Tool + User steer).
        if let Some((last_role, last_content)) = messages.last_mut()
            && last_role == role
        {
            last_content.extend(content);
        } else {
            messages.push((role.to_owned(), content));
        }
    }
    let messages_json: Vec<serde_json::Value> = messages
        .into_iter()
        .map(|(role, content)| serde_json::json!({ "role": role, "content": content }))
        .collect();

    let thinking_budget: Option<u32> = match request.thinking_level {
        ThinkingLevel::Off => None,
        ThinkingLevel::Minimal => Some(1_024),
        ThinkingLevel::Low => Some(2_048),
        ThinkingLevel::Medium => Some(8_192),
        ThinkingLevel::High => Some(16_384),
        ThinkingLevel::Xhigh => Some(32_768),
    };
    let mut max_tokens = request.max_output_tokens.map_or(4096, |n| n.get());
    if let Some(budget) = thinking_budget {
        // Anthropic requires `max_tokens > thinking.budget_tokens`.
        max_tokens = max_tokens.max(budget.saturating_add(2_048));
    }
    let mut payload = serde_json::json!({
        "model": request.model_id,
        "max_tokens": max_tokens,
        "messages": messages_json,
        "stream": stream,
    });
    if let Some(budget) = thinking_budget {
        payload["thinking"] = serde_json::json!({
            "type": "enabled",
            "budget_tokens": budget,
        });
    }
    if !system_blocks.is_empty() {
        payload["system"] = serde_json::Value::Array(system_blocks);
    }
    if !request.tools.is_empty() {
        payload["tools"] = serde_json::Value::Array(
            request
                .tools
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "name": t.name,
                        "description": t.description,
                        "input_schema": t.parameters
                    })
                })
                .collect(),
        );
    }
    payload
}

pub(crate) fn parse_anthropic_sse(
    body: &[u8],
    fallback_model: &str,
) -> Result<(Vec<StreamEvent>, CompletionResponse), ProviderError> {
    enum ActiveBlock {
        Text(String),
        Thinking {
            text: String,
            signature: String,
        },
        RedactedThinking {
            data: String,
        },
        ToolUse {
            id: String,
            name: String,
            json: String,
        },
    }

    let mut fsm = StateMachine::<ProviderStreamMachine>::new();
    let _ = fsm.consume(&ProviderStreamEvent::Begin);
    let mut events = vec![StreamEvent::Start];
    let mut blocks: BTreeMap<u32, ActiveBlock> = BTreeMap::new();
    let mut usage = TokenUsage::default();
    let mut finish = AnthropicFinish::default();
    let mut model_id = fallback_model.to_owned();

    for (ev_name, data) in parse_sse_frames(body) {
        let val: serde_json::Value = serde_json::from_str(&data).map_err(|e| ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: None,
            retry_after: None,
            safe_message: format!("invalid Anthropic SSE chunk: {e}"),
        })?;
        let event_type = ev_name
            .as_deref()
            .or_else(|| val.get("type").and_then(|v| v.as_str()))
            .unwrap_or("");
        match event_type {
            "message_start" => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                if let Some(m) = val.pointer("/message/model").and_then(|v| v.as_str()) {
                    m.clone_into(&mut model_id);
                }
                if let Some(u) = val.pointer("/message/usage") {
                    usage = TokenUsage::from_exclusive_prompt(
                        u.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                        usage.output_tokens,
                        u.get("cache_read_input_tokens")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        u.get("cache_creation_input_tokens")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                    );
                }
            }
            "content_block_start" => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                let idx = val.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let cb = val.get("content_block");
                let kind = cb.and_then(|c| c.get("type")).and_then(|v| v.as_str());
                match kind {
                    Some("thinking") => {
                        blocks.insert(
                            idx,
                            ActiveBlock::Thinking {
                                text: String::new(),
                                signature: String::new(),
                            },
                        );
                    }
                    Some("redacted_thinking") => {
                        let data = cb
                            .and_then(|c| c.get("data"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned();
                        blocks.insert(idx, ActiveBlock::RedactedThinking { data });
                    }
                    Some("tool_use") => {
                        let id = cb
                            .and_then(|c| c.get("id"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("toolu_0")
                            .to_owned();
                        let name = cb
                            .and_then(|c| c.get("name"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned();
                        blocks.insert(
                            idx,
                            ActiveBlock::ToolUse {
                                id,
                                name,
                                json: String::new(),
                            },
                        );
                    }
                    _ => {
                        blocks.insert(idx, ActiveBlock::Text(String::new()));
                    }
                }
            }
            "content_block_delta" => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                let idx = val.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                if let Some(delta) = val.get("delta") {
                    match delta.get("type").and_then(|v| v.as_str()) {
                        Some("text_delta") => {
                            if let Some(t) = delta.get("text").and_then(|v| v.as_str()) {
                                if let Some(ActiveBlock::Text(acc)) = blocks.get_mut(&idx) {
                                    acc.push_str(t);
                                }
                                events.push(StreamEvent::TextDelta(t.to_owned()));
                            }
                        }
                        Some("thinking_delta") => {
                            if let Some(t) = delta.get("thinking").and_then(|v| v.as_str()) {
                                if let Some(ActiveBlock::Thinking { text, .. }) =
                                    blocks.get_mut(&idx)
                                {
                                    text.push_str(t);
                                }
                                events.push(StreamEvent::ThinkingDelta(t.to_owned()));
                            }
                        }
                        Some("signature_delta") => {
                            if let Some(sig) = delta.get("signature").and_then(|v| v.as_str())
                                && let Some(ActiveBlock::Thinking { signature, .. }) =
                                    blocks.get_mut(&idx)
                            {
                                signature.push_str(sig);
                            }
                        }
                        Some("input_json_delta") => {
                            if let Some(part) = delta.get("partial_json").and_then(|v| v.as_str())
                                && let Some(ActiveBlock::ToolUse { id, name, json }) =
                                    blocks.get_mut(&idx)
                            {
                                json.push_str(part);
                                events.push(StreamEvent::ToolCallDelta {
                                    index: idx,
                                    id: Some(id.clone()),
                                    name: Some(name.clone()),
                                    arguments_delta: part.to_owned(),
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            "message_delta" => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                finish.observe(&val);
                if let Some(out) = val.pointer("/usage/output_tokens").and_then(|v| v.as_u64()) {
                    usage.output_tokens = out;
                }
            }
            "message_stop" => {
                let _ = fsm.consume(&ProviderStreamEvent::Complete);
            }
            "error" => {
                let err_obj = val.get("error").filter(|v| !v.is_null()).unwrap_or(&val);
                return Err(classify_inline_sse_error("Anthropic", err_obj));
            }
            _ => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
            }
        }
    }

    validate_stream_completion(&fsm)?;
    let mut content = Vec::new();
    for (_idx, blk) in blocks {
        match blk {
            ActiveBlock::Text(text) => {
                if !text.is_empty() {
                    content.push(ContentBlock::Text { text });
                }
            }
            ActiveBlock::Thinking { text, signature } => {
                content.push(ContentBlock::Thinking {
                    thinking: text,
                    signature: (!signature.is_empty()).then_some(signature),
                    redacted: false,
                });
            }
            ActiveBlock::RedactedThinking { data } => {
                content.push(ContentBlock::Thinking {
                    thinking: String::new(),
                    signature: (!data.is_empty()).then_some(data),
                    redacted: true,
                });
            }
            ActiveBlock::ToolUse { id, name, json } => {
                let arguments = parse_tool_arguments_json(&json);
                content.push(ContentBlock::ToolCall {
                    id,
                    name,
                    arguments,
                });
            }
        }
    }
    Ok((
        events,
        CompletionResponse {
            content,
            stop_reason: finish.resolve(),
            usage,
            reported_cost: None,
            answering_provider: None,
            model_id,
        },
    ))
}
