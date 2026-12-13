//! OpenAI Responses and Codex API request builder and SSE response parsers.

use super::{
    ProviderStreamEvent, ProviderStreamMachine, SseFrameDecoder, classify_inline_sse_error,
    next_chunk_or_closed, normalize_direct_openai_model_id,
    openai_model_disallows_custom_temperature, parse_sse_frames, parse_tool_arguments_json,
    record_residency_halt, replay_tool_arguments_string, validate_live_stream_completion,
    validate_stream_completion,
};
use crate::provider::{
    CompletionRequest, CompletionResponse, ProviderError, ProviderErrorKind, ProviderRegistry,
    Role, StopReason, StreamEvent,
};
use allen_http::HttpResponseStream;
use allen_types::money::TokenUsage;
use allen_types::session::{ContentBlock, ThinkingLevel};
use base64::Engine as _;
use rust_fsm::StateMachine;
use std::collections::BTreeMap;
use std::sync::Mutex;
use tokio::sync::mpsc;

/// OpenAI Responses reports `input_tokens` inclusive of `input_tokens_details.cached_tokens`.
/// Subtract cached reads so `TokenUsage::input_tokens` represents non-cached input tokens and
/// `TokenUsage::total()` / `ModelPricing::estimate()` never double-count cached reads.
fn parse_openai_responses_usage(u: &serde_json::Value) -> TokenUsage {
    let cache_read_tokens = u
        .pointer("/input_tokens_details/cached_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let raw_input_tokens = u.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
    let output_tokens = u.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
    TokenUsage::from_inclusive_prompt(raw_input_tokens, output_tokens, cache_read_tokens, 0)
}

pub(super) async fn stream_openai_responses_live(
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
    let mut fsm = StateMachine::<ProviderStreamMachine>::new();
    let _ = fsm.consume(&ProviderStreamEvent::Begin);
    if tx.send(StreamEvent::Start).await.is_err() {
        return;
    }
    let mut decoder = SseFrameDecoder::new();
    let mut text_acc = String::new();
    let mut thinking_acc = String::new();
    let mut tool_calls: BTreeMap<u32, (String, String, String)> = BTreeMap::new();
    let mut usage = TokenUsage::default();
    let mut model_id = request.model_id.clone();
    let mut stop_reason_override: Option<StopReason> = None;
    let mut done_seen = false;

    while !done_seen {
        let Some(chunk_res) = next_chunk_or_closed(resp_stream, tx).await else {
            return;
        };
        let frames = match chunk_res {
            Ok(Some(bytes)) => decoder.push_bytes(&bytes),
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
            if data == "[DONE]" {
                let _ = fsm.consume(&ProviderStreamEvent::Complete);
                done_seen = true;
                break;
            }
            let val: serde_json::Value = match serde_json::from_str(&data) {
                Ok(v) => v,
                Err(e) => {
                    let _ = tx
                        .send(StreamEvent::Error(ProviderError {
                            kind: ProviderErrorKind::MalformedResponse,
                            http_status: None,
                            retry_after: None,
                            safe_message: format!("invalid OpenAI Responses SSE chunk: {e}"),
                        }))
                        .await;
                    return;
                }
            };
            if let Some(err_obj) = val
                .pointer("/response/error")
                .or_else(|| val.get("error"))
                .filter(|v| !v.is_null())
            {
                let _ = tx
                    .send(StreamEvent::Error(classify_inline_sse_error(
                        "OpenAI Responses",
                        err_obj,
                    )))
                    .await;
                return;
            }
            let event_type = ev_name
                .as_deref()
                .or_else(|| val.get("type").and_then(|v| v.as_str()))
                .unwrap_or("");
            match event_type {
                "response.output_text.delta" => {
                    let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                    if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                        text_acc.push_str(d);
                        if tx.send(StreamEvent::TextDelta(d.to_owned())).await.is_err() {
                            return;
                        }
                    }
                }
                "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                    let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                    if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                        thinking_acc.push_str(d);
                        if tx
                            .send(StreamEvent::ThinkingDelta(d.to_owned()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
                "response.output_item.added" => {
                    let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                    if val.pointer("/item/type").and_then(|v| v.as_str()) == Some("function_call") {
                        let idx = val
                            .get("output_index")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0) as u32;
                        let call_id = val
                            .pointer("/item/call_id")
                            .or_else(|| val.pointer("/item/id"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned();
                        let name = val
                            .pointer("/item/name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned();
                        let entry = tool_calls.entry(idx).or_default();
                        if !call_id.is_empty() {
                            entry.0 = call_id;
                        }
                        if !name.is_empty() {
                            entry.1 = name;
                        }
                    }
                }
                "response.function_call_arguments.delta" => {
                    let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                    let idx = val
                        .get("output_index")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as u32;
                    if let Some(delta) = val.get("delta").and_then(|v| v.as_str()) {
                        let entry = tool_calls.entry(idx).or_default();
                        entry.2.push_str(delta);
                        if tx
                            .send(StreamEvent::ToolCallDelta {
                                index: idx,
                                id: (!entry.0.is_empty()).then(|| entry.0.clone()),
                                name: (!entry.1.is_empty()).then(|| entry.1.clone()),
                                arguments_delta: delta.to_owned(),
                            })
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
                "response.output_item.done" => {
                    let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                    match val.pointer("/item/type").and_then(|v| v.as_str()) {
                        Some("function_call") => {
                            let idx = val
                                .get("output_index")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0) as u32;
                            let entry = tool_calls.entry(idx).or_default();
                            if let Some(cid) = val
                                .pointer("/item/call_id")
                                .or_else(|| val.pointer("/item/id"))
                                .and_then(|v| v.as_str())
                                && !cid.is_empty()
                            {
                                cid.clone_into(&mut entry.0);
                            }
                            if let Some(name) = val.pointer("/item/name").and_then(|v| v.as_str())
                                && !name.is_empty()
                            {
                                name.clone_into(&mut entry.1);
                            }
                            if entry.2.is_empty()
                                && let Some(args) =
                                    val.pointer("/item/arguments").and_then(|v| v.as_str())
                            {
                                args.clone_into(&mut entry.2);
                            }
                        }
                        Some("message") => {
                            if text_acc.is_empty()
                                && let Some(parts) =
                                    val.pointer("/item/content").and_then(|v| v.as_array())
                            {
                                for part in parts {
                                    if part.get("type").and_then(|v| v.as_str())
                                        == Some("output_text")
                                        && let Some(t) = part.get("text").and_then(|v| v.as_str())
                                    {
                                        text_acc.push_str(t);
                                    }
                                }
                            }
                        }
                        Some("reasoning") => {
                            if thinking_acc.is_empty()
                                && let Some(summary) =
                                    val.pointer("/item/summary").and_then(|v| v.as_array())
                            {
                                for part in summary {
                                    if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                                        if !thinking_acc.is_empty() {
                                            thinking_acc.push('\n');
                                        }
                                        thinking_acc.push_str(t);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                "response.failed" | "error" => {
                    let err_obj = val
                        .pointer("/response/error")
                        .or_else(|| val.get("error"))
                        .filter(|v| !v.is_null())
                        .unwrap_or(&val);
                    let _ = tx
                        .send(StreamEvent::Error(classify_inline_sse_error(
                            "OpenAI Responses",
                            err_obj,
                        )))
                        .await;
                    return;
                }
                "response.completed" | "response.done" | "response.incomplete" => {
                    if let Some(m) = val.pointer("/response/model").and_then(|v| v.as_str()) {
                        model_id = m.to_owned();
                    }
                    if let Some(u) = val.pointer("/response/usage") {
                        usage = parse_openai_responses_usage(u);
                    }
                    if event_type == "response.incomplete"
                        && val
                            .pointer("/response/incomplete_details/reason")
                            .and_then(|v| v.as_str())
                            == Some("max_output_tokens")
                    {
                        stop_reason_override = Some(StopReason::Length);
                    }
                    let _ = fsm.consume(&ProviderStreamEvent::Complete);
                    done_seen = true;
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
    if !thinking_acc.is_empty() {
        content.push(ContentBlock::Thinking {
            thinking: thinking_acc,
            signature: None,
            redacted: false,
        });
    }
    if !text_acc.is_empty() {
        content.push(ContentBlock::text(text_acc));
    }
    let has_tools = !tool_calls.is_empty();
    for (idx, (id, name, args_str)) in tool_calls {
        let arguments = parse_tool_arguments_json(&args_str);
        content.push(ContentBlock::ToolCall {
            id: if id.is_empty() {
                format!("resp_call_{idx}")
            } else {
                id
            },
            name,
            arguments,
        });
    }
    let _ = tx
        .send(StreamEvent::Done(CompletionResponse {
            content,
            stop_reason: if stop_reason_override == Some(StopReason::Length) {
                StopReason::Length
            } else if has_tools {
                StopReason::ToolUse
            } else {
                stop_reason_override.unwrap_or(StopReason::Stop)
            },
            usage,
            reported_cost: None,
            answering_provider: resolved_provider,
            model_id,
        }))
        .await;
}

fn normalize_responses_text_format(response_format: &serde_json::Value) -> serde_json::Value {
    let Some(obj) = response_format.as_object() else {
        return response_format.clone();
    };
    if obj.get("type").and_then(serde_json::Value::as_str) == Some("json_schema")
        && let Some(inner) = obj
            .get("json_schema")
            .and_then(serde_json::Value::as_object)
    {
        let mut out = serde_json::Map::new();
        out.insert(
            "type".to_owned(),
            serde_json::Value::String("json_schema".to_owned()),
        );
        for key in ["name", "description", "schema", "strict"] {
            if let Some(val) = inner.get(key) {
                out.insert(key.to_owned(), val.clone());
            }
        }
        return serde_json::Value::Object(out);
    }
    response_format.clone()
}

#[cfg(test)]
pub(super) fn build_openai_responses_body(
    request: &CompletionRequest,
    stream: bool,
) -> serde_json::Value {
    build_openai_responses_body_for_provider("", request, stream)
}

pub(super) fn build_openai_responses_body_for_provider(
    provider_name: &str,
    request: &CompletionRequest,
    stream: bool,
) -> serde_json::Value {
    let mut input: Vec<serde_json::Value> = Vec::new();
    for m in &request.messages {
        match m.role {
            Role::System => {
                let text = m
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                if !text.is_empty() {
                    input.push(serde_json::json!({ "role": "developer", "content": text }));
                }
            }
            Role::User => {
                let text = m
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                input.push(serde_json::json!({ "role": "user", "content": text }));
            }
            Role::Assistant => {
                let text = m
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                if !text.is_empty() {
                    input.push(serde_json::json!({ "role": "assistant", "content": text }));
                }
                for b in &m.content {
                    if let ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                    } = b
                    {
                        input.push(serde_json::json!({
                            "type": "function_call",
                            "call_id": id,
                            "name": name,
                            "arguments": replay_tool_arguments_string(arguments),
                        }));
                    }
                }
            }
            Role::Tool => {
                for b in &m.content {
                    if let ContentBlock::ToolResult {
                        call_id, content, ..
                    } = b
                    {
                        input.push(serde_json::json!({
                            "type": "function_call_output",
                            "call_id": call_id,
                            "output": content,
                        }));
                    }
                }
            }
        }
    }
    let wire_model = normalize_direct_openai_model_id(provider_name, &request.model_id);
    let mut payload = serde_json::json!({
        "model": wire_model,
        "input": input,
        "stream": stream,
    });
    if request.policy.zero_data_retention || request.policy.residency.is_enforced() {
        payload["store"] = serde_json::json!(false);
    }
    if let Some(max_tok) = request.max_output_tokens {
        payload["max_output_tokens"] = serde_json::json!(max_tok.get());
    }
    if let Some(temp) = request.temperature {
        let non_default = (temp.get() - 1.0).abs() > f32::EPSILON;
        if !(non_default
            && openai_model_disallows_custom_temperature(wire_model, request.thinking_level))
        {
            payload["temperature"] = serde_json::json!(temp.get());
        }
    }
    let reasoning_effort = match request.thinking_level {
        ThinkingLevel::Off => None,
        ThinkingLevel::Minimal => Some("minimal"),
        ThinkingLevel::Low => Some("low"),
        ThinkingLevel::Medium => Some("medium"),
        ThinkingLevel::High => Some("high"),
        ThinkingLevel::Xhigh => Some("xhigh"),
    };
    if let Some(effort) = reasoning_effort {
        payload["reasoning"] = serde_json::json!({ "effort": effort });
    }
    if let Some(ref response_format) = request.response_format {
        payload["text"] = serde_json::json!({
            "format": normalize_responses_text_format(response_format),
        });
    }
    if !request.tools.is_empty() {
        payload["tools"] = serde_json::Value::Array(
            request
                .tools
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "type": "function",
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    })
                })
                .collect(),
        );
    }
    payload
}

/// Decodes an unpadded or padded RFC 4648 base64url string.
fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input))
        .ok()
}

/// Extracts `chatgpt_account_id` from a ChatGPT OAuth JWT payload (`https://api.openai.com/auth`),
/// returning `None` for non-JWT tokens or payloads without that claim.
pub(super) fn extract_jwt_chatgpt_account_id(token: &str) -> Option<String> {
    let mut parts = token.trim().split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let payload_bytes = decode_base64url(payload_b64)?;
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
    payload
        .get("https://api.openai.com/auth")
        .and_then(|auth| auth.get("chatgpt_account_id"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Builds a ChatGPT Codex Responses backend payload (`POST /codex/responses`).
///
/// Enforces Codex backend invariants: `store: false`, `stream: true`, top-level non-empty
/// `instructions` derived from system messages, structured `input` items, no unsupported
/// `max_output_tokens` or `temperature` fields, and `reasoning: { effort, summary }` when
/// thinking is enabled.
pub(super) fn build_openai_codex_responses_body(request: &CompletionRequest) -> serde_json::Value {
    let mut system_parts: Vec<String> = Vec::new();
    let mut input: Vec<serde_json::Value> = Vec::new();

    for m in &request.messages {
        match m.role {
            Role::System => {
                let text = m
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                if !text.trim().is_empty() {
                    system_parts.push(text);
                }
            }
            Role::User => {
                let mut content_parts: Vec<serde_json::Value> = Vec::new();
                for b in &m.content {
                    match b {
                        ContentBlock::Text { text } => {
                            if !text.is_empty() {
                                content_parts.push(serde_json::json!({
                                    "type": "input_text",
                                    "text": text,
                                }));
                            }
                        }
                        ContentBlock::Image {
                            media_type,
                            data_ref,
                        } => {
                            let url = if data_ref.starts_with("http://")
                                || data_ref.starts_with("https://")
                                || data_ref.starts_with("data:")
                            {
                                data_ref.clone()
                            } else {
                                format!("data:{media_type};base64,{data_ref}")
                            };
                            content_parts.push(serde_json::json!({
                                "type": "input_image",
                                "image_url": url,
                            }));
                        }
                        _ => {}
                    }
                }
                if content_parts.is_empty() {
                    content_parts.push(serde_json::json!({
                        "type": "input_text",
                        "text": "",
                    }));
                }
                input.push(serde_json::json!({
                    "role": "user",
                    "content": content_parts,
                }));
            }
            Role::Assistant => {
                let text = m
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                if !text.is_empty() {
                    input.push(serde_json::json!({
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [{
                            "type": "output_text",
                            "text": text,
                        }],
                    }));
                }
                for b in &m.content {
                    if let ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                    } = b
                    {
                        input.push(serde_json::json!({
                            "type": "function_call",
                            "call_id": id,
                            "name": name,
                            "arguments": replay_tool_arguments_string(arguments),
                        }));
                    }
                }
            }
            Role::Tool => {
                for b in &m.content {
                    if let ContentBlock::ToolResult {
                        call_id, content, ..
                    } = b
                    {
                        input.push(serde_json::json!({
                            "type": "function_call_output",
                            "call_id": call_id,
                            "output": content,
                        }));
                    }
                }
            }
        }
    }

    let instructions = if system_parts.is_empty() {
        "You are a helpful coding assistant.".to_owned()
    } else {
        system_parts.join("\n\n")
    };

    let mut payload = serde_json::json!({
        "model": request.model_id,
        "instructions": instructions,
        "input": input,
        "stream": true,
        "store": false,
    });

    if let Some(sid) = request
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload["prompt_cache_key"] = serde_json::json!(sid);
    }

    let reasoning_effort = match request.thinking_level {
        ThinkingLevel::Off => None,
        ThinkingLevel::Minimal | ThinkingLevel::Low => Some("low"),
        ThinkingLevel::Medium => Some("medium"),
        ThinkingLevel::High => Some("high"),
        ThinkingLevel::Xhigh => Some("xhigh"),
    };
    if let Some(effort) = reasoning_effort {
        payload["reasoning"] = serde_json::json!({
            "effort": effort,
            "summary": "auto",
        });
    }

    if !request.tools.is_empty() {
        payload["tools"] = serde_json::Value::Array(
            request
                .tools
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "type": "function",
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    })
                })
                .collect(),
        );
        payload["tool_choice"] = serde_json::json!("auto");
        payload["parallel_tool_calls"] = serde_json::json!(true);
    }

    payload
}

pub(crate) fn parse_openai_responses_sse(
    body: &[u8],
    fallback_model: &str,
) -> Result<(Vec<StreamEvent>, CompletionResponse), ProviderError> {
    let mut fsm = StateMachine::<ProviderStreamMachine>::new();
    let _ = fsm.consume(&ProviderStreamEvent::Begin);
    let mut events = vec![StreamEvent::Start];
    let mut text_acc = String::new();
    let mut thinking_acc = String::new();
    let mut tool_calls: BTreeMap<u32, (String, String, String)> = BTreeMap::new();
    let mut usage = TokenUsage::default();
    let mut model_id = fallback_model.to_owned();
    let mut stop_reason_override: Option<StopReason> = None;

    for (ev_name, data) in parse_sse_frames(body) {
        if data == "[DONE]" {
            let _ = fsm.consume(&ProviderStreamEvent::Complete);
            break;
        }
        let val: serde_json::Value = serde_json::from_str(&data).map_err(|e| ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: None,
            retry_after: None,
            safe_message: format!("invalid OpenAI Responses SSE chunk: {e}"),
        })?;
        if let Some(err_obj) = val
            .pointer("/response/error")
            .or_else(|| val.get("error"))
            .filter(|v| !v.is_null())
        {
            return Err(classify_inline_sse_error("OpenAI Responses", err_obj));
        }
        let event_type = ev_name
            .as_deref()
            .or_else(|| val.get("type").and_then(|v| v.as_str()))
            .unwrap_or("");
        match event_type {
            "response.output_text.delta" => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                    text_acc.push_str(d);
                    events.push(StreamEvent::TextDelta(d.to_owned()));
                }
            }
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                    thinking_acc.push_str(d);
                    events.push(StreamEvent::ThinkingDelta(d.to_owned()));
                }
            }
            "response.output_item.added" => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                if val.pointer("/item/type").and_then(|v| v.as_str()) == Some("function_call") {
                    let idx = val
                        .get("output_index")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as u32;
                    let call_id = val
                        .pointer("/item/call_id")
                        .or_else(|| val.pointer("/item/id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned();
                    let name = val
                        .pointer("/item/name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned();
                    let entry = tool_calls.entry(idx).or_default();
                    if !call_id.is_empty() {
                        entry.0 = call_id;
                    }
                    if !name.is_empty() {
                        entry.1 = name;
                    }
                }
            }
            "response.function_call_arguments.delta" => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                let idx = val
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                if let Some(delta) = val.get("delta").and_then(|v| v.as_str()) {
                    let entry = tool_calls.entry(idx).or_default();
                    entry.2.push_str(delta);
                    events.push(StreamEvent::ToolCallDelta {
                        index: idx,
                        id: (!entry.0.is_empty()).then(|| entry.0.clone()),
                        name: (!entry.1.is_empty()).then(|| entry.1.clone()),
                        arguments_delta: delta.to_owned(),
                    });
                }
            }
            "response.output_item.done" => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                match val.pointer("/item/type").and_then(|v| v.as_str()) {
                    Some("function_call") => {
                        let idx = val
                            .get("output_index")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0) as u32;
                        let entry = tool_calls.entry(idx).or_default();
                        if let Some(cid) = val
                            .pointer("/item/call_id")
                            .or_else(|| val.pointer("/item/id"))
                            .and_then(|v| v.as_str())
                            && !cid.is_empty()
                        {
                            cid.clone_into(&mut entry.0);
                        }
                        if let Some(name) = val.pointer("/item/name").and_then(|v| v.as_str())
                            && !name.is_empty()
                        {
                            name.clone_into(&mut entry.1);
                        }
                        if entry.2.is_empty()
                            && let Some(args) =
                                val.pointer("/item/arguments").and_then(|v| v.as_str())
                        {
                            args.clone_into(&mut entry.2);
                        }
                    }
                    Some("message") => {
                        if text_acc.is_empty()
                            && let Some(parts) =
                                val.pointer("/item/content").and_then(|v| v.as_array())
                        {
                            for part in parts {
                                if part.get("type").and_then(|v| v.as_str()) == Some("output_text")
                                    && let Some(t) = part.get("text").and_then(|v| v.as_str())
                                {
                                    text_acc.push_str(t);
                                }
                            }
                        }
                    }
                    Some("reasoning") => {
                        if thinking_acc.is_empty()
                            && let Some(summary) =
                                val.pointer("/item/summary").and_then(|v| v.as_array())
                        {
                            for part in summary {
                                if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                                    if !thinking_acc.is_empty() {
                                        thinking_acc.push('\n');
                                    }
                                    thinking_acc.push_str(t);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            "response.failed" | "error" => {
                let err_obj = val
                    .pointer("/response/error")
                    .or_else(|| val.get("error"))
                    .filter(|v| !v.is_null())
                    .unwrap_or(&val);
                return Err(classify_inline_sse_error("OpenAI Responses", err_obj));
            }
            "response.completed" | "response.done" | "response.incomplete" => {
                if let Some(m) = val.pointer("/response/model").and_then(|v| v.as_str()) {
                    m.clone_into(&mut model_id);
                }
                if let Some(u) = val.pointer("/response/usage") {
                    usage = parse_openai_responses_usage(u);
                }
                if event_type == "response.incomplete"
                    && val
                        .pointer("/response/incomplete_details/reason")
                        .and_then(|v| v.as_str())
                        == Some("max_output_tokens")
                {
                    stop_reason_override = Some(StopReason::Length);
                }
                let _ = fsm.consume(&ProviderStreamEvent::Complete);
            }
            _ => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
            }
        }
    }

    validate_stream_completion(&fsm)?;
    let mut content = Vec::new();
    if !thinking_acc.is_empty() {
        content.push(ContentBlock::Thinking {
            thinking: thinking_acc,
            signature: None,
            redacted: false,
        });
    }
    if !text_acc.is_empty() {
        content.push(ContentBlock::text(text_acc));
    }
    let has_tools = !tool_calls.is_empty();
    for (idx, (id, name, args_str)) in tool_calls {
        let arguments = parse_tool_arguments_json(&args_str);
        content.push(ContentBlock::ToolCall {
            id: if id.is_empty() {
                format!("resp_call_{idx}")
            } else {
                id
            },
            name,
            arguments,
        });
    }
    Ok((
        events,
        CompletionResponse {
            content,
            stop_reason: if stop_reason_override == Some(StopReason::Length) {
                StopReason::Length
            } else if has_tools {
                StopReason::ToolUse
            } else {
                stop_reason_override.unwrap_or(StopReason::Stop)
            },
            usage,
            reported_cost: None,
            answering_provider: None,
            model_id,
        },
    ))
}
