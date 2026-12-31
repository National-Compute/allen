//! OpenAI Chat Completions and OpenRouter request builder and SSE/JSON response parsers.

use super::{
    MAX_PRE_RESIDENCY_BUFFER_BYTES, ProviderStreamEvent, ProviderStreamMachine, SseFrameDecoder,
    classify_inline_sse_error, next_chunk_or_closed, normalize_direct_openai_model_id,
    openai_model_disallows_custom_temperature, parse_tool_arguments_json, record_residency_halt,
    replay_tool_arguments_string, stream_event_approx_bytes, validate_live_stream_completion,
};
#[cfg(test)]
use super::{parse_sse_frames, validate_stream_completion};
use crate::provider::{
    CompletionRequest, CompletionResponse, ProviderError, ProviderErrorKind, ProviderRegistry,
    Role, StopReason, StreamEvent,
};
use allen_http::HttpResponseStream;
use allen_types::money::{MicroUsd, TokenUsage};
use allen_types::session::{ContentBlock, ThinkingLevel};
use rust_fsm::StateMachine;
use std::collections::BTreeMap;
use std::sync::Mutex;
use tokio::sync::mpsc;

/// Tracks terminal metadata separately from tool calls. Null/absent finish
/// reasons are common in intermediate chunks and some compatible servers.
#[derive(Default)]
struct CompletionsFinish {
    reason: Option<StopReason>,
    refused: bool,
}

impl CompletionsFinish {
    fn observe_reason(&mut self, choice: &serde_json::Value) {
        if let Some(value) = choice.get("finish_reason").filter(|v| !v.is_null()) {
            let observed = match value.as_str() {
                Some("stop") => StopReason::Stop,
                Some("tool_calls" | "function_call") => StopReason::ToolUse,
                Some("length") => StopReason::Length,
                _ => StopReason::Aborted,
            };
            // Conflicting explicit terminal frames must not revive a rejected answer.
            self.reason = Some(match self.reason {
                Some(previous) if previous != observed => StopReason::Aborted,
                _ => observed,
            });
        }
    }

    fn observe_message(&mut self, message: &serde_json::Value) {
        if message
            .get("refusal")
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
        {
            self.refused = true;
        }
    }

    fn resolve(&self, has_tools: bool) -> StopReason {
        if self.refused {
            return StopReason::Aborted;
        }
        match self.reason {
            Some(StopReason::Stop) | None if has_tools => StopReason::ToolUse,
            Some(reason) => reason,
            None => StopReason::Aborted,
        }
    }
}

/// OpenAI and OpenRouter report `prompt_tokens` inclusive of `prompt_tokens_details.cached_tokens`.
/// Subtract cached reads so `TokenUsage::input_tokens` represents non-cached input tokens and
/// `TokenUsage::total()` / `ModelPricing::estimate()` never double-count cached reads.
fn parse_openai_completions_usage(u: &serde_json::Value, prev: TokenUsage) -> TokenUsage {
    let cache_read_tokens = u
        .pointer("/prompt_tokens_details/cached_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(prev.cache_read_tokens);
    let output_tokens = u
        .get("completion_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(prev.output_tokens);
    match u.get("prompt_tokens").and_then(|v| v.as_u64()) {
        Some(raw_prompt_tokens) => TokenUsage::from_inclusive_prompt(
            raw_prompt_tokens,
            output_tokens,
            cache_read_tokens,
            0,
        ),
        None => TokenUsage::from_exclusive_prompt(
            prev.input_tokens,
            output_tokens,
            cache_read_tokens,
            0,
        ),
    }
}

pub(super) async fn stream_openai_completions_live(
    provider_name: &str,
    residency_registry: &ProviderRegistry,
    buffer_until_verified: bool,
    residency_halt: &Mutex<Option<String>>,
    request: &CompletionRequest,
    resp_stream: &mut HttpResponseStream,
    tx: &mpsc::Sender<StreamEvent>,
) {
    let mut fsm = StateMachine::<ProviderStreamMachine>::new();
    let _ = fsm.consume(&ProviderStreamEvent::Begin);
    if tx.send(StreamEvent::Start).await.is_err() {
        return;
    }
    let needs_residency_gate = request.policy.residency.is_enforced() && buffer_until_verified;
    let mut residency_verified = !needs_residency_gate;
    let mut buffered_events: Vec<StreamEvent> = Vec::new();
    let mut buffered_bytes: usize = 0;

    let mut decoder = SseFrameDecoder::new();
    let mut text_acc = String::new();
    let mut tool_calls: BTreeMap<u32, (String, String, String)> = BTreeMap::new();
    let mut finish = CompletionsFinish::default();
    let mut usage = TokenUsage::default();
    let mut reported_cost = None;
    let mut answering_provider: Option<String> = None;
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
                    buffered_events.clear();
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
                buffered_events.clear();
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

        for (_ev_name, data) in frames {
            if data == "[DONE]" {
                let _ = fsm.consume(&ProviderStreamEvent::Complete);
                done_seen = true;
                break;
            }
            let val: serde_json::Value = match serde_json::from_str(&data) {
                Ok(v) => v,
                Err(e) => {
                    buffered_events.clear();
                    let _ = tx
                        .send(StreamEvent::Error(ProviderError {
                            kind: ProviderErrorKind::MalformedResponse,
                            http_status: None,
                            retry_after: None,
                            safe_message: format!("invalid OpenAI SSE chunk: {e}"),
                        }))
                        .await;
                    return;
                }
            };
            let _ = fsm.consume(&ProviderStreamEvent::Chunk);
            if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()).or_else(|| {
                (val.get("type").and_then(|v| v.as_str()) == Some("error")).then_some(&val)
            }) {
                buffered_events.clear();
                let _ = tx
                    .send(StreamEvent::Error(classify_inline_sse_error(
                        "OpenAI", err_obj,
                    )))
                    .await;
                return;
            }
            if let Some(p) = val.get("provider").and_then(|v| v.as_str()) {
                answering_provider = Some(p.to_owned());
                if let Err(err) = request
                    .policy
                    .verify_answering_provider_with_registry(Some(p), residency_registry)
                {
                    buffered_events.clear();
                    record_residency_halt(residency_halt, &err.safe_message);
                    let _ = tx.send(StreamEvent::Error(err.into())).await;
                    return;
                }
                if !residency_verified {
                    residency_verified = true;
                    for pending in buffered_events.drain(..) {
                        if tx.send(pending).await.is_err() {
                            return;
                        }
                    }
                    buffered_bytes = 0;
                }
            }
            if let Some(m) = val.get("model").and_then(|v| v.as_str()) {
                model_id = m.to_owned();
            }
            if let Some(u) = val.get("usage").filter(|v| v.is_object()) {
                usage = parse_openai_completions_usage(u, usage);
                if let Some(c) = u
                    .get("cost")
                    .and_then(|v| v.as_f64())
                    .and_then(|usd| MicroUsd::from_usd(usd).ok())
                {
                    reported_cost = Some(c);
                }
            }
            if let Some(choice) = val
                .get("choices")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
            {
                if let Some(delta) = choice.get("delta") {
                    finish.observe_message(delta);
                    if let Some(t) = delta.get("content").and_then(|v| v.as_str())
                        && !t.is_empty()
                    {
                        text_acc.push_str(t);
                        let ev = StreamEvent::TextDelta(t.to_owned());
                        if residency_verified {
                            if tx.send(ev).await.is_err() {
                                return;
                            }
                        } else {
                            buffered_bytes =
                                buffered_bytes.saturating_add(stream_event_approx_bytes(&ev));
                            if buffered_bytes > MAX_PRE_RESIDENCY_BUFFER_BYTES {
                                buffered_events.clear();
                                let err = ProviderError {
                                    kind: ProviderErrorKind::PolicyViolationOutsideResidency {
                                        provider: "<missing>".to_owned(),
                                    },
                                    http_status: Some(502),
                                    retry_after: None,
                                    safe_message: "stream exceeded pre-residency buffer cap without reporting answering provider".to_owned(),
                                };
                                record_residency_halt(residency_halt, &err.safe_message);
                                let _ = tx.send(StreamEvent::Error(err)).await;
                                return;
                            }
                            buffered_events.push(ev);
                        }
                    }
                    if let Some(tcs) = delta.get("tool_calls").and_then(|v| v.as_array()) {
                        for tc in tcs {
                            let idx = tc.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                            let entry = tool_calls.entry(idx).or_default();
                            let id_opt = tc.get("id").and_then(|v| v.as_str()).map(str::to_owned);
                            if let Some(ref id) = id_opt {
                                entry.0.clone_from(id);
                            }
                            let name_opt = tc
                                .pointer("/function/name")
                                .and_then(|v| v.as_str())
                                .map(str::to_owned);
                            if let Some(ref name) = name_opt {
                                entry.1.push_str(name);
                            }
                            let arg_delta = tc
                                .pointer("/function/arguments")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_owned();
                            entry.2.push_str(&arg_delta);
                            let ev = StreamEvent::ToolCallDelta {
                                index: idx,
                                id: id_opt,
                                name: name_opt,
                                arguments_delta: arg_delta,
                            };
                            if residency_verified {
                                if tx.send(ev).await.is_err() {
                                    return;
                                }
                            } else {
                                buffered_bytes =
                                    buffered_bytes.saturating_add(stream_event_approx_bytes(&ev));
                                if buffered_bytes > MAX_PRE_RESIDENCY_BUFFER_BYTES {
                                    buffered_events.clear();
                                    let err = ProviderError {
                                        kind: ProviderErrorKind::PolicyViolationOutsideResidency {
                                            provider: "<missing>".to_owned(),
                                        },
                                        http_status: Some(502),
                                        retry_after: None,
                                        safe_message: "stream exceeded pre-residency buffer cap without reporting answering provider".to_owned(),
                                    };
                                    record_residency_halt(residency_halt, &err.safe_message);
                                    let _ = tx.send(StreamEvent::Error(err)).await;
                                    return;
                                }
                                buffered_events.push(ev);
                            }
                        }
                    }
                }
                finish.observe_reason(choice);
            }
        }
    }

    if let Err(err) = validate_live_stream_completion(&fsm) {
        buffered_events.clear();
        let _ = tx.send(StreamEvent::Error(err)).await;
        return;
    }
    if !residency_verified {
        if let Err(err) = request.policy.verify_answering_provider_with_registry(
            answering_provider.as_deref(),
            residency_registry,
        ) {
            buffered_events.clear();
            record_residency_halt(residency_halt, &err.safe_message);
            let _ = tx.send(StreamEvent::Error(err.into())).await;
            return;
        }
        for pending in buffered_events.drain(..) {
            if tx.send(pending).await.is_err() {
                return;
            }
        }
    }
    let resolved_provider = answering_provider.or_else(|| Some(provider_name.to_owned()));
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
    if !text_acc.is_empty() {
        content.push(ContentBlock::text(text_acc));
    }
    for (idx, (id, name, args_str)) in tool_calls {
        let arguments = parse_tool_arguments_json(&args_str);
        content.push(ContentBlock::ToolCall {
            id: if id.is_empty() {
                format!("call_{idx}")
            } else {
                id
            },
            name,
            arguments,
        });
    }
    let _ = tx
        .send(StreamEvent::Done(CompletionResponse {
            stop_reason: finish.resolve(
                content
                    .iter()
                    .any(|b| matches!(b, ContentBlock::ToolCall { .. })),
            ),
            content,
            usage,
            reported_cost,
            answering_provider: resolved_provider,
            model_id,
        }))
        .await;
}

pub(super) fn build_openai_completions_body_for_provider(
    provider_name: &str,
    request: &CompletionRequest,
    stream: bool,
) -> serde_json::Value {
    let mut payload = build_openai_completions_body(request, stream);
    // OpenRouter returns exact billed `usage.cost` in SSE chunks only when `usage.include` is true.
    if provider_name.eq_ignore_ascii_case("openrouter") {
        payload["usage"] = serde_json::json!({ "include": true });
    } else if provider_name.eq_ignore_ascii_case("openai")
        && let Some(map) = payload.as_object_mut()
    {
        let wire_model = normalize_direct_openai_model_id(provider_name, &request.model_id);
        map.insert(
            "model".to_owned(),
            serde_json::Value::String(wire_model.to_owned()),
        );
        // Direct OpenAI rejects OpenRouter-only routing/usage keys.
        map.remove("provider");
        map.remove("usage");
        if let Some(max_tok) = map.remove("max_tokens")
            && !map.contains_key("max_completion_tokens")
        {
            map.insert("max_completion_tokens".to_owned(), max_tok);
        }
        if let Some(serde_json::Value::Object(reasoning)) = map.remove("reasoning")
            && let Some(effort) = reasoning.get("effort").and_then(serde_json::Value::as_str)
            && !effort.is_empty()
        {
            map.insert(
                "reasoning_effort".to_owned(),
                serde_json::Value::String(effort.to_owned()),
            );
        }
        if let Some(temp) = request.temperature {
            let non_default = (temp.get() - 1.0).abs() > f32::EPSILON;
            if non_default
                && openai_model_disallows_custom_temperature(wire_model, request.thinking_level)
            {
                map.remove("temperature");
            }
        }
        if request.policy.zero_data_retention || request.policy.residency.is_enforced() {
            map.insert("store".to_owned(), serde_json::Value::Bool(false));
        }
    } else if (request.policy.zero_data_retention || request.policy.residency.is_enforced())
        && let Some(map) = payload.as_object_mut()
    {
        // Enforce no-store on any OpenAI-compatible gateway when ZDR or residency is active.
        map.insert("store".to_owned(), serde_json::Value::Bool(false));
    }
    payload
}

pub(super) fn build_openai_completions_body(
    request: &CompletionRequest,
    stream: bool,
) -> serde_json::Value {
    let messages_json: Vec<serde_json::Value> = request
        .messages
        .iter()
        .map(|m| {
            let role = match m.role {
                Role::System => "system",
                Role::User => "user",
                Role::Assistant => "assistant",
                Role::Tool => "tool",
            };
            let mut text_parts = Vec::new();
            let mut tool_calls = Vec::new();
            let mut tool_call_id = None;
            for block in &m.content {
                match block {
                    ContentBlock::Text { text } => text_parts.push(text.clone()),
                    ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                    } => {
                        tool_calls.push(serde_json::json!({
                            "id": id,
                            "type": "function",
                            "function": { "name": name, "arguments": replay_tool_arguments_string(arguments) }
                        }));
                    }
                    ContentBlock::ToolResult {
                        call_id, content, ..
                    } => {
                        tool_call_id = Some(call_id.clone());
                        text_parts.push(content.clone());
                    }
                    _ => {}
                }
            }
            let mut obj = serde_json::json!({ "role": role, "content": text_parts.join("\n") });
            if !tool_calls.is_empty() {
                obj["tool_calls"] = serde_json::Value::Array(tool_calls);
            }
            if let Some(id) = tool_call_id {
                obj["tool_call_id"] = serde_json::Value::String(id);
            }
            obj
        })
        .collect();
    let mut payload = serde_json::json!({
        "model": request.model_id,
        "messages": messages_json,
        "stream": stream,
    });
    if stream {
        payload["stream_options"] = serde_json::json!({ "include_usage": true });
    }
    if let Some(max_tok) = request.max_output_tokens {
        payload["max_tokens"] = serde_json::json!(max_tok.get());
    }
    if let Some(temp) = request.temperature {
        payload["temperature"] = serde_json::json!(temp.get());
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
        payload["response_format"] = response_format.clone();
    }
    if !request.tools.is_empty() {
        payload["tools"] = serde_json::Value::Array(
            request
                .tools
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters
                        }
                    })
                })
                .collect(),
        );
    }
    let policy = &request.policy;
    let has_provider_routing = policy.residency.is_enforced()
        || policy.zero_data_retention
        || !policy.provider_order.is_empty()
        || policy.provider_sort.is_some();
    if has_provider_routing {
        let mut provider_obj = serde_json::Map::new();
        let allow_fallbacks = if policy.residency.is_enforced() {
            false
        } else {
            policy.allow_fallbacks
        };
        provider_obj.insert(
            "allow_fallbacks".to_owned(),
            serde_json::Value::Bool(allow_fallbacks),
        );
        if policy.zero_data_retention || policy.residency.is_enforced() {
            provider_obj.insert(
                "data_collection".to_owned(),
                serde_json::Value::String("deny".to_owned()),
            );
        }
        if policy.zero_data_retention {
            provider_obj.insert("zdr".to_owned(), serde_json::Value::Bool(true));
        }
        if let Some(allowlist) = policy.residency.allowlist()
            && !allowlist.is_empty()
        {
            provider_obj.insert("only".to_owned(), serde_json::json!(allowlist));
        }
        if !policy.provider_order.is_empty() {
            provider_obj.insert("order".to_owned(), serde_json::json!(policy.provider_order));
        }
        if let Some(sort) = policy.provider_sort {
            provider_obj.insert(
                "sort".to_owned(),
                serde_json::Value::String(sort.as_str().to_owned()),
            );
        }
        payload["provider"] = serde_json::Value::Object(provider_obj);
    }
    payload
}

#[cfg(test)]
pub(crate) fn parse_openai_completions_sse(
    body: &[u8],
    fallback_model: &str,
) -> Result<(Vec<StreamEvent>, CompletionResponse), ProviderError> {
    let mut fsm = StateMachine::<ProviderStreamMachine>::new();
    let _ = fsm.consume(&ProviderStreamEvent::Begin);
    let mut events = vec![StreamEvent::Start];
    let mut text_acc = String::new();
    let mut tool_calls: BTreeMap<u32, (String, String, String)> = BTreeMap::new();
    let mut finish = CompletionsFinish::default();
    let mut usage = TokenUsage::default();
    let mut reported_cost = None;
    let mut answering_provider = None;
    let mut model_id = fallback_model.to_owned();

    for (_ev_name, data) in parse_sse_frames(body) {
        if data == "[DONE]" {
            let _ = fsm.consume(&ProviderStreamEvent::Complete);
            break;
        }
        let val: serde_json::Value = serde_json::from_str(&data).map_err(|e| ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: None,
            retry_after: None,
            safe_message: format!("invalid OpenAI SSE chunk: {e}"),
        })?;
        let _ = fsm.consume(&ProviderStreamEvent::Chunk);
        if let Some(err_obj) = val
            .get("error")
            .filter(|v| !v.is_null())
            .or_else(|| (val.get("type").and_then(|v| v.as_str()) == Some("error")).then_some(&val))
        {
            return Err(classify_inline_sse_error("OpenAI", err_obj));
        }
        if let Some(p) = val.get("provider").and_then(|v| v.as_str()) {
            answering_provider = Some(p.to_owned());
        }
        if let Some(m) = val.get("model").and_then(|v| v.as_str()) {
            model_id = m.to_owned();
        }
        if let Some(u) = val.get("usage").filter(|v| v.is_object()) {
            usage = parse_openai_completions_usage(u, usage);
            if let Some(c) = u
                .get("cost")
                .and_then(|v| v.as_f64())
                .and_then(|usd| MicroUsd::from_usd(usd).ok())
            {
                reported_cost = Some(c);
            }
        }
        if let Some(choice) = val
            .get("choices")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
        {
            if let Some(delta) = choice.get("delta") {
                finish.observe_message(delta);
                if let Some(t) = delta.get("content").and_then(|v| v.as_str())
                    && !t.is_empty()
                {
                    text_acc.push_str(t);
                    events.push(StreamEvent::TextDelta(t.to_owned()));
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(|v| v.as_array()) {
                    for tc in tcs {
                        let idx = tc.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                        let entry = tool_calls.entry(idx).or_default();
                        let id_opt = tc.get("id").and_then(|v| v.as_str()).map(str::to_owned);
                        if let Some(ref id) = id_opt {
                            entry.0 = id.clone();
                        }
                        let name_opt = tc
                            .pointer("/function/name")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned);
                        if let Some(ref name) = name_opt {
                            entry.1.push_str(name);
                        }
                        let arg_delta = tc
                            .pointer("/function/arguments")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned();
                        entry.2.push_str(&arg_delta);
                        events.push(StreamEvent::ToolCallDelta {
                            index: idx,
                            id: id_opt,
                            name: name_opt,
                            arguments_delta: arg_delta,
                        });
                    }
                }
            }
            finish.observe_reason(choice);
        }
    }

    validate_stream_completion(&fsm)?;
    let mut content = Vec::new();
    if !text_acc.is_empty() {
        content.push(ContentBlock::text(text_acc));
    }
    for (idx, (id, name, args_str)) in tool_calls {
        let arguments = parse_tool_arguments_json(&args_str);
        content.push(ContentBlock::ToolCall {
            id: if id.is_empty() {
                format!("call_{idx}")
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
            stop_reason: finish.resolve(
                content
                    .iter()
                    .any(|b| matches!(b, ContentBlock::ToolCall { .. })),
            ),
            content,
            usage,
            reported_cost,
            answering_provider,
            model_id,
        },
    ))
}

pub(super) fn parse_openai_completions_json(
    body: &[u8],
    fallback_model: &str,
) -> Result<(Vec<StreamEvent>, CompletionResponse), ProviderError> {
    let val: serde_json::Value = serde_json::from_slice(body).map_err(|e| ProviderError {
        kind: ProviderErrorKind::MalformedResponse,
        http_status: None,
        retry_after: None,
        safe_message: format!("invalid OpenAI JSON response: {e}"),
    })?;
    if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
        return Err(classify_inline_sse_error("OpenAI", err_obj));
    }
    let mut content = Vec::new();
    let mut events = vec![StreamEvent::Start];
    let mut finish = CompletionsFinish::default();
    if let Some(choice) = val
        .get("choices")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
    {
        if let Some(msg) = choice.get("message") {
            finish.observe_message(msg);
            if let Some(t) = msg.get("content").and_then(|v| v.as_str())
                && !t.is_empty()
            {
                events.push(StreamEvent::TextDelta(t.to_owned()));
                content.push(ContentBlock::text(t));
            }
            if let Some(tcs) = msg.get("tool_calls").and_then(|v| v.as_array()) {
                for (idx, tc) in tcs.iter().enumerate() {
                    let id = tc
                        .get("id")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map_or_else(|| format!("call_{idx}"), str::to_owned);
                    let name = tc
                        .pointer("/function/name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned();
                    let raw_args = tc
                        .pointer("/function/arguments")
                        .and_then(|v| v.as_str())
                        .unwrap_or("{}");
                    let arguments = parse_tool_arguments_json(raw_args);
                    events.push(StreamEvent::ToolCallDelta {
                        index: idx as u32,
                        id: Some(id.clone()),
                        name: Some(name.clone()),
                        arguments_delta: raw_args.to_owned(),
                    });
                    content.push(ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                    });
                }
            }
        }
        finish.observe_reason(choice);
    }

    let usage = val
        .get("usage")
        .filter(|v| v.is_object())
        .map(|u| parse_openai_completions_usage(u, TokenUsage::default()))
        .unwrap_or_default();
    let answering_provider = val
        .get("provider")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    Ok((
        events,
        CompletionResponse {
            stop_reason: finish.resolve(
                content
                    .iter()
                    .any(|b| matches!(b, ContentBlock::ToolCall { .. })),
            ),
            content,
            usage,
            reported_cost: val
                .pointer("/usage/cost")
                .and_then(|v| v.as_f64())
                .and_then(|u| MicroUsd::from_usd(u).ok()),
            answering_provider,
            model_id: val
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or(fallback_model)
                .to_owned(),
        },
    ))
}
