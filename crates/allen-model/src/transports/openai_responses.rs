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
    Role, StopReason, StreamEvent, WireProtocol,
};
use allen_http::HttpResponseStream;
use allen_types::money::TokenUsage;
use allen_types::session::{ContentBlock, ThinkingLevel};
use base64::Engine as _;
use rust_fsm::StateMachine;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use tokio::sync::mpsc;

/// OpenAI Responses reports `input_tokens` inclusive of `input_tokens_details.cached_tokens`.
/// Subtract cached reads so `TokenUsage::input_tokens` represents non-cached input tokens and
/// `TokenUsage::total()` / `ModelPricing::estimate()` never double-count cached reads.
fn serialize_responses_tools(tools: &[allen_types::tool::ToolDeclaration]) -> serde_json::Value {
    serde_json::Value::Array(
        tools
            .iter()
            .map(|t| {
                let mut obj = serde_json::json!({
                    "type": "function",
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                });
                if let Some(strict) = t.strict {
                    obj["strict"] = serde_json::json!(strict);
                }
                obj
            })
            .collect(),
    )
}

pub(super) fn parse_openai_responses_usage(u: &serde_json::Value) -> TokenUsage {
    let cache_read_tokens = u
        .pointer("/input_tokens_details/cached_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let raw_input_tokens = u.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
    let output_tokens = u.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
    TokenUsage::from_inclusive_prompt(raw_input_tokens, output_tokens, cache_read_tokens, 0)
}

fn responses_refusal(event_type: &str, value: &serde_json::Value) -> bool {
    fn refusal_part(part: &serde_json::Value) -> bool {
        part.get("type").and_then(|v| v.as_str()) == Some("refusal")
    }
    fn refusal_item(item: &serde_json::Value) -> bool {
        item.get("content")
            .and_then(|v| v.as_array())
            .is_some_and(|parts| parts.iter().any(refusal_part))
    }
    matches!(
        event_type,
        "response.refusal.delta" | "response.refusal.done"
    ) || value.get("part").is_some_and(refusal_part)
        || value.get("item").is_some_and(refusal_item)
        || value
            .pointer("/response/output")
            .and_then(|v| v.as_array())
            .is_some_and(|items| items.iter().any(refusal_item))
}

fn responses_terminal_override(event_type: &str, value: &serde_json::Value) -> Option<StopReason> {
    let status_value = value.pointer("/response/status");
    let status = status_value.and_then(|v| v.as_str());
    if event_type == "response.incomplete" || status == Some("incomplete") {
        return Some(
            if value
                .pointer("/response/incomplete_details/reason")
                .and_then(|v| v.as_str())
                == Some("max_output_tokens")
            {
                StopReason::Length
            } else {
                StopReason::Aborted
            },
        );
    }
    // Only a named completed event (including older envelopes without a
    // status), or a done event explicitly marked completed, establishes
    // natural completion. A bare [DONE] is transport-only.
    if (event_type == "response.completed"
        && (status_value.is_none() || status == Some("completed")))
        || (event_type == "response.done" && status == Some("completed"))
    {
        None
    } else {
        Some(StopReason::Aborted)
    }
}
pub(super) async fn stream_openai_responses_live(
    provider_name: &str,
    residency_registry: &ProviderRegistry,
    residency_halt: &Mutex<Option<String>>,
    request: &CompletionRequest,
    origin: &str,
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
    let mut output = Output::default();
    let mut tool_calls: BTreeMap<u32, (String, String, String)> = BTreeMap::new();
    let mut usage = TokenUsage::default();
    let mut model_id = request.model_id.clone();
    let mut stop_reason_override: Option<StopReason> = Some(StopReason::Aborted);
    let mut refused = false;
    let mut done_seen = false;
    let sent_reasoning = carries_reasoning(request);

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
            output.note_reasoning(ev_name.as_deref(), &val);
            if let Some(err_obj) = val
                .pointer("/response/error")
                .or_else(|| val.get("error"))
                .filter(|v| !v.is_null())
            {
                let _ = tx
                    .send(StreamEvent::Error(output.error(sent_reasoning, err_obj)))
                    .await;
                return;
            }
            let event_type = ev_name
                .as_deref()
                .or_else(|| val.get("type").and_then(|v| v.as_str()))
                .unwrap_or("");
            refused |= responses_refusal(event_type, &val);
            match event_type {
                "response.output_text.delta" => {
                    let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                    if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                        if !d.is_empty() {
                            output.streamed.insert(output_place(&val));
                        }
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
                    output.keep(&val);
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
                            if !output.text_streamed(&val)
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
                        .send(StreamEvent::Error(output.error(sent_reasoning, err_obj)))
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
                    stop_reason_override = responses_terminal_override(event_type, &val);
                    let _ = fsm.consume(&ProviderStreamEvent::Complete);
                    done_seen = true;
                    break;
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
    let signature = output.sign(origin);
    if !thinking_acc.is_empty() || signature.is_some() {
        content.push(ContentBlock::Thinking {
            thinking: thinking_acc,
            signature,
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
            stop_reason: if refused {
                StopReason::Aborted
            } else if let Some(reason) = stop_reason_override {
                reason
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

/// Start of the names of all events that bring reasoning.
const REASONING_EVENT: &str = "response.reasoning";

/// Output items of one response as the provider sent them, by their place in it.
#[derive(Default)]
struct Output {
    items: BTreeMap<u32, serde_json::Value>,
    streamed: BTreeSet<Option<u32>>,
    reasoned: bool,
}

impl Output {
    fn keep(&mut self, event: &serde_json::Value) {
        let next = u32::try_from(self.items.len()).unwrap_or(u32::MAX);
        if let Some(item) = event.get("item") {
            self.items
                .insert(output_place(event).unwrap_or(next), item.clone());
        }
    }

    /// Whether deltas already brought the text of the message in this event.
    fn text_streamed(&self, event: &serde_json::Value) -> bool {
        match output_place(event) {
            None => !self.streamed.is_empty(),
            place => self.streamed.contains(&place) || self.streamed.contains(&None),
        }
    }

    fn note_reasoning(&mut self, name: Option<&str>, event: &serde_json::Value) {
        self.reasoned |=
            name.is_some_and(|n| n.starts_with(REASONING_EVENT)) || holds_reasoning(event);
    }

    /// Signature with which the whole output returns to `origin`, if it holds encrypted reasoning.
    ///
    /// Reasoning that no other item follows is left out, because the provider refuses it.
    fn sign(self, origin: &str) -> Option<String> {
        let mut items: Vec<serde_json::Value> = self.items.into_values().collect();
        items.retain(|item| !is_reasoning(item) || is_encrypted(item));
        while items.last().is_some_and(is_reasoning) {
            items.pop();
        }
        items
            .iter()
            .any(is_reasoning)
            .then(|| serde_json::json!({ "origin": origin, "openai_output": items }).to_string())
    }

    /// Classifies an error event, without its text once encrypted reasoning could be echoed in it.
    fn error(&self, sent_reasoning: bool, err_obj: &serde_json::Value) -> ProviderError {
        let error = classify_inline_sse_error("OpenAI Responses", err_obj);
        if sent_reasoning || self.reasoned {
            withhold_error_text(error)
        } else {
            error
        }
    }
}

fn output_place(event: &serde_json::Value) -> Option<u32> {
    let index = event.get("output_index")?.as_u64()?;
    u32::try_from(index).ok()
}

fn is_reasoning(item: &serde_json::Value) -> bool {
    item.get("type").and_then(|v| v.as_str()) == Some("reasoning")
}

/// Whether a reasoning event, a reasoning item or encrypted content stands anywhere in a provider's JSON.
pub(super) fn holds_reasoning(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(fields) => {
            let kind = fields.get("type").and_then(|v| v.as_str());
            kind.is_some_and(|k| k == "reasoning" || k.starts_with(REASONING_EVENT))
                || fields.contains_key("encrypted_content")
                || fields.values().any(holds_reasoning)
        }
        serde_json::Value::Array(items) => items.iter().any(holds_reasoning),
        _ => false,
    }
}

fn is_encrypted(item: &serde_json::Value) -> bool {
    item.get("encrypted_content")
        .and_then(|v| v.as_str())
        .is_some_and(|content| !content.is_empty())
}

/// Reads a signature written by [`Output::sign`]: the origin and the output items.
fn signed_output(signature: &str) -> Option<(String, Vec<serde_json::Value>)> {
    let mut signed: serde_json::Value = serde_json::from_str(signature).ok()?;
    let origin = signed.get("origin")?.as_str()?.to_owned();
    match signed.get_mut("openai_output")?.take() {
        serde_json::Value::Array(items) => Some((origin, items)),
        _ => None,
    }
}

/// Whether a thinking signature holds the output of an OpenAI response, which only OpenAI reads.
pub(super) fn is_openai_output(signature: &str) -> bool {
    signed_output(signature).is_some()
}

/// Whether a request over OpenAI Responses or Codex may carry encrypted reasoning.
pub(super) fn carries_reasoning(request: &CompletionRequest) -> bool {
    matches!(
        request.protocol,
        WireProtocol::OpenAiResponses | WireProtocol::OpenAiCodexResponses
    ) && request.messages.iter().flat_map(|m| &m.content).any(
        |b| matches!(b, ContentBlock::Thinking { signature: Some(s), .. } if is_openai_output(s)),
    )
}

/// Replaces the provider's words, which may echo encrypted reasoning, with the status and kind.
pub(super) fn withhold_error_text(error: ProviderError) -> ProviderError {
    let status = error
        .http_status
        .map_or_else(String::new, |status| format!(" with HTTP {status}"));
    ProviderError {
        safe_message: format!(
            "upstream request failed{status} ({:?}); provider text withheld because it may repeat encrypted reasoning",
            error.kind
        ),
        ..error
    }
}

/// Names the provider, endpoint, dialect and model that may read the reasoning of a response.
pub(super) fn reasoning_origin(
    provider_name: &str,
    base_url: &str,
    request: &CompletionRequest,
) -> String {
    let protocol = format!("{:?}", request.protocol);
    allen_types::text::sha256_hex(
        serde_json::json!([provider_name, base_url, protocol, request.model_id])
            .to_string()
            .as_bytes(),
    )
}

/// Returns the original output items of an assistant message for replay to `origin`.
///
/// An answer that was changed since, or whose tool arguments broke off, is written from its blocks.
fn replayed_output(blocks: &[ContentBlock], origin: &str) -> Option<Vec<serde_json::Value>> {
    let items = blocks.iter().find_map(|block| match block {
        ContentBlock::Thinking {
            signature: Some(signature),
            ..
        } => signed_output(signature)
            .filter(|(from, _)| from == origin)
            .map(|(_, items)| items),
        _ => None,
    })?;
    let field = |value: &serde_json::Value, name: &str| {
        value.get(name).and_then(|v| v.as_str()).map(str::to_owned)
    };
    let (mut said, mut called) = (String::new(), Vec::new());
    for item in &items {
        match item.get("type").and_then(|v| v.as_str()) {
            Some("message") => {
                let parts = item.get("content").and_then(|v| v.as_array());
                for part in parts.into_iter().flatten() {
                    let text = field(part, "text");
                    said.push_str(&text.unwrap_or_default());
                }
            }
            Some("function_call") => called.push((
                field(item, "call_id")?,
                field(item, "name")?,
                serde_json::from_str(&field(item, "arguments")?)
                    .ok()
                    .filter(serde_json::Value::is_object)?,
            )),
            _ => {}
        }
    }
    let (mut text, mut calls) = (String::new(), Vec::new());
    for block in blocks {
        match block {
            ContentBlock::Text { text: part } => text.push_str(part),
            ContentBlock::ToolCall {
                id,
                name,
                arguments,
            } => calls.push((id.clone(), name.clone(), arguments.clone())),
            _ => {}
        }
    }
    (said == text && called == calls).then_some(items)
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
    build_openai_responses_body_for_provider("", request, "", stream)
}

pub(super) fn build_openai_responses_body_for_provider(
    provider_name: &str,
    request: &CompletionRequest,
    origin: &str,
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
                if let Some(items) = replayed_output(&m.content, origin) {
                    input.extend(items);
                    continue;
                }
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
        if request.policy.zero_data_retention || request.policy.residency.is_enforced() {
            payload["include"] = serde_json::json!(["reasoning.encrypted_content"]);
        }
    }
    if let Some(ref response_format) = request.response_format {
        payload["text"] = serde_json::json!({
            "format": normalize_responses_text_format(response_format),
        });
    }
    if !request.tools.is_empty() {
        payload["tools"] = serialize_responses_tools(&request.tools);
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
pub(super) fn build_openai_codex_responses_body(
    request: &CompletionRequest,
    origin: &str,
) -> serde_json::Value {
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
                if let Some(items) = replayed_output(&m.content, origin) {
                    input.extend(items);
                    continue;
                }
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
        payload["include"] = serde_json::json!(["reasoning.encrypted_content"]);
    }

    if !request.tools.is_empty() {
        payload["tools"] = serialize_responses_tools(&request.tools);
        payload["tool_choice"] = serde_json::json!("auto");
        payload["parallel_tool_calls"] = serde_json::json!(true);
    }

    payload
}

pub(crate) fn parse_openai_responses_sse(
    body: &[u8],
    fallback_model: &str,
    origin: &str,
) -> Result<(Vec<StreamEvent>, CompletionResponse), ProviderError> {
    let mut fsm = StateMachine::<ProviderStreamMachine>::new();
    let _ = fsm.consume(&ProviderStreamEvent::Begin);
    let mut events = vec![StreamEvent::Start];
    let mut text_acc = String::new();
    let mut thinking_acc = String::new();
    let mut output = Output::default();
    let mut tool_calls: BTreeMap<u32, (String, String, String)> = BTreeMap::new();
    let mut usage = TokenUsage::default();
    let mut model_id = fallback_model.to_owned();
    let mut stop_reason_override: Option<StopReason> = Some(StopReason::Aborted);
    let mut refused = false;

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
        output.note_reasoning(ev_name.as_deref(), &val);
        if let Some(err_obj) = val
            .pointer("/response/error")
            .or_else(|| val.get("error"))
            .filter(|v| !v.is_null())
        {
            return Err(output.error(false, err_obj));
        }
        let event_type = ev_name
            .as_deref()
            .or_else(|| val.get("type").and_then(|v| v.as_str()))
            .unwrap_or("");
        refused |= responses_refusal(event_type, &val);
        match event_type {
            "response.output_text.delta" => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
                if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                    if !d.is_empty() {
                        output.streamed.insert(output_place(&val));
                    }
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
                output.keep(&val);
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
                        if !output.text_streamed(&val)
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
                return Err(output.error(false, err_obj));
            }
            "response.completed" | "response.done" | "response.incomplete" => {
                if let Some(m) = val.pointer("/response/model").and_then(|v| v.as_str()) {
                    m.clone_into(&mut model_id);
                }
                if let Some(u) = val.pointer("/response/usage") {
                    usage = parse_openai_responses_usage(u);
                }
                stop_reason_override = responses_terminal_override(event_type, &val);
                let _ = fsm.consume(&ProviderStreamEvent::Complete);
                break;
            }
            _ => {
                let _ = fsm.consume(&ProviderStreamEvent::Chunk);
            }
        }
    }

    validate_stream_completion(&fsm)?;
    let mut content = Vec::new();
    let signature = output.sign(origin);
    if !thinking_acc.is_empty() || signature.is_some() {
        content.push(ContentBlock::Thinking {
            thinking: thinking_acc,
            signature,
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
            stop_reason: if refused {
                StopReason::Aborted
            } else if let Some(reason) = stop_reason_override {
                reason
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
