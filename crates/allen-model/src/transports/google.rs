//! Google Generative AI request builder and JSON response parser.

use super::{classify_inline_sse_error, replay_tool_arguments_object};
use crate::provider::{
    CompletionRequest, CompletionResponse, ProviderError, ProviderErrorKind, Role, StopReason,
    StreamEvent,
};
use allen_types::money::TokenUsage;
use allen_types::session::ContentBlock;
use std::sync::atomic::{AtomicU64, Ordering};

static GOOGLE_CALL_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn build_google_genai_body(request: &CompletionRequest) -> serde_json::Value {
    let mut system_parts: Vec<serde_json::Value> = Vec::new();
    let mut contents: Vec<(String, Vec<serde_json::Value>)> = Vec::new();
    let mut call_names: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    for m in &request.messages {
        if m.role == Role::System {
            for b in &m.content {
                if let ContentBlock::Text { text } = b
                    && !text.is_empty()
                {
                    system_parts.push(serde_json::json!({ "text": text }));
                }
            }
            continue;
        }
        let role = match m.role {
            Role::Assistant => "model",
            _ => "user",
        };
        let mut parts: Vec<serde_json::Value> = Vec::new();
        for b in &m.content {
            match b {
                ContentBlock::Text { text } => {
                    if !text.is_empty() {
                        parts.push(serde_json::json!({ "text": text }));
                    }
                }
                ContentBlock::ToolCall {
                    id,
                    name,
                    arguments,
                } => {
                    call_names.insert(id.clone(), name.clone());
                    parts.push(serde_json::json!({
                        "functionCall": {
                            "name": name,
                            "args": replay_tool_arguments_object(arguments),
                        }
                    }));
                }
                ContentBlock::ToolResult {
                    call_id,
                    content,
                    is_error,
                } => {
                    let fn_name = call_names
                        .get(call_id)
                        .cloned()
                        .unwrap_or_else(|| call_id.clone());
                    parts.push(serde_json::json!({
                        "functionResponse": {
                            "name": fn_name,
                            "response": {
                                "result": content,
                                "is_error": is_error,
                            }
                        }
                    }));
                }
                _ => {}
            }
        }
        if parts.is_empty() {
            continue;
        }
        if let Some((last_role, last_parts)) = contents.last_mut()
            && last_role == role
        {
            last_parts.extend(parts);
        } else {
            contents.push((role.to_owned(), parts));
        }
    }
    let contents_json: Vec<serde_json::Value> = contents
        .into_iter()
        .map(|(role, parts)| serde_json::json!({ "role": role, "parts": parts }))
        .collect();
    let mut payload = serde_json::json!({ "contents": contents_json });
    if !system_parts.is_empty() {
        payload["systemInstruction"] = serde_json::json!({ "parts": system_parts });
    }
    if !request.tools.is_empty() {
        let decls: Vec<serde_json::Value> = request
            .tools
            .iter()
            .map(|t| {
                serde_json::json!({
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                })
            })
            .collect();
        payload["tools"] = serde_json::json!([{ "functionDeclarations": decls }]);
    }
    payload
}

pub(crate) fn parse_google_genai_json(
    body: &[u8],
    fallback_model: &str,
) -> Result<(Vec<StreamEvent>, CompletionResponse), ProviderError> {
    let val: serde_json::Value = serde_json::from_slice(body).map_err(|e| ProviderError {
        kind: ProviderErrorKind::MalformedResponse,
        http_status: None,
        retry_after: None,
        safe_message: format!("invalid Google GenAI JSON: {e}"),
    })?;
    if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
        return Err(classify_inline_sse_error("Google GenAI", err_obj));
    }
    let mut events = vec![StreamEvent::Start];
    let mut content = Vec::new();
    let mut saw_tool = false;
    if let Some(parts) = val
        .pointer("/candidates/0/content/parts")
        .and_then(|v| v.as_array())
    {
        for (idx, part) in parts.iter().enumerate() {
            if let Some(t) = part.get("text").and_then(|v| v.as_str())
                && !t.is_empty()
            {
                if part.get("thought").and_then(|v| v.as_bool()) == Some(true) {
                    events.push(StreamEvent::ThinkingDelta(t.to_owned()));
                    content.push(ContentBlock::Thinking {
                        thinking: t.to_owned(),
                        signature: None,
                        redacted: false,
                    });
                } else {
                    events.push(StreamEvent::TextDelta(t.to_owned()));
                    content.push(ContentBlock::text(t));
                }
            }
            if let Some(fc) = part.get("functionCall") {
                saw_tool = true;
                let name = fc
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let arguments = fc
                    .get("args")
                    .cloned()
                    .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
                let call_id = fc
                    .get("id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map_or_else(
                        || {
                            let seq = GOOGLE_CALL_SEQ.fetch_add(1, Ordering::Relaxed);
                            format!("gcall_{seq}_{idx}")
                        },
                        str::to_owned,
                    );
                content.push(ContentBlock::ToolCall {
                    id: call_id,
                    name,
                    arguments,
                });
            }
        }
    }
    let raw_prompt_tokens = val
        .pointer("/usageMetadata/promptTokenCount")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cache_read_tokens = val
        .pointer("/usageMetadata/cachedContentTokenCount")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let usage = TokenUsage::from_inclusive_prompt(
        raw_prompt_tokens,
        val.pointer("/usageMetadata/candidatesTokenCount")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        cache_read_tokens,
        0,
    );
    let finish_value = val.pointer("/candidates/0/finishReason");
    let finish_reason = finish_value.and_then(|v| v.as_str());
    let stop_reason = match finish_reason {
        Some("MAX_TOKENS") => StopReason::Length,
        // Some legacy provider fixtures return only a structured function
        // call. This remains tool-use, never a certifiable natural answer.
        Some("STOP") if saw_tool => StopReason::ToolUse,
        None if saw_tool && finish_value.is_none_or(|v| v.is_null()) => StopReason::ToolUse,
        Some("STOP") => StopReason::Stop,
        _ => StopReason::Aborted,
    };
    Ok((
        events,
        CompletionResponse {
            content,
            stop_reason,
            usage,
            reported_cost: None,
            answering_provider: None,
            model_id: fallback_model.to_owned(),
        },
    ))
}
