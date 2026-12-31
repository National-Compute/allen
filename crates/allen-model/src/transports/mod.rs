//! Streaming multi-protocol LLM wire transports and prompt-cache warming decisions.
//!
//! [`MultiProtocolHttpProvider`] implements [`crate::provider::ModelProvider`] over
//! HTTP/1.1 + `rustls` for all five [`crate::provider::WireProtocol`] variants
//! (`OpenAiCompletions`, `OpenAiResponses`, `OpenAiCodexResponses`, `AnthropicMessages`,
//! and `GoogleGenerativeAi`). It decodes chunked UTF-8 Server-Sent Events (SSE)
//! incrementally, rejects truncated streams that close before their protocol completion
//! sentinel, classifies HTTP and inline SSE errors into retryable vs fatal
//! [`crate::provider::ProviderErrorKind`] variants, and buffers deltas until answering-provider
//! residency is verified when [`crate::provider::ResidencyPolicy::Enforced`] is active.
//!
//! [`evaluate_cache_warm`] computes deterministic prompt-cache warming decisions against
//! provider prefix TTLs without touching a clock or network socket.

#![forbid(unsafe_code)]

mod anthropic;
mod google;
mod openai_completions;
mod openai_responses;
mod retry;

pub use retry::{RetryingModelProvider, collect_completion};

use crate::provider::{
    ActiveCacheRetention, CachePolicy, CacheWarmingMode, CompletionRequest, CredentialProvider,
    HeaderPair, HttpTimeouts, HttpUrl, ModelProvider, ProviderError, ProviderErrorKind,
    ProviderRegistry, StreamEvent, WireProtocol,
};
use allen_http::{HttpResponseStream, open_http_stream_with_timeouts};
use allen_types::session::ThinkingLevel;
use allen_types::text::truncate_utf8_prefix;
use anthropic::{build_anthropic_messages_body, parse_anthropic_sse, stream_anthropic_live};
use futures_util::stream::{self, BoxStream};
use google::{build_google_genai_body, parse_google_genai_json};
#[cfg(test)]
use openai_completions::{build_openai_completions_body, parse_openai_completions_sse};
use openai_completions::{
    build_openai_completions_body_for_provider, parse_openai_completions_json,
    stream_openai_completions_live,
};
#[cfg(test)]
use openai_responses::build_openai_responses_body;
use openai_responses::{
    build_openai_codex_responses_body, build_openai_responses_body_for_provider, carries_reasoning,
    extract_jwt_chatgpt_account_id, holds_reasoning, parse_openai_responses_sse, reasoning_origin,
    stream_openai_responses_live, withhold_error_text,
};
use rust_fsm::{StateMachine, StateMachineImpl};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

const MAX_PRE_RESIDENCY_BUFFER_BYTES: usize = 1_048_576;

fn parse_tool_arguments_json(raw: &str) -> serde_json::Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return serde_json::Value::Object(serde_json::Map::new());
    }
    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(val) => val,
        Err(_) => serde_json::Value::String(trimmed.to_owned()),
    }
}

/// Normalizes persisted `ToolCall.arguments` into a valid JSON object when replaying
/// conversation history to providers (Anthropic/Google reject non-object tool inputs with HTTP 400).
fn replay_tool_arguments_object(arguments: &serde_json::Value) -> serde_json::Value {
    if arguments.is_object() {
        arguments.clone()
    } else {
        serde_json::Value::Object(serde_json::Map::new())
    }
}

/// Normalizes persisted `ToolCall.arguments` into a valid JSON object string for OpenAI replay
/// (avoiding double-JSON-encoding truncated raw strings from `StopReason::Length`).
fn replay_tool_arguments_string(arguments: &serde_json::Value) -> String {
    if arguments.is_object() {
        arguments.to_string()
    } else {
        "{}".to_owned()
    }
}

fn classify_inline_sse_error(provider: &str, err_obj: &serde_json::Value) -> ProviderError {
    let raw_type = err_obj
        .get("type")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("error"));
    let err_type = raw_type
        .or_else(|| err_obj.get("status").and_then(|v| v.as_str()))
        .or_else(|| err_obj.get("code").and_then(|v| v.as_str()))
        .unwrap_or("");
    let numeric_code = err_obj.get("code").and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    });
    let raw_msg = err_obj
        .get("message")
        .and_then(|v| v.as_str())
        .or_else(|| err_obj.as_str())
        .unwrap_or("upstream stream failed");
    let lower_type = err_type.to_ascii_lowercase();
    let lower_msg = raw_msg.to_ascii_lowercase();
    let is_context_overflow = lower_msg.contains("context length")
        || lower_msg.contains("too many tokens")
        || lower_msg.contains("prompt is too long")
        || lower_msg.contains("exceeds the maximum number of tokens");
    let kind = match lower_type.as_str() {
        "overloaded_error"
        | "api_error"
        | "server_error"
        | "internal_error"
        | "service_unavailable"
        | "service_unavailable_error"
        | "temporarily_unavailable"
        | "upstream_error"
        | "bad_gateway"
        | "gateway_timeout"
        | "unavailable"
        | "internal"
        | "deadline_exceeded" => ProviderErrorKind::TransientUpstream,
        "rate_limit_error" | "rate_limit_exceeded" | "too_many_requests" | "resource_exhausted" => {
            ProviderErrorKind::TransientRateLimit
        }
        "context_length_exceeded" | "max_tokens_exceeded" => {
            ProviderErrorKind::ContextLengthExceeded
        }
        "budget_exhausted" | "payment_required" | "insufficient_quota" => {
            ProviderErrorKind::BudgetExhausted
        }
        "authentication_error"
        | "invalid_api_key"
        | "permission_error"
        | "unauthenticated"
        | "permission_denied" => ProviderErrorKind::FatalAuthOrCredit,
        "invalid_request_error"
        | "bad_request_error"
        | "content_policy_violation"
        | "policy_violation"
        | "invalid_argument"
        | "failed_precondition" => {
            if is_context_overflow {
                ProviderErrorKind::ContextLengthExceeded
            } else {
                ProviderErrorKind::MalformedResponse
            }
        }
        _ => match numeric_code {
            Some(402) => ProviderErrorKind::BudgetExhausted,
            Some(401 | 403) => ProviderErrorKind::FatalAuthOrCredit,
            Some(429) => ProviderErrorKind::TransientRateLimit,
            Some(400..=499) => {
                if is_context_overflow {
                    ProviderErrorKind::ContextLengthExceeded
                } else {
                    ProviderErrorKind::MalformedResponse
                }
            }
            Some(500..=599) => ProviderErrorKind::TransientUpstream,
            _ => {
                if is_context_overflow {
                    ProviderErrorKind::ContextLengthExceeded
                } else if lower_msg.contains("rate limit")
                    || lower_msg.contains("too many requests")
                {
                    ProviderErrorKind::TransientRateLimit
                } else if lower_msg.contains("cybersecurity risk")
                    || lower_msg.contains("content policy")
                    || lower_msg.contains("content_policy")
                    || lower_msg.contains("safety policy")
                    || lower_msg.contains("safety filter")
                    || lower_msg.contains("usage policy")
                    || lower_msg.contains("policy violation")
                    || lower_msg.contains("invalid request")
                {
                    ProviderErrorKind::MalformedResponse
                } else if lower_msg.contains("overloaded")
                    || lower_msg.contains("temporarily unavailable")
                    || lower_msg.contains("service unavailable")
                    || lower_msg.contains("upstream error")
                    || lower_msg.contains("bad gateway")
                    || lower_msg.contains("gateway timeout")
                    || lower_msg.contains("server error")
                    || err_type.is_empty()
                {
                    ProviderErrorKind::TransientUpstream
                } else {
                    ProviderErrorKind::MalformedResponse
                }
            }
        },
    };
    let clipped_msg = sanitize_http_error_fragment(raw_msg);
    let safe_message = if !err_type.is_empty() {
        format!("{provider} stream error ({err_type}): {clipped_msg}")
    } else if let Some(code) = numeric_code {
        format!("{provider} stream error ({code}): {clipped_msg}")
    } else {
        format!("{provider} stream error: {clipped_msg}")
    };
    ProviderError {
        kind,
        http_status: numeric_code.and_then(|c| u16::try_from(c).ok()),
        retry_after: None,
        safe_message,
    }
}

// ---------------------------------------------------------------- stream FSM

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProviderStreamState {
    Idle,
    Streaming,
    Completed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProviderStreamEvent {
    Begin,
    Chunk,
    Complete,
}

pub(crate) struct ProviderStreamMachine;

impl StateMachineImpl for ProviderStreamMachine {
    type State = ProviderStreamState;
    type Input = ProviderStreamEvent;
    type Output = ();
    const INITIAL_STATE: ProviderStreamState = ProviderStreamState::Idle;

    fn transition(
        state: &ProviderStreamState,
        event: &ProviderStreamEvent,
    ) -> Option<ProviderStreamState> {
        use ProviderStreamEvent as E;
        use ProviderStreamState as S;
        match (state, event) {
            (S::Idle, E::Begin) | (S::Streaming, E::Chunk) => Some(S::Streaming),
            (S::Streaming, E::Complete) => Some(S::Completed),
            _ => None,
        }
    }

    fn output(_: &ProviderStreamState, _: &ProviderStreamEvent) -> Option<()> {
        None
    }
}

/// Validates that an SSE stream reached its explicit completion sentinel (`[DONE]`,
/// `message_stop`, or `response.completed`) rather than truncating on premature EOF.
pub(crate) fn validate_stream_completion(
    machine: &StateMachine<ProviderStreamMachine>,
) -> Result<(), ProviderError> {
    if *machine.state() == ProviderStreamState::Completed {
        Ok(())
    } else {
        Err(ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: None,
            retry_after: None,
            safe_message: format!(
                "provider stream ended prematurely in state {:?}",
                machine.state()
            ),
        })
    }
}

/// Validates completion of a live HTTP SSE stream, classifying unexpected EOF prior to
/// the protocol sentinel as [`ProviderErrorKind::TransientUpstream`] so retry layers can recover.
pub(crate) fn validate_live_stream_completion(
    machine: &StateMachine<ProviderStreamMachine>,
) -> Result<(), ProviderError> {
    if *machine.state() == ProviderStreamState::Completed {
        Ok(())
    } else {
        Err(ProviderError {
            kind: ProviderErrorKind::TransientUpstream,
            http_status: None,
            retry_after: None,
            safe_message: format!(
                "provider stream ended unexpectedly before completion (state {:?})",
                machine.state()
            ),
        })
    }
}

// ---------------------------------------------------------------- HTTP error classification

/// Strips a redundant `"openai/"` namespace prefix when talking directly to the OpenAI API.
pub(super) fn normalize_direct_openai_model_id<'a>(
    provider_name: &str,
    model_id: &'a str,
) -> &'a str {
    if !provider_name.eq_ignore_ascii_case("openai") {
        return model_id;
    }
    const PREFIX: &str = "openai/";
    if model_id
        .get(..PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(PREFIX))
        && let Some(rest) = model_id.get(PREFIX.len()..)
        && !rest.is_empty()
    {
        rest
    } else {
        model_id
    }
}

/// Returns `true` when an OpenAI model rejects non-default (`!= 1.0`) sampling temperature.
///
/// Reasoning-only models (`o1`, `o3`, `o4`, `gpt-6.2-sol`) always reject custom temperature,
/// while `gpt-5` and `gpt-6` families reject custom temperature whenever reasoning effort is
/// enabled (`thinking != ThinkingLevel::Off`).
pub(super) fn openai_model_disallows_custom_temperature(
    model_id: &str,
    thinking: ThinkingLevel,
) -> bool {
    let lower = model_id.trim().to_ascii_lowercase();
    let normalized = lower
        .strip_prefix("openai/")
        .or_else(|| lower.strip_prefix("openai-codex/"))
        .or_else(|| lower.strip_prefix("codex/"))
        .unwrap_or(lower.as_str());
    if normalized.starts_with("gpt-6.2-sol")
        || normalized.starts_with("o1")
        || normalized.starts_with("o3")
        || normalized.starts_with("o4")
    {
        return true;
    }
    (normalized.starts_with("gpt-6") || normalized.starts_with("gpt-5"))
        && thinking != ThinkingLevel::Off
}

const MAX_SAFE_HTTP_ERROR_BYTES: usize = 240;

fn sanitize_http_error_fragment(raw: &str) -> String {
    let collapsed: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    const SECRET_PREFIXES: &[&str] = &[
        "sk-or-v1-",
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "or-",
        "gsk_",
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "glpat-",
        "rt_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "AIza",
        "AKIA",
        "ASIA",
    ];
    const URL_SCHEMES: &[&str] = &["https://", "http://", "ssh://", "git://"];

    // Pass 1: character-boundary scanner scrubbing secret tokens, JWTs, embedded URL credentials,
    // and Bearer/Basic auth tokens even inside compact JSON or multi-parameter URLs.
    let mut scrubbed = String::with_capacity(collapsed.len());
    let mut i = 0;
    while i < collapsed.len() {
        let rest = &collapsed[i..];
        let mut matched = false;

        for scheme in URL_SCHEMES {
            if rest
                .get(..scheme.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
            {
                let after = &rest[scheme.len()..];
                let auth_end = after
                    .find(|c: char| {
                        c.is_whitespace()
                            || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | '>' | ']')
                    })
                    .unwrap_or(after.len());
                let authority = &after[..auth_end];
                if let Some(at_pos) = authority.rfind('@')
                    && at_pos > 0
                {
                    scrubbed.push_str(&rest[..scheme.len()]);
                    scrubbed.push_str("[REDACTED]@");
                    scrubbed.push_str(&authority[at_pos + 1..]);
                    i += scheme.len() + auth_end;
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            for (scheme, canonical) in [("bearer", "Bearer"), ("basic", "Basic")] {
                if rest
                    .get(..scheme.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
                {
                    let prev_ok = i == 0
                        || collapsed[..i]
                            .chars()
                            .next_back()
                            .is_some_and(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
                    if prev_ok {
                        let after_scheme = &rest[scheme.len()..];
                        let ws_len = after_scheme
                            .bytes()
                            .take_while(|b| *b == b' ' || *b == b'\t')
                            .count();
                        if ws_len > 0 {
                            let tail = &after_scheme[ws_len..];
                            let tok_len = tail
                                .bytes()
                                .take_while(|b| {
                                    !b.is_ascii_whitespace()
                                        && !matches!(
                                            *b,
                                            b'"' | b'\'' | b',' | b';' | b'}' | b']' | b')'
                                        )
                                })
                                .count();
                            if tok_len >= 6 {
                                scrubbed.push_str(canonical);
                                scrubbed.push_str(" [REDACTED]");
                                i += scheme.len() + ws_len + tok_len;
                                matched = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if !matched {
            for prefix in SECRET_PREFIXES {
                if let Some(tail) = rest.strip_prefix(prefix) {
                    let tok_len = tail
                        .bytes()
                        .take_while(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(*b, b'-' | b'_' | b'/' | b'+' | b'=')
                        })
                        .count();
                    if prefix.len() + tok_len >= 10 {
                        scrubbed.push_str("[REDACTED]");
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
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.'))
                .count();
            let candidate = &rest[..tok_len];
            if tok_len >= 30 && candidate.bytes().filter(|&b| b == b'.').count() == 2 {
                scrubbed.push_str("[REDACTED]");
                i += tok_len;
                matched = true;
            }
        }
        if !matched {
            let Some(ch) = rest.chars().next() else {
                break;
            };
            scrubbed.push(ch);
            i += ch.len_utf8();
        }
    }

    // Pass 2: collapse runs of whitespace cleanly.
    let joined = scrubbed.split_whitespace().collect::<Vec<_>>().join(" ");
    let (prefix, truncated) = truncate_utf8_prefix(&joined, MAX_SAFE_HTTP_ERROR_BYTES);
    if truncated {
        format!("{prefix}...")
    } else {
        prefix.to_owned()
    }
}

fn extract_safe_http_error_detail(body: &[u8]) -> Option<String> {
    let val = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    let (err_type, err_code, err_param, err_msg) =
        if let Some(obj) = val.get("error").and_then(serde_json::Value::as_object) {
            let ty = obj.get("type").and_then(serde_json::Value::as_str);
            let code = obj.get("code").and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            });
            let param = obj.get("param").and_then(serde_json::Value::as_str);
            let msg = obj.get("message").and_then(serde_json::Value::as_str);
            (ty, code, param, msg)
        } else {
            let msg = val
                .get("error")
                .and_then(serde_json::Value::as_str)
                .or_else(|| val.get("message").and_then(serde_json::Value::as_str))
                .or_else(|| val.get("detail").and_then(serde_json::Value::as_str));
            (None, None, None, msg)
        };

    let mut meta = Vec::new();
    if let Some(ty) = err_type.map(str::trim).filter(|s| !s.is_empty()) {
        meta.push(sanitize_http_error_fragment(ty));
    }
    if let Some(code) = err_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && err_type != Some(*s))
    {
        meta.push(format!("code={}", sanitize_http_error_fragment(code)));
    }
    if let Some(param) = err_param.map(str::trim).filter(|s| !s.is_empty()) {
        meta.push(format!("param={}", sanitize_http_error_fragment(param)));
    }
    let msg = err_msg
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_http_error_fragment);

    match (meta.is_empty(), msg) {
        (true, None) => None,
        (false, None) => Some(format!("({})", meta.join(", "))),
        (true, Some(m)) => Some(format!(": {m}")),
        (false, Some(m)) => Some(format!("({}): {m}", meta.join(", "))),
    }
}

/// Classifies non-2xx provider HTTP responses into typed retryable vs fatal errors,
/// parsing `Retry-After` seconds, detecting context-length overflow responses, and preserving
/// secret-safe structured JSON error diagnostics (`error.{type,code,param,message}`).
pub(crate) fn classify_http_error(
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> ProviderError {
    let retry_after = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
        .map(Duration::from_secs);

    let detail = extract_safe_http_error_detail(body);
    let with_detail = |base: String| match &detail {
        Some(suffix) if suffix.starts_with(':') => format!("{base}{suffix}"),
        Some(suffix) => format!("{base} {suffix}"),
        None => base,
    };

    let body_lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    if (status == 403 || status == 502)
        && let Ok(err_json) = serde_json::from_slice::<serde_json::Value>(body)
        && err_json.get("error").and_then(|v| v.as_str())
            == Some("policy_violation_outside_residency")
    {
        let msg = err_json
            .get("message")
            .and_then(|v| v.as_str())
            .map(sanitize_http_error_fragment)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                "upstream gateway refused response outside residency policy".to_owned()
            });
        return ProviderError {
            kind: ProviderErrorKind::PolicyViolationOutsideResidency {
                provider: "<gateway>".to_owned(),
            },
            http_status: Some(status),
            retry_after: None,
            safe_message: msg,
        };
    }
    if status == 402 {
        return ProviderError {
            kind: ProviderErrorKind::BudgetExhausted,
            http_status: Some(status),
            retry_after: None,
            safe_message: "upstream or gateway budget exhausted (HTTP 402)".to_owned(),
        };
    }
    if status == 401 || status == 403 {
        return ProviderError {
            kind: ProviderErrorKind::FatalAuthOrCredit,
            http_status: Some(status),
            retry_after: None,
            safe_message: with_detail(format!("upstream rejected request with HTTP {status}")),
        };
    }
    if status == 429 {
        return ProviderError {
            kind: ProviderErrorKind::TransientRateLimit,
            http_status: Some(status),
            retry_after: Some(retry_after.unwrap_or(Duration::from_secs(2))),
            safe_message: with_detail("upstream rate limit (HTTP 429)".to_owned()),
        };
    }
    if (status == 400 || status == 413 || status == 422)
        && (body_lower.contains("context_length")
            || body_lower.contains("context length")
            || body_lower.contains("maximum context")
            || body_lower.contains("prompt is too long")
            || body_lower.contains("too many tokens"))
    {
        return ProviderError {
            kind: ProviderErrorKind::ContextLengthExceeded,
            http_status: Some(status),
            retry_after: None,
            safe_message: with_detail(format!("context length exceeded (HTTP {status})")),
        };
    }
    if status >= 500 || status == 408 {
        return ProviderError {
            kind: ProviderErrorKind::TransientUpstream,
            http_status: Some(status),
            retry_after,
            safe_message: with_detail(format!("transient upstream error (HTTP {status})")),
        };
    }
    ProviderError {
        kind: ProviderErrorKind::MalformedResponse,
        http_status: Some(status),
        retry_after: None,
        safe_message: with_detail(format!("upstream rejected request with HTTP {status}")),
    }
}

// ---------------------------------------------------------------- prompt cache warming

/// Outcome returned by [`evaluate_cache_warm`] indicating whether a caller should
/// send a prompt-cache keepalive turn now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheWarmDecision {
    /// No keepalive turn is needed yet, or cache warming is disabled for the current state.
    Skip,
    /// The idle duration has reached the pre-expiry warming threshold for the configured TTL.
    WarmNow,
}

/// Evaluates whether a prompt cache should be warmed based on `policy`, `idle_for`, and `active_turn`.
///
/// Thresholds fire ahead of provider prefix TTL expiry:
/// - [`ActiveCacheRetention::Short`] (5-minute TTL) warms once `idle_for >= 4 minutes` (240 s).
/// - [`ActiveCacheRetention::Long`] (60-minute TTL) warms once `idle_for >= 50 minutes` (3,000 s).
///
/// Returns [`CacheWarmDecision::Skip`] when caching is disabled, warming is
/// [`CacheWarmingMode::Off`], or warming is [`CacheWarmingMode::Streaming`] while
/// `active_turn` is `false`.
///
/// # Examples
///
/// ```rust
/// use allen_model::provider::{ActiveCacheRetention, CachePolicy, CacheWarmingMode};
/// use allen_model::transports::{CacheWarmDecision, evaluate_cache_warm};
/// use std::time::Duration;
///
/// let policy = CachePolicy::Enabled {
///     retention: ActiveCacheRetention::Short,
///     warming: CacheWarmingMode::Streaming,
/// };
/// assert_eq!(
///     evaluate_cache_warm(policy, Duration::from_secs(240), true),
///     CacheWarmDecision::WarmNow
/// );
/// assert_eq!(
///     evaluate_cache_warm(policy, Duration::from_secs(240), false),
///     CacheWarmDecision::Skip
/// );
/// ```
#[must_use]
pub fn evaluate_cache_warm(
    policy: CachePolicy,
    idle_for: Duration,
    active_turn: bool,
) -> CacheWarmDecision {
    let CachePolicy::Enabled { retention, warming } = policy else {
        return CacheWarmDecision::Skip;
    };
    if warming == CacheWarmingMode::Off {
        return CacheWarmDecision::Skip;
    }
    if warming == CacheWarmingMode::Streaming && !active_turn {
        return CacheWarmDecision::Skip;
    }
    let threshold = match retention {
        ActiveCacheRetention::Short => Duration::from_secs(240),
        ActiveCacheRetention::Long => Duration::from_secs(3_000),
    };
    if idle_for >= threshold {
        CacheWarmDecision::WarmNow
    } else {
        CacheWarmDecision::Skip
    }
}

// ---------------------------------------------------------------- MultiProtocolHttpProvider

/// Streaming multi-protocol HTTP/1.1 + TLS [`ModelProvider`] supporting
/// [`WireProtocol::OpenAiCompletions`], [`WireProtocol::OpenAiResponses`],
/// [`WireProtocol::OpenAiCodexResponses`], [`WireProtocol::AnthropicMessages`], and
/// [`WireProtocol::GoogleGenerativeAi`].
///
/// When `buffer_until_verified` is enabled (the default) and a request carries
/// [`crate::provider::ResidencyPolicy::Enforced`], `MultiProtocolHttpProvider` buffers
/// streaming deltas (up to 1 MiB) until the answering provider metadata is verified
/// against the configured [`ProviderRegistry`]. Any residency refusal, missing provider,
/// or buffer overflow discards all buffered chunks, emits a [`StreamEvent::Error`], and
/// permanently halts this provider instance.
///
/// # Examples
///
/// ```rust
/// use allen_model::provider::{
///     HttpTimeouts, HttpUrl, ProviderRegistry, SecretString, StaticKeyProvider,
/// };
/// use allen_model::transports::MultiProtocolHttpProvider;
/// use std::sync::Arc;
///
/// let base_url = HttpUrl::try_new("https://api.anthropic.com").unwrap();
/// let key = SecretString::try_new("sk-ant-example").unwrap();
/// let provider = MultiProtocolHttpProvider::new(
///     "anthropic",
///     base_url,
///     Arc::new(StaticKeyProvider::new(key)),
/// )
/// .with_timeouts(HttpTimeouts::default())
/// .with_residency_registry(Arc::new(ProviderRegistry::default()));
///
/// assert!(provider.residency_refusal().is_none());
/// ```
pub struct MultiProtocolHttpProvider {
    base_url: HttpUrl,
    provider_name: String,
    credentials: Arc<dyn CredentialProvider>,
    timeouts: HttpTimeouts,
    residency_registry: Arc<ProviderRegistry>,
    buffer_until_verified: bool,
    residency_halt: Arc<Mutex<Option<String>>>,
}

impl MultiProtocolHttpProvider {
    /// Creates a streaming provider targeting `base_url` with default [`HttpTimeouts`],
    /// the built-in [`ProviderRegistry`], and `buffer_until_verified = true`.
    ///
    /// `provider_name` is passed to [`CredentialProvider::resolve_for`] and used in
    /// secret-safe error summaries and answering-provider fallback attribution.
    #[must_use]
    pub fn new(
        provider_name: impl Into<String>,
        base_url: HttpUrl,
        credentials: Arc<dyn CredentialProvider>,
    ) -> Self {
        Self {
            base_url,
            provider_name: provider_name.into(),
            credentials,
            timeouts: HttpTimeouts::default(),
            residency_registry: Arc::new(ProviderRegistry::default()),
            buffer_until_verified: true,
            residency_halt: Arc::new(Mutex::new(None)),
        }
    }

    /// Overrides the network timeouts and maximum response body cap for upstream requests.
    #[must_use]
    pub fn with_timeouts(mut self, timeouts: HttpTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Supplies a custom [`ProviderRegistry`] for answering-provider residency verification.
    #[must_use]
    pub fn with_residency_registry(mut self, registry: Arc<ProviderRegistry>) -> Self {
        self.residency_registry = registry;
        self
    }

    /// Enables or disables buffer-until-verified streaming residency enforcement.
    ///
    /// Enabled by default so zero deltas are emitted before residency verification under
    /// [`crate::provider::ResidencyPolicy::Enforced`].
    #[must_use]
    pub fn with_buffer_until_verified(mut self, enabled: bool) -> Self {
        self.buffer_until_verified = enabled;
        self
    }

    /// Returns the residency refusal reason if this provider instance was permanently halted.
    #[must_use]
    pub fn residency_refusal(&self) -> Option<String> {
        self.residency_halt
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl ModelProvider for MultiProtocolHttpProvider {
    fn stream(&self, request: CompletionRequest) -> BoxStream<'static, StreamEvent> {
        if let Some(reason) = self.residency_refusal() {
            return Box::pin(stream::once(async move {
                StreamEvent::Error(ProviderError {
                    kind: ProviderErrorKind::PolicyViolationOutsideResidency {
                        provider: "<halted>".to_owned(),
                    },
                    http_status: Some(502),
                    retry_after: None,
                    safe_message: format!(
                        "provider permanently halted by residency refusal: {reason}"
                    ),
                })
            }));
        }
        let base_url = self.base_url.clone();
        let provider_name = self.provider_name.clone();
        let credentials = Arc::clone(&self.credentials);
        let timeouts = self.timeouts;
        let residency_registry = Arc::clone(&self.residency_registry);
        let buffer_until_verified = self.buffer_until_verified;
        let residency_halt = Arc::clone(&self.residency_halt);
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            drive_protocol_stream(
                &provider_name,
                &base_url,
                &credentials,
                timeouts,
                &residency_registry,
                buffer_until_verified,
                &residency_halt,
                &request,
                tx,
            )
            .await;
        });
        Box::pin(stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|ev| (ev, rx))
        }))
    }
}

/// Maximum bytes buffered inside one incomplete SSE frame (pending line plus accumulated
/// `data:` lines before `\n\n`) to prevent unbounded memory growth on malformed streams.
const MAX_SSE_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Incremental SSE frame decoder that buffers partial TCP chunks and yields complete
/// `(Option<event_name>, data)` frames as soon as a blank line (`\n\n` / `\r\n\r\n`) arrives.
struct SseFrameDecoder {
    /// Raw byte buffer so multi-byte UTF-8 codepoints split across TCP chunks
    /// are decoded only after a complete `\n`-terminated line arrives.
    pending: Vec<u8>,
    cur_event: Option<String>,
    cur_data: Vec<String>,
    cur_data_bytes: usize,
}

impl SseFrameDecoder {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            cur_event: None,
            cur_data: Vec::new(),
            cur_data_bytes: 0,
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> Result<Vec<(Option<String>, String)>, ProviderError> {
        let mut frames = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            if let Some(nl) = rest.iter().position(|&b| b == b'\n') {
                let line_slice = &rest[..=nl];
                rest = &rest[nl + 1..];
                if self.pending.len().saturating_add(line_slice.len()) > MAX_SSE_FRAME_BYTES {
                    self.pending.clear();
                    self.cur_data.clear();
                    self.cur_data_bytes = 0;
                    return Err(ProviderError {
                        kind: ProviderErrorKind::MalformedResponse,
                        http_status: None,
                        retry_after: None,
                        safe_message: format!(
                            "SSE line exceeded maximum frame size ({MAX_SSE_FRAME_BYTES} bytes)"
                        ),
                    });
                }
                let raw_line_owned;
                let raw_bytes: &[u8] = if self.pending.is_empty() {
                    line_slice
                } else {
                    self.pending.extend_from_slice(line_slice);
                    raw_line_owned = std::mem::take(&mut self.pending);
                    &raw_line_owned
                };
                let raw_line = String::from_utf8_lossy(raw_bytes);
                let line = raw_line.trim_end_matches(['\r', '\n']);
                if line.is_empty() {
                    if !self.cur_data.is_empty() {
                        frames.push((self.cur_event.take(), self.cur_data.join("\n")));
                        self.cur_data.clear();
                        self.cur_data_bytes = 0;
                    } else {
                        self.cur_event = None;
                    }
                } else if let Some(ev) = line.strip_prefix("event:") {
                    self.cur_event = Some(ev.trim().to_owned());
                } else if let Some(d) = line.strip_prefix("data:") {
                    let trimmed = d.trim();
                    // Charge +1 per data line so repeated empty `data:\n` lines cannot grow
                    // `cur_data` without bound.
                    self.cur_data_bytes = self
                        .cur_data_bytes
                        .saturating_add(trimmed.len().saturating_add(1));
                    if self.cur_data_bytes > MAX_SSE_FRAME_BYTES {
                        self.pending.clear();
                        self.cur_data.clear();
                        self.cur_data_bytes = 0;
                        return Err(ProviderError {
                            kind: ProviderErrorKind::MalformedResponse,
                            http_status: None,
                            retry_after: None,
                            safe_message: format!(
                                "SSE event exceeded maximum frame size ({MAX_SSE_FRAME_BYTES} bytes)"
                            ),
                        });
                    }
                    self.cur_data.push(trimmed.to_owned());
                }
            } else {
                if self.pending.len().saturating_add(rest.len()) > MAX_SSE_FRAME_BYTES {
                    self.pending.clear();
                    self.cur_data.clear();
                    self.cur_data_bytes = 0;
                    return Err(ProviderError {
                        kind: ProviderErrorKind::MalformedResponse,
                        http_status: None,
                        retry_after: None,
                        safe_message: format!(
                            "unterminated SSE line exceeded maximum frame size ({MAX_SSE_FRAME_BYTES} bytes)"
                        ),
                    });
                }
                self.pending.extend_from_slice(rest);
                break;
            }
        }
        Ok(frames)
    }

    fn finish(&mut self) -> Vec<(Option<String>, String)> {
        let mut frames = Vec::new();
        if !self.pending.is_empty() {
            let tail_bytes = std::mem::take(&mut self.pending);
            let tail = String::from_utf8_lossy(&tail_bytes);
            let line = tail.trim_end_matches(['\r', '\n']);
            if let Some(d) = line.strip_prefix("data:") {
                self.cur_data.push(d.trim().to_owned());
            }
        }
        if !self.cur_data.is_empty() {
            frames.push((self.cur_event.take(), self.cur_data.join("\n")));
            self.cur_data.clear();
            self.cur_data_bytes = 0;
        }
        frames
    }
}

async fn next_chunk_or_closed(
    resp: &mut HttpResponseStream,
    tx: &mpsc::Sender<StreamEvent>,
) -> Option<Result<Option<Vec<u8>>, String>> {
    tokio::select! {
        biased;
        _ = tx.closed() => None,
        res = resp.next_chunk() => Some(res.map_err(|e| e.to_string())),
    }
}

fn record_residency_halt(halt: &Mutex<Option<String>>, message: &str) {
    let mut guard = halt.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(message.to_owned());
    }
}

fn stream_event_approx_bytes(ev: &StreamEvent) -> usize {
    match ev {
        StreamEvent::TextDelta(s) | StreamEvent::ThinkingDelta(s) => s.len(),
        StreamEvent::ToolCallDelta {
            id,
            name,
            arguments_delta,
            ..
        } => {
            id.as_ref().map_or(0, String::len)
                + name.as_ref().map_or(0, String::len)
                + arguments_delta.len()
        }
        _ => 0,
    }
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(
    feature = "http",
    tracing::instrument(
        name = "allen_model.stream",
        skip_all,
        fields(provider = provider_name, model = %request.model_id, protocol = ?request.protocol)
    )
)]
async fn drive_protocol_stream(
    provider_name: &str,
    base_url: &HttpUrl,
    credentials: &Arc<dyn CredentialProvider>,
    timeouts: HttpTimeouts,
    residency_registry: &ProviderRegistry,
    buffer_until_verified: bool,
    residency_halt: &Mutex<Option<String>>,
    request: &CompletionRequest,
    tx: mpsc::Sender<StreamEvent>,
) {
    let auth = match credentials
        .resolve_for(provider_name, &request.model_id)
        .await
    {
        Ok(a) => a,
        Err(err) => {
            let _ = tx.send(StreamEvent::Error(err)).await;
            return;
        }
    };

    let make_static_header = |name: &str, value: &str| {
        HeaderPair::try_new(name, value).map_err(|e| ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: None,
            retry_after: None,
            safe_message: format!("invalid request header {name}: {e}"),
        })
    };
    let make_auth_header = |name: &str, value: String| {
        HeaderPair::try_new(name, value).map_err(|_| ProviderError {
            kind: ProviderErrorKind::FatalAuthOrCredit,
            http_status: None,
            retry_after: None,
            safe_message: "credential contains invalid HTTP header characters".to_owned(),
        })
    };
    let join_endpoint = |suffix: &str| {
        base_url.join_path(suffix).map_err(|e| ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: None,
            retry_after: None,
            safe_message: format!("invalid provider endpoint URL: {e}"),
        })
    };

    let origin = reasoning_origin(provider_name, base_url.as_str(), request);
    let built: Result<(HttpUrl, Vec<HeaderPair>, Vec<u8>), ProviderError> = match request.protocol {
        WireProtocol::OpenAiCompletions => (|| {
            let payload = build_openai_completions_body_for_provider(provider_name, request, true);
            let mut hdrs = vec![
                make_static_header("Content-Type", "application/json")?,
                make_static_header("Accept", "text/event-stream")?,
                make_auth_header(
                    "Authorization",
                    format!("Bearer {}", auth.bearer_or_api_key.expose_secret()),
                )?,
            ];
            hdrs.extend(auth.extra_headers);
            Ok((
                join_endpoint("/chat/completions")?,
                hdrs,
                serde_json::to_vec(&payload).unwrap_or_default(),
            ))
        })(),
        WireProtocol::OpenAiResponses => (|| {
            let payload =
                build_openai_responses_body_for_provider(provider_name, request, &origin, true);
            let mut hdrs = vec![
                make_static_header("Content-Type", "application/json")?,
                make_static_header("Accept", "text/event-stream")?,
                make_auth_header(
                    "Authorization",
                    format!("Bearer {}", auth.bearer_or_api_key.expose_secret()),
                )?,
            ];
            hdrs.extend(auth.extra_headers);
            Ok((
                join_endpoint("/responses")?,
                hdrs,
                serde_json::to_vec(&payload).unwrap_or_default(),
            ))
        })(),
        WireProtocol::OpenAiCodexResponses => (|| {
            let payload = build_openai_codex_responses_body(request, &origin);
            let mut hdrs = vec![
                make_static_header("Content-Type", "application/json")?,
                make_static_header("Accept", "text/event-stream")?,
                make_auth_header(
                    "Authorization",
                    format!("Bearer {}", auth.bearer_or_api_key.expose_secret()),
                )?,
                make_static_header("OpenAI-Beta", "responses=experimental")?,
                make_static_header("originator", "codex_cli_rs")?,
            ];
            hdrs.extend(auth.extra_headers);
            let has_account_id = hdrs
                .iter()
                .any(|h| h.name().eq_ignore_ascii_case("chatgpt-account-id"));
            if !has_account_id
                && let Some(account_id) =
                    extract_jwt_chatgpt_account_id(auth.bearer_or_api_key.expose_secret())
                && let Ok(pair) = HeaderPair::try_new("chatgpt-account-id", account_id)
            {
                hdrs.push(pair);
            }
            if let Some(sid) = request
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && let Ok(pair) = HeaderPair::try_new("session_id", sid)
            {
                hdrs.push(pair);
            }
            let endpoint_suffix = if base_url.as_str().trim_end_matches('/').ends_with("/codex") {
                "/responses"
            } else {
                "/codex/responses"
            };
            Ok((
                join_endpoint(endpoint_suffix)?,
                hdrs,
                serde_json::to_vec(&payload).unwrap_or_default(),
            ))
        })(),
        WireProtocol::AnthropicMessages => (|| {
            let payload = build_anthropic_messages_body(request, true);
            let mut hdrs = vec![
                make_static_header("Content-Type", "application/json")?,
                make_static_header("Accept", "text/event-stream")?,
                make_auth_header(
                    "x-api-key",
                    auth.bearer_or_api_key.expose_secret().to_owned(),
                )?,
                make_static_header("anthropic-version", "2023-06-01")?,
            ];
            hdrs.extend(auth.extra_headers);
            Ok((
                join_endpoint("/v1/messages")?,
                hdrs,
                serde_json::to_vec(&payload).unwrap_or_default(),
            ))
        })(),
        WireProtocol::GoogleGenerativeAi => (|| {
            let payload = build_google_genai_body(request);
            let mut hdrs = vec![
                make_static_header("Content-Type", "application/json")?,
                make_auth_header(
                    "x-goog-api-key",
                    auth.bearer_or_api_key.expose_secret().to_owned(),
                )?,
            ];
            hdrs.extend(auth.extra_headers);
            Ok((
                join_endpoint(&format!("/models/{}:generateContent", request.model_id))?,
                hdrs,
                serde_json::to_vec(&payload).unwrap_or_default(),
            ))
        })(),
    };
    let (url, headers, body_bytes) = match built {
        Ok(parts) => parts,
        Err(err) => {
            let _ = tx.send(StreamEvent::Error(err)).await;
            return;
        }
    };

    let mut resp_stream = match tokio::select! {
        biased;
        _ = tx.closed() => return,
        res = open_http_stream_with_timeouts(&url, "POST", &headers, &body_bytes, timeouts) => res,
    } {
        Ok(s) => s,
        Err(err) => {
            let _ = tx
                .send(StreamEvent::Error(ProviderError {
                    kind: ProviderErrorKind::TransientUpstream,
                    http_status: None,
                    retry_after: None,
                    safe_message: err.into_message(),
                }))
                .await;
            return;
        }
    };

    if !(200..300).contains(&resp_stream.status) {
        let status = resp_stream.status;
        let resp_headers = resp_stream.headers.clone();
        let resp_body = resp_stream.read_all().await.unwrap_or_default();
        let mut err = classify_http_error(status, &resp_headers, &resp_body);
        let answer_reasoned = || {
            matches!(
                request.protocol,
                WireProtocol::OpenAiResponses | WireProtocol::OpenAiCodexResponses
            ) && serde_json::from_slice(&resp_body).is_ok_and(|body| holds_reasoning(&body))
        };
        if carries_reasoning(request) || answer_reasoned() {
            err = withhold_error_text(err);
        }
        if err.kind.is_residency_refusal() {
            record_residency_halt(residency_halt, &err.safe_message);
        }
        let _ = tx.send(StreamEvent::Error(err)).await;
        return;
    }

    let is_sse = resp_stream.is_sse();
    match (request.protocol, is_sse) {
        (WireProtocol::OpenAiCompletions, true) => {
            stream_openai_completions_live(
                provider_name,
                residency_registry,
                buffer_until_verified,
                residency_halt,
                request,
                &mut resp_stream,
                &tx,
            )
            .await;
        }
        (WireProtocol::OpenAiResponses | WireProtocol::OpenAiCodexResponses, true) => {
            stream_openai_responses_live(
                provider_name,
                residency_registry,
                residency_halt,
                request,
                &origin,
                &mut resp_stream,
                &tx,
            )
            .await;
        }
        (WireProtocol::AnthropicMessages, true) => {
            stream_anthropic_live(
                provider_name,
                residency_registry,
                residency_halt,
                request,
                &mut resp_stream,
                &tx,
            )
            .await;
        }
        _ => {
            let resp_body = match tokio::select! {
                biased;
                _ = tx.closed() => return,
                res = resp_stream.read_all() => res,
            } {
                Ok(b) => b,
                Err(err) => {
                    let _ = tx
                        .send(StreamEvent::Error(ProviderError {
                            kind: ProviderErrorKind::TransientUpstream,
                            http_status: None,
                            retry_after: None,
                            safe_message: err.to_string(),
                        }))
                        .await;
                    return;
                }
            };
            let parsed = match request.protocol {
                WireProtocol::OpenAiCompletions => {
                    parse_openai_completions_json(&resp_body, &request.model_id)
                }
                WireProtocol::OpenAiResponses | WireProtocol::OpenAiCodexResponses => {
                    parse_openai_responses_sse(&resp_body, &request.model_id, &origin).map_err(
                        |err| {
                            if carries_reasoning(request) {
                                withhold_error_text(err)
                            } else {
                                err
                            }
                        },
                    )
                }
                WireProtocol::AnthropicMessages => {
                    parse_anthropic_sse(&resp_body, &request.model_id)
                }
                WireProtocol::GoogleGenerativeAi => {
                    parse_google_genai_json(&resp_body, &request.model_id)
                }
            };
            match parsed {
                Ok((events, mut resp)) => {
                    let strict_openai_residency = request.protocol
                        == WireProtocol::OpenAiCompletions
                        && request.policy.residency.is_enforced()
                        && buffer_until_verified;
                    if resp.answering_provider.is_none() && !strict_openai_residency {
                        resp.answering_provider = Some(provider_name.to_owned());
                    }
                    if let Err(err) = request.policy.verify_answering_provider_with_registry(
                        resp.answering_provider.as_deref(),
                        residency_registry,
                    ) {
                        record_residency_halt(residency_halt, &err.safe_message);
                        let _ = tx.send(StreamEvent::Error(err.into())).await;
                        return;
                    }
                    for ev in events {
                        if tx.send(ev).await.is_err() {
                            return;
                        }
                    }
                    let _ = tx.send(StreamEvent::Done(resp)).await;
                }
                Err(err) => {
                    let _ = tx.send(StreamEvent::Error(err)).await;
                }
            }
        }
    }
}

// ---------------------------------------------------------------- SSE & JSON parsers

fn parse_sse_frames(body: &[u8]) -> Vec<(Option<String>, String)> {
    let text = String::from_utf8_lossy(body);
    let mut frames = Vec::new();
    let mut cur_event: Option<String> = None;
    let mut cur_data: Vec<String> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if !cur_data.is_empty() {
                frames.push((cur_event.take(), cur_data.join("\n")));
                cur_data.clear();
            } else {
                cur_event = None;
            }
            continue;
        }
        if let Some(ev) = line.strip_prefix("event:") {
            cur_event = Some(ev.trim().to_owned());
        } else if let Some(d) = line.strip_prefix("data:") {
            cur_data.push(d.trim().to_owned());
        }
    }
    if !cur_data.is_empty() {
        frames.push((cur_event, cur_data.join("\n")));
    }
    frames
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{
        Message, ProviderPolicy, Role, SecretString, StaticKeyProvider, StopReason,
    };
    use allen_types::money::{MicroUsd, ModelPricing, TokenUsage};
    use allen_types::session::{ContentBlock, ThinkingLevel};
    use futures_util::StreamExt;
    use std::num::NonZeroU32;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_server(
        content_type: &'static str,
        body: &'static str,
    ) -> (HttpUrl, tokio::task::JoinHandle<()>) {
        spawn_mock_response("200 OK", content_type, body.to_owned()).await
    }

    async fn spawn_mock_response(
        status: &'static str,
        content_type: &'static str,
        body: String,
    ) -> (HttpUrl, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = s.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if req_buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            }
        });
        (HttpUrl::try_new(format!("http://{addr}")).unwrap(), handle)
    }

    fn base_request(protocol: WireProtocol, model: &str) -> CompletionRequest {
        CompletionRequest {
            request_id: "req-1".into(),
            session_id: Some("sess-1".into()),
            model_id: model.into(),
            protocol,
            messages: vec![Message {
                role: Role::User,
                content: vec![ContentBlock::text("Hello")],
            }],
            tools: vec![],
            max_output_tokens: NonZeroU32::new(256),
            temperature: None,
            thinking_level: ThinkingLevel::Off,
            response_format: None,
            policy: ProviderPolicy::default(),
        }
    }

    fn test_key(raw: &str) -> Arc<dyn CredentialProvider> {
        Arc::new(StaticKeyProvider::new(SecretString::try_new(raw).unwrap()))
    }

    #[tokio::test]
    async fn streams_openai_completions_responses_anthropic_and_google_wire_protocols() {
        // 1. OpenAI Completions SSE (text + tool call + usage)
        let oai_sse = concat!(
            "data: {\"id\":\"c1\",\"model\":\"gpt-4.1\",\"choices\":[{\"delta\":{\"content\":\"Hi \"}}]}\n\n",
            "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"a.rs\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: {\"id\":\"c1\",\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n",
            "data: [DONE]\n\n"
        );
        let (url, h1) = spawn_mock_server("text/event-stream", oai_sse).await;
        let prov = MultiProtocolHttpProvider::new("openai", url, test_key("sk"));
        let evs: Vec<_> = prov
            .stream(base_request(WireProtocol::OpenAiCompletions, "gpt-4.1"))
            .collect()
            .await;
        let done = evs
            .iter()
            .find_map(|e| match e {
                StreamEvent::Done(r) => Some(r),
                _ => None,
            })
            .expect("openai done");
        assert_eq!(done.stop_reason, StopReason::ToolUse);
        assert_eq!(done.usage.input_tokens, 10);
        h1.abort();

        // 2. OpenAI Responses SSE
        let resp_sse = concat!(
            "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Hello Responses\"}\n\n",
            "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5\",\"usage\":{\"input_tokens\":12,\"output_tokens\":4}}}\n\n"
        );
        let (url2, h2) = spawn_mock_server("text/event-stream", resp_sse).await;
        let prov2 = MultiProtocolHttpProvider::new("openai", url2, test_key("sk"));
        let evs2: Vec<_> = prov2
            .stream(base_request(WireProtocol::OpenAiResponses, "gpt-5"))
            .collect()
            .await;
        let done2 = evs2
            .iter()
            .find_map(|e| match e {
                StreamEvent::Done(r) => Some(r),
                _ => None,
            })
            .expect("responses done");
        assert_eq!(done2.text(), "Hello Responses");
        assert_eq!(done2.usage.output_tokens, 4);
        h2.abort();

        // 3. Anthropic Messages SSE with thinking + signature + tool_use
        let ant_sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":20,\"cache_read_input_tokens\":5}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"checking...\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig-xyz\"}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"ls\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\".\\\"}\"}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":9}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        let (url3, h3) = spawn_mock_server("text/event-stream", ant_sse).await;
        let prov3 = MultiProtocolHttpProvider::new("anthropic", url3, test_key("sk"));
        let evs3: Vec<_> = prov3
            .stream(base_request(
                WireProtocol::AnthropicMessages,
                "claude-sonnet-4-5",
            ))
            .collect()
            .await;
        let done3 = evs3
            .iter()
            .find_map(|e| match e {
                StreamEvent::Done(r) => Some(r),
                _ => None,
            })
            .expect("anthropic done");
        assert_eq!(done3.stop_reason, StopReason::ToolUse);
        assert!(done3.content.iter().any(|b| matches!(
            b,
            ContentBlock::Thinking { signature: Some(s), .. } if s == "sig-xyz"
        )));
        h3.abort();

        // 4. Google Generative AI
        let google_json = r#"{"candidates":[{"content":{"parts":[{"text":"Gemini ok"},{"functionCall":{"name":"read","args":{"path":"README.md"}}}]}}],"usageMetadata":{"promptTokenCount":15,"candidatesTokenCount":6}}"#;
        let (url4, h4) = spawn_mock_server("application/json", google_json).await;
        let prov4 = MultiProtocolHttpProvider::new("google", url4, test_key("gk"));
        let evs4: Vec<_> = prov4
            .stream(base_request(
                WireProtocol::GoogleGenerativeAi,
                "gemini-2.5-pro",
            ))
            .collect()
            .await;
        let done4 = evs4
            .iter()
            .find_map(|e| match e {
                StreamEvent::Done(r) => Some(r),
                _ => None,
            })
            .expect("google done");
        assert_eq!(done4.stop_reason, StopReason::ToolUse);
        assert_eq!(done4.text(), "Gemini ok");
        h4.abort();
    }

    #[tokio::test]
    async fn explicit_unknown_and_incomplete_finish_metadata_is_not_natural_stop() {
        // Compare the buffered parser and the actual HTTP streaming path for
        // the local-compatible Completions dialect. A final [DONE] marker
        // alone proves stream termination, not natural answer completion.
        for (finish, expected) in [
            (Some("stop"), StopReason::Stop),
            (Some("length"), StopReason::Length),
            (Some("content_filter"), StopReason::Aborted),
            (Some("unknown_vendor_status"), StopReason::Aborted),
            (None, StopReason::Aborted),
        ] {
            let frame = serde_json::json!({"choices":[{"delta":{"content":"Partial or complete"},"finish_reason":finish}]});
            let sse = format!("data: {frame}\n\ndata: [DONE]\n\n");
            let (_, buffered) = parse_openai_completions_sse(sse.as_bytes(), "gpt-4o").unwrap();
            assert_eq!(buffered.stop_reason, expected);
            let json_body = serde_json::json!({"choices":[{"message":{"content":"Partial or complete"},"finish_reason":finish}]});
            let (_, json) =
                parse_openai_completions_json(json_body.to_string().as_bytes(), "gpt-4o").unwrap();
            assert_eq!(json.stop_reason, expected);
            let (url, server) = spawn_mock_response("200 OK", "text/event-stream", sse).await;
            let provider = MultiProtocolHttpProvider::new("openai", url, test_key("sk"));
            let events: Vec<_> = provider
                .stream(base_request(WireProtocol::OpenAiCompletions, "gpt-4o"))
                .collect()
                .await;
            let answer = events
                .iter()
                .find_map(|e| {
                    if let StreamEvent::Done(answer) = e {
                        Some(answer)
                    } else {
                        None
                    }
                })
                .expect("live reply");
            assert_eq!(answer.stop_reason, expected);
            assert_eq!(answer.text(), "Partial or complete");
            server.abort();
        }
        // Anthropic explicit natural, length and unknown statuses.
        for (finish, expected) in [
            (Some("end_turn"), StopReason::Stop),
            (Some("max_tokens"), StopReason::Length),
            (Some("refusal"), StopReason::Aborted),
            (Some("pause_turn"), StopReason::Aborted),
            (None, StopReason::Aborted),
        ] {
            let delta = serde_json::json!({"type":"message_delta","delta":{"stop_reason":finish}});
            let start =
                serde_json::json!({"type":"message_start","message":{"model":"claude-sonnet-4-5"}});
            let content = serde_json::json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":"Visible"}});
            let end = serde_json::json!({"type":"message_stop"});
            let sse = format!(
                "event: message_start\ndata: {start}\n\nevent: content_block_start\ndata: {content}\n\nevent: message_delta\ndata: {delta}\n\nevent: message_stop\ndata: {end}\n\n"
            );
            assert_eq!(
                parse_anthropic_sse(sse.as_bytes(), "claude-sonnet-4-5")
                    .unwrap()
                    .1
                    .stop_reason,
                expected
            );
            let (url, server) = spawn_mock_response("200 OK", "text/event-stream", sse).await;
            let provider = MultiProtocolHttpProvider::new("anthropic", url, test_key("sk"));
            let events: Vec<_> = provider
                .stream(base_request(
                    WireProtocol::AnthropicMessages,
                    "claude-sonnet-4-5",
                ))
                .collect()
                .await;
            assert_eq!(
                events.iter().find_map(|e| if let StreamEvent::Done(a) = e {
                    Some(a.stop_reason)
                } else {
                    None
                }),
                Some(expected)
            );
            server.abort();
        }
        // Google JSON and both Responses dialects preserve incomplete status.
        for (finish, expected) in [
            (Some("STOP"), StopReason::Stop),
            (Some("MAX_TOKENS"), StopReason::Length),
            (Some("SAFETY"), StopReason::Aborted),
            (None, StopReason::Aborted),
        ] {
            let body=serde_json::json!({"candidates":[{"content":{"parts":[{"text":"Visible"}]},"finishReason":finish}]}).to_string();
            assert_eq!(
                parse_google_genai_json(body.as_bytes(), "gemini-2.5-pro")
                    .unwrap()
                    .1
                    .stop_reason,
                expected
            );
            let (url, server) = spawn_mock_response("200 OK", "application/json", body).await;
            let provider = MultiProtocolHttpProvider::new("google", url, test_key("sk"));
            let events: Vec<_> = provider
                .stream(base_request(
                    WireProtocol::GoogleGenerativeAi,
                    "gemini-2.5-pro",
                ))
                .collect()
                .await;
            assert_eq!(
                events.iter().find_map(|e| if let StreamEvent::Done(a) = e {
                    Some(a.stop_reason)
                } else {
                    None
                }),
                Some(expected)
            );
            server.abort();
        }
        for (event, status, reason, expected) in [
            ("response.completed", "completed", None, StopReason::Stop),
            ("response.done", "paused", None, StopReason::Aborted),
            (
                "response.incomplete",
                "incomplete",
                Some("max_output_tokens"),
                StopReason::Length,
            ),
            (
                "response.incomplete",
                "incomplete",
                Some("content_filter"),
                StopReason::Aborted,
            ),
            (
                "response.done",
                "unknown_vendor_status",
                None,
                StopReason::Aborted,
            ),
        ] {
            let final_frame = serde_json::json!({"type":event,"response":{"status":status,"incomplete_details":{"reason":reason}}});
            let delta = serde_json::json!({"type":"response.output_text.delta","delta":"Visible"});
            let sse = format!(
                "event: response.output_text.delta\ndata: {delta}\n\nevent: {event}\ndata: {final_frame}\n\n"
            );
            assert_eq!(
                parse_openai_responses_sse(sse.as_bytes(), "gpt-5", "fixture")
                    .unwrap()
                    .1
                    .stop_reason,
                expected
            );
            for (name, protocol) in [
                ("openai", WireProtocol::OpenAiResponses),
                ("openai-codex", WireProtocol::OpenAiCodexResponses),
            ] {
                let (url, server) =
                    spawn_mock_response("200 OK", "text/event-stream", sse.clone()).await;
                let provider = MultiProtocolHttpProvider::new(name, url, test_key("sk"));
                let events: Vec<_> = provider
                    .stream(base_request(protocol, "gpt-5"))
                    .collect()
                    .await;
                assert_eq!(
                    events.iter().find_map(|e| if let StreamEvent::Done(a) = e {
                        Some(a.stop_reason)
                    } else {
                        None
                    }),
                    Some(expected),
                    "{name} {event}"
                );
                server.abort();
            }
        }
    }

    #[tokio::test]
    async fn responses_transport_done_marker_without_natural_status_is_incomplete() {
        let delta = serde_json::json!({"type":"response.output_text.delta","delta":"Partial text"});
        for (event, status, expected) in [
            (None, None, StopReason::Aborted),
            (Some("response.done"), None, StopReason::Aborted),
            (Some("response.done"), Some("completed"), StopReason::Stop),
            (Some("response.completed"), None, StopReason::Stop),
            (
                Some("response.completed"),
                Some("incomplete"),
                StopReason::Aborted,
            ),
        ] {
            let mut sse = format!("event: response.output_text.delta\ndata: {delta}\n\n");
            if let Some(event) = event {
                let mut response = serde_json::json!({});
                if let Some(status) = status {
                    response["status"] = serde_json::json!(status);
                }
                let final_frame = serde_json::json!({"type":event,"response":response});
                sse.push_str(&format!("event: {event}\ndata: {final_frame}\n\n"));
            }
            sse.push_str("data: [DONE]\n\n");
            let buffered = parse_openai_responses_sse(sse.as_bytes(), "gpt-5", "fixture")
                .unwrap()
                .1;
            assert_eq!(buffered.stop_reason, expected);
            assert_eq!(buffered.text(), "Partial text");
            for (name, protocol) in [
                ("openai", WireProtocol::OpenAiResponses),
                ("openai-codex", WireProtocol::OpenAiCodexResponses),
            ] {
                let (url, server) =
                    spawn_mock_response("200 OK", "text/event-stream", sse.clone()).await;
                let provider = MultiProtocolHttpProvider::new(name, url, test_key("sk"));
                let events: Vec<_> = provider
                    .stream(base_request(protocol, "gpt-5"))
                    .collect()
                    .await;
                let done = events
                    .iter()
                    .find_map(|e| {
                        if let StreamEvent::Done(answer) = e {
                            Some(answer)
                        } else {
                            None
                        }
                    })
                    .expect("response");
                assert_eq!(done.stop_reason, expected, "{name} {event:?} {status:?}");
                assert_eq!(done.text(), "Partial text");
                server.abort();
            }
        }
    }

    #[tokio::test]
    async fn completions_preserves_tools_without_finish_reason_and_rejects_explicit_failure() {
        let tool = serde_json::json!({"index":0,"id":"call_0","type":"function","function":{"name":"lookup","arguments":"{}"}});
        for (finish, has_tools, refusal, expected) in [
            (None, true, false, StopReason::ToolUse),
            (
                Some(serde_json::Value::Null),
                true,
                false,
                StopReason::ToolUse,
            ),
            (
                Some(serde_json::json!("stop")),
                true,
                false,
                StopReason::ToolUse,
            ),
            (
                Some(serde_json::json!("tool_calls")),
                true,
                false,
                StopReason::ToolUse,
            ),
            (
                Some(serde_json::json!("length")),
                true,
                false,
                StopReason::Length,
            ),
            (
                Some(serde_json::json!("content_filter")),
                true,
                false,
                StopReason::Aborted,
            ),
            (
                Some(serde_json::json!("unknown")),
                true,
                false,
                StopReason::Aborted,
            ),
            (Some(serde_json::json!(7)), true, false, StopReason::Aborted),
            (
                Some(serde_json::json!("stop")),
                true,
                true,
                StopReason::Aborted,
            ),
            (
                Some(serde_json::json!("stop")),
                false,
                true,
                StopReason::Aborted,
            ),
            (None, false, false, StopReason::Aborted),
        ] {
            let mut message = serde_json::json!({"content":"Available text"});
            if has_tools {
                message["tool_calls"] = serde_json::json!([tool.clone()]);
            }
            if refusal {
                message["refusal"] = serde_json::json!("Cannot comply");
            }
            let mut choice = serde_json::json!({"message":message.clone()});
            if let Some(value) = &finish {
                choice["finish_reason"] = value.clone();
            }
            let json = serde_json::json!({"choices":[choice]}).to_string();
            // Terminal metadata may be omitted or arrive in a separate frame.
            let delta = serde_json::json!({"choices":[{"delta":message,"finish_reason":null}]});
            let mut sse = format!("data: {delta}\n\n");
            if let Some(value) = &finish {
                let terminal = serde_json::json!({"choices":[{"delta":{},"finish_reason":value}]});
                sse.push_str(&format!("data: {terminal}\n\n"));
            }
            sse.push_str("data: [DONE]\n\n");
            for answer in [
                parse_openai_completions_sse(sse.as_bytes(), "fixture")
                    .unwrap()
                    .1,
                parse_openai_completions_json(json.as_bytes(), "fixture")
                    .unwrap()
                    .1,
            ] {
                assert_eq!(
                    answer.stop_reason, expected,
                    "{finish:?} {has_tools} {refusal}"
                );
                assert_eq!(answer.text(), "Available text");
                assert_eq!(
                    answer
                        .content
                        .iter()
                        .any(|b| matches!(b, ContentBlock::ToolCall { .. })),
                    has_tools
                );
            }
            for (mime, body) in [("text/event-stream", sse), ("application/json", json)] {
                let (url, server) = spawn_mock_response("200 OK", mime, body).await;
                let provider = MultiProtocolHttpProvider::new("openai", url, test_key("sk"));
                let events: Vec<_> = provider
                    .stream(base_request(WireProtocol::OpenAiCompletions, "fixture"))
                    .collect()
                    .await;
                let answer = events
                    .iter()
                    .find_map(|e| {
                        if let StreamEvent::Done(a) = e {
                            Some(a)
                        } else {
                            None
                        }
                    })
                    .expect("live reply");
                assert_eq!(
                    answer.stop_reason, expected,
                    "{mime} {finish:?} {has_tools} {refusal}"
                );
                assert_eq!(answer.text(), "Available text");
                assert_eq!(
                    answer
                        .content
                        .iter()
                        .any(|b| matches!(b, ContentBlock::ToolCall { .. })),
                    has_tools
                );
                server.abort();
            }
        }
    }

    #[tokio::test]
    async fn contradictory_completion_finish_frames_cannot_revive_aborted_response() {
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Partial\"},\"finish_reason\":\"content_filter\"}]}\n\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let answer = parse_openai_completions_sse(sse.as_bytes(), "fixture")
            .unwrap()
            .1;
        assert_eq!(answer.stop_reason, StopReason::Aborted);
        assert_eq!(answer.text(), "Partial");
        let (url, server) =
            spawn_mock_response("200 OK", "text/event-stream", sse.to_owned()).await;
        let provider = MultiProtocolHttpProvider::new("openai", url, test_key("sk"));
        let events: Vec<_> = provider
            .stream(base_request(WireProtocol::OpenAiCompletions, "fixture"))
            .collect()
            .await;
        assert_eq!(
            events.iter().find_map(|e| if let StreamEvent::Done(a) = e {
                Some(a.stop_reason)
            } else {
                None
            }),
            Some(StopReason::Aborted)
        );
        server.abort();
    }

    #[tokio::test]
    async fn anthropic_multiple_deltas_preserve_terminal_classification() {
        use serde_json::json;
        for (reasons, expected) in [
            (
                vec![json!("end_turn"), json!(null), json!("end_turn")],
                StopReason::Stop,
            ),
            (
                vec![json!("tool_use"), json!("tool_use")],
                StopReason::ToolUse,
            ),
            (vec![json!("max_tokens"), json!(null)], StopReason::Length),
            (
                vec![json!("refusal"), json!("end_turn")],
                StopReason::Aborted,
            ),
            (
                vec![json!("end_turn"), json!("unknown")],
                StopReason::Aborted,
            ),
            (
                vec![json!("tool_use"), json!(42), json!("tool_use")],
                StopReason::Aborted,
            ),
            (
                vec![json!("end_turn"), json!("max_tokens")],
                StopReason::Aborted,
            ),
            (
                vec![json!("unknown"), json!("tool_use")],
                StopReason::Aborted,
            ),
        ] {
            let start =
                json!({"type":"message_start","message":{"model":"fixture","stop_reason":null}});
            let content = json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}});
            let mut sse = format!(
                "event: message_start\ndata: {start}\n\nevent: content_block_start\ndata: {content}\n\n"
            );
            let text = json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Available"}});
            sse.push_str(&format!("event: content_block_delta\ndata: {text}\n\nevent: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n"));
            for reason in reasons {
                let delta = json!({"type":"message_delta","delta":{"stop_reason":reason}});
                sse.push_str(&format!("event: message_delta\ndata: {delta}\n\n"));
            }
            let usage = json!({"type":"message_delta","delta":{},"usage":{"output_tokens":7}});
            sse.push_str(&format!("event: message_delta\ndata: {usage}\n\nevent: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"));
            let parsed = parse_anthropic_sse(sse.as_bytes(), "fixture").unwrap().1;
            assert_eq!(parsed.stop_reason, expected);
            assert_eq!(parsed.text(), "Available");
            assert_eq!(parsed.usage.output_tokens, 7);
            let (url, server) = spawn_mock_response("200 OK", "text/event-stream", sse).await;
            let provider = MultiProtocolHttpProvider::new("anthropic", url, test_key("sk"));
            let events: Vec<_> = provider
                .stream(base_request(WireProtocol::AnthropicMessages, "fixture"))
                .collect()
                .await;
            let done = events
                .iter()
                .find_map(|e| {
                    if let StreamEvent::Done(a) = e {
                        Some(a)
                    } else {
                        None
                    }
                })
                .expect("Anthropic terminal response");
            assert_eq!(done.stop_reason, expected);
            assert_eq!(done.usage.output_tokens, 7);
            server.abort();
        }
    }

    #[tokio::test]
    async fn responses_refusal_is_aborted_even_when_response_completed() {
        let delta =
            serde_json::json!({"type":"response.output_text.delta","delta":"Available text"});
        for (refusal_event, refusal_output) in
            [(true, false), (false, true), (true, true), (false, false)]
        {
            let mut sse = format!("event: response.output_text.delta\ndata: {delta}\n\n");
            if refusal_event {
                let refusal =
                    serde_json::json!({"type":"response.refusal.delta","delta":"Cannot comply"});
                sse.push_str(&format!(
                    "event: response.refusal.delta\ndata: {refusal}\n\n"
                ));
            }
            let mut response = serde_json::json!({"status":"completed"});
            if refusal_output {
                response["output"] = serde_json::json!([{"type":"message","content":[{"type":"refusal","refusal":"Cannot comply"}]}]);
            }
            let frame = serde_json::json!({"type":"response.completed","response":response});
            sse.push_str(&format!("event: response.completed\ndata: {frame}\n\n"));
            let expected = if refusal_event || refusal_output {
                StopReason::Aborted
            } else {
                StopReason::Stop
            };
            let answer = parse_openai_responses_sse(sse.as_bytes(), "fixture", "fixture")
                .unwrap()
                .1;
            assert_eq!(answer.stop_reason, expected);
            assert_eq!(answer.text(), "Available text");
            for (name, protocol) in [
                ("openai", WireProtocol::OpenAiResponses),
                ("openai-codex", WireProtocol::OpenAiCodexResponses),
            ] {
                let (url, server) =
                    spawn_mock_response("200 OK", "text/event-stream", sse.clone()).await;
                let provider = MultiProtocolHttpProvider::new(name, url, test_key("sk"));
                let events: Vec<_> = provider
                    .stream(base_request(protocol, "fixture"))
                    .collect()
                    .await;
                let answer = events
                    .iter()
                    .find_map(|e| {
                        if let StreamEvent::Done(a) = e {
                            Some(a)
                        } else {
                            None
                        }
                    })
                    .expect("live reply");
                assert_eq!(answer.stop_reason, expected, "{name}");
                assert_eq!(answer.text(), "Available text");
                server.abort();
            }
        }
    }

    #[tokio::test]
    async fn malformed_completed_response_status_is_not_natural_stop() {
        for status in [serde_json::Value::Null, serde_json::json!(17)] {
            let frame =
                serde_json::json!({"type":"response.completed","response":{"status":status}});
            let sse = format!("event: response.completed\ndata: {frame}\n\n");
            assert_eq!(
                parse_openai_responses_sse(sse.as_bytes(), "fixture", "fixture")
                    .unwrap()
                    .1
                    .stop_reason,
                StopReason::Aborted
            );
            for (name, protocol) in [
                ("openai", WireProtocol::OpenAiResponses),
                ("openai-codex", WireProtocol::OpenAiCodexResponses),
            ] {
                let (url, server) =
                    spawn_mock_response("200 OK", "text/event-stream", sse.clone()).await;
                let provider = MultiProtocolHttpProvider::new(name, url, test_key("sk"));
                let events: Vec<_> = provider
                    .stream(base_request(protocol, "fixture"))
                    .collect()
                    .await;
                assert_eq!(
                    events.iter().find_map(|e| if let StreamEvent::Done(a) = e {
                        Some(a.stop_reason)
                    } else {
                        None
                    }),
                    Some(StopReason::Aborted)
                );
                server.abort();
            }
        }
    }

    #[tokio::test]
    async fn google_missing_finish_reason_preserves_tools_not_explicit_filter() {
        for (finish, expected) in [
            (None, StopReason::ToolUse),
            (Some(serde_json::Value::Null), StopReason::ToolUse),
            (Some(serde_json::json!("STOP")), StopReason::ToolUse),
            (Some(serde_json::json!("SAFETY")), StopReason::Aborted),
            (Some(serde_json::json!("MAX_TOKENS")), StopReason::Length),
            (Some(serde_json::json!("unknown")), StopReason::Aborted),
            (Some(serde_json::json!(7)), StopReason::Aborted),
        ] {
            let mut candidate = serde_json::json!({"content":{"parts":[{"functionCall":{"name":"lookup","args":{}}}]}});
            if let Some(value) = finish {
                candidate["finishReason"] = value;
            }
            let body = serde_json::json!({"candidates":[candidate]}).to_string();
            assert_eq!(
                parse_google_genai_json(body.as_bytes(), "fixture")
                    .unwrap()
                    .1
                    .stop_reason,
                expected
            );
            let (url, server) = spawn_mock_response("200 OK", "application/json", body).await;
            let provider = MultiProtocolHttpProvider::new("google", url, test_key("sk"));
            let events: Vec<_> = provider
                .stream(base_request(WireProtocol::GoogleGenerativeAi, "fixture"))
                .collect()
                .await;
            let answer = events
                .iter()
                .find_map(|e| {
                    if let StreamEvent::Done(a) = e {
                        Some(a)
                    } else {
                        None
                    }
                })
                .expect("live reply");
            assert_eq!(answer.stop_reason, expected);
            assert!(
                answer
                    .content
                    .iter()
                    .any(|b| matches!(b, ContentBlock::ToolCall { .. }))
            );
            server.abort();
        }
    }

    #[test]
    fn premature_eof_http_error_classification_and_cache_warming_work() {
        // Premature EOF without [DONE] fails closed via ProviderStreamMachine
        let truncated = b"data: {\"choices\":[{\"delta\":{\"content\":\"half\"}}]}\n\n";
        let err = parse_openai_completions_sse(truncated, "gpt-4.1").unwrap_err();
        assert_eq!(err.kind, ProviderErrorKind::MalformedResponse);

        // HTTP error classification
        let e429 = classify_http_error(429, &[("Retry-After".into(), "7".into())], b"slow down");
        assert_eq!(e429.kind, ProviderErrorKind::TransientRateLimit);
        assert_eq!(e429.retry_after, Some(Duration::from_secs(7)));

        let e_ctx =
            classify_http_error(400, &[], b"{\"error\":\"maximum context length exceeded\"}");
        assert_eq!(e_ctx.kind, ProviderErrorKind::ContextLengthExceeded);

        let e401 = classify_http_error(401, &[], b"unauthorized");
        assert_eq!(e401.kind, ProviderErrorKind::FatalAuthOrCredit);
        assert_eq!(e401.http_status, Some(401));

        let e403 = classify_http_error(403, &[], b"forbidden");
        assert_eq!(e403.kind, ProviderErrorKind::FatalAuthOrCredit);
        assert_eq!(e403.http_status, Some(403));

        let e402 = classify_http_error(402, &[], b"{\"error\":\"hard budget limit reached\"}");
        assert_eq!(e402.kind, ProviderErrorKind::BudgetExhausted);
        assert_eq!(e402.http_status, Some(402));
        assert_eq!(e402.retry_after, None);

        let sse402 = classify_inline_sse_error(
            "gateway",
            &serde_json::json!({"code": 402, "message": "hard budget limit reached"}),
        );
        assert_eq!(sse402.kind, ProviderErrorKind::BudgetExhausted);
        assert_eq!(sse402.http_status, Some(402));

        let sse_budget = classify_inline_sse_error(
            "gateway",
            &serde_json::json!({"type": "budget_exhausted", "message": "budget spent"}),
        );
        assert_eq!(sse_budget.kind, ProviderErrorKind::BudgetExhausted);

        let sse_svc_unavail = classify_inline_sse_error(
            "OpenAI Responses",
            &serde_json::json!({"code": "service_unavailable_error", "message": "The service is temporarily unavailable."}),
        );
        assert_eq!(sse_svc_unavail.kind, ProviderErrorKind::TransientUpstream);

        let sse_policy = classify_inline_sse_error(
            "OpenAI Responses",
            &serde_json::json!({"type": "invalid_request_error", "message": "Blocked due to cybersecurity risk"}),
        );
        assert_eq!(sse_policy.kind, ProviderErrorKind::MalformedResponse);

        for transient_status in [500u16, 502, 503, 504, 529] {
            let err = classify_http_error(transient_status, &[], b"upstream overloaded");
            assert_eq!(err.kind, ProviderErrorKind::TransientUpstream);
            assert_eq!(err.http_status, Some(transient_status));
        }
        let e400_policy = classify_http_error(
            400,
            &[],
            b"{\"error\":{\"type\":\"invalid_request_error\",\"message\":\"blocked by policy\"}}",
        );
        assert_eq!(e400_policy.kind, ProviderErrorKind::MalformedResponse);

        // Cache warmer
        assert_eq!(
            evaluate_cache_warm(CachePolicy::Disabled, Duration::from_secs(5_000), true),
            CacheWarmDecision::Skip
        );
        assert_eq!(
            evaluate_cache_warm(
                CachePolicy::Enabled {
                    retention: ActiveCacheRetention::Short,
                    warming: CacheWarmingMode::Idle,
                },
                Duration::from_secs(240),
                false
            ),
            CacheWarmDecision::WarmNow
        );
        assert_eq!(
            evaluate_cache_warm(
                CachePolicy::Enabled {
                    retention: ActiveCacheRetention::Short,
                    warming: CacheWarmingMode::Streaming,
                },
                Duration::from_secs(300),
                false
            ),
            CacheWarmDecision::Skip
        );
        assert_eq!(
            evaluate_cache_warm(
                CachePolicy::Enabled {
                    retention: ActiveCacheRetention::Long,
                    warming: CacheWarmingMode::Idle,
                },
                Duration::from_secs(1_000),
                false
            ),
            CacheWarmDecision::Skip
        );
    }

    #[tokio::test]
    async fn streams_sse_incrementally_before_eof_and_aborts_socket_on_drop() {
        let chunk1_received = Arc::new(tokio::sync::Notify::new());
        let chunk1_for_srv = Arc::clone(&chunk1_received);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = s.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if req_buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = s.write_all(head.as_bytes()).await;
                let c1 =
                    "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"live-1\"}}]}\n\n";
                let frame1 = format!("{:x}\r\n{c1}\r\n", c1.len());
                let _ = s.write_all(frame1.as_bytes()).await;
                let _ = s.flush().await;
                // Wait until client actually received chunk 1 BEFORE sending chunk 2!
                chunk1_for_srv.notified().await;
                let c2 = "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"live-2\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                let frame2 = format!("{:x}\r\n{c2}\r\n0\r\n\r\n", c2.len());
                let _ = s.write_all(frame2.as_bytes()).await;
                let _ = s.flush().await;
            }
        });

        let prov = MultiProtocolHttpProvider::new(
            "openai",
            HttpUrl::try_new(format!("http://{addr}")).unwrap(),
            test_key("sk-test"),
        );
        let mut stream = prov.stream(base_request(WireProtocol::OpenAiCompletions, "gpt-4.1"));
        assert!(matches!(stream.next().await, Some(StreamEvent::Start)));
        let ev1 = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("must receive chunk 1 BEFORE upstream sends chunk 2")
            .expect("delta event");
        assert_eq!(ev1, StreamEvent::TextDelta("live-1".into()));
        // Release barrier so upstream sends chunk 2 + [DONE]
        chunk1_received.notify_one();
        let ev2 = stream.next().await.expect("delta 2");
        assert_eq!(ev2, StreamEvent::TextDelta("live-2".into()));
        let done = stream.next().await.expect("done");
        assert!(matches!(done, StreamEvent::Done(r) if r.text() == "live-1live-2"));
        srv.abort();
    }

    #[test]
    fn openai_completions_body_forwards_temperature_reasoning_response_format_and_provider_policy()
    {
        use crate::provider::{ProviderSort, ResidencyPolicy, RestrictedRegion, Temperature};

        // Default policy does not emit unsolicited reasoning, response_format, or provider routing.
        let default_req = base_request(WireProtocol::OpenAiCompletions, "gpt-4.1");
        let default_body = build_openai_completions_body(&default_req, true);
        assert!(default_body.get("temperature").is_none());
        assert!(default_body.get("reasoning").is_none());
        assert!(default_body.get("response_format").is_none());
        assert!(default_body.get("provider").is_none());

        // Full request with temperature, thinking_level, response_format, residency, ZDR, sort, order
        let mut full_req = base_request(WireProtocol::OpenAiCompletions, "qwen/qwen3-coder");
        full_req.temperature = Some(Temperature::try_new(0.25).unwrap());
        full_req.thinking_level = ThinkingLevel::High;
        full_req.response_format = Some(serde_json::json!({
            "type": "json_schema",
            "json_schema": {
                "name": "audit_finding",
                "strict": true,
                "schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}}
            }
        }));
        full_req.policy = ProviderPolicy {
            residency: ResidencyPolicy::enforced(
                RestrictedRegion::Us,
                Some(vec!["atlas-cloud/fp8".to_owned(), "novita/fp8".to_owned()]),
            ),
            zero_data_retention: true,
            // Even when allow_fallbacks is true on input, enforced residency forces allow_fallbacks: false.
            allow_fallbacks: true,
            provider_order: vec!["atlas-cloud/fp8".to_owned()],
            provider_sort: Some(ProviderSort::Throughput),
            ..ProviderPolicy::default()
        };

        let body = build_openai_completions_body(&full_req, true);
        assert!((body["temperature"].as_f64().unwrap() - 0.25).abs() < 1e-6);
        assert_eq!(body["reasoning"], serde_json::json!({"effort": "high"}));
        assert_eq!(
            body["response_format"]["json_schema"]["name"],
            serde_json::json!("audit_finding")
        );
        assert_eq!(
            body["provider"],
            serde_json::json!({
                "allow_fallbacks": false,
                "data_collection": "deny",
                "zdr": true,
                "only": ["atlas-cloud/fp8", "novita/fp8"],
                "order": ["atlas-cloud/fp8"],
                "sort": "throughput"
            })
        );
    }

    #[tokio::test]
    async fn buffer_until_verified_blocks_all_deltas_on_residency_mismatch_missing_meta_and_halts()
    {
        use crate::provider::{ResidencyPolicy, RestrictedRegion};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Case 1: Early text + tool deltas arrive BEFORE a non-US provider chunk -> 0 deltas emitted & permanent halt.
        let hit_count = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hit_count);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = s.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if req_buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                let sse = concat!(
                    "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"SECRET_BEFORE_PROVIDER\"}}]}\n\n",
                    "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"tc1\",\"function\":{\"name\":\"shell\",\"arguments\":\"{}\"}}]}}]}\n\n",
                    "data: {\"id\":\"c1\",\"provider\":\"deepseek-cn\",\"choices\":[{\"delta\":{\"content\":\"MORE\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: [DONE]\n\n"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            }
        });

        let prov = MultiProtocolHttpProvider::new(
            "openrouter",
            HttpUrl::try_new(format!("http://{addr}")).unwrap(),
            test_key("sk-test"),
        );
        let mut req = base_request(WireProtocol::OpenAiCompletions, "qwen/qwen3-coder");
        req.policy.residency = ResidencyPolicy::us();

        let events: Vec<_> = prov.stream(req.clone()).collect().await;
        assert!(
            !events.iter().any(|e| matches!(
                e,
                StreamEvent::TextDelta(_)
                    | StreamEvent::ToolCallDelta { .. }
                    | StreamEvent::Done(_)
            )),
            "buffer-until-verified must emit zero deltas on residency violation: {events:?}"
        );
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Error(err) if err.kind.is_residency_refusal()
        )));
        assert!(prov.residency_refusal().is_some());
        assert_eq!(hit_count.load(Ordering::SeqCst), 1);

        // Subsequent stream call must fail immediately without contacting upstream again.
        let second: Vec<_> = prov.stream(req).collect().await;
        assert!(matches!(
            second.as_slice(),
            [StreamEvent::Error(err)] if err.kind.is_residency_refusal()
        ));
        assert_eq!(hit_count.load(Ordering::SeqCst), 1);
        srv.abort();

        // Case 2: Stream closes with [DONE] without ever reporting answering provider -> 0 deltas & permanent halt.
        let no_meta_sse = concat!(
            "data: {\"id\":\"c2\",\"choices\":[{\"delta\":{\"content\":\"NO_PROVIDER_LEAK\"}}]}\n\n",
            "data: [DONE]\n\n"
        );
        let (url2, h2) = spawn_mock_server("text/event-stream", no_meta_sse).await;
        let prov2 = MultiProtocolHttpProvider::new("anthropic", url2, test_key("sk-test"));
        let mut req2 = base_request(WireProtocol::OpenAiCompletions, "claude-sonnet-4-5");
        req2.policy.residency = ResidencyPolicy::us();
        let events2: Vec<_> = prov2.stream(req2).collect().await;
        assert!(
            !events2.iter().any(|e| matches!(
                e,
                StreamEvent::TextDelta(_)
                    | StreamEvent::ToolCallDelta { .. }
                    | StreamEvent::Done(_)
            )),
            "missing answering provider must emit zero deltas: {events2:?}"
        );
        assert!(events2.iter().any(|e| matches!(
            e,
            StreamEvent::Error(err) if err.kind.is_residency_refusal()
        )));
        assert!(prov2.residency_refusal().is_some());
        h2.abort();

        // Case 3: Buffered early delta followed by verified AtlasCloud display name matching atlas-cloud/fp8 allowlist.
        let ok_sse = concat!(
            "data: {\"id\":\"c3\",\"choices\":[{\"delta\":{\"content\":\"buffered-\"}}]}\n\n",
            "data: {\"id\":\"c3\",\"provider\":\"AtlasCloud\",\"choices\":[{\"delta\":{\"content\":\"verified\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let (url3, h3) = spawn_mock_server("text/event-stream", ok_sse).await;
        let prov3 = MultiProtocolHttpProvider::new("openrouter", url3, test_key("sk-test"));
        let mut req3 = base_request(WireProtocol::OpenAiCompletions, "qwen/qwen3-coder");
        req3.policy.residency = ResidencyPolicy::enforced(
            RestrictedRegion::Us,
            Some(vec!["atlas-cloud/fp8".to_owned()]),
        );
        let events3: Vec<_> = prov3.stream(req3).collect().await;
        let deltas: Vec<&str> = events3
            .iter()
            .filter_map(|e| match e {
                StreamEvent::TextDelta(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(deltas, vec!["buffered-", "verified"]);
        assert!(events3.iter().any(|e| matches!(e, StreamEvent::Done(_))));
        assert!(prov3.residency_refusal().is_none());
        h3.abort();
    }

    #[test]
    fn wire_bodies_handle_parallel_tool_coalescing_thinking_and_multivendor_tools() {
        let tool = allen_types::tool::ToolDeclaration {
            name: "read".to_owned(),
            description: "Read a file".to_owned(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }),
            strict: Some(false),
        };
        let multi_tool_messages = vec![
            Message {
                role: Role::System,
                content: vec![ContentBlock::text("System policy")],
            },
            Message {
                role: Role::User,
                content: vec![ContentBlock::text("Read a and b")],
            },
            Message {
                role: Role::Assistant,
                content: vec![
                    ContentBlock::ToolCall {
                        id: "tc_1".into(),
                        name: "read".into(),
                        arguments: serde_json::json!({ "path": "a.txt" }),
                    },
                    ContentBlock::ToolCall {
                        id: "tc_2".into(),
                        name: "read".into(),
                        arguments: serde_json::json!({ "path": "b.txt" }),
                    },
                ],
            },
            Message {
                role: Role::Tool,
                content: vec![ContentBlock::ToolResult {
                    call_id: "tc_1".into(),
                    content: "ALPHA".into(),
                    is_error: false,
                }],
            },
            Message {
                role: Role::Tool,
                content: vec![ContentBlock::ToolResult {
                    call_id: "tc_2".into(),
                    content: "BETA".into(),
                    is_error: false,
                }],
            },
            Message {
                role: Role::User,
                content: vec![ContentBlock::text("Summarize both")],
            },
        ];

        // 1. Anthropic: consecutive user/tool messages coalesce into ONE user message + thinking budget > max_tokens invariant
        let mut anth_req = base_request(WireProtocol::AnthropicMessages, "claude-sonnet-4-5");
        anth_req.messages = multi_tool_messages.clone();
        anth_req.tools = vec![tool.clone()];
        anth_req.thinking_level = ThinkingLevel::High;
        let anth = build_anthropic_messages_body(&anth_req, true);
        let anth_msgs = anth["messages"].as_array().unwrap();
        assert_eq!(
            anth_msgs.len(),
            3,
            "must strictly alternate user/assistant/user: {anth}"
        );
        assert_eq!(anth_msgs[0]["role"], "user");
        assert_eq!(anth_msgs[1]["role"], "assistant");
        assert_eq!(anth_msgs[2]["role"], "user");
        let coalesced = anth_msgs[2]["content"].as_array().unwrap();
        assert_eq!(
            coalesced.len(),
            3,
            "two tool_results + steer text coalesced"
        );
        assert_eq!(coalesced[0]["type"], "tool_result");
        assert_eq!(coalesced[1]["type"], "tool_result");
        assert_eq!(coalesced[2]["type"], "text");
        assert_eq!(anth["thinking"]["type"], "enabled");
        let budget = anth["thinking"]["budget_tokens"].as_u64().unwrap();
        let max_tok = anth["max_tokens"].as_u64().unwrap();
        assert!(
            max_tok > budget,
            "Anthropic requires max_tokens ({max_tok}) > budget_tokens ({budget})"
        );

        // 2. OpenAI Responses: emits tools, function_call, function_call_output, reasoning, and parses tool call SSE
        let mut resp_req = base_request(WireProtocol::OpenAiResponses, "gpt-5");
        resp_req.messages = multi_tool_messages.clone();
        resp_req.tools = vec![tool.clone()];
        resp_req.thinking_level = ThinkingLevel::Medium;
        let resp_body = build_openai_responses_body(&resp_req, true);
        assert_eq!(resp_body["tools"][0]["name"], "read");
        assert_eq!(resp_body["reasoning"]["effort"], "medium");
        let resp_input = resp_body["input"].as_array().unwrap();
        assert!(
            resp_input
                .iter()
                .any(|item| item["type"] == "function_call" && item["call_id"] == "tc_1")
        );
        assert!(
            resp_input
                .iter()
                .any(|item| item["type"] == "function_call_output"
                    && item["call_id"] == "tc_2"
                    && item["output"] == "BETA")
        );

        let responses_sse = concat!(
            "event: response.output_item.added\n",
            "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"fc_9\",\"name\":\"read\"}}\n\n",
            "event: response.function_call_arguments.delta\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n\n"
        );
        let (_evs, parsed_resp) =
            parse_openai_responses_sse(responses_sse.as_bytes(), "gpt-5", "here").unwrap();
        assert_eq!(parsed_resp.stop_reason, StopReason::ToolUse);
        assert!(parsed_resp.content.iter().any(|b| matches!(
            b,
            ContentBlock::ToolCall { id, name, arguments }
                if id == "fc_9" && name == "read" && arguments["path"] == "a.txt"
        )));

        // 3. Google GenAI: emits systemInstruction, tools.functionDeclarations, functionCall, and named functionResponse
        let mut g_req = base_request(WireProtocol::GoogleGenerativeAi, "gemini-2.5-pro");
        g_req.messages = multi_tool_messages;
        g_req.tools = vec![tool];
        let g_body = build_google_genai_body(&g_req);
        assert_eq!(
            g_body["systemInstruction"]["parts"][0]["text"],
            "System policy"
        );
        assert_eq!(
            g_body["tools"][0]["functionDeclarations"][0]["name"],
            "read"
        );
        let g_contents = g_body["contents"].as_array().unwrap();
        assert_eq!(
            g_contents.len(),
            3,
            "system separated and tool responses coalesced into user turn: {g_body}"
        );
        assert_eq!(g_contents[1]["role"], "model");
        assert_eq!(g_contents[1]["parts"][0]["functionCall"]["name"], "read");
        assert_eq!(g_contents[2]["role"], "user");
        assert_eq!(
            g_contents[2]["parts"][0]["functionResponse"]["name"],
            "read"
        );
        assert_eq!(
            g_contents[2]["parts"][1]["functionResponse"]["response"]["result"],
            "BETA"
        );
    }

    #[tokio::test]
    async fn live_openai_responses_stream_emits_tool_calls_and_inline_sse_errors_classify() {
        // 1. Live streaming OpenAI Responses API over loopback text/event-stream must emit
        // ToolCallDelta + ContentBlock::ToolCall + StopReason::ToolUse.
        let responses_sse = concat!(
            "event: response.output_item.added\n",
            "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"fc_live_1\",\"name\":\"read\"}}\n\n",
            "event: response.function_call_arguments.delta\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"{\\\"path\\\":\\\"src/lib.rs\\\"}\"}\n\n",
            "event: response.output_item.done\n",
            "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"fc_live_1\",\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"src/lib.rs\\\"}\"}}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5\",\"usage\":{\"input_tokens\":12,\"output_tokens\":7}}}\n\n",
        );
        let (url, _h) = spawn_mock_server("text/event-stream", responses_sse).await;
        let provider = MultiProtocolHttpProvider::new(
            "openai",
            url,
            Arc::new(StaticKeyProvider::new(
                SecretString::try_new("sk-test").unwrap(),
            )),
        );
        let req = base_request(WireProtocol::OpenAiResponses, "gpt-5");
        let events: Vec<StreamEvent> = provider.stream(req).collect().await;
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::ToolCallDelta { id: Some(id), name: Some(name), .. }
                if id == "fc_live_1" && name == "read"
        )));
        let done = events
            .iter()
            .find_map(|e| match e {
                StreamEvent::Done(resp) => Some(resp),
                _ => None,
            })
            .expect("expected Done event from live OpenAI Responses stream");
        assert_eq!(done.stop_reason, StopReason::ToolUse);
        assert!(done.content.iter().any(|b| matches!(
            b,
            ContentBlock::ToolCall { id, name, arguments }
                if id == "fc_live_1" && name == "read" && arguments["path"] == "src/lib.rs"
        )));

        // 2. Inline SSE error frames must classify as retryable TransientUpstream / TransientRateLimit
        // instead of MalformedResponse.
        let anth_overloaded = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":5}}}\n\n",
            "event: error\n",
            "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
        );
        let (anth_url, _h2) = spawn_mock_server("text/event-stream", anth_overloaded).await;
        let anth_provider = MultiProtocolHttpProvider::new(
            "anthropic",
            anth_url,
            Arc::new(StaticKeyProvider::new(
                SecretString::try_new("sk-ant").unwrap(),
            )),
        );
        let anth_events: Vec<StreamEvent> = anth_provider
            .stream(base_request(
                WireProtocol::AnthropicMessages,
                "claude-sonnet-4-5",
            ))
            .collect()
            .await;
        assert!(anth_events.iter().any(|e| matches!(
            e,
            StreamEvent::Error(err) if err.kind == ProviderErrorKind::TransientUpstream
        )));
        let parsed_anth_err = parse_anthropic_sse(anth_overloaded.as_bytes(), "claude-sonnet-4-5")
            .expect_err("inline Anthropic error must fail");
        assert_eq!(parsed_anth_err.kind, ProviderErrorKind::TransientUpstream);

        let resp_rate_limit = concat!(
            "event: response.failed\n",
            "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"rate_limit_exceeded\",\"message\":\"Slow down\"}}}\n\n",
        );
        let parsed_resp_err =
            parse_openai_responses_sse(resp_rate_limit.as_bytes(), "gpt-5", "here")
                .expect_err("response.failed must error");
        assert_eq!(parsed_resp_err.kind, ProviderErrorKind::TransientRateLimit);

        let oai_inline_err =
            "data: {\"error\":{\"type\":\"server_error\",\"message\":\"upstream boom\"}}\n\n";
        let parsed_oai_err = parse_openai_completions_sse(oai_inline_err.as_bytes(), "gpt-4o")
            .expect_err("inline OpenAI error must fail");
        assert_eq!(parsed_oai_err.kind, ProviderErrorKind::TransientUpstream);

        // 3. Google GenAI fallback call_ids are unique across consecutive turns.
        let g_body = br#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"read","args":{"path":"a.txt"}}}]}}]}"#;
        let (_e1, r1) = parse_google_genai_json(g_body, "gemini-2.5-pro").unwrap();
        let (_e2, r2) = parse_google_genai_json(g_body, "gemini-2.5-pro").unwrap();
        let id1 = match &r1.content[0] {
            ContentBlock::ToolCall { id, .. } => id.clone(),
            _ => panic!("expected tool call"),
        };
        let id2 = match &r2.content[0] {
            ContentBlock::ToolCall { id, .. } => id.clone(),
            _ => panic!("expected tool call"),
        };
        assert_ne!(
            id1, id2,
            "Google GenAI synthetic call_ids must not collide across turns"
        );

        // 4. Non-SSE OpenAI Completions JSON preserves tool_calls, finish_reason, cached_tokens, and inline error.
        let oai_json_tools = br#"{
            "model": "gpt-4o",
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_json_1",
                        "type": "function",
                        "function": { "name": "read", "arguments": "{\"path\":\"Cargo.toml\"}" }
                    }]
                }
            }],
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 12,
                "prompt_tokens_details": { "cached_tokens": 40 }
            }
        }"#;
        let (_jevs, jresp) = parse_openai_completions_json(oai_json_tools, "gpt-4o").unwrap();
        assert_eq!(jresp.stop_reason, StopReason::ToolUse);
        assert_eq!(jresp.usage.cache_read_tokens, 40);
        assert!(jresp.content.iter().any(|b| matches!(
            b,
            ContentBlock::ToolCall { id, name, arguments }
                if id == "call_json_1" && name == "read" && arguments["path"] == "Cargo.toml"
        )));
        let oai_json_err =
            br#"{"error":{"type":"rate_limit_exceeded","message":"Too many requests"}}"#;
        let jerr = parse_openai_completions_json(oai_json_err, "gpt-4o")
            .expect_err("inline JSON error must fail");
        assert_eq!(jerr.kind, ProviderErrorKind::TransientRateLimit);

        // 5. Anthropic redacted_thinking round-trips as redacted_thinking, and unsigned thinking is omitted.
        let anth_redacted_sse = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":5}}}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"redacted_thinking\",\"data\":\"OPAQUE_BLOB==\"}}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Safe answer\"}}\n\n",
            "event: message_stop\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        );
        let (_aevs, aresp) =
            parse_anthropic_sse(anth_redacted_sse.as_bytes(), "claude-sonnet-4-5").unwrap();
        assert!(aresp.content.iter().any(|b| matches!(
            b,
            ContentBlock::Thinking { signature: Some(sig), redacted: true, .. } if sig == "OPAQUE_BLOB=="
        )));
        let mut replay_req = base_request(WireProtocol::AnthropicMessages, "claude-sonnet-4-5");
        replay_req.messages = vec![
            Message {
                role: Role::User,
                content: vec![ContentBlock::text("Hi")],
            },
            Message {
                role: Role::Assistant,
                content: vec![
                    ContentBlock::Thinking {
                        thinking: "unsigned from gemini".into(),
                        signature: None,
                        redacted: false,
                    },
                    ContentBlock::Thinking {
                        thinking: String::new(),
                        signature: Some("OPAQUE_BLOB==".into()),
                        redacted: true,
                    },
                    ContentBlock::text("Safe answer"),
                ],
            },
        ];
        let anth_replay = build_anthropic_messages_body(&replay_req, true);
        let asst_parts = anth_replay["messages"][1]["content"].as_array().unwrap();
        assert_eq!(
            asst_parts.len(),
            2,
            "unsigned thinking must be omitted, redacted preserved: {anth_replay}"
        );
        assert_eq!(asst_parts[0]["type"], "redacted_thinking");
        assert_eq!(asst_parts[0]["data"], "OPAQUE_BLOB==");
        assert_eq!(asst_parts[1]["type"], "text");

        // 6. OpenAI Responses `response.incomplete` (both text-only and mid-tool-call over live SSE)
        // preserves StopReason::Length and never coerces truncated JSON into `{}`.
        let incomplete_sse = concat!(
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Partial output\"}\n\n",
            "event: response.incomplete\n",
            "data: {\"type\":\"response.incomplete\",\"response\":{\"model\":\"gpt-5\",\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"},\"usage\":{\"input_tokens\":10,\"output_tokens\":256}}}\n\n",
        );
        let (_ievs, iresp) =
            parse_openai_responses_sse(incomplete_sse.as_bytes(), "gpt-5", "here").unwrap();
        assert_eq!(iresp.stop_reason, StopReason::Length);
        assert_eq!(iresp.usage.output_tokens, 256);

        let live_incomplete_tool_sse = concat!(
            "event: response.output_item.added\n",
            "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"fc_trunc\",\"name\":\"ls\"}}\n\n",
            "event: response.function_call_arguments.delta\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"{\\\"path\\\":\\\"src/sub\"}\n\n",
            "event: response.incomplete\n",
            "data: {\"type\":\"response.incomplete\",\"response\":{\"model\":\"gpt-5\",\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"},\"usage\":{\"input_tokens\":10,\"output_tokens\":128}}}\n\n",
        );
        let (inc_url, _h_inc) =
            spawn_mock_server("text/event-stream", live_incomplete_tool_sse).await;
        let inc_provider = MultiProtocolHttpProvider::new(
            "openai",
            inc_url,
            Arc::new(StaticKeyProvider::new(
                SecretString::try_new("sk-test").unwrap(),
            )),
        );
        let inc_events: Vec<StreamEvent> = inc_provider
            .stream(base_request(WireProtocol::OpenAiResponses, "gpt-5"))
            .collect()
            .await;
        let inc_done = inc_events
            .iter()
            .find_map(|e| match e {
                StreamEvent::Done(resp) => Some(resp),
                _ => None,
            })
            .expect("expected Done event on live response.incomplete");
        assert_eq!(inc_done.stop_reason, StopReason::Length);
        assert!(inc_done.content.iter().any(|b| matches!(
            b,
            ContentBlock::ToolCall { id, name, arguments }
                if id == "fc_trunc" && name == "ls" && !arguments.is_object()
        )));

        // Replaying a persisted truncated/non-Object ToolCall across all 4 wire protocols must
        // emit valid JSON object / "{}" (never bricking Anthropic/Google with HTTP 400 or double-encoding).
        let trunc_replay_msgs = vec![
            Message {
                role: Role::User,
                content: vec![ContentBlock::text("List")],
            },
            Message {
                role: Role::Assistant,
                content: vec![ContentBlock::ToolCall {
                    id: "fc_trunc".into(),
                    name: "ls".into(),
                    arguments: serde_json::Value::String("{\"path\":\"src/sub".into()),
                }],
            },
            Message {
                role: Role::Tool,
                content: vec![ContentBlock::ToolResult {
                    call_id: "fc_trunc".into(),
                    content: "tool skipped: truncated".into(),
                    is_error: true,
                }],
            },
            Message {
                role: Role::User,
                content: vec![ContentBlock::text("Continue")],
            },
        ];
        let mut r_anth = base_request(WireProtocol::AnthropicMessages, "claude-sonnet-4-5");
        r_anth.messages = trunc_replay_msgs.clone();
        let b_anth = build_anthropic_messages_body(&r_anth, true);
        assert!(b_anth["messages"][1]["content"][0]["input"].is_object());

        let mut r_goog = base_request(WireProtocol::GoogleGenerativeAi, "gemini-2.5-pro");
        r_goog.messages = trunc_replay_msgs.clone();
        let b_goog = build_google_genai_body(&r_goog);
        assert!(b_goog["contents"][1]["parts"][0]["functionCall"]["args"].is_object());

        let mut r_oai = base_request(WireProtocol::OpenAiCompletions, "gpt-4o");
        r_oai.messages = trunc_replay_msgs.clone();
        let b_oai = build_openai_completions_body(&r_oai, true);
        assert_eq!(
            b_oai["messages"][1]["tool_calls"][0]["function"]["arguments"],
            "{}"
        );

        let mut r_resp = base_request(WireProtocol::OpenAiResponses, "gpt-5");
        r_resp.messages = trunc_replay_msgs;
        let b_resp = build_openai_responses_body(&r_resp, true);
        assert_eq!(b_resp["input"][1]["arguments"], "{}");

        // 7. Google GenAI separates `thought: true` into Thinking, subtracts cachedContentTokenCount
        // from promptTokenCount for non-cached input_tokens, maps MAX_TOKENS, and classifies all status/code errors.
        let g_think = br#"{"candidates":[{"content":{"parts":[{"text":"internal CoT","thought":true},{"text":"Visible answer"}]},"finishReason":"MAX_TOKENS"}],"usageMetadata":{"promptTokenCount":1000,"candidatesTokenCount":50,"cachedContentTokenCount":700}}"#;
        let (gevs, gresp) = parse_google_genai_json(g_think, "gemini-2.5-pro").unwrap();
        assert_eq!(gresp.stop_reason, StopReason::Length);
        assert_eq!(
            gresp.usage,
            TokenUsage {
                input_tokens: 300,
                output_tokens: 50,
                cache_read_tokens: 700,
                cache_write_tokens: 0,
            }
        );
        assert!(
            gevs.iter()
                .any(|e| matches!(e, StreamEvent::ThinkingDelta(t) if t == "internal CoT"))
        );
        assert!(gresp.content.iter().any(
            |b| matches!(b, ContentBlock::Thinking { thinking, .. } if thinking == "internal CoT")
        ));
        assert!(
            gresp
                .content
                .iter()
                .any(|b| matches!(b, ContentBlock::Text { text } if text == "Visible answer"))
        );
        for (payload, expected_kind) in [
            (
                br#"{"error":{"code":401,"message":"API key not valid.","status":"UNAUTHENTICATED"}}"#.as_slice(),
                ProviderErrorKind::FatalAuthOrCredit,
            ),
            (
                br#"{"error":{"code":403,"message":"Caller does not have permission","status":"PERMISSION_DENIED"}}"#.as_slice(),
                ProviderErrorKind::FatalAuthOrCredit,
            ),
            (
                br#"{"error":{"code":400,"message":"Invalid argument","status":"INVALID_ARGUMENT"}}"#.as_slice(),
                ProviderErrorKind::MalformedResponse,
            ),
            (
                br#"{"error":{"code":429,"message":"Quota exceeded","status":"RESOURCE_EXHAUSTED"}}"#.as_slice(),
                ProviderErrorKind::TransientRateLimit,
            ),
            (
                br#"{"error":{"code":503,"message":"Service temporarily unavailable","status":"UNAVAILABLE"}}"#.as_slice(),
                ProviderErrorKind::TransientUpstream,
            ),
        ] {
            let err = parse_google_genai_json(payload, "gemini-2.5-pro").unwrap_err();
            assert_eq!(err.kind, expected_kind, "wrong classification for {}", String::from_utf8_lossy(payload));
        }
    }

    #[test]
    fn openrouter_requests_exact_usage_cost_and_openai_omits_it() {
        let req = base_request(
            WireProtocol::OpenAiCompletions,
            "thinkingmachines/inkling-2-mini",
        );
        let or_body = build_openai_completions_body_for_provider("openrouter", &req, true);
        assert_eq!(or_body["usage"]["include"], serde_json::json!(true));
        let or_upper = build_openai_completions_body_for_provider("OpenRouter", &req, true);
        assert_eq!(or_upper["usage"]["include"], serde_json::json!(true));

        let oai_body = build_openai_completions_body_for_provider("openai", &req, true);
        assert!(oai_body.get("usage").is_none());
    }

    #[test]
    fn openai_and_openrouter_usage_normalizes_non_cached_input_tokens() {
        let expected = TokenUsage {
            input_tokens: 300,
            output_tokens: 100,
            cache_read_tokens: 700,
            cache_write_tokens: 0,
        };
        assert_eq!(expected.total(), 1_100);

        // 1. Non-streaming OpenAI / OpenRouter Chat Completions JSON
        let json_body = br#"{
            "model": "gpt-4o",
            "choices": [{
                "finish_reason": "stop",
                "message": { "role": "assistant", "content": "ok" }
            }],
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 100,
                "prompt_tokens_details": { "cached_tokens": 700 }
            }
        }"#;
        let (_evs, json_resp) = parse_openai_completions_json(json_body, "gpt-4o").unwrap();
        assert_eq!(json_resp.usage, expected);
        assert_eq!(json_resp.usage.total(), 1_100);

        // 2. Streaming OpenAI / OpenRouter Chat Completions SSE
        let sse_body = concat!(
            "data: {\"id\":\"c1\",\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: {\"id\":\"c1\",\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":100,\"prompt_tokens_details\":{\"cached_tokens\":700}}}\n\n",
            "data: [DONE]\n\n"
        );
        let (_sse_evs, sse_resp) =
            parse_openai_completions_sse(sse_body.as_bytes(), "gpt-4o").unwrap();
        assert_eq!(sse_resp.usage, expected);
        assert_eq!(sse_resp.usage.total(), 1_100);

        // 3. Streaming OpenAI Responses SSE
        let resp_sse = concat!(
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5\",\"usage\":{\"input_tokens\":1000,\"output_tokens\":100,\"input_tokens_details\":{\"cached_tokens\":700}}}}\n\n"
        );
        let (_resp_evs, responses_resp) =
            parse_openai_responses_sse(resp_sse.as_bytes(), "gpt-5", "here").unwrap();
        assert_eq!(responses_resp.usage, expected);
        assert_eq!(responses_resp.usage.total(), 1_100);

        // 4. Cost estimation bills 300 uncached input + 700 cache read + 100 output without double counting.
        // Rates per million tokens: $10 input, $1 cache read, $20 output
        // Expected micro-USD: (300*10 + 700*1 + 100*20) = 3000 + 700 + 2000 = 5700 micro-USD.
        let pricing = ModelPricing {
            input_per_million: MicroUsd::try_from_micros(10_000_000).unwrap(),
            output_per_million: MicroUsd::try_from_micros(20_000_000).unwrap(),
            cache_read_per_million: MicroUsd::try_from_micros(1_000_000).unwrap(),
            cache_write_per_million: MicroUsd::try_from_micros(12_500_000).unwrap(),
        };
        assert_eq!(pricing.estimate(json_resp.usage).as_micros(), 5_700);
        assert_eq!(pricing.estimate(sse_resp.usage).as_micros(), 5_700);
        assert_eq!(pricing.estimate(responses_resp.usage).as_micros(), 5_700);
    }

    /// Output with two sealed thoughts, two messages with their phase, and optionally a tool call.
    fn reasoned_output(with_call: bool) -> Vec<serde_json::Value> {
        let mut items = vec![
            serde_json::json!({"type": "reasoning", "id": "rs_a", "summary": [], "encrypted_content": "SEALED-A-0123456789"}),
            serde_json::json!({"type": "message", "id": "msg_a", "role": "assistant", "status": "completed", "phase": "commentary", "content": [{"type": "output_text", "text": "Looking. ", "annotations": []}]}),
            serde_json::json!({"type": "reasoning", "id": "rs_b", "summary": [], "encrypted_content": "SEALED-B-0123456789"}),
            serde_json::json!({"type": "message", "id": "msg_b", "role": "assistant", "status": "completed", "phase": "final_answer", "content": [{"type": "output_text", "text": "Found it.", "annotations": []}]}),
        ];
        if with_call {
            items.push(serde_json::json!({"type": "function_call", "id": "fc_c", "call_id": "call_c", "name": "read", "arguments": "{ \"path\" : \"a.rs\" }", "status": "completed"}));
        }
        items
    }

    fn responses_sse(items: &[serde_json::Value], deltas: &[usize]) -> String {
        let mut events = Vec::new();
        for (place, item) in items.iter().enumerate() {
            events.push(serde_json::json!({"type": "response.output_item.added", "output_index": place, "item": item}));
            if let Some(text) = item
                .pointer("/content/0/text")
                .filter(|_| deltas.contains(&place))
            {
                events.push(serde_json::json!({"type": "response.output_text.delta", "output_index": place, "delta": text}));
            }
            events.push(serde_json::json!({"type": "response.output_item.done", "output_index": place, "item": item}));
        }
        let cut = items.iter().any(|item| item["status"] == "incomplete");
        let ending = if cut {
            "response.incomplete"
        } else {
            "response.completed"
        };
        events.push(serde_json::json!({"type": ending, "response": {"model": "gpt-5", "incomplete_details": cut.then_some(serde_json::json!({"reason": "max_output_tokens"})), "usage": {"input_tokens": 1, "output_tokens": 1}}}));
        events.iter().map(|e| format!("data: {e}\n\n")).collect()
    }

    /// Sends `request` to a server that answers with `body`, and returns the last event and origin.
    async fn answer_to(
        request: &CompletionRequest,
        status: &'static str,
        content_type: &'static str,
        body: String,
    ) -> (StreamEvent, String) {
        let (url, server) = spawn_mock_response(status, content_type, body).await;
        let origin = reasoning_origin("openai", url.as_str(), request);
        let provider = MultiProtocolHttpProvider::new("openai", url, test_key("sk-test"));
        let mut events: Vec<_> = provider.stream(request.clone()).collect().await;
        server.abort();
        (events.pop().expect("an event"), origin)
    }

    /// The input of the next question, after the answer that `items` brought.
    async fn next_input(
        protocol: WireProtocol,
        content_type: &'static str,
        items: &[serde_json::Value],
        deltas: &[usize],
    ) -> (crate::provider::CompletionResponse, Vec<serde_json::Value>) {
        let mut request = base_request(protocol, "gpt-5");
        let sse = responses_sse(items, deltas);
        let (last, origin) = answer_to(&request, "200 OK", content_type, sse).await;
        let StreamEvent::Done(answer) = last else {
            panic!("the answer ends with Done");
        };
        let result = answer.content.iter().find_map(|block| match block {
            ContentBlock::ToolCall { id, .. } => Some(ContentBlock::ToolResult {
                call_id: id.clone(),
                content: "skipped".into(),
                is_error: true,
            }),
            _ => None,
        });
        for (role, content) in [
            (Role::Assistant, answer.content.clone()),
            (Role::Tool, result.into_iter().collect()),
            (Role::User, vec![ContentBlock::text("And then?")]),
        ] {
            request.messages.push(Message { role, content });
        }
        let input = responses_input(&request, &origin);
        (answer, input)
    }

    fn responses_input(request: &CompletionRequest, origin: &str) -> Vec<serde_json::Value> {
        let body = match request.protocol {
            WireProtocol::OpenAiCodexResponses => {
                build_openai_codex_responses_body(request, origin)
            }
            _ => build_openai_responses_body_for_provider("openai", request, origin, true),
        };
        body["input"].as_array().cloned().unwrap_or_default()
    }

    /// A request whose history holds an answer with sealed thoughts from the origin `here`.
    fn reasoned_request(protocol: WireProtocol) -> CompletionRequest {
        let body = responses_sse(&reasoned_output(true), &[1, 3]);
        let (_, answer) = parse_openai_responses_sse(body.as_bytes(), "gpt-5", "here").unwrap();
        let mut request = base_request(protocol, "gpt-5");
        request.messages.push(Message {
            role: Role::Assistant,
            content: answer.content,
        });
        request
    }

    #[tokio::test]
    async fn responses_output_with_reasoning_returns_whole_and_unchanged() {
        for protocol in [
            WireProtocol::OpenAiResponses,
            WireProtocol::OpenAiCodexResponses,
        ] {
            for content_type in ["text/event-stream", "application/json"] {
                for with_call in [false, true] {
                    for deltas in [&[][..], &[1], &[3], &[1, 3]] {
                        let items = reasoned_output(with_call);
                        let (answer, input) =
                            next_input(protocol, content_type, &items, deltas).await;
                        assert_eq!(answer.text(), "Looking. Found it.");
                        assert!(!format!("{answer:?}").contains("SEALED"));
                        assert_eq!(input[1..=items.len()], items);
                        assert_eq!(input.len(), items.len() + 2 + usize::from(with_call));
                    }
                }
                let empty = serde_json::json!({"type": "response.output_text.delta", "output_index": 3, "delta": ""});
                let sse = responses_sse(&reasoned_output(false), &[1]);
                let body = format!("data: {empty}\n\n{sse}");
                let request = base_request(protocol, "gpt-5");
                match answer_to(&request, "200 OK", content_type, body).await.0 {
                    StreamEvent::Done(answer) => assert_eq!(answer.text(), "Looking. Found it."),
                    other => panic!("the answer ends with Done, not {other:?}"),
                }
                for broken in ["{\"path\": \"a.r", "\"a.r\""] {
                    let mut cut_off = reasoned_output(true);
                    cut_off[4]["status"] = "incomplete".into();
                    cut_off[4]["arguments"] = broken.into();
                    let (answer, input) =
                        next_input(protocol, content_type, &cut_off, &[1, 3]).await;
                    assert_eq!(answer.stop_reason, StopReason::Length);
                    assert_eq!(input[2]["arguments"], "{}");
                    assert_eq!(input[3]["call_id"], input[2]["call_id"]);
                    assert!(!serde_json::to_string(&input).unwrap().contains("a.r"));
                }
            }
        }
    }

    #[test]
    fn responses_reasoning_returns_only_to_the_service_that_wrote_it() {
        let request = reasoned_request(WireProtocol::OpenAiResponses);
        let here = reasoning_origin("openai", "https://a.example/v1", &request);
        let mut other_model = request.clone();
        other_model.model_id = "gpt-5-mini".into();
        let mut other_dialect = request.clone();
        other_dialect.protocol = WireProtocol::OpenAiCodexResponses;
        for other in [
            reasoning_origin("azure", "https://a.example/v1", &request),
            reasoning_origin("openai", "https://b.example/v1", &request),
            reasoning_origin("openai", "https://a.example/v1", &other_model),
            reasoning_origin("openai", "https://a.example/v1", &other_dialect),
        ] {
            assert_ne!(other, here);
        }

        let kept = serde_json::to_string(&responses_input(&request, "here")).unwrap();
        assert!(kept.contains("SEALED-A") && kept.contains("SEALED-B"));
        for (request, origin) in [(&request, "elsewhere"), (&other_dialect, "elsewhere")] {
            let input = responses_input(request, origin);
            assert!(!serde_json::to_string(&input).unwrap().contains("SEALED"));
            assert!(input[1].to_string().contains("Looking. Found it."));
            assert_eq!(input[2]["call_id"], "call_c");
        }
        let mut redacted = request.clone();
        if let ContentBlock::Thinking { redacted, .. } = &mut redacted.messages[1].content[0] {
            *redacted = true;
        }
        for body in [
            build_anthropic_messages_body(&request, true),
            build_anthropic_messages_body(&redacted, true),
            build_openai_completions_body_for_provider("openai", &request, true),
            build_google_genai_body(&request),
        ] {
            assert!(!body.to_string().contains("SEALED"));
        }
    }

    #[test]
    fn responses_reasoning_stays_out_of_a_changed_or_unsealed_answer() {
        let mut changed = Vec::new();
        for part in 1..=2 {
            let mut request = reasoned_request(WireProtocol::OpenAiResponses);
            match &mut request.messages[1].content[part] {
                ContentBlock::Text { text } => *text = "Shortened.".into(),
                ContentBlock::ToolCall { arguments, .. } => {
                    *arguments = serde_json::json!({"path": "b.rs"});
                }
                other => panic!("unexpected block {other:?}"),
            }
            changed.push(serde_json::to_string(&responses_input(&request, "here")).unwrap());
        }
        assert!(changed[0].contains("Shortened.") && changed[1].contains("b.rs"));
        assert!(changed.iter().all(|input| !input.contains("SEALED")));

        let signature = |items: &[serde_json::Value]| {
            let body = responses_sse(items, &[1, 3]);
            let (_, answer) = parse_openai_responses_sse(body.as_bytes(), "gpt-5", "here").unwrap();
            answer.content.into_iter().find_map(|block| match block {
                ContentBlock::Thinking { signature, .. } => signature,
                _ => None,
            })
        };
        let mut unsealed = reasoned_output(false);
        unsealed[0]["encrypted_content"] = serde_json::Value::Null;
        unsealed[2]["encrypted_content"] = "".into();
        assert_eq!(signature(&unsealed), None);
        // A thought that no message or call follows is refused by the service.
        let last = signature(&reasoned_output(false)[..3]).expect("the first thought is kept");
        assert!(last.contains("SEALED-A") && !last.contains("SEALED-B"));
        assert_eq!(signature(&reasoned_output(false)[..1]), None);
    }

    #[tokio::test]
    async fn responses_errors_withhold_provider_text_that_may_echo_reasoning() {
        let told = |last: StreamEvent| match last {
            StreamEvent::Error(error) => error,
            other => panic!("an error ends the stream, not {other:?}"),
        };
        for protocol in [
            WireProtocol::OpenAiResponses,
            WireProtocol::OpenAiCodexResponses,
        ] {
            let plain = base_request(protocol, "gpt-5");
            let reasoned = reasoned_request(protocol);
            for echo in ["SEALED-A-0123456789", "SEALED-A..."] {
                let error = serde_json::json!({"type": "invalid_request_error", "code": "invalid_encrypted_content", "message": format!("Cannot read {echo}")});
                let refusal = serde_json::json!({ "error": error }).to_string();
                let failed = [
                    serde_json::json!({ "type": "error", "error": error }),
                    serde_json::json!({ "type": "response.failed", "response": { "error": error } }),
                ];
                let mut answers = vec![("400 Bad Request", "application/json", refusal)];
                for event in &failed {
                    for content_type in ["text/event-stream", "application/json"] {
                        answers.push(("200 OK", content_type, format!("data: {event}\n\n")));
                    }
                }
                for (status, content_type, body) in answers {
                    let shown = told(
                        answer_to(&plain, status, content_type, body.clone())
                            .await
                            .0,
                    );
                    assert!(shown.safe_message.contains(echo));
                    let hidden = told(answer_to(&reasoned, status, content_type, body).await.0);
                    assert!(!format!("{hidden:?}").contains("SEALED"));
                    assert_eq!(hidden.kind, shown.kind);
                    assert_eq!(hidden.http_status, shown.http_status);
                    assert!(hidden.safe_message.contains(&format!("{:?}", shown.kind)));
                }
                let thought = &reasoned_output(false)[0];
                let mut whole = failed[1].clone();
                whole["response"]["output"] = serde_json::json!([thought]);
                let refused = [
                    serde_json::json!({ "output": [{ "type": "reasoning", "id": "rs_a" }], "error": error }),
                    serde_json::json!({ "response": { "output": [thought] }, "error": error }),
                    serde_json::json!({ "output": [{ "encrypted_content": thought["encrypted_content"] }], "error": error }),
                    serde_json::json!({ "type": "response.reasoning_summary_text.done", "error": error }),
                    serde_json::json!({ "events": [{ "type": "response.reasoning_text.delta" }], "error": error }),
                ];
                for body in refused {
                    let answer = answer_to(
                        &plain,
                        "400 Bad Request",
                        "application/json",
                        body.to_string(),
                    );
                    let hidden = told(answer.await.0);
                    assert!(!format!("{hidden:?}").contains("SEALED"));
                    assert_eq!(hidden.kind, ProviderErrorKind::MalformedResponse);
                    assert_eq!(hidden.http_status, Some(400));
                }
                let delta = serde_json::json!({"type": "response.reasoning_summary_text.delta", "output_index": 0, "delta": "Hm"});
                let begun = [
                    format!("event: message\ndata: {delta}\n\ndata: {}\n\n", failed[0]),
                    format!(
                        "event: response.reasoning_text.delta\ndata: {{\"delta\": \"Hm\"}}\n\ndata: {}\n\n",
                        failed[0]
                    ),
                    format!(
                        "data: {}\n\ndata: {}\n\n",
                        serde_json::json!({"type": "response.output_item.added", "output_index": 0, "item": thought}),
                        failed[1]
                    ),
                    format!(
                        "data: {}\n\ndata: {}\n\n",
                        serde_json::json!({"type": "response.output_item.done", "output_index": 0, "item": thought}),
                        failed[1]
                    ),
                    format!("data: {}\n\ndata: {}\n\n", delta, failed[0]),
                    format!("data: {whole}\n\n"),
                ];
                for body in begun {
                    for content_type in ["text/event-stream", "application/json"] {
                        let answer = answer_to(&plain, "200 OK", content_type, body.clone());
                        let hidden = told(answer.await.0);
                        assert!(!format!("{hidden:?}").contains("SEALED"));
                    }
                }
            }
        }
    }

    #[test]
    fn codex_responses_body_sets_required_fields_and_omits_unsupported_ones() {
        let mut req = base_request(WireProtocol::OpenAiCodexResponses, "gpt-6.2-sol");
        req.session_id = Some("sess-codex-1".to_owned());
        req.max_output_tokens = NonZeroU32::new(4096);
        req.temperature = crate::provider::Temperature::try_new(0.4).ok();
        req.thinking_level = ThinkingLevel::Medium;
        req.messages = vec![
            Message {
                role: Role::System,
                content: vec![ContentBlock::text("You are a Rust specialist.")],
            },
            Message {
                role: Role::User,
                content: vec![ContentBlock::text("Check Cargo.toml")],
            },
            Message {
                role: Role::Assistant,
                content: vec![
                    ContentBlock::text("Reading file."),
                    ContentBlock::ToolCall {
                        id: "call_1".to_owned(),
                        name: "read".to_owned(),
                        arguments: serde_json::json!({ "path": "Cargo.toml" }),
                    },
                ],
            },
            Message {
                role: Role::Tool,
                content: vec![ContentBlock::ToolResult {
                    call_id: "call_1".to_owned(),
                    content: "[package]\nname = \"demo\"".to_owned(),
                    is_error: false,
                }],
            },
        ];
        req.tools = vec![allen_types::tool::ToolDeclaration {
            name: "read".to_owned(),
            description: "Read a file".to_owned(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }),
            strict: None,
        }];

        let body = build_openai_codex_responses_body(&req, "here");
        assert_eq!(body["model"], "gpt-6.2-sol");
        assert_eq!(body["instructions"], "You are a Rust specialist.");
        assert_eq!(body["store"], false);
        assert_eq!(body["stream"], true);
        assert_eq!(body["prompt_cache_key"], "sess-codex-1");
        assert_eq!(body["reasoning"]["effort"], "medium");
        assert_eq!(body["reasoning"]["summary"], "auto");
        assert_eq!(
            body["include"],
            serde_json::json!(["reasoning.encrypted_content"])
        );
        assert_eq!(body["tool_choice"], "auto");
        assert_eq!(body["parallel_tool_calls"], true);
        assert!(body.get("max_output_tokens").is_none());
        assert!(body.get("temperature").is_none());
        let input = body["input"].as_array().unwrap();
        assert_eq!(input.len(), 4);
        assert_eq!(input[0]["role"], "user");
        assert_eq!(input[0]["content"][0]["type"], "input_text");
        assert_eq!(input[1]["type"], "message");
        assert_eq!(input[1]["role"], "assistant");
        assert_eq!(input[2]["type"], "function_call");
        assert_eq!(input[2]["call_id"], "call_1");
        assert_eq!(input[3]["type"], "function_call_output");
        assert_eq!(input[3]["call_id"], "call_1");
    }

    #[tokio::test]
    async fn codex_responses_transport_routes_to_codex_endpoint_headers_and_parses_sse() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_srv = Arc::clone(&captured);

        let sse_body = concat!(
            "event: response.reasoning_summary_text.delta\n",
            "data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"Checking file.\"}\n\n",
            "event: response.output_item.added\n",
            "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"call_abc\",\"name\":\"read\"}}\n\n",
            "event: response.function_call_arguments.delta\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}\n\n",
            "event: response.output_item.done\n",
            "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"call_abc\",\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}}\n\n",
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Done\"}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-6.2-sol\",\"usage\":{\"input_tokens\":50,\"output_tokens\":12,\"input_tokens_details\":{\"cached_tokens\":10}}}}\n\n"
        );

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            while let Ok(n) = s.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr_str = String::from_utf8_lossy(&req_buf[..pos]);
                    let content_len: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    if req_buf.len() >= pos + 4 + content_len {
                        break;
                    }
                }
            }
            *captured_srv.lock().unwrap() = String::from_utf8_lossy(&req_buf).into_owned();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                sse_body.len(),
                sse_body
            );
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.shutdown().await;
        });

        // Base64url-encoded JWT payload: {"https://api.openai.com/auth":{"chatgpt_account_id":"acct-jwt-123"}}
        let fake_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJodHRwczovL2FwaS5vcGVuYWkuY29tL2F1dGgiOnsiY2hhdGdwdF9hY2NvdW50X2lkIjoiYWNjdC1qd3QtMTIzIn19.sig";
        let creds = Arc::new(StaticKeyProvider::new(
            SecretString::try_new(fake_jwt).unwrap(),
        ));
        let base_url = HttpUrl::try_new(format!("http://{addr}/backend-api")).unwrap();
        let prov = MultiProtocolHttpProvider::new("openai-codex", base_url, creds);
        let mut req = base_request(WireProtocol::OpenAiCodexResponses, "gpt-6.2-sol");
        req.thinking_level = ThinkingLevel::Medium;
        let events: Vec<StreamEvent> = prov.stream(req).collect().await;
        srv.await.unwrap();

        let raw_req = captured.lock().unwrap().clone();
        assert!(
            raw_req.starts_with("POST /backend-api/codex/responses HTTP/1.1\r\n"),
            "unexpected request line: {raw_req}"
        );
        let lower_req = raw_req.to_ascii_lowercase();
        assert!(lower_req.contains("openai-beta: responses=experimental\r\n"));
        assert!(lower_req.contains("originator: codex_cli_rs\r\n"));
        assert!(lower_req.contains("chatgpt-account-id: acct-jwt-123\r\n"));
        assert!(raw_req.contains("\"store\":false"));
        assert!(raw_req.contains("\"stream\":true"));

        assert!(
            events
                .iter()
                .any(|e| matches!(e, StreamEvent::ThinkingDelta(t) if t == "Checking file."))
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, StreamEvent::TextDelta(t) if t == "Done"))
        );
        let done = events
            .iter()
            .find_map(|e| match e {
                StreamEvent::Done(resp) => Some(resp),
                _ => None,
            })
            .expect("expected StreamEvent::Done");
        assert_eq!(done.stop_reason, StopReason::ToolUse);
        assert_eq!(done.model_id, "gpt-6.2-sol");
        assert_eq!(done.usage.input_tokens, 40);
        assert_eq!(done.usage.cache_read_tokens, 10);
        assert_eq!(done.usage.output_tokens, 12);
        assert!(done.content.iter().any(|b| matches!(
            b,
            ContentBlock::Thinking { thinking, .. } if thinking == "Checking file."
        )));
        assert!(done.content.iter().any(|b| matches!(
            b,
            ContentBlock::ToolCall { id, name, arguments }
                if id == "call_abc" && name == "read" && arguments["path"] == "a.txt"
        )));
    }

    #[test]
    fn openai_direct_responses_and_chat_bodies_handle_zdr_prefix_temp_and_schema() {
        use crate::provider::{ProviderPolicy, ResidencyPolicy, Temperature};
        use std::num::NonZeroU32;

        // 1. Direct OpenAI Responses with ZDR, openai/ prefix, high reasoning, disallowed custom temp, and Chat-style json_schema
        let mut resp_req = base_request(WireProtocol::OpenAiResponses, "openai/gpt-6.1-terra");
        resp_req.thinking_level = ThinkingLevel::High;
        resp_req.temperature = Some(Temperature::try_new(0.2).unwrap());
        resp_req.max_output_tokens = NonZeroU32::new(2048);
        resp_req.policy = ProviderPolicy {
            residency: ResidencyPolicy::us(),
            zero_data_retention: true,
            ..ProviderPolicy::default()
        };
        resp_req.response_format = Some(serde_json::json!({
            "type": "json_schema",
            "json_schema": {
                "name": "verdict",
                "strict": true,
                "schema": { "type": "object", "properties": { "ok": { "type": "boolean" } } }
            }
        }));
        let body = build_openai_responses_body_for_provider("openai", &resp_req, "here", true);
        assert_eq!(body["model"], "gpt-6.1-terra");
        assert_eq!(body["store"], serde_json::json!(false));
        assert!(body.get("temperature").is_none());
        assert_eq!(body["reasoning"]["effort"], "high");
        assert_eq!(body["text"]["format"]["type"], "json_schema");
        assert_eq!(body["text"]["format"]["name"], "verdict");
        assert_eq!(body["text"]["format"]["strict"], serde_json::json!(true));

        // ThinkingLevel::Off on gpt-6.1-terra keeps custom temperature.
        resp_req.thinking_level = ThinkingLevel::Off;
        let off_body = build_openai_responses_body_for_provider("openai", &resp_req, "here", true);
        assert!((off_body["temperature"].as_f64().unwrap() - 0.2).abs() < 1e-5);

        // Reasoning-only models (o3, gpt-6.2-sol) omit custom temperature even with ThinkingLevel::Off.
        resp_req.model_id = "openai/o3-mini".to_owned();
        let o3_body = build_openai_responses_body_for_provider("openai", &resp_req, "here", true);
        assert_eq!(o3_body["model"], "o3-mini");
        assert!(o3_body.get("temperature").is_none());

        // Temperature 1.0 is preserved on reasoning models.
        resp_req.temperature = Some(Temperature::try_new(1.0).unwrap());
        let o3_default_temp =
            build_openai_responses_body_for_provider("openai", &resp_req, "here", true);
        assert_eq!(o3_default_temp["temperature"], serde_json::json!(1.0));

        // 2. Direct OpenAI Chat Completions strips OpenRouter-only keys and translates fields.
        let mut chat_req = base_request(WireProtocol::OpenAiCompletions, "openai/gpt-5");
        chat_req.thinking_level = ThinkingLevel::Medium;
        chat_req.max_output_tokens = NonZeroU32::new(1024);
        chat_req.temperature = Some(Temperature::try_new(0.1).unwrap());
        chat_req.policy = ProviderPolicy {
            residency: ResidencyPolicy::us(),
            zero_data_retention: true,
            ..ProviderPolicy::default()
        };
        let oai_chat = build_openai_completions_body_for_provider("openai", &chat_req, true);
        assert_eq!(oai_chat["model"], "gpt-5");
        assert_eq!(oai_chat["max_completion_tokens"], 1024);
        assert!(oai_chat.get("max_tokens").is_none());
        assert_eq!(oai_chat["reasoning_effort"], "medium");
        assert!(oai_chat.get("reasoning").is_none());
        assert!(oai_chat.get("provider").is_none());
        assert!(oai_chat.get("usage").is_none());
        assert!(oai_chat.get("temperature").is_none());
        assert_eq!(oai_chat["store"], serde_json::json!(false));

        // OpenRouter keeps provider routing, usage.include, max_tokens, and prefixed model ID.
        let or_chat = build_openai_completions_body_for_provider("openrouter", &chat_req, true);
        assert_eq!(or_chat["model"], "openai/gpt-5");
        assert_eq!(or_chat["usage"]["include"], serde_json::json!(true));
        assert_eq!(or_chat["provider"]["zdr"], serde_json::json!(true));
        assert_eq!(or_chat["max_tokens"], 1024);
    }

    #[test]
    fn http_error_diagnostics_preserve_structured_fields_and_redact_echoed_secrets() {
        let e400 = classify_http_error(
            400,
            &[],
            br#"{"error":{"type":"invalid_request_error","code":"unsupported_value","param":"temperature","message":"Unsupported value: 'temperature' does not support 0.2"}}"#,
        );
        assert_eq!(e400.kind, ProviderErrorKind::MalformedResponse);
        assert_eq!(e400.http_status, Some(400));
        assert!(e400.safe_message.contains("invalid_request_error"));
        assert!(e400.safe_message.contains("code=unsupported_value"));
        assert!(e400.safe_message.contains("param=temperature"));
        assert!(e400.safe_message.contains("does not support 0.2"));

        // Adversarial echoing proxy: secrets and control characters must never leak.
        let synthetic_bearer = ["super", "secret", "token", "value"].join("-");
        let synthetic_openai = format!("{}{}", "sk-proj-", "0000111122223333");
        let synthetic_google = format!("{}{}", "AIza", "Sy0000111122223333");
        let leaky_payload = serde_json::json!({
            "error": {
                "type": "authentication_error",
                "message": format!(
                    "Bad header Bearer {synthetic_bearer} and {synthetic_openai} and key={synthetic_google}\r\nInjected"
                )
            }
        })
        .to_string();
        let leaky = classify_http_error(401, &[], leaky_payload.as_bytes());
        assert_eq!(leaky.kind, ProviderErrorKind::FatalAuthOrCredit);
        assert!(!leaky.safe_message.contains(&synthetic_bearer));
        assert!(!leaky.safe_message.contains(&synthetic_openai));
        assert!(!leaky.safe_message.contains(&synthetic_google));
        assert!(!leaky.safe_message.contains('\r'));
        assert!(!leaky.safe_message.contains('\n'));
        assert!(leaky.safe_message.contains("[REDACTED]"));

        // Oversized message is bounded cleanly without panic on multibyte UTF-8.
        let long_msg = "x".repeat(600);
        let payload = serde_json::json!({"error": {"message": long_msg}}).to_string();
        let e_long = classify_http_error(400, &[], payload.as_bytes());
        assert!(e_long.safe_message.len() < 320);
        assert!(e_long.safe_message.ends_with("..."));
    }

    #[tokio::test]
    async fn retrying_provider_retries_pre_payload_transient_errors_only() {
        use crate::provider::{CompletionResponse, RetryPolicy, ScriptedProvider};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Retries 429 then 503 and emits exactly one StreamEvent::Start.
        let scripted = ScriptedProvider::new();
        scripted.push_events(vec![StreamEvent::Error(ProviderError {
            kind: ProviderErrorKind::TransientRateLimit,
            http_status: Some(429),
            retry_after: Some(Duration::from_millis(1)),
            safe_message: "429".to_owned(),
        })]);
        scripted.push_events(vec![StreamEvent::Error(ProviderError {
            kind: ProviderErrorKind::TransientUpstream,
            http_status: Some(503),
            retry_after: None,
            safe_message: "503".to_owned(),
        })]);
        scripted.push_response(CompletionResponse {
            content: vec![ContentBlock::text("recovered")],
            stop_reason: StopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: Some("openai".to_owned()),
            model_id: "gpt-5".to_owned(),
        });

        let retrying = RetryingModelProvider::new(
            scripted,
            RetryPolicy::new(3).with_base_backoff(Duration::from_millis(1)),
        );
        let events: Vec<_> = retrying
            .stream(base_request(WireProtocol::OpenAiResponses, "gpt-5"))
            .collect()
            .await;
        let starts = events
            .iter()
            .filter(|e| matches!(e, StreamEvent::Start))
            .count();
        assert_eq!(starts, 1);
        let done = events
            .iter()
            .find_map(|e| match e {
                StreamEvent::Done(r) => Some(r),
                _ => None,
            })
            .expect("expected recovered Done");
        assert_eq!(done.text(), "recovered");

        // 2. Does NOT retry HTTP 404 or non-retryable errors.
        let no_retry_404 = ScriptedProvider::new();
        no_retry_404.push_events(vec![StreamEvent::Error(ProviderError {
            kind: ProviderErrorKind::TransientUpstream,
            http_status: Some(404),
            retry_after: None,
            safe_message: "not found".to_owned(),
        })]);
        no_retry_404.push_response(CompletionResponse {
            content: vec![ContentBlock::text("must not reach")],
            stop_reason: StopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: None,
            model_id: "gpt-5".to_owned(),
        });
        let p404 = RetryingModelProvider::new(
            no_retry_404,
            RetryPolicy::new(3).with_base_backoff(Duration::from_millis(1)),
        );
        let err = collect_completion(&p404, base_request(WireProtocol::OpenAiResponses, "gpt-5"))
            .await
            .expect_err("HTTP 404 must not be retried");
        assert_eq!(err.http_status, Some(404));

        // 3. Adversarial: mid-stream failure AFTER a TextDelta must NOT retry (no duplicate text).
        struct MidStreamFailProvider {
            calls: AtomicUsize,
        }
        impl ModelProvider for MidStreamFailProvider {
            fn stream(&self, _req: CompletionRequest) -> BoxStream<'static, StreamEvent> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(stream::iter(vec![
                    StreamEvent::Start,
                    StreamEvent::TextDelta("partial".to_owned()),
                    StreamEvent::Error(ProviderError {
                        kind: ProviderErrorKind::TransientUpstream,
                        http_status: Some(502),
                        retry_after: None,
                        safe_message: "mid-stream reset".to_owned(),
                    }),
                ]))
            }
        }
        let mid = Arc::new(MidStreamFailProvider {
            calls: AtomicUsize::new(0),
        });
        let mid_retrying = RetryingModelProvider::from_arc(
            Arc::clone(&mid),
            RetryPolicy::new(3).with_base_backoff(Duration::from_millis(1)),
        );
        let err = collect_completion(
            &mid_retrying,
            base_request(WireProtocol::OpenAiResponses, "gpt-5"),
        )
        .await
        .expect_err("mid-stream error must surface without retrying");
        assert_eq!(err.http_status, Some(502));
        assert_eq!(mid.calls.load(Ordering::SeqCst), 1);

        // 4. collect_completion fails closed on stream ending without Done/Error.
        struct TruncatedProvider;
        impl ModelProvider for TruncatedProvider {
            fn stream(&self, _req: CompletionRequest) -> BoxStream<'static, StreamEvent> {
                Box::pin(stream::iter(vec![StreamEvent::Start]))
            }
        }
        let trunc_err = collect_completion(
            &TruncatedProvider,
            base_request(WireProtocol::OpenAiResponses, "gpt-5"),
        )
        .await
        .expect_err("truncated stream must fail closed");
        assert_eq!(trunc_err.kind, ProviderErrorKind::MalformedResponse);

        // 5. RetryPolicy delay clamps Retry-After and handles extreme attempts without overflow.
        let policy = RetryPolicy::new(4)
            .with_base_backoff(Duration::from_millis(500))
            .with_max_backoff(Duration::from_secs(10));
        assert_eq!(
            policy.delay_for_attempt(0, Some(Duration::from_secs(60))),
            Duration::from_secs(10)
        );
        assert_eq!(
            policy.delay_for_attempt(u32::MAX, None),
            Duration::from_secs(10)
        );

        // 6. RetryingModelProvider recovers from 2 transient 503 / SSE errors / truncated EOFs
        // before succeeding, and never retries HTTP 400 invalid_request_error or content policy.
        struct TransientThenOk {
            calls: AtomicUsize,
        }
        impl ModelProvider for TransientThenOk {
            fn stream(&self, req: CompletionRequest) -> BoxStream<'static, StreamEvent> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Box::pin(stream::iter(vec![
                        StreamEvent::Start,
                        StreamEvent::Error(ProviderError {
                            kind: ProviderErrorKind::TransientUpstream,
                            http_status: Some(503),
                            retry_after: None,
                            safe_message: "upstream 503".to_owned(),
                        }),
                    ]))
                } else if n == 1 {
                    // Unexpected EOF before Done/Error with no emitted payload deltas.
                    Box::pin(stream::iter(vec![StreamEvent::Start]))
                } else {
                    Box::pin(stream::iter(vec![
                        StreamEvent::Start,
                        StreamEvent::TextDelta("recovered".to_owned()),
                        StreamEvent::Done(CompletionResponse {
                            content: vec![ContentBlock::text("recovered")],
                            stop_reason: StopReason::Stop,
                            usage: TokenUsage::default(),
                            reported_cost: None,
                            answering_provider: None,
                            model_id: req.model_id,
                        }),
                    ]))
                }
            }
        }
        let recover_inner = Arc::new(TransientThenOk {
            calls: AtomicUsize::new(0),
        });
        let recover_provider = RetryingModelProvider::from_arc(
            Arc::clone(&recover_inner),
            RetryPolicy::new(3).with_base_backoff(Duration::from_millis(1)),
        );
        let recovered = collect_completion(
            &recover_provider,
            base_request(WireProtocol::OpenAiCompletions, "gpt-4.1"),
        )
        .await
        .expect("two transient failures before 200 must recover cleanly");
        assert_eq!(recovered.content, vec![ContentBlock::text("recovered")]);
        assert_eq!(recover_inner.calls.load(Ordering::SeqCst), 3);

        // Inline SSE service_unavailable_error with generic `type: "error"` classifies as transient.
        let sse_503 = classify_inline_sse_error(
            "OpenAI",
            &serde_json::json!({
                "type": "error",
                "code": "service_unavailable_error",
                "message": "The server is temporarily unable to service your request."
            }),
        );
        assert_eq!(sse_503.kind, ProviderErrorKind::TransientUpstream);
        assert!(sse_503.is_retryable());

        // HTTP 400 / content policy refusal is never retried.
        struct NonRetryable400 {
            calls: AtomicUsize,
        }
        impl ModelProvider for NonRetryable400 {
            fn stream(&self, _req: CompletionRequest) -> BoxStream<'static, StreamEvent> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let err = classify_inline_sse_error(
                    "OpenAI",
                    &serde_json::json!({
                        "type": "error",
                        "code": 400,
                        "message": "content policy violation: request refused"
                    }),
                );
                Box::pin(stream::iter(vec![
                    StreamEvent::Start,
                    StreamEvent::Error(err),
                ]))
            }
        }
        let no_retry_inner = Arc::new(NonRetryable400 {
            calls: AtomicUsize::new(0),
        });
        let no_retry_provider = RetryingModelProvider::from_arc(
            Arc::clone(&no_retry_inner),
            RetryPolicy::new(3).with_base_backoff(Duration::from_millis(1)),
        );
        let err400 = collect_completion(
            &no_retry_provider,
            base_request(WireProtocol::OpenAiCompletions, "gpt-4.1"),
        )
        .await
        .expect_err("400 content-policy refusal must not succeed");
        assert!(!err400.is_retryable());
        assert_eq!(no_retry_inner.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn responses_and_codex_bodies_forward_tool_strict_flag() {
        let make_tool = |name: &str, strict: Option<bool>| allen_types::tool::ToolDeclaration {
            name: name.to_owned(),
            description: format!("Tool {name}"),
            parameters: serde_json::json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"],
                "additionalProperties": false,
            }),
            strict,
        };
        let tools = vec![
            make_tool("opt_tool", Some(false)),
            make_tool("strict_tool", Some(true)),
            make_tool("default_tool", None),
        ];

        let mut resp_req = base_request(WireProtocol::OpenAiResponses, "gpt-6.1-terra");
        resp_req.tools = tools.clone();
        let resp_body = build_openai_responses_body(&resp_req, true);
        let resp_tools = resp_body["tools"].as_array().unwrap();
        assert_eq!(resp_tools[0]["strict"], serde_json::json!(false));
        assert_eq!(resp_tools[1]["strict"], serde_json::json!(true));
        assert!(resp_tools[2].get("strict").is_none());

        let mut codex_req = base_request(WireProtocol::OpenAiCodexResponses, "gpt-6.1-terra");
        codex_req.tools = tools;
        let codex_body = build_openai_codex_responses_body(&codex_req, "here");
        let codex_tools = codex_body["tools"].as_array().unwrap();
        assert_eq!(codex_tools[0]["strict"], serde_json::json!(false));
        assert_eq!(codex_tools[1]["strict"], serde_json::json!(true));
        assert!(codex_tools[2].get("strict").is_none());
    }

    #[test]
    fn direct_model_normalization_zdr_store_include_sse_redaction_and_frame_caps() {
        // 1. Multi-byte UTF-8 model IDs spanning byte 7 never panic.
        assert_eq!(normalize_direct_openai_model_id("openai", "éééé"), "éééé");
        assert_eq!(
            normalize_direct_openai_model_id("openai", "🚀openai/gpt-5"),
            "🚀openai/gpt-5"
        );
        assert_eq!(
            normalize_direct_openai_model_id("openai", "OPENAI/gpt-5"),
            "gpt-5"
        );
        assert_eq!(
            normalize_direct_openai_model_id("openai", "openai/"),
            "openai/"
        );

        // 2. Non-OpenRouter OpenAI-compatible gateways honor ZDR/residency with `store: false`.
        let mut zdr_chat = base_request(WireProtocol::OpenAiCompletions, "local/glimmer-30b");
        zdr_chat.policy.zero_data_retention = true;
        let gateway_body =
            build_openai_completions_body_for_provider("local-gateway", &zdr_chat, true);
        assert_eq!(gateway_body["store"], serde_json::json!(false));

        // 3. OpenAI Responses with thinking + ZDR requests `include: ["reasoning.encrypted_content"]`.
        let mut zdr_resp = base_request(WireProtocol::OpenAiResponses, "openai/gpt-6.1-terra");
        zdr_resp.thinking_level = ThinkingLevel::High;
        zdr_resp.policy.zero_data_retention = true;
        let resp_body = build_openai_responses_body_for_provider("openai", &zdr_resp, "here", true);
        assert_eq!(resp_body["store"], serde_json::json!(false));
        assert_eq!(
            resp_body["include"],
            serde_json::json!(["reasoning.encrypted_content"])
        );

        // 4. Inline SSE error messages scrub secrets even inside compact JSON and multi-param URLs.
        let inline_err = classify_inline_sse_error(
            "openai",
            &serde_json::json!({
                "type": "invalid_request_error",
                "message": "{\"error\":\"bad\",\"api_key\":\"sk-ant-1234567890abcdef\"} Authorization:Bearer supersecretbearertoken12345 https://api.example.com/v1?model=gpt&key=sk-proj-abcdefghijklmnop https://alice:topsecret@proxy.internal/v1"
            }),
        );
        for secret in [
            "sk-ant-1234567890abcdef",
            "supersecretbearertoken12345",
            "sk-proj-abcdefghijklmnop",
            "topsecret",
        ] {
            assert!(
                !inline_err.safe_message.contains(secret),
                "leaked '{secret}' in {}",
                inline_err.safe_message
            );
        }
        assert!(inline_err.safe_message.contains("[REDACTED]"));

        // 5. SseFrameDecoder rejects oversized unterminated lines AND empty `data:\n` floods.
        let mut dec = SseFrameDecoder::new();
        let huge = vec![b'a'; MAX_SSE_FRAME_BYTES + 1];
        let err = dec
            .push_bytes(&huge)
            .expect_err("oversized unterminated SSE line must fail closed");
        assert_eq!(err.kind, ProviderErrorKind::MalformedResponse);

        let mut empty_dec = SseFrameDecoder::new();
        let empty_chunk = "data:\n".repeat(16_384);
        let mut hit_cap = false;
        for _ in 0..=MAX_SSE_FRAME_BYTES / 16_384 {
            if empty_dec.push_bytes(empty_chunk.as_bytes()).is_err() {
                hit_cap = true;
                break;
            }
        }
        assert!(hit_cap, "empty `data:\\n` flood must hit frame byte cap");
    }
}
