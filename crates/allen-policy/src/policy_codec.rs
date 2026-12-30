//! Pure chat-completions request rewriting, request/settlement hook contracts, and JSON/SSE
//! response metadata extraction.
//!
//! This module contains zero network, socket, or async runtime dependencies and compiles
//! under `--no-default-features` as well as `wasm32-unknown-unknown`. Both HTTP request proxies
//! and WebAssembly policy workers share these contracts to enforce identical request-rewriting,
//! pre-dispatch hook inspection, lone-UTF-16-surrogate preservation, and token/cost/provider
//! extraction rules.

use allen_types::http::HeaderPair;
use allen_types::money::{MicroUsd, SettledCost, TokenUsage};
use allen_types::residency::ProviderPolicy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use thiserror::Error;

const MAX_JSON_DEPTH: usize = 128;
const DEFAULT_MAX_OUTPUT_TOKENS: u64 = 4_096;
const STANDARD_TOKEN_FIELDS: [&str; 3] =
    ["max_tokens", "max_completion_tokens", "max_output_tokens"];

/// Rewritten chat-completions request body representation.
///
/// Standard UTF-8 payloads parse into [`Self::Json`]. Payloads that contain lone UTF-16
/// surrogates (which [`serde_json::Value`] cannot represent in Rust UTF-8 strings) stay in
/// [`Self::RawJson`] so raw byte fidelity is preserved across proxy hops.
#[derive(Clone, Debug, PartialEq)]
pub enum RequestBody {
    /// Standard UTF-8 JSON payload parsed into a mutable [`serde_json::Value`].
    Json(serde_json::Value),
    /// Raw JSON object bytes preserved verbatim when the payload contains lone UTF-16 surrogates.
    RawJson(Vec<u8>),
}

impl RequestBody {
    /// Serializes this request body into UTF-8/raw JSON bytes ready for HTTP transmission.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Json(val) => serde_json::to_vec(&val).unwrap_or_default(),
            Self::RawJson(bytes) => bytes,
        }
    }
}

/// HTTP error response returned by a [`RequestHook`] to abort dispatch before hitting upstream.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("HTTP {status} ({code}): {message}")]
pub struct HookRejection {
    /// HTTP status code written back to the client (for example `400` or `403`).
    pub status: u16,
    /// Machine-readable error code emitted in the JSON response `"error"` field.
    pub code: String,
    /// Human-readable refusal message emitted in the JSON response `"message"` field.
    pub message: String,
}

impl HookRejection {
    /// Creates a [`HookRejection`] with HTTP `status`, machine `code`, and diagnostic `message`.
    #[must_use]
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Mutable request context inspected or rewritten by [`RequestHook`] before upstream dispatch.
#[derive(Clone, Debug, PartialEq)]
pub struct RequestContext {
    /// HTTP method of the incoming request (for example `"POST"`).
    pub method: String,
    /// Validated request path (for example `"/v1/chat/completions"`).
    pub path: String,
    /// Model identifier extracted from the request JSON payload.
    pub model_id: String,
    /// Additional validated headers appended to the upstream HTTP request by hooks.
    pub extra_upstream_headers: Vec<HeaderPair>,
    /// Mutable JSON or raw-JSON request body forwarded upstream.
    pub body: RequestBody,
}

/// Composable pre-dispatch hook for consumer-supplied request inspection, header injection, or rewriting.
pub trait RequestHook: Send + Sync {
    /// Inspects or mutates `ctx` before upstream dispatch.
    ///
    /// # Errors
    ///
    /// Returning `Err(HookRejection)` aborts dispatch immediately and surfaces the rejection status,
    /// machine error code, and diagnostic message to the caller.
    fn on_request(&self, ctx: &mut RequestContext) -> Result<(), HookRejection>;
}

/// Terminal outcome recorded in a [`SettledCallEvent`] for each settled upstream attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettledCallOutcome {
    /// Upstream returned a 2xx response and passed residency and framing checks.
    Succeeded,
    /// Answering provider was missing or violated enforced residency rules.
    ResidencyRefused,
    /// Upstream returned a non-2xx, non-redirect HTTP status code.
    UpstreamHttpError,
    /// Upstream returned an HTTP 3xx redirect, which the caller refused.
    UpstreamRedirectRefused,
    /// Upstream stream ended before its completion sentinel, truncated its body, or exceeded size limits.
    TruncatedStream,
    /// Credential resolution, URL validation, proxy setup, TCP/TLS connect, or header read failed.
    TransportError,
    /// Downstream client write timed out or disconnected before receiving the full response.
    DownstreamStalled,
}

/// Secret-free per-call settlement record emitted to [`SettlementHook`] observers.
///
/// Carries only low-cardinality metadata, timestamps, token counts, and integer microdollar
/// figures. Never holds prompt text, completion text, HTTP headers, or credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledCallEvent {
    /// Monotonic per-instance sequence number assigned when the call settles.
    pub call_id: u64,
    /// Unix timestamp in milliseconds when upstream dispatch started.
    pub started_at_ms: i64,
    /// Unix timestamp in milliseconds when the call settled.
    pub finished_at_ms: i64,
    /// Model identifier requested by the caller.
    pub model_id: String,
    /// Answering provider identity reported by upstream, if observed.
    pub answering_provider: Option<String>,
    /// Upstream HTTP status code, if response headers were received.
    pub http_status: Option<u16>,
    /// Normalized token usage reported by upstream, if observed.
    pub usage: Option<TokenUsage>,
    /// Final settled cost and provenance basis.
    pub settled: SettledCost,
    /// Worst-case budget reservation held for this call in [`MicroUsd`].
    pub reserved_micro_usd: MicroUsd,
    /// Terminal outcome category for this upstream attempt.
    pub outcome: SettledCallOutcome,
}

/// Synchronous post-settlement observer invoked immediately after each upstream call settles
/// its budget reservation.
pub trait SettlementHook: Send + Sync {
    /// Observes the secret-free [`SettledCallEvent`] produced when an upstream attempt settles.
    fn on_settled(&self, event: &SettledCallEvent);
}

/// Declarative validation and rewriting rules applied to chat-completions JSON requests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestRewritePolicy {
    /// Permitted model identifiers; an empty list allows any non-empty `"model"` string.
    pub allowed_models: Vec<String>,
    /// Top-level caller JSON keys rejected with [`RequestRewriteError::ForbiddenKey`].
    pub forbidden_request_keys: Vec<String>,
    /// Top-level caller JSON keys silently removed before forwarding.
    pub stripped_request_keys: Vec<String>,
    /// Per-model upper bounds clamping output token limits.
    pub model_max_output_tokens: BTreeMap<String, NonZeroU32>,
    /// Per-model output-token field name overrides (for example `"max_completion_tokens"`).
    pub model_token_fields: BTreeMap<String, String>,
    /// When `true`, injects `usage: { "include": true }` (and `stream_options: { "include_usage": true }` when `stream: true`).
    pub inject_usage: bool,
    /// Provider routing, zero-data-retention, and residency rules injected under top-level `"provider"`.
    pub provider_policy: ProviderPolicy,
}

/// Validated and rewritten chat-completions request ready for budget reservation and dispatch.
#[derive(Clone, Debug, PartialEq)]
pub struct PreparedChatRequest {
    /// Validated model identifier extracted from the request JSON.
    pub model_id: String,
    /// Effective output token limit used for worst-case budget reservation.
    pub max_output_tokens: u64,
    /// Rewritten JSON or lone-surrogate-preserving raw-JSON body.
    pub body: RequestBody,
}

/// Validation error returned by [`rewrite_chat_completions_request`].
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum RequestRewriteError {
    /// The body was malformed JSON or was not a top-level JSON object.
    #[error("{0}")]
    InvalidJson(String),
    /// The caller supplied a top-level key listed in [`RequestRewritePolicy::forbidden_request_keys`].
    #[error("forbidden request key {0:?}")]
    ForbiddenKey(String),
    /// The `"model"` field was missing, empty, or outside [`RequestRewritePolicy::allowed_models`].
    #[error("model {0:?} is not allowed")]
    ModelNotAllowed(String),
}

/// Answering provider, normalized token usage, and optional provider-reported cost extracted
/// from a chat-completions JSON response or SSE stream.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseMetadata {
    /// Upstream answering provider identity reported in the response payload, if present.
    pub answering_provider: Option<String>,
    /// Normalized token usage with cached prompt tokens subtracted from `input_tokens`.
    pub usage: TokenUsage,
    /// Provider-reported monetary cost in [`MicroUsd`], if present and valid.
    pub reported_cost: Option<MicroUsd>,
}

/// Maximum bytes buffered for a single unterminated SSE line before discarding it to prevent
/// unbounded memory growth on malformed streams without newlines.
const MAX_SSE_PENDING_LINE_BYTES: usize = 2 * 1024 * 1024;

/// Incremental byte-safe SSE scanner that extracts answering provider, token usage, cost,
/// and `[DONE]` completion state across arbitrarily split TCP or stream chunks.
#[derive(Clone, Debug, Default)]
pub struct SseMetadataAccumulator {
    pending: Vec<u8>,
    discarding_oversized_line: bool,
    answering_provider: Option<String>,
    usage: TokenUsage,
    reported_cost: Option<MicroUsd>,
    done_seen: bool,
}

impl SseMetadataAccumulator {
    /// Creates an empty SSE metadata accumulator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds raw SSE bytes into the accumulator and returns any newly observed answering
    /// provider strings from complete `data:` lines in this chunk.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Vec<String> {
        let mut observed_providers = Vec::new();
        let mut rest = chunk;
        while !rest.is_empty() {
            if self.discarding_oversized_line {
                if let Some(nl) = rest.iter().position(|&b| b == b'\n') {
                    self.discarding_oversized_line = false;
                    rest = &rest[nl + 1..];
                } else {
                    break;
                }
                continue;
            }
            if let Some(nl) = rest.iter().position(|&b| b == b'\n') {
                let line_slice = &rest[..=nl];
                rest = &rest[nl + 1..];
                if self.pending.len().saturating_add(line_slice.len()) > MAX_SSE_PENDING_LINE_BYTES
                {
                    self.pending.clear();
                    continue;
                }
                if self.pending.is_empty() {
                    if let Some(prov) = self.process_raw_line(line_slice) {
                        observed_providers.push(prov);
                    }
                } else {
                    self.pending.extend_from_slice(line_slice);
                    let raw_line = std::mem::take(&mut self.pending);
                    if let Some(prov) = self.process_raw_line(&raw_line) {
                        observed_providers.push(prov);
                    }
                }
            } else {
                if self.pending.len().saturating_add(rest.len()) > MAX_SSE_PENDING_LINE_BYTES {
                    self.pending.clear();
                    self.discarding_oversized_line = true;
                } else {
                    self.pending.extend_from_slice(rest);
                }
                break;
            }
        }
        observed_providers
    }

    /// Processes any remaining partial line at end-of-stream and returns any final observed
    /// answering provider string.
    pub fn finish(&mut self) -> Option<String> {
        if self.discarding_oversized_line {
            self.discarding_oversized_line = false;
            self.pending.clear();
            return None;
        }
        if self.pending.is_empty() {
            return None;
        }
        let tail = std::mem::take(&mut self.pending);
        self.process_raw_line(&tail)
    }

    /// Returns `true` after a `data: [DONE]` sentinel line has been observed.
    #[must_use]
    pub const fn done_seen(&self) -> bool {
        self.done_seen
    }

    /// Returns the latest accumulated [`ResponseMetadata`] snapshot.
    #[must_use]
    pub fn metadata(&self) -> ResponseMetadata {
        ResponseMetadata {
            answering_provider: self.answering_provider.clone(),
            usage: self.usage,
            reported_cost: self.reported_cost,
        }
    }

    fn process_raw_line(&mut self, raw_line: &[u8]) -> Option<String> {
        let text = String::from_utf8_lossy(raw_line);
        let line = text.trim_end_matches(['\r', '\n']);
        let data = line.strip_prefix("data:")?;
        let trimmed = data.trim();
        if trimmed == "[DONE]" {
            self.done_seen = true;
            return None;
        }
        if trimmed.is_empty() {
            return None;
        }
        let meta = extract_json_metadata(trimmed.as_bytes());
        if meta.usage.total() > 0 {
            self.usage = meta.usage;
        }
        if meta.reported_cost.is_some() {
            self.reported_cost = meta.reported_cost;
        }
        if let Some(prov) = meta.answering_provider {
            self.answering_provider = Some(prov.clone());
            return Some(prov);
        }
        None
    }
}

/// Builds the OpenRouter-compatible `"provider"` routing policy JSON object from `policy`.
///
/// Forces `allow_fallbacks: false` and `data_collection: "deny"` whenever residency is
/// enforced, sets `zdr: true` when zero-data-retention is requested, and forwards any
/// residency allowlist (`only`), `provider_order` (`order`), and `provider_sort` (`sort`).
#[must_use]
pub fn build_provider_policy_object(policy: &ProviderPolicy) -> serde_json::Value {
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
    serde_json::Value::Object(provider_obj)
}

/// Extracts answering provider, normalized [`TokenUsage`], and optional provider-reported
/// [`MicroUsd`] cost from a single chat-completions JSON object.
///
/// Subtracts `usage.prompt_tokens_details.cached_tokens` from `usage.prompt_tokens` so
/// cached prompt tokens are never double-counted in [`TokenUsage::input_tokens`].
#[must_use]
pub fn extract_json_metadata(body: &[u8]) -> ResponseMetadata {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return ResponseMetadata::default();
    };
    let answering_provider = val
        .get("provider")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let cache_read_tokens = val
        .pointer("/usage/prompt_tokens_details/cached_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let raw_prompt_tokens = val
        .pointer("/usage/prompt_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let usage = TokenUsage::from_inclusive_prompt(
        raw_prompt_tokens,
        val.pointer("/usage/completion_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        cache_read_tokens,
        0,
    );
    let reported_cost = val
        .pointer("/usage/cost")
        .and_then(|v| v.as_f64())
        .and_then(|usd| MicroUsd::from_usd(usd).ok());
    ResponseMetadata {
        answering_provider,
        usage,
        reported_cost,
    }
}

/// Extracts answering provider, normalized [`TokenUsage`], and optional provider-reported
/// [`MicroUsd`] cost from a buffered Server-Sent Events (`text/event-stream`) payload.
#[must_use]
pub fn extract_sse_metadata(body: &[u8]) -> ResponseMetadata {
    let mut acc = SseMetadataAccumulator::new();
    let _ = acc.push_bytes(body);
    let _ = acc.finish();
    acc.metadata()
}

/// Validates and rewrites a chat-completions JSON request according to `policy`.
///
/// Applies the following steps in order on both standard UTF-8 JSON and raw JSON bodies
/// containing lone UTF-16 surrogates (preserving untouched fields verbatim):
/// 1. Rejects any top-level key in [`RequestRewritePolicy::forbidden_request_keys`].
/// 2. Removes any top-level key in [`RequestRewritePolicy::stripped_request_keys`].
/// 3. Validates `"model"` against [`RequestRewritePolicy::allowed_models`].
/// 4. Applies per-model output token field remapping (`model_token_fields`) and clamping or
///    default-cap injection (`model_max_output_tokens`).
/// 5. Injects `usage: { "include": true }` (and `stream_options: { "include_usage": true }`
///    when `stream: true`) when `inject_usage` is enabled.
/// 6. Injects the gateway-enforced `"provider"` policy object.
///
/// # Errors
///
/// Returns [`RequestRewriteError::InvalidJson`] if `body` is not a valid JSON object,
/// [`RequestRewriteError::ForbiddenKey`] if a caller-supplied forbidden key is present, or
/// [`RequestRewriteError::ModelNotAllowed`] if `"model"` is missing or outside `allowed_models`.
///
/// # Examples
///
/// ```rust
/// use allen_policy::policy_codec::{RequestRewritePolicy, rewrite_chat_completions_request};
/// use std::collections::BTreeMap;
/// use std::num::NonZeroU32;
///
/// let mut policy = RequestRewritePolicy {
///     allowed_models: vec!["openai/o3".to_owned()],
///     forbidden_request_keys: vec!["provider".to_owned()],
///     stripped_request_keys: vec!["store".to_owned()],
///     model_max_output_tokens: BTreeMap::from([("openai/o3".to_owned(), NonZeroU32::new(2048).unwrap())]),
///     model_token_fields: BTreeMap::from([("openai/o3".to_owned(), "max_completion_tokens".to_owned())]),
///     inject_usage: true,
///     ..RequestRewritePolicy::default()
/// };
///
/// let raw = br#"{"model":"openai/o3","store":true,"max_tokens":9999,"messages":[{"role":"user","content":"hi"}]}"#;
/// let prepared = rewrite_chat_completions_request(raw, &policy).unwrap();
/// assert_eq!(prepared.model_id, "openai/o3");
/// assert_eq!(prepared.max_output_tokens, 2048);
/// let out: serde_json::Value = serde_json::from_slice(&prepared.body.into_bytes()).unwrap();
/// assert!(out.get("store").is_none());
/// assert!(out.get("max_tokens").is_none());
/// assert_eq!(out["max_completion_tokens"], serde_json::json!(2048));
/// ```
pub fn rewrite_chat_completions_request(
    body: &[u8],
    policy: &RequestRewritePolicy,
) -> Result<PreparedChatRequest, RequestRewriteError> {
    let provider_value = build_provider_policy_object(&policy.provider_policy);

    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(mut payload) => {
            let Some(obj) = payload.as_object_mut() else {
                return Err(RequestRewriteError::InvalidJson(
                    "request body must be a JSON object".to_owned(),
                ));
            };

            // 1. Check caller-supplied forbidden keys before stripping or policy injection.
            for forbidden in &policy.forbidden_request_keys {
                if obj.contains_key(forbidden) {
                    return Err(RequestRewriteError::ForbiddenKey(forbidden.clone()));
                }
            }

            // 2. Strip caller keys listed in stripped_request_keys.
            for stripped in &policy.stripped_request_keys {
                obj.remove(stripped);
            }

            // 3. Validate model identifier against allowed_models.
            let model_id = obj
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            if model_id.is_empty()
                || (!policy.allowed_models.is_empty()
                    && !policy.allowed_models.iter().any(|m| m == &model_id))
            {
                return Err(RequestRewriteError::ModelNotAllowed(model_id));
            }

            // 4. Apply per-model token field remapping and output token clamping / cap injection.
            let model_cap = policy
                .model_max_output_tokens
                .get(&model_id)
                .map(|c| u64::from(c.get()));
            let target_field = policy
                .model_token_fields
                .get(&model_id)
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let max_output_tokens = apply_token_limits_json(obj, model_cap, target_field);

            // 5. Optional usage / stream_options injection.
            if policy.inject_usage {
                let usage_entry = obj
                    .entry("usage".to_owned())
                    .or_insert_with(|| serde_json::json!({}));
                if let Some(uobj) = usage_entry.as_object_mut() {
                    uobj.insert("include".to_owned(), serde_json::Value::Bool(true));
                } else {
                    *usage_entry = serde_json::json!({ "include": true });
                }
                let is_streaming = obj.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
                if is_streaming {
                    let so_entry = obj
                        .entry("stream_options".to_owned())
                        .or_insert_with(|| serde_json::json!({}));
                    if let Some(so_obj) = so_entry.as_object_mut() {
                        so_obj.insert("include_usage".to_owned(), serde_json::Value::Bool(true));
                    } else {
                        *so_entry = serde_json::json!({ "include_usage": true });
                    }
                }
            }

            // 6. Inject gateway-enforced provider policy object.
            obj.insert("provider".to_owned(), provider_value);

            Ok(PreparedChatRequest {
                model_id,
                max_output_tokens,
                body: RequestBody::Json(payload),
            })
        }
        Err(_) => rewrite_raw_json_request(body, policy, &provider_value),
    }
}

fn apply_token_limits_json(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    model_cap: Option<u64>,
    target_field: Option<&str>,
) -> u64 {
    if let Some(target) = target_field {
        let mut observed_valid: Option<u64> = None;
        let mut saw_any = false;
        let mut check_field = |field: &str| {
            if let Some(val) = obj.get(field) {
                saw_any = true;
                if let Some(n) = val.as_u64() {
                    observed_valid = Some(observed_valid.map_or(n, |prev| prev.min(n)));
                }
            }
        };
        check_field(target);
        for field in STANDARD_TOKEN_FIELDS {
            if field != target {
                check_field(field);
            }
        }
        for field in STANDARD_TOKEN_FIELDS {
            if field != target {
                obj.remove(field);
            }
        }
        let resolved = match (observed_valid, model_cap) {
            (Some(v), Some(cap)) => Some(v.min(cap)),
            (Some(v), None) => Some(v),
            (None, Some(cap)) => Some(cap),
            (None, None) => {
                if saw_any {
                    obj.remove(target);
                }
                None
            }
        };
        if let Some(val) = resolved {
            obj.insert(target.to_owned(), serde_json::json!(val));
            val
        } else {
            DEFAULT_MAX_OUTPUT_TOKENS
        }
    } else {
        if let Some(cap) = model_cap {
            let mut saw_limit_field = false;
            for field in STANDARD_TOKEN_FIELDS {
                if let Some(val) = obj.get_mut(field) {
                    saw_limit_field = true;
                    let current = val.as_u64().unwrap_or(cap);
                    if current > cap || !val.is_u64() {
                        *val = serde_json::json!(cap);
                    }
                }
            }
            if !saw_limit_field {
                obj.insert("max_tokens".to_owned(), serde_json::json!(cap));
            }
        }
        STANDARD_TOKEN_FIELDS
            .iter()
            .find_map(|field| obj.get(*field).and_then(|v| v.as_u64()))
            .unwrap_or_else(|| model_cap.unwrap_or(DEFAULT_MAX_OUTPUT_TOKENS))
    }
}

fn rewrite_raw_json_request(
    body: &[u8],
    policy: &RequestRewritePolicy,
    provider_value: &serde_json::Value,
) -> Result<PreparedChatRequest, RequestRewriteError> {
    let raw_obj = RawJsonObject::parse(body).map_err(|_| {
        RequestRewriteError::InvalidJson("request body must be valid JSON".to_owned())
    })?;

    // 1. Check caller-supplied forbidden keys.
    for field in &raw_obj.fields {
        if policy
            .forbidden_request_keys
            .iter()
            .any(|k| k == &field.key)
        {
            return Err(RequestRewriteError::ForbiddenKey(field.key.clone()));
        }
    }

    // 2. Collect stripped top-level keys.
    let mut remove_keys: BTreeSet<String> = policy.stripped_request_keys.iter().cloned().collect();

    // 3. Validate model identifier (respecting if "model" itself was stripped).
    let model_id = if remove_keys.contains("model") {
        String::new()
    } else {
        raw_obj.get_str("model").unwrap_or_default()
    };
    if model_id.is_empty()
        || (!policy.allowed_models.is_empty()
            && !policy.allowed_models.iter().any(|m| m == &model_id))
    {
        return Err(RequestRewriteError::ModelNotAllowed(model_id));
    }

    let mut updates: BTreeMap<String, String> = BTreeMap::new();

    // 4. Per-model token field remapping and clamping / cap injection.
    let model_cap = policy
        .model_max_output_tokens
        .get(&model_id)
        .map(|c| u64::from(c.get()));
    let target_field = policy
        .model_token_fields
        .get(&model_id)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let max_output_tokens = if let Some(target) = target_field {
        let mut observed_valid: Option<u64> = None;
        let mut saw_any = false;
        {
            let mut inspect_field = |field: &str| {
                if !remove_keys.contains(field) && raw_obj.first_field(field).is_some() {
                    saw_any = true;
                    if let Some(n) = raw_obj.get_u64(field) {
                        observed_valid = Some(observed_valid.map_or(n, |prev| prev.min(n)));
                    }
                }
            };
            inspect_field(target);
            for field in STANDARD_TOKEN_FIELDS {
                if field != target {
                    inspect_field(field);
                }
            }
        }
        for field in STANDARD_TOKEN_FIELDS {
            if field != target {
                remove_keys.insert(field.to_owned());
            }
        }
        let resolved = match (observed_valid, model_cap) {
            (Some(v), Some(cap)) => Some(v.min(cap)),
            (Some(v), None) => Some(v),
            (None, Some(cap)) => Some(cap),
            (None, None) => {
                if saw_any {
                    remove_keys.insert(target.to_owned());
                }
                None
            }
        };
        if let Some(val) = resolved {
            remove_keys.remove(target);
            updates.insert(target.to_owned(), val.to_string());
            val
        } else {
            DEFAULT_MAX_OUTPUT_TOKENS
        }
    } else {
        let mut effective_max_out = STANDARD_TOKEN_FIELDS
            .iter()
            .filter(|f| !remove_keys.contains(**f))
            .find_map(|f| raw_obj.get_u64(f));
        if let Some(cap) = model_cap {
            let mut saw_limit_field = false;
            for field in STANDARD_TOKEN_FIELDS {
                if !remove_keys.contains(field) && raw_obj.first_field(field).is_some() {
                    saw_limit_field = true;
                    let current = raw_obj.get_u64(field).unwrap_or(cap.saturating_add(1));
                    if current > cap {
                        updates.insert(field.to_owned(), cap.to_string());
                    }
                }
            }
            if !saw_limit_field {
                remove_keys.remove("max_tokens");
                updates.insert("max_tokens".to_owned(), cap.to_string());
            }
            effective_max_out = Some(effective_max_out.map_or(cap, |v| v.min(cap)));
        }
        effective_max_out.unwrap_or_else(|| model_cap.unwrap_or(DEFAULT_MAX_OUTPUT_TOKENS))
    };

    // 5. Optional usage / stream_options injection.
    if policy.inject_usage {
        let mut usage_val = if remove_keys.contains("usage") {
            serde_json::Map::new()
        } else {
            raw_obj
                .get_value("usage")
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default()
        };
        usage_val.insert("include".to_owned(), serde_json::Value::Bool(true));
        remove_keys.remove("usage");
        updates.insert(
            "usage".to_owned(),
            serde_json::to_string(&usage_val).unwrap_or_else(|_| "{\"include\":true}".into()),
        );
        let is_streaming =
            !remove_keys.contains("stream") && raw_obj.get_bool("stream").unwrap_or(false);
        if is_streaming {
            let mut so_val = if remove_keys.contains("stream_options") {
                serde_json::Map::new()
            } else {
                raw_obj
                    .get_value("stream_options")
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default()
            };
            so_val.insert("include_usage".to_owned(), serde_json::Value::Bool(true));
            remove_keys.remove("stream_options");
            updates.insert(
                "stream_options".to_owned(),
                serde_json::to_string(&so_val)
                    .unwrap_or_else(|_| "{\"include_usage\":true}".into()),
            );
        }
    }

    // 6. Inject gateway-enforced provider policy object.
    remove_keys.remove("provider");
    updates.insert(
        "provider".to_owned(),
        serde_json::to_string(provider_value).unwrap_or_else(|_| "{}".into()),
    );

    Ok(PreparedChatRequest {
        model_id,
        max_output_tokens,
        body: RequestBody::RawJson(raw_obj.rewrite(&remove_keys, &updates)),
    })
}

// ---------------------------------------------------------------- Raw JSON scanner/splicer (lone surrogate safe)

#[derive(Debug)]
struct RawJsonField {
    key: String,
    key_start: usize,
    value_start: usize,
    value_end: usize,
}

#[derive(Debug)]
struct RawJsonObject<'a> {
    src: &'a [u8],
    fields: Vec<RawJsonField>,
}

impl<'a> RawJsonObject<'a> {
    fn parse(src: &'a [u8]) -> Result<Self, &'static str> {
        let mut pos = skip_json_ws(src, 0);
        if src.get(pos) != Some(&b'{') {
            return Err("request body must be a JSON object");
        }
        pos += 1;
        pos = skip_json_ws(src, pos);
        let mut fields = Vec::new();
        let mut seen_keys = BTreeSet::new();
        if src.get(pos) == Some(&b'}') {
            pos = skip_json_ws(src, pos + 1);
            if pos != src.len() {
                return Err("trailing characters after JSON object");
            }
            return Ok(Self { src, fields });
        }
        loop {
            let key_start = pos;
            let key_end = scan_json_string(src, pos)?;
            let key: String = serde_json::from_slice(&src[key_start..key_end])
                .map_err(|_| "top-level JSON object key must be valid UTF-8")?;
            if !seen_keys.insert(key.clone()) {
                return Err("duplicate top-level JSON object key");
            }
            pos = skip_json_ws(src, key_end);
            if src.get(pos) != Some(&b':') {
                return Err("expected ':' after JSON object key");
            }
            pos = skip_json_ws(src, pos + 1);
            let value_start = pos;
            let value_end = scan_json_value(src, pos, 0)?;
            fields.push(RawJsonField {
                key,
                key_start,
                value_start,
                value_end,
            });
            pos = skip_json_ws(src, value_end);
            match src.get(pos) {
                Some(&b',') => {
                    pos = skip_json_ws(src, pos + 1);
                }
                Some(&b'}') => {
                    pos = skip_json_ws(src, pos + 1);
                    if pos != src.len() {
                        return Err("trailing characters after JSON object");
                    }
                    return Ok(Self { src, fields });
                }
                _ => return Err("expected ',' or '}' in JSON object"),
            }
        }
    }

    fn first_field(&self, key: &str) -> Option<&RawJsonField> {
        self.fields.iter().find(|f| f.key == key)
    }

    fn get_str(&self, key: &str) -> Option<String> {
        let f = self.first_field(key)?;
        serde_json::from_slice::<String>(&self.src[f.value_start..f.value_end]).ok()
    }

    fn get_bool(&self, key: &str) -> Option<bool> {
        let f = self.first_field(key)?;
        match &self.src[f.value_start..f.value_end] {
            b"true" => Some(true),
            b"false" => Some(false),
            _ => None,
        }
    }

    fn get_u64(&self, key: &str) -> Option<u64> {
        let f = self.first_field(key)?;
        std::str::from_utf8(&self.src[f.value_start..f.value_end])
            .ok()?
            .parse::<u64>()
            .ok()
    }

    fn get_value(&self, key: &str) -> Option<serde_json::Value> {
        let f = self.first_field(key)?;
        serde_json::from_slice(&self.src[f.value_start..f.value_end]).ok()
    }

    /// Rebuilds the raw JSON object while removing keys in `remove` and replacing or inserting
    /// keys in `updates`. Every untouched field slice (including lone UTF-16 surrogates) is
    /// copied verbatim byte-for-byte.
    fn rewrite(&self, remove: &BTreeSet<String>, updates: &BTreeMap<String, String>) -> Vec<u8> {
        if remove.is_empty() && updates.is_empty() {
            return self.src.to_vec();
        }
        let mut out = Vec::with_capacity(self.src.len() + 128);
        out.push(b'{');
        let mut emitted = false;
        let mut applied: BTreeSet<&str> = BTreeSet::new();

        for f in &self.fields {
            if remove.contains(&f.key) && !updates.contains_key(&f.key) {
                continue;
            }
            if let Some(replacement) = updates.get(&f.key) {
                if !applied.insert(f.key.as_str()) {
                    // Collapse duplicate caller keys when rewriting that key.
                    continue;
                }
                if emitted {
                    out.push(b',');
                }
                out.extend_from_slice(&self.src[f.key_start..f.value_start]);
                out.extend_from_slice(replacement.as_bytes());
                emitted = true;
            } else {
                if emitted {
                    out.push(b',');
                }
                out.extend_from_slice(&self.src[f.key_start..f.value_end]);
                emitted = true;
            }
        }

        for (key, val_json) in updates {
            if applied.contains(key.as_str()) {
                continue;
            }
            if emitted {
                out.push(b',');
            }
            let encoded_key = serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\""));
            out.extend_from_slice(encoded_key.as_bytes());
            out.push(b':');
            out.extend_from_slice(val_json.as_bytes());
            emitted = true;
        }
        out.push(b'}');
        out
    }
}

fn skip_json_ws(src: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = src.get(pos) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

fn scan_json_string(src: &[u8], start: usize) -> Result<usize, &'static str> {
    if src.get(start) != Some(&b'"') {
        return Err("expected '\"' at start of JSON string");
    }
    let mut pos = start + 1;
    while pos < src.len() {
        let b = src[pos];
        if b == b'"' {
            return Ok(pos + 1);
        }
        if b < 0x20 {
            return Err("unescaped control character in JSON string");
        }
        if b == b'\\' {
            pos += 1;
            let Some(&esc) = src.get(pos) else {
                return Err("truncated escape in JSON string");
            };
            match esc {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => pos += 1,
                b'u' => {
                    // Permit any 4 hex digits (including lone UTF-16 surrogates) for verbatim proxy fidelity.
                    if pos + 4 >= src.len()
                        || !src[pos + 1..=pos + 4].iter().all(u8::is_ascii_hexdigit)
                    {
                        return Err("invalid \\uXXXX escape in JSON string");
                    }
                    pos += 5;
                }
                _ => return Err("invalid escape sequence in JSON string"),
            }
        } else {
            pos += 1;
        }
    }
    Err("unterminated JSON string")
}

fn scan_json_number(src: &[u8], start: usize) -> Result<usize, &'static str> {
    let mut pos = start;
    if src.get(pos) == Some(&b'-') {
        pos += 1;
    }
    match src.get(pos) {
        Some(&b'0') => pos += 1,
        Some(b'1'..=b'9') => {
            pos += 1;
            while src.get(pos).is_some_and(u8::is_ascii_digit) {
                pos += 1;
            }
        }
        _ => return Err("invalid JSON number"),
    }
    if src.get(pos) == Some(&b'.') {
        pos += 1;
        if !src.get(pos).is_some_and(u8::is_ascii_digit) {
            return Err("invalid JSON number fraction");
        }
        while src.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
    }
    if matches!(src.get(pos), Some(b'e' | b'E')) {
        pos += 1;
        if matches!(src.get(pos), Some(b'+' | b'-')) {
            pos += 1;
        }
        if !src.get(pos).is_some_and(u8::is_ascii_digit) {
            return Err("invalid JSON number exponent");
        }
        while src.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
    }
    Ok(pos)
}

fn scan_json_value(src: &[u8], start: usize, depth: usize) -> Result<usize, &'static str> {
    if depth > MAX_JSON_DEPTH {
        return Err("JSON nesting depth exceeds limit");
    }
    let pos = skip_json_ws(src, start);
    let Some(&b) = src.get(pos) else {
        return Err("unexpected EOF in JSON value");
    };
    match b {
        b'"' => scan_json_string(src, pos),
        b'{' => {
            let mut cur = skip_json_ws(src, pos + 1);
            if src.get(cur) == Some(&b'}') {
                return Ok(cur + 1);
            }
            loop {
                cur = scan_json_string(src, cur)?;
                cur = skip_json_ws(src, cur);
                if src.get(cur) != Some(&b':') {
                    return Err("expected ':' in JSON object");
                }
                cur = scan_json_value(src, cur + 1, depth + 1)?;
                cur = skip_json_ws(src, cur);
                match src.get(cur) {
                    Some(&b',') => cur = skip_json_ws(src, cur + 1),
                    Some(&b'}') => return Ok(cur + 1),
                    _ => return Err("expected ',' or '}' in JSON object"),
                }
            }
        }
        b'[' => {
            let mut cur = skip_json_ws(src, pos + 1);
            if src.get(cur) == Some(&b']') {
                return Ok(cur + 1);
            }
            loop {
                cur = scan_json_value(src, cur, depth + 1)?;
                cur = skip_json_ws(src, cur);
                match src.get(cur) {
                    Some(&b',') => cur = skip_json_ws(src, cur + 1),
                    Some(&b']') => return Ok(cur + 1),
                    _ => return Err("expected ',' or ']' in JSON array"),
                }
            }
        }
        b't' => {
            if src.get(pos..pos + 4) == Some(b"true") {
                Ok(pos + 4)
            } else {
                Err("invalid JSON literal")
            }
        }
        b'f' => {
            if src.get(pos..pos + 5) == Some(b"false") {
                Ok(pos + 5)
            } else {
                Err("invalid JSON literal")
            }
        }
        b'n' => {
            if src.get(pos..pos + 4) == Some(b"null") {
                Ok(pos + 4)
            } else {
                Err("invalid JSON literal")
            }
        }
        b'-' | b'0'..=b'9' => scan_json_number(src, pos),
        _ => Err("unexpected byte in JSON value"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_types::residency::{ResidencyPolicy, RestrictedRegion};

    #[test]
    fn rewrites_stripped_keys_and_model_token_fields_on_standard_json() {
        let policy = RequestRewritePolicy {
            allowed_models: vec!["openai/o3".to_owned()],
            forbidden_request_keys: vec!["provider".to_owned(), "fallbacks".to_owned()],
            stripped_request_keys: vec!["store".to_owned(), "user".to_owned()],
            model_max_output_tokens: BTreeMap::from([(
                "openai/o3".to_owned(),
                NonZeroU32::new(1024).unwrap(),
            )]),
            model_token_fields: BTreeMap::from([(
                "openai/o3".to_owned(),
                "max_completion_tokens".to_owned(),
            )]),
            inject_usage: true,
            provider_policy: ProviderPolicy {
                residency: ResidencyPolicy::enforced(
                    RestrictedRegion::Us,
                    Some(vec!["openai".to_owned()]),
                ),
                zero_data_retention: true,
                ..ProviderPolicy::default()
            },
        };

        // 1. Forbidden key still rejects with ForbiddenKey.
        assert_eq!(
            rewrite_chat_completions_request(
                br#"{"model":"openai/o3","provider":{"only":["deepseek-cn"]}}"#,
                &policy
            ),
            Err(RequestRewriteError::ForbiddenKey("provider".to_owned()))
        );

        // 2. Stripped keys are removed, max_tokens is remapped + clamped into max_completion_tokens.
        let prepared = rewrite_chat_completions_request(
            br#"{"model":"openai/o3","store":true,"user":"alice","max_tokens":8192,"stream":true,"messages":[]}"#,
            &policy,
        )
        .unwrap();
        assert_eq!(prepared.model_id, "openai/o3");
        assert_eq!(prepared.max_output_tokens, 1024);
        let out: serde_json::Value = serde_json::from_slice(&prepared.body.into_bytes()).unwrap();
        assert!(out.get("store").is_none());
        assert!(out.get("user").is_none());
        assert!(out.get("max_tokens").is_none());
        assert_eq!(out["max_completion_tokens"], serde_json::json!(1024));
        assert_eq!(out["usage"]["include"], serde_json::json!(true));
        assert_eq!(
            out["stream_options"]["include_usage"],
            serde_json::json!(true)
        );
        assert_eq!(out["provider"]["only"], serde_json::json!(["openai"]));

        // 3. Omitting token field injects default cap under model_token_fields name.
        let default_injected =
            rewrite_chat_completions_request(br#"{"model":"openai/o3","messages":[]}"#, &policy)
                .unwrap();
        let out2: serde_json::Value =
            serde_json::from_slice(&default_injected.body.into_bytes()).unwrap();
        assert!(out2.get("max_tokens").is_none());
        assert_eq!(out2["max_completion_tokens"], serde_json::json!(1024));
    }

    #[test]
    fn preserves_lone_utf16_surrogates_while_stripping_keys_and_remapping_token_field() {
        let policy = RequestRewritePolicy {
            allowed_models: vec!["openai/o3".to_owned()],
            forbidden_request_keys: vec!["fallbacks".to_owned()],
            stripped_request_keys: vec!["store".to_owned(), "metadata".to_owned()],
            model_max_output_tokens: BTreeMap::from([(
                "openai/o3".to_owned(),
                NonZeroU32::new(512).unwrap(),
            )]),
            model_token_fields: BTreeMap::from([(
                "openai/o3".to_owned(),
                "max_completion_tokens".to_owned(),
            )]),
            inject_usage: true,
            provider_policy: ProviderPolicy::default(),
        };

        let raw = br#"{"store":true,"model":"openai/o3","messages":[{"role":"user","content":"lone \uD800 surrogate"}],"max_tokens":4096,"metadata":{"k":"v"},"stream":true}"#;
        let prepared = rewrite_chat_completions_request(raw, &policy).unwrap();
        assert_eq!(prepared.max_output_tokens, 512);
        assert!(matches!(prepared.body, RequestBody::RawJson(_)));
        let bytes = prepared.body.into_bytes();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains(r"lone \uD800 surrogate"), "got {text}");
        assert!(!text.contains(r#""store""#), "got {text}");
        assert!(!text.contains(r#""metadata""#), "got {text}");
        assert!(!text.contains(r#""max_tokens""#), "got {text}");
        assert!(
            text.contains(r#""max_completion_tokens":512"#),
            "got {text}"
        );
        assert!(text.contains(r#""usage":{"include":true}"#), "got {text}");
        assert!(
            text.contains(r#""stream_options":{"include_usage":true}"#),
            "got {text}"
        );
        // Must remain structurally valid raw JSON parseable by RawJsonObject.
        let reparsed = RawJsonObject::parse(&bytes).expect("rewritten raw JSON must be valid");
        assert_eq!(reparsed.get_u64("max_completion_tokens"), Some(512));
        assert!(reparsed.first_field("store").is_none());
        assert!(reparsed.first_field("max_tokens").is_none());
    }

    #[test]
    fn rejects_duplicate_top_level_keys_on_lone_surrogate_raw_json_path() {
        let policy = RequestRewritePolicy {
            allowed_models: vec!["allowed-model".to_owned()],
            model_max_output_tokens: BTreeMap::from([(
                "allowed-model".to_owned(),
                NonZeroU32::new(64).unwrap(),
            )]),
            ..RequestRewritePolicy::default()
        };

        let duplicate_model = br#"{"model":"allowed-model","model":"disallowed-model","messages":[{"role":"user","content":"lone:\uD800"}]}"#;
        let err = rewrite_chat_completions_request(duplicate_model, &policy).unwrap_err();
        assert!(
            matches!(err, RequestRewriteError::InvalidJson(_)),
            "expected InvalidJson for duplicate model key, got {err:?}"
        );

        let duplicate_max_tokens = br#"{"model":"allowed-model","max_tokens":16,"max_tokens":99999,"messages":[{"role":"user","content":"lone:\uD800"}]}"#;
        let err = rewrite_chat_completions_request(duplicate_max_tokens, &policy).unwrap_err();
        assert!(
            matches!(err, RequestRewriteError::InvalidJson(_)),
            "expected InvalidJson for duplicate max_tokens key, got {err:?}"
        );
    }

    #[test]
    fn extracts_json_and_incremental_sse_metadata_across_split_utf8_chunks() {
        let json_payload = br#"{
            "provider": "Novita",
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 100,
                "prompt_tokens_details": { "cached_tokens": 700 },
                "cost": 0.005
            }
        }"#;
        let meta = extract_json_metadata(json_payload);
        assert_eq!(meta.answering_provider.as_deref(), Some("Novita"));
        assert_eq!(
            meta.usage,
            TokenUsage {
                input_tokens: 300,
                output_tokens: 100,
                cache_read_tokens: 700,
                cache_write_tokens: 0,
            }
        );
        assert_eq!(
            meta.reported_cost,
            Some(MicroUsd::try_from_micros(5_000).unwrap())
        );

        let sse = "data: {\"provider\":\"AtlasCloud\",\"choices\":[{\"delta\":{\"content\":\"🚀\"}}]}\n\n\
                   data: {\"usage\":{\"prompt_tokens\":500,\"completion_tokens\":50,\"prompt_tokens_details\":{\"cached_tokens\":200},\"cost\":0.002}}\n\n\
                   data: [DONE]\n\n";
        let mut acc = SseMetadataAccumulator::new();
        let mut seen_providers = Vec::new();
        for b in sse.as_bytes() {
            seen_providers.extend(acc.push_bytes(&[*b]));
        }
        if let Some(p) = acc.finish() {
            seen_providers.push(p);
        }
        assert!(acc.done_seen());
        assert_eq!(seen_providers, vec!["AtlasCloud".to_owned()]);
        let sse_meta = acc.metadata();
        assert_eq!(sse_meta.answering_provider.as_deref(), Some("AtlasCloud"));
        assert_eq!(sse_meta.usage.input_tokens, 300);
        assert_eq!(sse_meta.usage.output_tokens, 50);
        assert_eq!(sse_meta.usage.cache_read_tokens, 200);
        assert_eq!(
            sse_meta.reported_cost,
            Some(MicroUsd::try_from_micros(2_000).unwrap())
        );

        assert_eq!(extract_sse_metadata(sse.as_bytes()), sse_meta);
    }

    #[test]
    fn request_hook_mutates_headers_and_body_or_rejects_request() {
        struct TagAndFilterHook;

        impl RequestHook for TagAndFilterHook {
            fn on_request(&self, ctx: &mut RequestContext) -> Result<(), HookRejection> {
                if ctx.model_id == "blocked/model" {
                    return Err(HookRejection::new(
                        403,
                        "policy_refused",
                        "model blocked by request hook",
                    ));
                }
                ctx.extra_upstream_headers.push(
                    HeaderPair::try_new("X-Policy-Tag", "verified").expect("valid static header"),
                );
                if let RequestBody::Json(val) = &mut ctx.body
                    && let Some(obj) = val.as_object_mut()
                {
                    obj.insert("tagged".to_owned(), serde_json::json!(true));
                }
                Ok(())
            }
        }

        let hook = TagAndFilterHook;
        let mut allowed_ctx = RequestContext {
            method: "POST".to_owned(),
            path: "/v1/chat/completions".to_owned(),
            model_id: "openai/o3".to_owned(),
            extra_upstream_headers: Vec::new(),
            body: RequestBody::Json(serde_json::json!({
                "model": "openai/o3",
                "messages": []
            })),
        };
        hook.on_request(&mut allowed_ctx)
            .expect("allowed request should pass hook");
        assert_eq!(allowed_ctx.extra_upstream_headers.len(), 1);
        assert_eq!(allowed_ctx.extra_upstream_headers[0].name(), "X-Policy-Tag");
        assert_eq!(allowed_ctx.extra_upstream_headers[0].value(), "verified");
        match allowed_ctx.body {
            RequestBody::Json(val) => assert_eq!(val["tagged"], serde_json::json!(true)),
            RequestBody::RawJson(_) => panic!("expected Json request body"),
        }

        let mut blocked_ctx = RequestContext {
            method: "POST".to_owned(),
            path: "/v1/chat/completions".to_owned(),
            model_id: "blocked/model".to_owned(),
            extra_upstream_headers: Vec::new(),
            body: RequestBody::RawJson(br#"{"model":"blocked/model"}"#.to_vec()),
        };
        let err = hook
            .on_request(&mut blocked_ctx)
            .expect_err("blocked model should fail with HookRejection");
        assert_eq!(err.status, 403);
        assert_eq!(err.code, "policy_refused");
        assert_eq!(err.message, "model blocked by request hook");
        assert_eq!(
            err.to_string(),
            "HTTP 403 (policy_refused): model blocked by request hook"
        );
        let err_ref: &dyn std::error::Error = &err;
        assert!(err_ref.source().is_none());
    }

    #[test]
    fn settlement_hook_observes_and_roundtrips_settled_call_event() {
        use allen_types::money::{CostBasis, SettledCost};
        use std::sync::Mutex;

        struct RecordingSettlementHook(Mutex<Vec<SettledCallEvent>>);

        impl SettlementHook for RecordingSettlementHook {
            fn on_settled(&self, event: &SettledCallEvent) {
                self.0.lock().expect("lock").push(event.clone());
            }
        }

        let event = SettledCallEvent {
            call_id: 42,
            started_at_ms: 1_700_000_000_000,
            finished_at_ms: 1_700_000_001_250,
            model_id: "openai/o3".to_owned(),
            answering_provider: Some("OpenAI".to_owned()),
            http_status: Some(200),
            usage: Some(TokenUsage {
                input_tokens: 1_000,
                output_tokens: 250,
                cache_read_tokens: 400,
                cache_write_tokens: 0,
            }),
            settled: SettledCost {
                amount: MicroUsd::try_from_micros(12_500).unwrap(),
                basis: CostBasis::ProviderReported,
            },
            reserved_micro_usd: MicroUsd::try_from_micros(50_000).unwrap(),
            outcome: SettledCallOutcome::Succeeded,
        };

        let hook = RecordingSettlementHook(Mutex::new(Vec::new()));
        hook.on_settled(&event);
        let recorded = hook.0.lock().expect("lock");
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0], event);

        let encoded = serde_json::to_value(&event).expect("serialize settled call event");
        assert_eq!(encoded["outcome"], serde_json::json!("succeeded"));
        assert_eq!(encoded["call_id"], serde_json::json!(42));
        let decoded: SettledCallEvent =
            serde_json::from_value(encoded).expect("deserialize settled call event");
        assert_eq!(decoded, event);
    }

    #[test]
    fn sse_metadata_accumulator_bounds_oversized_unterminated_lines_and_recovers() {
        let mut acc = SseMetadataAccumulator::new();
        let oversized = vec![b'x'; MAX_SSE_PENDING_LINE_BYTES + 128];
        assert!(acc.push_bytes(&oversized).is_empty());
        assert!(acc.pending.is_empty());

        // Subsequent newline-terminated valid data line must still parse normally.
        let valid = b"\ndata: {\"provider\":\"OpenAI\",\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\ndata: [DONE]\n";
        let providers = acc.push_bytes(valid);
        assert_eq!(providers, vec!["OpenAI".to_owned()]);
        assert!(acc.done_seen());
        let meta = acc.metadata();
        assert_eq!(meta.answering_provider.as_deref(), Some("OpenAI"));
        assert_eq!(meta.usage.input_tokens, 10);
        assert_eq!(meta.usage.output_tokens, 5);
    }
}
