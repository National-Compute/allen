//! Core model wire types, validated sampling temperature, model catalogs, and
//! (with the `http` feature) credential providers, offline replay, and OpenAI-compatible HTTP client.

#[cfg(feature = "http")]
use allen_http::send_http_request;
use allen_types::money::{MicroUsd, ModelPricing, PricingCatalog, TokenUsage};
use allen_types::session::{ContentBlock, ThinkingLevel};
use allen_types::tool::ToolDeclaration;
#[cfg(feature = "http")]
use futures_util::future::BoxFuture;
#[cfg(feature = "http")]
use futures_util::stream::{self, BoxStream};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(feature = "http")]
use std::collections::VecDeque;
use std::fmt;
use std::num::{NonZeroU32, NonZeroU64};
#[cfg(feature = "http")]
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

// Re-export leaf boundary types used directly in `allen-model` contracts.
pub use allen_types::http::HttpTimeouts;
pub use allen_types::http::{HeaderError, HeaderPair, HttpTimeoutsError, HttpUrl, InvalidUrlError};
pub use allen_types::residency::{
    ActiveCacheRetention, CachePolicy, CacheWarmingMode, DEFAULT_EU_PROVIDERS,
    DEFAULT_US_PROVIDERS, ProviderPolicy, ProviderRegistry, ProviderSort, ResidencyError,
    ResidencyPolicy, RestrictedRegion, ServiceTier, normalize_provider_identity,
};
pub use allen_types::secret::{SecretError, SecretString};
pub use allen_types::time::{DurationError, PositiveDuration};

// ---------------------------------------------------------------- Temperature

/// Validation error returned when constructing a [`Temperature`].
#[derive(Clone, Copy, Debug, PartialEq, Error)]
pub enum TemperatureError {
    /// The supplied float was `NaN`, `INFINITY`, or `NEG_INFINITY`.
    #[error("temperature must be a finite number")]
    NotFinite,
    /// The supplied finite float fell outside [`Temperature::MIN`]`..=`[`Temperature::MAX`].
    #[error(
        "temperature {0} must be within [{min}, {max}]",
        min = Temperature::MIN,
        max = Temperature::MAX
    )]
    OutOfRange(f32),
}

/// Validated sampling temperature guaranteed to be finite and within `[0.0, 2.0]`.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "f32", into = "f32")]
pub struct Temperature(f32);

impl Temperature {
    /// Lowest accepted sampling temperature (`0.0`).
    pub const MIN: f32 = 0.0;
    /// Highest accepted sampling temperature (`2.0`).
    pub const MAX: f32 = 2.0;

    /// Validates that `value` is finite and inside `[Self::MIN, Self::MAX]`.
    ///
    /// # Errors
    ///
    /// Returns [`TemperatureError::NotFinite`] for `NaN`/infinities or
    /// [`TemperatureError::OutOfRange`] when `value < 0.0` or `value > 2.0`.
    pub fn try_new(value: f32) -> Result<Self, TemperatureError> {
        if !value.is_finite() {
            return Err(TemperatureError::NotFinite);
        }
        if !(Self::MIN..=Self::MAX).contains(&value) {
            return Err(TemperatureError::OutOfRange(value));
        }
        Ok(Self(value))
    }

    /// Returns the validated `f32` temperature value.
    #[must_use]
    pub const fn get(self) -> f32 {
        self.0
    }
}

impl TryFrom<f32> for Temperature {
    type Error = TemperatureError;

    fn try_from(value: f32) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl From<Temperature> for f32 {
    fn from(value: Temperature) -> Self {
        value.0
    }
}

// ---------------------------------------------------------------- WireProtocol & Policies

/// LLM HTTP/SSE wire protocol dialect spoken by a model endpoint.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    strum::IntoStaticStr,
    strum::EnumString,
)]
#[strum(serialize_all = "kebab-case")]
pub enum WireProtocol {
    /// Anthropic Messages API (`POST /v1/messages`, `anthropic-messages`).
    #[serde(rename = "anthropic-messages")]
    AnthropicMessages,
    /// Google Generative AI / Gemini API (`POST /models/{id}:streamGenerateContent`, `google-generative-ai`).
    #[serde(rename = "google-generative-ai")]
    GoogleGenerativeAi,
    /// OpenAI Chat Completions API and compatible routers such as OpenRouter (`POST /chat/completions`, `openai-completions`).
    #[serde(rename = "openai-completions")]
    #[strum(serialize = "openai-completions")]
    OpenAiCompletions,
    /// OpenAI Responses API (`POST /responses`, `openai-responses`).
    #[serde(rename = "openai-responses")]
    #[strum(serialize = "openai-responses")]
    OpenAiResponses,
    /// ChatGPT Codex Responses backend API (`POST /codex/responses`, `openai-codex-responses`).
    #[serde(rename = "openai-codex-responses")]
    #[strum(serialize = "openai-codex-responses")]
    OpenAiCodexResponses,
}

impl WireProtocol {
    /// Parses a canonical protocol slug (such as `"anthropic-messages"` or `"openai-responses"`).
    ///
    /// Returns `None` for unrecognized strings.
    #[must_use]
    pub fn parse(api: &str) -> Option<Self> {
        api.trim().parse().ok()
    }

    /// Returns the canonical kebab-case protocol slug matching serde serialization.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// Returns the default upstream HTTPS base URL for this wire protocol.
    #[must_use]
    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::AnthropicMessages => "https://api.anthropic.com",
            Self::GoogleGenerativeAi => "https://generativelanguage.googleapis.com/v1beta",
            Self::OpenAiCompletions | Self::OpenAiResponses => "https://api.openai.com/v1",
            Self::OpenAiCodexResponses => "https://chatgpt.com/backend-api",
        }
    }
}

/// Author role of a [`Message`] inside a [`CompletionRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// System or developer instruction message.
    System,
    /// End-user turn message.
    User,
    /// Assistant response message (may include text, thinking, and tool calls).
    Assistant,
    /// Tool execution output returned to the model.
    Tool,
}

/// Single conversation message sent in [`CompletionRequest::messages`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Message {
    /// Speaker role for this message.
    pub role: Role,
    /// Ordered content blocks (text, images, thinking, tool calls, or tool results).
    pub content: Vec<ContentBlock>,
}

/// Protocol-neutral model completion request dispatched through a model provider.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CompletionRequest {
    /// Caller-assigned unique identifier for correlating logs and traces.
    pub request_id: String,
    /// Optional session identifier forwarded to providers that support session affinity or caching.
    pub session_id: Option<String>,
    /// Provider-scoped model identifier (for example `"claude-sonnet-4-5"` or `"gpt-5"`).
    pub model_id: String,
    /// Wire dialect used to serialize this request and decode the response stream.
    pub protocol: WireProtocol,
    /// Ordered conversation history sent to the model.
    pub messages: Vec<Message>,
    /// Tool definitions the model may invoke during this turn.
    pub tools: Vec<ToolDeclaration>,
    /// Optional upper bound on generated output tokens.
    pub max_output_tokens: Option<NonZeroU32>,
    /// Optional validated sampling temperature in `[0.0, 2.0]`.
    pub temperature: Option<Temperature>,
    /// Requested reasoning effort or thinking token budget.
    pub thinking_level: ThinkingLevel,
    /// Optional JSON Schema for strict structured output when the provider supports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_format: Option<serde_json::Value>,
    /// Residency, zero-data-retention, service tier, caching, and routing policy for this turn.
    pub policy: ProviderPolicy,
}

/// Reason a model completion stream terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// The model reached a natural end-of-turn stop token.
    Stop,
    /// Output stopped because the token limit was reached.
    Length,
    /// The model emitted one or more tool calls and awaits tool results.
    ToolUse,
    /// Generation was aborted by the caller, a content/safety filter, or unrecognized/incomplete provider finish metadata.
    Aborted,
}

/// Final assembled response delivered by [`StreamEvent::Done`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CompletionResponse {
    /// Ordered assistant output blocks (text, thinking, and/or tool calls).
    pub content: Vec<ContentBlock>,
    /// Why the model stopped generating tokens.
    pub stop_reason: StopReason,
    /// Token usage reported by the provider for this turn.
    pub usage: TokenUsage,
    /// Optional provider-reported cost in integer microdollars.
    pub reported_cost: Option<MicroUsd>,
    /// Upstream answering provider identity reported by the endpoint or router, if available.
    pub answering_provider: Option<String>,
    /// Model identifier echoed by the provider (falling back to the requested model ID).
    pub model_id: String,
}

impl CompletionResponse {
    /// Returns all [`ContentBlock::Text`] blocks concatenated in order.
    #[must_use]
    pub fn text(&self) -> String {
        let mut out = String::new();
        for block in &self.content {
            if let ContentBlock::Text { text } = block {
                out.push_str(text);
            }
        }
        out
    }

    /// Returns `true` when the response contains neither non-whitespace text nor any tool call.
    #[must_use]
    pub fn is_blank(&self) -> bool {
        let has_tool = self
            .content
            .iter()
            .any(|b| matches!(b, ContentBlock::ToolCall { .. }));
        !has_tool && self.text().trim().is_empty()
    }
}

/// Machine-readable error category distinguishing retryable failures from fatal or policy errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderErrorKind {
    /// Upstream rate limit (HTTP 429 or inline rate-limit SSE event); safe to retry with backoff.
    TransientRateLimit,
    /// Temporary transport, timeout, or upstream 5xx/408 failure; safe to retry.
    TransientUpstream,
    /// Invalid credentials or missing permissions (HTTP 401/403).
    FatalAuthOrCredit,
    /// Hard spend or token budget exhausted (HTTP 402); non-retryable.
    BudgetExhausted,
    /// Answering provider was missing or outside the enforced [`ResidencyPolicy`].
    PolicyViolationOutsideResidency {
        /// Raw answering provider name or placeholder (such as `"<missing>"` or `"<halted>"`).
        provider: String,
    },
    /// Prompt or conversation history exceeded the model's context window.
    ContextLengthExceeded,
    /// Upstream returned malformed JSON, invalid HTTP framing, or truncated the stream before its completion sentinel.
    MalformedResponse,
    /// The request or stream was cancelled before completion.
    Aborted,
}

impl ProviderErrorKind {
    /// Returns `true` when this error represents a residency policy refusal.
    #[must_use]
    pub const fn is_residency_refusal(&self) -> bool {
        matches!(self, Self::PolicyViolationOutsideResidency { .. })
    }
}

/// Secret-safe error returned by credential and model provider implementations.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("{safe_message}")]
pub struct ProviderError {
    /// Typed failure category for retry and policy decisions.
    pub kind: ProviderErrorKind,
    /// Upstream HTTP status code when the failure originated from an HTTP response.
    pub http_status: Option<u16>,
    /// Optional retry delay parsed from an upstream `Retry-After` header.
    pub retry_after: Option<Duration>,
    /// Secret-safe diagnostic summary (never contains API keys or prompt content).
    pub safe_message: String,
}

impl ProviderError {
    /// Returns `true` when this failure is a transient rate-limit or upstream error safe to retry
    /// before payload chunks have been delivered.
    ///
    /// Client `4xx` responses (other than `408 Request Timeout` and `429 Too Many Requests`),
    /// authentication/credit errors, budget exhaustion, residency refusals, context overflows,
    /// malformed payloads, and cancellations are never retryable.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        if let Some(status) = self.http_status
            && matches!(status, 400..=499)
            && status != 408
            && status != 429
        {
            return false;
        }
        matches!(
            self.kind,
            ProviderErrorKind::TransientRateLimit | ProviderErrorKind::TransientUpstream
        )
    }
}

impl From<ResidencyError> for ProviderError {
    fn from(err: ResidencyError) -> Self {
        Self {
            kind: ProviderErrorKind::PolicyViolationOutsideResidency {
                provider: err.provider,
            },
            http_status: Some(403),
            retry_after: None,
            safe_message: err.safe_message,
        }
    }
}

/// Bounded exponential backoff policy for transient model provider retries.
///
/// Defaults to `4` retries, `1 s` base backoff, and `15 s` maximum backoff. Honors upstream
/// `Retry-After` hints clamped to [`Self::max_backoff`].
///
/// # Examples
///
/// ```rust
/// use allen_model::provider::RetryPolicy;
/// use std::time::Duration;
///
/// let policy = RetryPolicy::default();
/// assert_eq!(policy.max_retries(), 4);
/// assert_eq!(
///     policy.delay_for_attempt(0, Some(Duration::from_secs(7))),
///     Duration::from_secs(7)
/// );
/// assert_eq!(
///     policy.delay_for_attempt(0, Some(Duration::from_secs(90))),
///     Duration::from_secs(15)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    max_retries: u32,
    base_backoff: Duration,
    max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 4,
            base_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(15),
        }
    }
}

impl RetryPolicy {
    /// Creates a [`RetryPolicy`] with `max_retries` and default `1 s` base / `15 s` max backoff.
    #[must_use]
    pub const fn new(max_retries: u32) -> Self {
        Self {
            max_retries,
            base_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(15),
        }
    }

    /// Creates a [`RetryPolicy`] with zero retries.
    #[must_use]
    pub const fn disabled() -> Self {
        Self::new(0)
    }

    /// Overrides the initial exponential backoff delay.
    #[must_use]
    pub fn with_base_backoff(mut self, base_backoff: Duration) -> Self {
        self.base_backoff = base_backoff;
        if self.max_backoff < self.base_backoff {
            self.max_backoff = self.base_backoff;
        }
        self
    }

    /// Overrides the upper bound on computed and `Retry-After` delays.
    #[must_use]
    pub fn with_max_backoff(mut self, max_backoff: Duration) -> Self {
        self.max_backoff = max_backoff;
        if self.base_backoff > self.max_backoff {
            self.base_backoff = self.max_backoff;
        }
        self
    }

    /// Returns the maximum number of retry attempts after the initial request fails.
    #[must_use]
    pub const fn max_retries(self) -> u32 {
        self.max_retries
    }

    /// Returns the base backoff duration used on the first retry.
    #[must_use]
    pub const fn base_backoff(self) -> Duration {
        self.base_backoff
    }

    /// Returns the maximum backoff duration applied to both exponential growth and `Retry-After`.
    #[must_use]
    pub const fn max_backoff(self) -> Duration {
        self.max_backoff
    }

    /// Computes the backoff delay for zero-based retry `attempt` (`0` = first retry).
    ///
    /// When `retry_after` is supplied by the provider, returns `retry_after.min(self.max_backoff)`.
    /// Otherwise computes `base_backoff * 2^attempt` with deterministic bounded jitter (`+0..25%`),
    /// clamped to [`Self::max_backoff`].
    #[must_use]
    pub fn delay_for_attempt(self, attempt: u32, retry_after: Option<Duration>) -> Duration {
        if let Some(hint) = retry_after {
            return hint.min(self.max_backoff);
        }
        let exp = 1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX);
        let base_ms = u64::try_from(self.base_backoff.as_millis()).unwrap_or(u64::MAX);
        let max_ms = u64::try_from(self.max_backoff.as_millis()).unwrap_or(u64::MAX);
        let raw_ms = base_ms.saturating_mul(u64::from(exp));
        // Deterministic spread across [0, 25%) of the base window to avoid lockstep retries
        // without pulling in a PRNG dependency or failing wasm32 builds.
        let jitter_pct = u64::from((attempt.wrapping_mul(7).wrapping_add(3)) % 25);
        let jitter_ms = raw_ms.saturating_mul(jitter_pct) / 100;
        Duration::from_millis(raw_ms.saturating_add(jitter_ms).min(max_ms))
    }
}

/// Incremental event yielded by a streaming model provider.
#[derive(Clone, Debug, PartialEq)]
pub enum StreamEvent {
    /// Signals that the upstream response stream has started.
    Start,
    /// Incremental assistant text chunk.
    TextDelta(String),
    /// Incremental assistant reasoning / thinking chunk.
    ThinkingDelta(String),
    /// Incremental tool call declaration or JSON argument fragment.
    ToolCallDelta {
        /// Zero-based tool call slot within the current assistant turn.
        index: u32,
        /// Provider-assigned tool call identifier, typically present on the first chunk for `index`.
        id: Option<String>,
        /// Tool function name, typically present on the first chunk for `index`.
        name: Option<String>,
        /// Raw UTF-8 fragment of the serialized JSON arguments object.
        arguments_delta: String,
    },
    /// Final verified completion response terminating a successful stream.
    Done(CompletionResponse),
    /// Terminal error terminating a failed or residency-refused stream.
    Error(ProviderError),
}

// ---------------------------------------------------------------- ModelSpec & ModelCatalog

/// Validation error returned when constructing a [`ModelSpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ModelSpecError {
    /// The provider slug was empty or whitespace-only.
    #[error("model spec provider must not be empty")]
    EmptyProvider,
    /// The model identifier was empty or whitespace-only.
    #[error("model spec model_id must not be empty")]
    EmptyModelId,
    /// Deserialized `context_window` was `0`.
    #[error("context_window must be greater than zero")]
    ZeroContextWindow,
    /// Deserialized `max_output_tokens` was `0`.
    #[error("max_output_tokens must be greater than zero")]
    ZeroMaxOutputTokens,
    /// `max_output_tokens` exceeded `context_window`.
    #[error(
        "max_output_tokens ({max_output_tokens}) must not exceed context_window ({context_window})"
    )]
    MaxOutputExceedsContext {
        /// The requested maximum output tokens.
        max_output_tokens: NonZeroU64,
        /// The model's total context window.
        context_window: NonZeroU64,
    },
}

#[derive(Deserialize)]
struct ModelSpecWire {
    provider: String,
    model_id: String,
    protocol: WireProtocol,
    context_window: u64,
    max_output_tokens: u64,
    supports_vision: bool,
    supports_thinking: bool,
    pricing: Option<ModelPricing>,
}

/// Validated model descriptor powering both model discovery and [`PricingCatalog`].
///
/// Guarantees non-empty `provider` and `model_id`, non-zero token limits, and
/// `max_output_tokens <= context_window`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ModelSpecWire")]
pub struct ModelSpec {
    provider: String,
    model_id: String,
    protocol: WireProtocol,
    context_window: NonZeroU64,
    max_output_tokens: NonZeroU64,
    supports_vision: bool,
    supports_thinking: bool,
    pricing: Option<ModelPricing>,
}

impl ModelSpec {
    /// Validates and constructs a [`ModelSpec`].
    ///
    /// # Errors
    ///
    /// Returns [`ModelSpecError::EmptyProvider`] if `provider` is blank,
    /// [`ModelSpecError::EmptyModelId`] if `model_id` is blank, or
    /// [`ModelSpecError::MaxOutputExceedsContext`] if `max_output_tokens > context_window`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_new(
        provider: impl Into<String>,
        model_id: impl Into<String>,
        protocol: WireProtocol,
        context_window: NonZeroU64,
        max_output_tokens: NonZeroU64,
        supports_vision: bool,
        supports_thinking: bool,
        pricing: Option<ModelPricing>,
    ) -> Result<Self, ModelSpecError> {
        let provider = provider.into();
        if provider.trim().is_empty() {
            return Err(ModelSpecError::EmptyProvider);
        }
        let model_id = model_id.into();
        if model_id.trim().is_empty() {
            return Err(ModelSpecError::EmptyModelId);
        }
        if max_output_tokens > context_window {
            return Err(ModelSpecError::MaxOutputExceedsContext {
                max_output_tokens,
                context_window,
            });
        }
        Ok(Self {
            provider,
            model_id,
            protocol,
            context_window,
            max_output_tokens,
            supports_vision,
            supports_thinking,
            pricing,
        })
    }

    /// Returns the provider slug (for example `"anthropic"`).
    #[must_use]
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// Returns the provider-scoped model identifier (for example `"claude-sonnet-4-5"`).
    #[must_use]
    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    /// Returns the [`WireProtocol`] required to call this model.
    #[must_use]
    pub const fn protocol(&self) -> WireProtocol {
        self.protocol
    }

    /// Returns the model's total context window in tokens.
    #[must_use]
    pub const fn context_window(&self) -> NonZeroU64 {
        self.context_window
    }

    /// Returns the maximum output tokens per turn.
    #[must_use]
    pub const fn max_output_tokens(&self) -> NonZeroU64 {
        self.max_output_tokens
    }

    /// Returns `true` when the model accepts image inputs.
    #[must_use]
    pub const fn supports_vision(&self) -> bool {
        self.supports_vision
    }

    /// Returns `true` when the model supports extended reasoning / thinking output.
    #[must_use]
    pub const fn supports_thinking(&self) -> bool {
        self.supports_thinking
    }

    /// Returns optional per-token pricing used by [`PricingCatalog`].
    #[must_use]
    pub const fn pricing(&self) -> Option<ModelPricing> {
        self.pricing
    }
}

impl TryFrom<ModelSpecWire> for ModelSpec {
    type Error = ModelSpecError;

    fn try_from(wire: ModelSpecWire) -> Result<Self, Self::Error> {
        let context_window =
            NonZeroU64::new(wire.context_window).ok_or(ModelSpecError::ZeroContextWindow)?;
        let max_output_tokens =
            NonZeroU64::new(wire.max_output_tokens).ok_or(ModelSpecError::ZeroMaxOutputTokens)?;
        Self::try_new(
            wire.provider,
            wire.model_id,
            wire.protocol,
            context_window,
            max_output_tokens,
            wire.supports_vision,
            wire.supports_thinking,
            wire.pricing,
        )
    }
}

/// Read-only catalog resolving [`ModelSpec`] metadata and [`PricingCatalog`] rates.
pub trait ModelCatalog: PricingCatalog + Send + Sync {
    /// Looks up the [`ModelSpec`] for `(provider, model_id)`, returning `None` if unknown.
    fn resolve(&self, provider: &str, model_id: &str) -> Option<ModelSpec>;
    /// Lists all models registered in this catalog.
    fn list_models(&self) -> Vec<ModelSpec>;
}

/// In-memory [`ModelCatalog`] and [`PricingCatalog`] backed by a deterministic sorted map.
#[derive(Clone, Debug, Default)]
pub struct StaticModelCatalog {
    specs: BTreeMap<(String, String), ModelSpec>,
    by_model_id: BTreeMap<String, ModelPricing>,
    fallback: Option<ModelPricing>,
}

impl StaticModelCatalog {
    /// Creates an empty [`StaticModelCatalog`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `spec` (and indexes its [`ModelPricing`] by `model_id` if present) and returns `self`.
    #[must_use]
    pub fn with_spec(mut self, spec: ModelSpec) -> Self {
        if let Some(pricing) = spec.pricing() {
            self.by_model_id.insert(spec.model_id().to_owned(), pricing);
        }
        self.specs.insert(
            (spec.provider().to_owned(), spec.model_id().to_owned()),
            spec,
        );
        self
    }

    /// Sets the fallback [`ModelPricing`] returned when a model ID has no explicit pricing entry.
    #[must_use]
    pub fn with_fallback(mut self, fallback: ModelPricing) -> Self {
        self.fallback = Some(fallback);
        self
    }
}

impl PricingCatalog for StaticModelCatalog {
    fn pricing_for(&self, model_id: &str) -> Option<ModelPricing> {
        self.by_model_id.get(model_id).copied()
    }

    fn conservative_fallback(&self) -> ModelPricing {
        self.fallback.unwrap_or(ModelPricing::CONSERVATIVE_FALLBACK)
    }
}

impl ModelCatalog for StaticModelCatalog {
    fn resolve(&self, provider: &str, model_id: &str) -> Option<ModelSpec> {
        self.specs
            .get(&(provider.to_owned(), model_id.to_owned()))
            .cloned()
    }

    fn list_models(&self) -> Vec<ModelSpec> {
        self.specs.values().cloned().collect()
    }
}

// ---------------------------------------------------------------- Credentials & Providers

/// Resolved authentication material returned by a credential provider.
///
/// Its [`fmt::Debug`] implementation redacts `bearer_or_api_key` and prints only the count
/// of `extra_headers` so secret header values never appear in logs.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedAuth {
    /// API key or bearer token injected into the upstream request.
    pub bearer_or_api_key: SecretString,
    /// Additional validated HTTP headers attached to the upstream request.
    pub extra_headers: Vec<HeaderPair>,
}

impl fmt::Debug for ResolvedAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedAuth")
            .field("bearer_or_api_key", &self.bearer_or_api_key)
            .field("extra_headers_count", &self.extra_headers.len())
            .finish()
    }
}

/// Asynchronous source of upstream provider credentials.
///
/// Implementations may return static API keys ([`StaticKeyProvider`]), layered org/user
/// overrides, per-job provisioned keys, or refreshable OAuth tokens.
#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
pub trait CredentialProvider: Send + Sync {
    /// Resolves authentication headers for a request targeting `(provider, model_id)`.
    fn resolve_for<'a>(
        &'a self,
        provider: &'a str,
        model_id: &'a str,
    ) -> BoxFuture<'a, Result<ResolvedAuth, ProviderError>>;
}

/// Static API key [`CredentialProvider`] for headless workers, sidecars, and tests.
#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
#[derive(Clone, Debug)]
pub struct StaticKeyProvider {
    key: SecretString,
    extra_headers: Vec<HeaderPair>,
}

#[cfg(feature = "http")]
impl StaticKeyProvider {
    /// Creates a provider that always resolves `key` with no extra headers.
    #[must_use]
    pub fn new(key: SecretString) -> Self {
        Self {
            key,
            extra_headers: Vec::new(),
        }
    }

    /// Appends a static [`HeaderPair`] sent with every resolved credential.
    #[must_use]
    pub fn with_header(mut self, header: HeaderPair) -> Self {
        self.extra_headers.push(header);
        self
    }
}

#[cfg(feature = "http")]
impl CredentialProvider for StaticKeyProvider {
    fn resolve_for<'a>(
        &'a self,
        _provider: &'a str,
        _model_id: &'a str,
    ) -> BoxFuture<'a, Result<ResolvedAuth, ProviderError>> {
        let auth = ResolvedAuth {
            bearer_or_api_key: self.key.clone(),
            extra_headers: self.extra_headers.clone(),
        };
        Box::pin(async move { Ok(auth) })
    }
}

/// Streaming LLM completion provider interface.
///
/// Implementations return an owned `'static` stream of [`StreamEvent`] values ending in
/// either [`StreamEvent::Done`] or [`StreamEvent::Error`].
#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
pub trait ModelProvider: Send + Sync {
    /// Starts streaming completion events for `request`.
    fn stream(&self, request: CompletionRequest) -> BoxStream<'static, StreamEvent>;
}

/// Deterministic offline [`ModelProvider`] for conformance tests and trace replay.
///
/// Records every incoming [`CompletionRequest`] in order and replays queued
/// [`StreamEvent`] turns while enforcing [`ProviderPolicy::verify_answering_provider`]
/// on [`StreamEvent::Done`], matching live transport behavior without touching the network.
///
/// # Examples
///
/// ```rust
/// use allen_types::money::TokenUsage;
/// use allen_types::session::{ContentBlock, ThinkingLevel};
/// use allen_model::provider::{
///     CompletionRequest, CompletionResponse, Message, ModelProvider, ProviderPolicy, Role,
///     ScriptedProvider, StopReason, StreamEvent, WireProtocol,
/// };
/// use futures_util::StreamExt;
///
/// # let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
/// # rt.block_on(async {
/// let provider = ScriptedProvider::new();
/// provider.push_response(CompletionResponse {
///     content: vec![ContentBlock::Text {
///         text: "pong".to_owned(),
///     }],
///     stop_reason: StopReason::Stop,
///     usage: TokenUsage::default(),
///     reported_cost: None,
///     answering_provider: Some("anthropic".to_owned()),
///     model_id: "claude-sonnet-4-5".to_owned(),
/// });
///
/// let request = CompletionRequest {
///     request_id: "req-1".to_owned(),
///     session_id: None,
///     model_id: "claude-sonnet-4-5".to_owned(),
///     protocol: WireProtocol::AnthropicMessages,
///     messages: vec![Message {
///         role: Role::User,
///         content: vec![ContentBlock::Text {
///             text: "ping".to_owned(),
///         }],
///     }],
///     tools: vec![],
///     max_output_tokens: None,
///     temperature: None,
///     thinking_level: ThinkingLevel::Off,
///     response_format: None,
///     policy: ProviderPolicy::default(),
/// };
///
/// let events: Vec<StreamEvent> = provider.stream(request).collect().await;
/// assert!(matches!(events.last(), Some(StreamEvent::Done(resp)) if resp.text() == "pong"));
/// assert_eq!(provider.recorded_requests().len(), 1);
/// # });
/// ```
#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
#[derive(Default)]
pub struct ScriptedProvider {
    turns: Mutex<VecDeque<Vec<StreamEvent>>>,
    requests: Mutex<Vec<CompletionRequest>>,
}

#[cfg(feature = "http")]
impl ScriptedProvider {
    /// Creates an empty [`ScriptedProvider`] with no queued turns.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a raw sequence of [`StreamEvent`] items to yield on the next [`ModelProvider::stream`] call.
    pub fn push_events(&self, events: Vec<StreamEvent>) {
        self.turns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(events);
    }

    /// Enqueues a standard turn consisting of [`StreamEvent::Start`], text/thinking deltas
    /// derived from `response.content`, and [`StreamEvent::Done`].
    pub fn push_response(&self, response: CompletionResponse) {
        let mut events = vec![StreamEvent::Start];
        for block in &response.content {
            match block {
                ContentBlock::Text { text } => events.push(StreamEvent::TextDelta(text.clone())),
                ContentBlock::Thinking { thinking, .. } => {
                    events.push(StreamEvent::ThinkingDelta(thinking.clone()))
                }
                _ => {}
            }
        }
        events.push(StreamEvent::Done(response));
        self.push_events(events);
    }

    /// Returns a snapshot of every [`CompletionRequest`] received so far, in arrival order.
    #[must_use]
    pub fn recorded_requests(&self) -> Vec<CompletionRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[cfg(feature = "http")]
impl ModelProvider for ScriptedProvider {
    fn stream(&self, request: CompletionRequest) -> BoxStream<'static, StreamEvent> {
        let policy = request.policy.clone();
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(request);
        let next = self
            .turns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front();
        let events = match next {
            Some(mut evs) => {
                // Enforce post-response residency policy identically to live transports.
                for ev in &mut evs {
                    if let StreamEvent::Done(resp) = ev
                        && let Err(err) =
                            policy.verify_answering_provider(resp.answering_provider.as_deref())
                    {
                        *ev = StreamEvent::Error(ProviderError::from(err));
                    }
                }
                evs
            }
            None => vec![StreamEvent::Error(ProviderError {
                kind: ProviderErrorKind::MalformedResponse,
                http_status: None,
                retry_after: None,
                safe_message: "ScriptedProvider queue exhausted".to_owned(),
            })],
        };
        Box::pin(stream::iter(events))
    }
}

/// Non-streaming OpenAI-compatible HTTP/1.1 [`ModelProvider`] client targeting
/// `POST <base_url>/chat/completions`.
///
/// Supports both plain `http://` loopback gateways and `https://` TLS via `rustls`, and
/// enforces post-response residency verification against the configured [`ProviderRegistry`].
/// For incremental SSE streaming or non-OpenAI wire protocols, use
/// [`crate::transports::MultiProtocolHttpProvider`].
#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
pub struct OpenAiCompatHttpProvider {
    base_url: HttpUrl,
    credentials: Arc<dyn CredentialProvider>,
    residency_registry: Arc<ProviderRegistry>,
}

#[cfg(feature = "http")]
impl OpenAiCompatHttpProvider {
    /// Creates an OpenAI-compatible HTTP client targeting `base_url` with the built-in [`ProviderRegistry`].
    #[must_use]
    pub fn new(base_url: HttpUrl, credentials: Arc<dyn CredentialProvider>) -> Self {
        Self {
            base_url,
            credentials,
            residency_registry: Arc::new(ProviderRegistry::default()),
        }
    }

    /// Replaces the [`ProviderRegistry`] used to verify answering providers under enforced residency.
    #[must_use]
    pub fn with_residency_registry(mut self, registry: Arc<ProviderRegistry>) -> Self {
        self.residency_registry = registry;
        self
    }
}

#[cfg(feature = "http")]
impl ModelProvider for OpenAiCompatHttpProvider {
    fn stream(&self, request: CompletionRequest) -> BoxStream<'static, StreamEvent> {
        let base_url = self.base_url.clone();
        let credentials = Arc::clone(&self.credentials);
        let registry = Arc::clone(&self.residency_registry);
        Box::pin(stream::once(async move {
            match execute_openai_chat_completion(&base_url, &credentials, &registry, &request).await
            {
                Ok(resp) => StreamEvent::Done(resp),
                Err(err) => StreamEvent::Error(err),
            }
        }))
    }
}

#[cfg(feature = "http")]
async fn execute_openai_chat_completion(
    base_url: &HttpUrl,
    credentials: &Arc<dyn CredentialProvider>,
    residency_registry: &ProviderRegistry,
    request: &CompletionRequest,
) -> Result<CompletionResponse, ProviderError> {
    let auth = credentials.resolve_for("openai", &request.model_id).await?;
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
                            "function": {
                                "name": name,
                                "arguments": arguments.to_string(),
                            }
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
            let mut obj = serde_json::json!({
                "role": role,
                "content": text_parts.join("\n"),
            });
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
        "stream": false,
    });
    if let Some(max_tok) = request.max_output_tokens {
        payload["max_tokens"] = serde_json::json!(max_tok.get());
    }
    if let Some(temp) = request.temperature {
        payload["temperature"] = serde_json::json!(temp.get());
    }
    if !request.tools.is_empty() {
        let tools_json: Vec<serde_json::Value> = request
            .tools
            .iter()
            .map(|t| {
                serde_json::json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    }
                })
            })
            .collect();
        payload["tools"] = serde_json::Value::Array(tools_json);
    }
    if let Some(ref fmt) = request.response_format {
        payload["response_format"] = fmt.clone();
    }

    let body_bytes = serde_json::to_vec(&payload).map_err(|e| ProviderError {
        kind: ProviderErrorKind::MalformedResponse,
        http_status: None,
        retry_after: None,
        safe_message: format!("serialize request failed: {e}"),
    })?;

    let auth_header = HeaderPair::try_new(
        "Authorization",
        format!("Bearer {}", auth.bearer_or_api_key.expose_secret()),
    )
    .map_err(|_| ProviderError {
        kind: ProviderErrorKind::FatalAuthOrCredit,
        http_status: None,
        retry_after: None,
        safe_message: "credential contains invalid HTTP header characters".to_owned(),
    })?;
    let content_type_header =
        HeaderPair::try_new("Content-Type", "application/json").map_err(|e| ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: None,
            retry_after: None,
            safe_message: format!("invalid Content-Type header: {e}"),
        })?;
    let mut headers = vec![content_type_header, auth_header];
    headers.extend(auth.extra_headers);

    let url = base_url
        .join_path("/chat/completions")
        .map_err(|e| ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: None,
            retry_after: None,
            safe_message: format!("invalid completion endpoint URL: {e}"),
        })?;
    let (status, _resp_headers, resp_body) = send_http_request(&url, "POST", &headers, &body_bytes)
        .await
        .map_err(|err| ProviderError {
            kind: ProviderErrorKind::TransientUpstream,
            http_status: None,
            retry_after: None,
            safe_message: err.into_message(),
        })?;

    if !(200..300).contains(&status) {
        return Err(crate::transports::classify_http_error(
            status,
            &_resp_headers,
            &resp_body,
        ));
    }

    let json: serde_json::Value =
        serde_json::from_slice(&resp_body).map_err(|e| ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: Some(status),
            retry_after: None,
            safe_message: format!("invalid JSON from upstream: {e}"),
        })?;

    let answering_provider = json
        .get("provider")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    request.policy.verify_answering_provider_with_registry(
        answering_provider.as_deref(),
        residency_registry,
    )?;

    let choice = json
        .get("choices")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first());
    let mut content = Vec::new();
    if let Some(msg) = choice.and_then(|c| c.get("message")) {
        if let Some(text) = msg.get("content").and_then(|v| v.as_str())
            && !text.is_empty()
        {
            content.push(ContentBlock::Text {
                text: text.to_owned(),
            });
        }
        if let Some(tcs) = msg.get("tool_calls").and_then(|v| v.as_array()) {
            for tc in tcs {
                let id = tc
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("call_0")
                    .to_owned();
                let name = tc
                    .pointer("/function/name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let raw_args = tc
                    .pointer("/function/arguments")
                    .and_then(|v| v.as_str())
                    .unwrap_or("{}");
                let arguments = serde_json::from_str(raw_args)
                    .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new()));
                content.push(ContentBlock::ToolCall {
                    id,
                    name,
                    arguments,
                });
            }
        }
    }

    let stop_reason = match choice
        .and_then(|c| c.get("finish_reason"))
        .and_then(|v| v.as_str())
    {
        Some("tool_calls") => StopReason::ToolUse,
        Some("length") => StopReason::Length,
        _ => StopReason::Stop,
    };

    let cache_read_tokens = json
        .pointer("/usage/prompt_tokens_details/cached_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let raw_prompt_tokens = json
        .pointer("/usage/prompt_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let usage = TokenUsage::from_inclusive_prompt(
        raw_prompt_tokens,
        json.pointer("/usage/completion_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        cache_read_tokens,
        0,
    );
    let reported_cost = json
        .pointer("/usage/cost")
        .and_then(|v| v.as_f64())
        .and_then(|usd| MicroUsd::from_usd(usd).ok());

    Ok(CompletionResponse {
        content,
        stop_reason,
        usage,
        reported_cost,
        answering_provider,
        model_id: json
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or(&request.model_id)
            .to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "http")]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn secret_string_and_resolved_auth_redact_debug_and_reject_empty() {
        assert_eq!(SecretString::try_new(""), Err(SecretError::Empty));
        assert_eq!(SecretString::try_new("   "), Err(SecretError::Empty));

        let secret = SecretString::try_new("sk-super-secret-value").unwrap();
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(secret.expose_secret(), "sk-super-secret-value");

        let auth = ResolvedAuth {
            bearer_or_api_key: secret,
            extra_headers: vec![HeaderPair::try_new("X-Test", "secret-hdr").unwrap()],
        };
        let dbg = format!("{auth:?}");
        assert!(!dbg.contains("sk-super-secret"));
        assert!(!dbg.contains("secret-hdr"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn validates_temperature_model_spec_and_wire_protocol() {
        // Temperature
        assert!(Temperature::try_new(0.0).is_ok());
        assert!(Temperature::try_new(2.0).is_ok());
        assert_eq!(
            Temperature::try_new(-0.1),
            Err(TemperatureError::OutOfRange(-0.1))
        );
        assert_eq!(
            Temperature::try_new(2.1),
            Err(TemperatureError::OutOfRange(2.1))
        );
        assert_eq!(
            Temperature::try_new(f32::NAN),
            Err(TemperatureError::NotFinite)
        );
        assert_eq!(
            Temperature::try_new(f32::INFINITY),
            Err(TemperatureError::NotFinite)
        );

        // ModelSpec
        let ctx = NonZeroU64::new(128_000).unwrap();
        let out = NonZeroU64::new(16_384).unwrap();
        let spec = ModelSpec::try_new(
            "anthropic",
            "claude-sonnet-4-5",
            WireProtocol::AnthropicMessages,
            ctx,
            out,
            true,
            true,
            None,
        )
        .unwrap();
        assert_eq!(spec.provider(), "anthropic");
        assert_eq!(spec.context_window(), ctx);
        assert_eq!(spec.max_output_tokens(), out);
        assert!(matches!(
            ModelSpec::try_new(
                "anthropic",
                "claude-sonnet-4-5",
                WireProtocol::AnthropicMessages,
                out,
                ctx,
                true,
                true,
                None,
            ),
            Err(ModelSpecError::MaxOutputExceedsContext { .. })
        ));

        // WireProtocol serde matches as_str() and parse() for every variant
        for proto in [
            WireProtocol::AnthropicMessages,
            WireProtocol::GoogleGenerativeAi,
            WireProtocol::OpenAiCompletions,
            WireProtocol::OpenAiResponses,
            WireProtocol::OpenAiCodexResponses,
        ] {
            let encoded = serde_json::to_string(&proto).unwrap();
            assert_eq!(encoded, format!("\"{}\"", proto.as_str()));
            assert_eq!(WireProtocol::parse(proto.as_str()), Some(proto));
            assert_eq!(
                serde_json::from_str::<WireProtocol>(&encoded).unwrap(),
                proto
            );
        }
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    async fn openai_compat_provider_maps_402_to_budget_exhausted_and_401_to_fatal_auth() {
        let mode = Arc::new(std::sync::atomic::AtomicU16::new(402));
        let mode_srv = Arc::clone(&mode);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut tmp = [0u8; 4096];
                let _ = s.read(&mut tmp).await;
                let code = mode_srv.load(std::sync::atomic::Ordering::SeqCst);
                let body = r#"{"error":"rejected"}"#;
                let resp = format!(
                    "HTTP/1.1 {code} Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let provider = OpenAiCompatHttpProvider::new(
            HttpUrl::try_new(format!("http://{addr}")).unwrap(),
            Arc::new(StaticKeyProvider::new(
                SecretString::try_new("sk-test").unwrap(),
            )),
        );
        let make_req = || CompletionRequest {
            request_id: "r1".to_owned(),
            session_id: None,
            model_id: "gpt-4.1".to_owned(),
            protocol: WireProtocol::OpenAiCompletions,
            messages: vec![Message {
                role: Role::User,
                content: vec![ContentBlock::text("hi")],
            }],
            tools: vec![],
            max_output_tokens: None,
            temperature: None,
            thinking_level: ThinkingLevel::Off,
            response_format: None,
            policy: ProviderPolicy::default(),
        };

        use futures_util::StreamExt;
        for (status, expected_kind, expected_retryable) in [
            (400u16, ProviderErrorKind::MalformedResponse, false),
            (402u16, ProviderErrorKind::BudgetExhausted, false),
            (401u16, ProviderErrorKind::FatalAuthOrCredit, false),
            (403u16, ProviderErrorKind::FatalAuthOrCredit, false),
            (404u16, ProviderErrorKind::MalformedResponse, false),
            (429u16, ProviderErrorKind::TransientRateLimit, true),
            (502u16, ProviderErrorKind::TransientUpstream, true),
            (503u16, ProviderErrorKind::TransientUpstream, true),
            (504u16, ProviderErrorKind::TransientUpstream, true),
            (529u16, ProviderErrorKind::TransientUpstream, true),
        ] {
            mode.store(status, std::sync::atomic::Ordering::SeqCst);
            let events: Vec<StreamEvent> = provider.stream(make_req()).collect().await;
            let Some(StreamEvent::Error(err)) = events.last() else {
                panic!("expected StreamEvent::Error for HTTP {status}");
            };
            assert_eq!(err.kind, expected_kind, "wrong kind for HTTP {status}");
            assert_eq!(err.http_status, Some(status));
            assert_eq!(
                err.is_retryable(),
                expected_retryable,
                "wrong retryability for HTTP {status}"
            );
        }
        srv.abort();
    }

    #[test]
    fn provider_error_is_retryable_rejects_client_4xx_and_allows_408_429_5xx() {
        for status in [400u16, 401, 402, 403, 404, 422] {
            let err = ProviderError {
                kind: ProviderErrorKind::TransientUpstream,
                http_status: Some(status),
                retry_after: None,
                safe_message: format!("HTTP {status}"),
            };
            assert!(!err.is_retryable(), "4xx status {status} must not retry");
        }
        for (kind, status) in [
            (ProviderErrorKind::TransientRateLimit, Some(429u16)),
            (ProviderErrorKind::TransientUpstream, Some(408u16)),
            (ProviderErrorKind::TransientUpstream, Some(502u16)),
            (ProviderErrorKind::TransientUpstream, Some(503u16)),
            (ProviderErrorKind::TransientUpstream, Some(504u16)),
            (ProviderErrorKind::TransientUpstream, Some(529u16)),
            (ProviderErrorKind::TransientUpstream, None),
        ] {
            let err = ProviderError {
                kind: kind.clone(),
                http_status: status,
                retry_after: None,
                safe_message: "transient".to_owned(),
            };
            assert!(err.is_retryable(), "{kind:?} ({status:?}) must retry");
        }
    }
}
