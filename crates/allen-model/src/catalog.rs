//! Native provider model catalog definitions, `/models` response parsers, built-in
//! offline fallback models, and (with the `http` feature) live discovery over `allen_http`.
//!
//! This module performs no local filesystem I/O; callers persist discovered catalogs
//! externally while using [`parse_provider_models_response`] and [`builtin_fallback_models`]
//! (plus `fetch_provider_models` when the `http` feature is enabled) to build uniform
//! [`CatalogModelRecord`] entries.

#![forbid(unsafe_code)]

use crate::provider::{HeaderError, InvalidUrlError, WireProtocol};
#[cfg(feature = "http")]
use crate::provider::{HeaderPair, HttpUrl, SecretString};
#[cfg(feature = "http")]
use allen_http::{EgressPolicy, HttpMethod, SafeHttpConfig, SafeHttpError, safe_http_request};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(feature = "http")]
use std::num::NonZeroUsize;
use thiserror::Error;

#[cfg(feature = "http")]
const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Typed error returned by provider model catalog parsing and remote `/models` discovery.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum CatalogError {
    /// The provider requires authentication to list models, and no API key was supplied.
    #[error("{} requires an API key to list models", .provider.display_name())]
    MissingApiKey {
        /// The native provider that requires an API key.
        provider: NativeProviderId,
    },
    /// Constructing or joining the provider `/models` URL failed validation.
    #[error("invalid provider models URL: {0}")]
    InvalidUrl(#[from] InvalidUrlError),
    /// Constructing an HTTP request header (such as an API key header) failed validation.
    #[error("invalid provider models header: {0}")]
    InvalidHeader(#[from] HeaderError),
    /// The outbound SSRF-guarded HTTP request failed.
    #[cfg(feature = "http")]
    #[cfg_attr(docsrs, doc(cfg(feature = "http")))]
    #[error("provider models HTTP request failed: {0}")]
    Http(#[from] SafeHttpError),
    /// The provider `/models` endpoint returned an HTTP error status (`>= 400`).
    #[error("{} /models returned HTTP {status}", .provider.display_name())]
    UpstreamStatus {
        /// The native provider that returned the error status.
        provider: NativeProviderId,
        /// The HTTP status code returned by upstream.
        status: u16,
    },
    /// The provider `/models` response body was not valid JSON.
    #[error("Invalid {} /models JSON response: {source}", .provider.display_name())]
    InvalidJson {
        /// The native provider whose payload failed JSON decoding.
        provider: NativeProviderId,
        /// The underlying `serde_json` parse error.
        source: serde_json::Error,
    },
    /// The decoded JSON object lacked the expected top-level array field (for example `"data"` or `"models"`).
    #[error("{} /models response missing \"{field}\" array", .provider.display_name())]
    MissingField {
        /// The native provider whose response omitted the expected field.
        provider: NativeProviderId,
        /// Name of the missing JSON array field.
        field: &'static str,
    },
}

/// Canonical identifier for Allen's built-in native model providers.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    strum::IntoStaticStr,
    strum::Display,
    strum::EnumString,
)]
#[serde(rename_all = "lowercase")]
#[strum(ascii_case_insensitive)]
pub enum NativeProviderId {
    /// OpenRouter aggregator (`https://openrouter.ai/api/v1`, OpenAI Completions wire protocol).
    #[strum(to_string = "openrouter", serialize = "open-router")]
    OpenRouter,
    /// Anthropic direct API (`https://api.anthropic.com`, Anthropic Messages wire protocol).
    #[strum(to_string = "anthropic", serialize = "claude")]
    Anthropic,
    /// Google AI Studio / Gemini API (`https://generativelanguage.googleapis.com/v1beta`).
    #[strum(
        to_string = "google",
        serialize = "gemini",
        serialize = "google-ai-studio",
        serialize = "google-generative-ai",
        serialize = "ai-studio",
        serialize = "google-ai",
        serialize = "aistudio"
    )]
    Google,
    /// OpenAI direct API (`https://api.openai.com/v1`, OpenAI Responses wire protocol).
    #[strum(to_string = "openai", serialize = "open-ai", serialize = "gpt")]
    OpenAi,
    /// ChatGPT Codex subscription backend (`https://chatgpt.com/backend-api`, OpenAI Codex Responses wire protocol).
    #[serde(rename = "openai-codex")]
    #[strum(
        to_string = "openai-codex",
        serialize = "codex",
        serialize = "chatgpt-codex"
    )]
    OpenAiCodex,
}

impl NativeProviderId {
    /// Ordered list of all native providers supported by this module.
    pub const ALL: [NativeProviderId; 5] = [
        Self::OpenRouter,
        Self::Anthropic,
        Self::Google,
        Self::OpenAi,
        Self::OpenAiCodex,
    ];

    /// Returns the lowercase canonical provider slug (for example `"anthropic"` or `"openai"`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// Returns the human-readable provider display name (for example `"Google AI Studio"`).
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::OpenRouter => "OpenRouter",
            Self::Anthropic => "Anthropic",
            Self::Google => "Google AI Studio",
            Self::OpenAi => "OpenAI",
            Self::OpenAiCodex => "OpenAI Codex",
        }
    }

    /// Resolves a case-insensitive provider slug or common alias (such as `"claude"`, `"gemini"`, or `"gpt"`).
    ///
    /// Returns `None` if `alias` does not match a built-in native provider.
    #[must_use]
    pub fn from_alias(alias: &str) -> Option<Self> {
        alias.trim().parse().ok()
    }

    /// Returns the static [`ProviderSpec`] describing endpoints, wire protocol, and environment variables.
    #[must_use]
    pub const fn spec(self) -> &'static ProviderSpec {
        match self {
            Self::OpenRouter => &OPENROUTER_SPEC,
            Self::Anthropic => &ANTHROPIC_SPEC,
            Self::Google => &GOOGLE_SPEC,
            Self::OpenAi => &OPENAI_SPEC,
            Self::OpenAiCodex => &OPENAI_CODEX_SPEC,
        }
    }
}

/// Static endpoint, protocol, and credential specification for a native provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderSpec {
    /// Canonical identifier of the provider.
    pub id: NativeProviderId,
    /// Human-readable provider display name.
    pub display_name: &'static str,
    /// Default [`WireProtocol`] used when invoking models on this provider.
    pub api: WireProtocol,
    /// Default HTTPS base URL used when callers supply no override.
    pub default_base_url: &'static str,
    /// Conventional environment variable names checked by hosts for API keys, in preference order.
    pub env_vars: &'static [&'static str],
    /// Relative path joined onto the base URL to list models (for example `"/v1/models"`).
    pub models_endpoint: &'static str,
    /// Whether `GET models_endpoint` requires an API key header.
    pub requires_auth_for_models: bool,
}

static OPENROUTER_SPEC: ProviderSpec = ProviderSpec {
    id: NativeProviderId::OpenRouter,
    display_name: "OpenRouter",
    api: WireProtocol::OpenAiCompletions,
    default_base_url: "https://openrouter.ai/api/v1",
    env_vars: &["OPENROUTER_API_KEY"],
    models_endpoint: "/models",
    requires_auth_for_models: false,
};

static ANTHROPIC_SPEC: ProviderSpec = ProviderSpec {
    id: NativeProviderId::Anthropic,
    display_name: "Anthropic",
    api: WireProtocol::AnthropicMessages,
    default_base_url: "https://api.anthropic.com",
    env_vars: &["ANTHROPIC_API_KEY"],
    models_endpoint: "/v1/models",
    requires_auth_for_models: true,
};

static GOOGLE_SPEC: ProviderSpec = ProviderSpec {
    id: NativeProviderId::Google,
    display_name: "Google AI Studio",
    api: WireProtocol::GoogleGenerativeAi,
    default_base_url: "https://generativelanguage.googleapis.com/v1beta",
    env_vars: &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
    models_endpoint: "/models",
    requires_auth_for_models: true,
};

static OPENAI_SPEC: ProviderSpec = ProviderSpec {
    id: NativeProviderId::OpenAi,
    display_name: "OpenAI",
    api: WireProtocol::OpenAiResponses,
    default_base_url: "https://api.openai.com/v1",
    env_vars: &["OPENAI_API_KEY"],
    models_endpoint: "/models",
    requires_auth_for_models: true,
};

static OPENAI_CODEX_SPEC: ProviderSpec = ProviderSpec {
    id: NativeProviderId::OpenAiCodex,
    display_name: "OpenAI Codex",
    api: WireProtocol::OpenAiCodexResponses,
    default_base_url: "https://chatgpt.com/backend-api",
    env_vars: &["OPENAI_CODEX_ACCESS_TOKEN"],
    models_endpoint: "/codex/models",
    requires_auth_for_models: true,
};

/// Canonical chat model entry used across `models.json`, `models-store.json`, and runtime APIs.
///
/// # Examples
///
/// ```rust
/// use allen_model::catalog::{NativeProviderId, builtin_fallback_models};
/// use allen_model::provider::WireProtocol;
///
/// let models = builtin_fallback_models(NativeProviderId::Anthropic);
/// let sonnet = models.iter().find(|m| m.id == "claude-sonnet-4-5").unwrap();
/// assert_eq!(sonnet.spec(), "anthropic/claude-sonnet-4-5");
/// assert_eq!(sonnet.wire_protocol(), WireProtocol::AnthropicMessages);
/// assert!(sonnet.cost.input > 0.0);
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CatalogModelRecord {
    /// Provider-scoped model identifier (for example `"claude-sonnet-4-5"` or `"openai/gpt-4.1"`).
    pub id: String,
    /// Human-readable model display name.
    pub name: String,
    /// Wire protocol used to send completion requests for this model.
    pub api: WireProtocol,
    /// Canonical provider slug (for example `"anthropic"` or `"openrouter"`).
    pub provider: String,
    /// Base URL for the provider API.
    #[serde(rename = "baseUrl")]
    pub base_url: String,
    /// Whether the model supports explicit reasoning / thinking tokens.
    #[serde(default)]
    pub reasoning: bool,
    /// Supported input modalities (for example `["text", "image"]`).
    #[serde(default)]
    pub input: Vec<String>,
    /// Per-million-token pricing in USD.
    #[serde(default)]
    pub cost: CatalogModelCost,
    /// Maximum context window in tokens (defaults to `128_000` when omitted in JSON).
    #[serde(rename = "contextWindow", default = "default_context_window")]
    pub context_window: u64,
    /// Maximum output tokens per completion (defaults to `16_384` when omitted in JSON).
    #[serde(rename = "maxTokens", default = "default_max_tokens")]
    pub max_tokens: u64,
}

const DEFAULT_CONTEXT_WINDOW: u64 = 128_000;
const DEFAULT_MAX_TOKENS: u64 = 16_384;

fn default_context_window() -> u64 {
    DEFAULT_CONTEXT_WINDOW
}

fn default_max_tokens() -> u64 {
    DEFAULT_MAX_TOKENS
}

/// Token pricing rates for a [`CatalogModelRecord`], expressed in USD per 1,000,000 tokens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CatalogModelCost {
    /// Prompt input token rate in USD per 1,000,000 tokens.
    #[serde(default)]
    pub input: f64,
    /// Completion output token rate in USD per 1,000,000 tokens.
    #[serde(default)]
    pub output: f64,
    /// Prompt-cache hit read rate in USD per 1,000,000 tokens.
    #[serde(rename = "cacheRead", default)]
    pub cache_read: f64,
    /// Prompt-cache write rate in USD per 1,000,000 tokens.
    #[serde(rename = "cacheWrite", default)]
    pub cache_write: f64,
}

impl CatalogModelCost {
    /// Returns `true` when all four token rate fields are `0.0`.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.input == 0.0 && self.output == 0.0 && self.cache_read == 0.0 && self.cache_write == 0.0
    }
}

fn is_dated_or_latest_suffix(suffix: &str) -> bool {
    suffix == "latest" || (suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_digit()))
}

fn find_builtin_fallback_for(
    provider: NativeProviderId,
    model_id: &str,
) -> Option<CatalogModelRecord> {
    let builtins = builtin_fallback_models(provider);
    let needle = model_id.trim().to_ascii_lowercase();
    if let Some(exact) = builtins.iter().find(|b| b.id.eq_ignore_ascii_case(&needle)) {
        return Some(exact.clone());
    }
    let normalized_needle = needle.replace('.', "-");
    if let Some(norm) = builtins
        .iter()
        .find(|b| b.id.to_ascii_lowercase().replace('.', "-") == normalized_needle)
    {
        return Some(norm.clone());
    }
    builtins
        .into_iter()
        .filter(|b| {
            let norm_b = b.id.to_ascii_lowercase().replace('.', "-");
            normalized_needle
                .strip_prefix(&norm_b)
                .and_then(|rest| rest.strip_prefix('-'))
                .is_some_and(is_dated_or_latest_suffix)
        })
        .max_by_key(|b| b.id.len())
}

/// Fills missing pricing and placeholder token limits on `record` from the matching built-in fallback entry.
///
/// Matches exact IDs, dot/hyphen variants (for example `4.5` vs `4-5`), and `-latest` or
/// 8-digit dated suffixes (`-YYYYMMDD`), while leaving distinct model variants untouched.
/// Live non-zero pricing and non-placeholder token limits are never overwritten.
pub fn merge_builtin_model_metadata(record: &mut CatalogModelRecord) {
    let Some(provider) = NativeProviderId::from_alias(&record.provider) else {
        return;
    };
    let Some(builtin) = find_builtin_fallback_for(provider, &record.id) else {
        return;
    };
    if record.cost.input == 0.0 && record.cost.output == 0.0 && !builtin.cost.is_zero() {
        record.cost = builtin.cost;
    }
    if record.context_window == 0
        || record.context_window == DEFAULT_CONTEXT_WINDOW
        || (provider == NativeProviderId::OpenAi && record.context_window == 200_000)
    {
        record.context_window = builtin.context_window;
    }
    if record.max_tokens == 0
        || record.max_tokens == DEFAULT_MAX_TOKENS
        || (provider == NativeProviderId::OpenAi && record.max_tokens == 32_768)
    {
        record.max_tokens = builtin.max_tokens;
    }
}

impl CatalogModelRecord {
    /// Returns the qualified `"<provider>/<id>"` specification string.
    #[must_use]
    pub fn spec(&self) -> String {
        format!("{}/{}", self.provider, self.id)
    }

    /// Returns the [`WireProtocol`] configured for this model record.
    #[must_use]
    pub const fn wire_protocol(&self) -> WireProtocol {
        self.api
    }

    /// Serializes this record into a [`serde_json::Value`], returning an empty JSON object if serialization fails.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or_else(|_| json!({}))
    }
}

fn sanitize_rate(rate: f64) -> f64 {
    if !rate.is_finite() || rate < 0.0 {
        return 0.0;
    }
    (rate * 1_000_000.0).round() / 1_000_000.0
}

#[allow(clippy::too_many_arguments)]
fn make_record(
    spec: &ProviderSpec,
    id: &str,
    name: &str,
    reasoning: bool,
    supports_image: bool,
    cost: CatalogModelCost,
    context_window: u64,
    max_tokens: u64,
) -> CatalogModelRecord {
    let mut input = vec!["text".to_owned()];
    if supports_image {
        input.push("image".to_owned());
    }
    CatalogModelRecord {
        id: id.to_owned(),
        name: name.to_owned(),
        api: spec.api,
        provider: spec.id.as_str().to_owned(),
        base_url: spec.default_base_url.to_owned(),
        reasoning,
        input,
        cost: CatalogModelCost {
            input: sanitize_rate(cost.input),
            output: sanitize_rate(cost.output),
            cache_read: sanitize_rate(cost.cache_read),
            cache_write: sanitize_rate(cost.cache_write),
        },
        context_window: context_window.max(1),
        max_tokens: max_tokens.max(1),
    }
}

/// Returns normalized lowercase `<org>/<model>` ID with any leading `openrouter/` prefix removed.
#[must_use]
pub fn normalize_openrouter_model_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    trimmed
        .strip_prefix("openrouter/")
        .unwrap_or(&trimmed)
        .to_owned()
}

/// Pareto category for curated default OpenRouter catalog entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenRouterParetoTier {
    /// Proprietary frontier model on the intelligence/cost Pareto curve.
    Frontier,
    /// Open-weight model on the intelligence/cost Pareto curve.
    OpenWeight,
}

/// Proprietary Pareto-frontier OpenRouter model identifiers shown by default.
pub const OPENROUTER_PARETO_FRONTIER_MODEL_IDS: &[&str] = &[
    "anthropic/claude-opus-5.5",
    "anthropic/claude-sonnet-5.5",
    "anthropic/claude-haiku-5.5",
    "openai/gpt-6.3-astra",
    "openai/gpt-6.2-sol",
    "openai/gpt-6.1-terra",
    "openai/gpt-6-luna",
    "google/gemini-4-neon",
    "google/gemini-4-hydrogen",
    "x-ai/grok-4.7",
];

/// Open-weight Pareto-frontier OpenRouter model identifiers shown by default.
pub const OPENROUTER_PARETO_OPEN_WEIGHT_MODEL_IDS: &[&str] = &[
    "deepseek/deepseek-v4.1-flash-1214",
    "deepseek/deepseek-v4-pro-0813",
    "z-ai/glm-5.4",
    "z-ai/glm-5.3-flash",
    "qwen/qwen4-max",
    "moonshotai/kimi-k3.1-pro",
];

/// Combined default OpenRouter Pareto frontier and Pareto open-weight model identifiers.
pub const OPENROUTER_PARETO_DEFAULT_MODEL_IDS: &[&str] = &[
    "anthropic/claude-opus-5.5",
    "anthropic/claude-sonnet-5.5",
    "anthropic/claude-haiku-5.5",
    "openai/gpt-6.3-astra",
    "openai/gpt-6.2-sol",
    "openai/gpt-6.1-terra",
    "openai/gpt-6-luna",
    "google/gemini-4-neon",
    "google/gemini-4-hydrogen",
    "x-ai/grok-4.7",
    "deepseek/deepseek-v4.1-flash-1214",
    "deepseek/deepseek-v4-pro-0813",
    "z-ai/glm-5.4",
    "z-ai/glm-5.3-flash",
    "qwen/qwen4-max",
    "moonshotai/kimi-k3.1-pro",
];

/// Returns the [`OpenRouterParetoTier`] when `model_id` belongs to the curated OpenRouter default set.
#[must_use]
pub fn openrouter_pareto_tier(model_id: &str) -> Option<OpenRouterParetoTier> {
    let normalized = normalize_openrouter_model_id(model_id);
    if OPENROUTER_PARETO_FRONTIER_MODEL_IDS.contains(&normalized.as_str()) {
        return Some(OpenRouterParetoTier::Frontier);
    }
    if OPENROUTER_PARETO_OPEN_WEIGHT_MODEL_IDS.contains(&normalized.as_str()) {
        return Some(OpenRouterParetoTier::OpenWeight);
    }
    None
}

/// Returns `true` when `model_id` is in the default OpenRouter Pareto frontier or open-weight set.
#[must_use]
pub fn is_openrouter_pareto_default(model_id: &str) -> bool {
    openrouter_pareto_tier(model_id).is_some()
}

fn is_openrouter_record(record: &CatalogModelRecord) -> bool {
    NativeProviderId::from_alias(&record.provider) == Some(NativeProviderId::OpenRouter)
        || record
            .id
            .trim()
            .to_ascii_lowercase()
            .starts_with("openrouter/")
}

/// Filters catalog records for dropdown display using OpenRouter Pareto defaults when `query` is blank.
///
/// When `query` is empty or whitespace-only and `models` includes at least one curated Pareto
/// OpenRouter entry, OpenRouter entries are narrowed to [`OPENROUTER_PARETO_DEFAULT_MODEL_IDS`]
/// plus `active_model_id` (if set). When `query` is non-empty, all OpenRouter entries are searched
/// case-insensitively across identifier, display name, provider, and `"openrouter/<id>"` so any
/// organization or model name prefix unlocks the full catalog. Non-OpenRouter entries pass through
/// on an empty query and match by substring when querying.
#[must_use]
pub fn filter_openrouter_catalog_for_query<'a>(
    models: &'a [CatalogModelRecord],
    query: &str,
    active_model_id: Option<&str>,
) -> Vec<&'a CatalogModelRecord> {
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        let has_pareto_openrouter = models
            .iter()
            .any(|m| is_openrouter_record(m) && is_openrouter_pareto_default(&m.id));
        if !has_pareto_openrouter {
            return models.iter().collect();
        }
        let active_norm = active_model_id
            .map(normalize_openrouter_model_id)
            .filter(|id| !id.is_empty());
        return models
            .iter()
            .filter(|m| {
                if !is_openrouter_record(m) {
                    return true;
                }
                is_openrouter_pareto_default(&m.id)
                    || active_norm.as_deref() == Some(normalize_openrouter_model_id(&m.id).as_str())
            })
            .collect();
    }

    models
        .iter()
        .filter(|m| {
            let id_lower = m.id.to_ascii_lowercase();
            let name_lower = m.name.to_ascii_lowercase();
            let provider_lower = m.provider.to_ascii_lowercase();
            let spec_lower = m.spec().to_ascii_lowercase();
            id_lower.contains(&needle)
                || name_lower.contains(&needle)
                || provider_lower.contains(&needle)
                || spec_lower.contains(&needle)
                || (is_openrouter_record(m)
                    && format!("openrouter/{}", normalize_openrouter_model_id(&m.id))
                        .contains(&needle))
        })
        .collect()
}

/// Returns built-in offline fallback models for `provider`.
#[must_use]
pub fn builtin_fallback_models(provider: NativeProviderId) -> Vec<CatalogModelRecord> {
    let spec = provider.spec();
    match provider {
        NativeProviderId::OpenRouter => vec![
            make_record(
                spec,
                "anthropic/claude-opus-5.5",
                "Anthropic: Claude Opus 5.5",
                true,
                true,
                CatalogModelCost {
                    input: 4.0,
                    output: 20.0,
                    cache_read: 0.2,
                    cache_write: 5.0,
                },
                1_000_000,
                128_000,
            ),
            make_record(
                spec,
                "anthropic/claude-sonnet-5.5",
                "Anthropic: Claude Sonnet 5.5",
                true,
                true,
                CatalogModelCost {
                    input: 2.0,
                    output: 10.0,
                    cache_read: 0.1,
                    cache_write: 2.5,
                },
                1_000_000,
                128_000,
            ),
            make_record(
                spec,
                "anthropic/claude-haiku-5.5",
                "Anthropic: Claude Haiku 5.5",
                true,
                true,
                CatalogModelCost {
                    input: 0.1,
                    output: 0.5,
                    cache_read: 0.01,
                    cache_write: 0.125,
                },
                1_000_000,
                128_000,
            ),
            make_record(
                spec,
                "openai/gpt-6.3-astra",
                "OpenAI: GPT-6.3 Astra",
                true,
                true,
                CatalogModelCost {
                    input: 8.0,
                    output: 40.0,
                    cache_read: 0.4,
                    cache_write: 10.0,
                },
                1_050_000,
                128_000,
            ),
            make_record(
                spec,
                "openai/gpt-6.2-sol",
                "OpenAI: GPT-6.2 Sol",
                true,
                true,
                CatalogModelCost {
                    input: 2.0,
                    output: 10.0,
                    cache_read: 0.1,
                    cache_write: 2.5,
                },
                1_050_000,
                128_000,
            ),
            make_record(
                spec,
                "openai/gpt-6.1-terra",
                "OpenAI: GPT-6.1 Terra",
                true,
                true,
                CatalogModelCost {
                    input: 1.0,
                    output: 5.0,
                    cache_read: 0.05,
                    cache_write: 1.25,
                },
                1_050_000,
                128_000,
            ),
            make_record(
                spec,
                "openai/gpt-6-luna",
                "OpenAI: GPT-6 Luna",
                true,
                true,
                CatalogModelCost {
                    input: 0.1,
                    output: 0.5,
                    cache_read: 0.01,
                    cache_write: 0.125,
                },
                1_050_000,
                128_000,
            ),
            make_record(
                spec,
                "google/gemini-4-neon",
                "Google: Gemini 4 Neon",
                true,
                true,
                CatalogModelCost {
                    input: 3.0,
                    output: 15.0,
                    cache_read: 0.15,
                    cache_write: 0.083333,
                },
                1_048_576,
                943_718,
            ),
            make_record(
                spec,
                "google/gemini-4-hydrogen",
                "Google: Gemini 4 Hydrogen",
                true,
                true,
                CatalogModelCost {
                    input: 1.5,
                    output: 7.5,
                    cache_read: 0.075,
                    cache_write: 0.083333,
                },
                1_048_576,
                943_718,
            ),
            make_record(
                spec,
                "x-ai/grok-4.7",
                "SpaceXSI: Grok 4.7",
                true,
                true,
                CatalogModelCost {
                    input: 2.0,
                    output: 6.0,
                    cache_read: 0.5,
                    cache_write: 0.0,
                },
                500_000,
                450_000,
            ),
            make_record(
                spec,
                "deepseek/deepseek-v4.1-flash-1214",
                "DeepSeek: DeepSeek V4.1 Flash 1214",
                true,
                true,
                CatalogModelCost {
                    input: 0.08,
                    output: 0.1,
                    cache_read: 0.006,
                    cache_write: 0.0,
                },
                1_048_576,
                943_718,
            ),
            make_record(
                spec,
                "deepseek/deepseek-v4-pro-0813",
                "DeepSeek: DeepSeek V4 Pro 0813",
                true,
                false,
                CatalogModelCost {
                    input: 0.55,
                    output: 2.0,
                    cache_read: 0.3,
                    cache_write: 0.0,
                },
                1_048_576,
                393_216,
            ),
            make_record(
                spec,
                "z-ai/glm-5.4",
                "Z.ai: GLM 5.4",
                true,
                true,
                CatalogModelCost {
                    input: 1.4,
                    output: 4.4,
                    cache_read: 0.26,
                    cache_write: 0.0,
                },
                1_048_576,
                943_718,
            ),
            make_record(
                spec,
                "z-ai/glm-5.3-flash",
                "Z.ai: GLM 5.3 Flash",
                true,
                true,
                CatalogModelCost {
                    input: 0.042,
                    output: 0.184,
                    cache_read: 0.041,
                    cache_write: 0.0,
                },
                1_048_576,
                943_718,
            ),
            make_record(
                spec,
                "qwen/qwen4-max",
                "Qwen: Qwen4 Max",
                true,
                true,
                CatalogModelCost {
                    input: 1.425,
                    output: 4.275,
                    cache_read: 0.07125,
                    cache_write: 1.78125,
                },
                1_000_000,
                131_072,
            ),
            make_record(
                spec,
                "moonshotai/kimi-k3.1-pro",
                "MoonshotAI: Kimi K3.1 Pro",
                true,
                true,
                CatalogModelCost {
                    input: 0.21,
                    output: 8.1,
                    cache_read: 0.18,
                    cache_write: 0.0,
                },
                1_048_576,
                693_000,
            ),
        ],
        NativeProviderId::Anthropic => vec![
            make_record(
                spec,
                "claude-opus-5-5",
                "Claude Opus 5.5",
                true,
                true,
                CatalogModelCost {
                    input: 4.0,
                    output: 20.0,
                    cache_read: 0.2,
                    cache_write: 5.0,
                },
                1_000_000,
                128_000,
            ),
            make_record(
                spec,
                "claude-sonnet-5-5",
                "Claude Sonnet 5.5",
                true,
                true,
                CatalogModelCost {
                    input: 2.0,
                    output: 10.0,
                    cache_read: 0.1,
                    cache_write: 2.5,
                },
                1_000_000,
                128_000,
            ),
            make_record(
                spec,
                "claude-haiku-5-5",
                "Claude Haiku 5.5",
                true,
                true,
                CatalogModelCost {
                    input: 0.1,
                    output: 0.5,
                    cache_read: 0.01,
                    cache_write: 0.125,
                },
                1_000_000,
                128_000,
            ),
            make_record(
                spec,
                "claude-sonnet-4-5",
                "Claude Sonnet 4.5",
                true,
                true,
                CatalogModelCost {
                    input: 3.0,
                    output: 15.0,
                    cache_read: 0.3,
                    cache_write: 3.75,
                },
                200_000,
                64_000,
            ),
            make_record(
                spec,
                "claude-opus-4-5",
                "Claude Opus 4.5",
                true,
                true,
                CatalogModelCost {
                    input: 5.0,
                    output: 25.0,
                    cache_read: 0.5,
                    cache_write: 6.25,
                },
                200_000,
                64_000,
            ),
            make_record(
                spec,
                "claude-haiku-4-5",
                "Claude Haiku 4.5",
                true,
                true,
                CatalogModelCost {
                    input: 1.0,
                    output: 5.0,
                    cache_read: 0.1,
                    cache_write: 1.25,
                },
                200_000,
                64_000,
            ),
        ],
        NativeProviderId::Google => vec![
            make_record(
                spec,
                "gemini-4-neon",
                "Gemini 4 Neon",
                true,
                true,
                CatalogModelCost {
                    input: 3.0,
                    output: 15.0,
                    cache_read: 0.15,
                    cache_write: 0.083333,
                },
                1_048_576,
                943_718,
            ),
            make_record(
                spec,
                "gemini-4-hydrogen",
                "Gemini 4 Hydrogen",
                true,
                true,
                CatalogModelCost {
                    input: 1.5,
                    output: 7.5,
                    cache_read: 0.075,
                    cache_write: 0.083333,
                },
                1_048_576,
                943_718,
            ),
            make_record(
                spec,
                "gemini-2.5-pro",
                "Gemini 2.5 Pro",
                true,
                true,
                CatalogModelCost {
                    input: 1.25,
                    output: 10.0,
                    cache_read: 0.3125,
                    cache_write: 0.0,
                },
                1_048_576,
                65_536,
            ),
            make_record(
                spec,
                "gemini-2.5-flash",
                "Gemini 2.5 Flash",
                true,
                true,
                CatalogModelCost {
                    input: 0.3,
                    output: 2.5,
                    cache_read: 0.075,
                    cache_write: 0.0,
                },
                1_048_576,
                65_536,
            ),
        ],
        NativeProviderId::OpenAi => vec![
            make_record(
                spec,
                "gpt-6.3-astra",
                "GPT-6.3 Astra",
                true,
                true,
                CatalogModelCost {
                    input: 8.0,
                    output: 40.0,
                    cache_read: 0.4,
                    cache_write: 10.0,
                },
                1_050_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-6.2-sol",
                "GPT-6.2 Sol",
                true,
                true,
                CatalogModelCost {
                    input: 2.0,
                    output: 10.0,
                    cache_read: 0.1,
                    cache_write: 2.5,
                },
                1_050_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-6.1-terra",
                "GPT-6.1 Terra",
                true,
                true,
                CatalogModelCost {
                    input: 1.0,
                    output: 5.0,
                    cache_read: 0.05,
                    cache_write: 1.25,
                },
                1_050_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-6-luna",
                "GPT-6 Luna",
                true,
                true,
                CatalogModelCost {
                    input: 0.1,
                    output: 0.5,
                    cache_read: 0.01,
                    cache_write: 0.125,
                },
                1_050_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-5",
                "GPT-5",
                true,
                true,
                CatalogModelCost {
                    input: 1.25,
                    output: 10.0,
                    cache_read: 0.125,
                    cache_write: 0.0,
                },
                400_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-4.1",
                "GPT-4.1",
                false,
                true,
                CatalogModelCost {
                    input: 2.0,
                    output: 8.0,
                    cache_read: 0.5,
                    cache_write: 0.0,
                },
                1_047_576,
                32_768,
            ),
        ],
        NativeProviderId::OpenAiCodex => vec![
            make_record(
                spec,
                "gpt-6.3-astra",
                "GPT-6.3-Astra",
                true,
                true,
                CatalogModelCost::default(),
                272_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-6.2-sol",
                "GPT-6.2-Sol",
                true,
                true,
                CatalogModelCost::default(),
                500_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-6.2-astra",
                "GPT-6.2-Astra",
                true,
                true,
                CatalogModelCost::default(),
                272_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-6.1-terra",
                "GPT-6.1 Terra",
                true,
                true,
                CatalogModelCost::default(),
                500_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-6.1-sol",
                "GPT-6.1-Sol",
                true,
                true,
                CatalogModelCost::default(),
                500_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-6-astra",
                "GPT-6-Astra",
                true,
                true,
                CatalogModelCost::default(),
                272_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-6-sol",
                "GPT-6-Sol",
                true,
                true,
                CatalogModelCost::default(),
                272_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-6-luna",
                "GPT-6-Luna",
                true,
                true,
                CatalogModelCost::default(),
                272_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-5.6-luna",
                "GPT-5.6-Luna",
                true,
                true,
                CatalogModelCost::default(),
                272_000,
                128_000,
            ),
            make_record(
                spec,
                "gpt-5.6-sol",
                "GPT-5.6-Sol",
                true,
                true,
                CatalogModelCost::default(),
                272_000,
                128_000,
            ),
        ],
    }
}

/// Returns built-in fallback models across all native providers.
#[must_use]
pub fn all_builtin_fallback_models() -> Vec<CatalogModelRecord> {
    NativeProviderId::ALL
        .into_iter()
        .flat_map(builtin_fallback_models)
        .collect()
}

fn parse_u64(obj: &Value, key: &str) -> Option<u64> {
    match obj.get(key)? {
        Value::Number(n) => n.as_u64().filter(|&v| v > 0),
        Value::String(s) => s.trim().parse::<u64>().ok().filter(|&v| v > 0),
        _ => None,
    }
}

fn parse_per_token_to_per_million(obj: &Value, key: &str) -> f64 {
    let raw = match obj.get(key) {
        Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
        Some(Value::Number(n)) => n.as_f64(),
        _ => None,
    };
    match raw {
        Some(v) if v.is_finite() && v >= 0.0 => sanitize_rate(v * 1_000_000.0),
        _ => 0.0,
    }
}

/// Parses a provider's `/models` JSON response into canonical [`CatalogModelRecord`] entries.
///
/// Filters out non-chat models (such as OpenAI embedding/TTS/Whisper/moderation endpoints,
/// Google models lacking `generateContent`, and OpenRouter models without text output),
/// normalizes pricing to USD per 1,000,000 tokens, and runs [`merge_builtin_model_metadata`]
/// so missing pricing or placeholder context windows inherit built-in fallback metadata.
///
/// # Errors
///
/// Returns [`CatalogError::InvalidJson`] if `body` is not valid JSON or
/// [`CatalogError::MissingField`] if the expected top-level array (`"data"` or `"models"`)
/// is absent.
///
/// # Examples
///
/// ```rust
/// use allen_model::catalog::{NativeProviderId, parse_provider_models_response};
///
/// let body = br#"{"data":[{"id":"claude-sonnet-4-5","display_name":"Claude Sonnet 4.5"}]}"#;
/// let models = parse_provider_models_response(NativeProviderId::Anthropic, body).unwrap();
/// assert_eq!(models.len(), 1);
/// assert_eq!(models[0].spec(), "anthropic/claude-sonnet-4-5");
/// assert_eq!(models[0].cost.input, 3.0);
/// ```
pub fn parse_provider_models_response(
    provider: NativeProviderId,
    body: &[u8],
) -> Result<Vec<CatalogModelRecord>, CatalogError> {
    let spec = provider.spec();
    let root: Value = serde_json::from_slice(body)
        .map_err(|source| CatalogError::InvalidJson { provider, source })?;
    let mut out = Vec::new();
    match provider {
        NativeProviderId::OpenRouter => {
            let items =
                root.get("data")
                    .and_then(Value::as_array)
                    .ok_or(CatalogError::MissingField {
                        provider,
                        field: "data",
                    })?;
            for item in items {
                let Some(id) = item
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                else {
                    continue;
                };
                let arch = item.get("architecture");
                if let Some(outputs) = arch
                    .and_then(|a| a.get("output_modalities"))
                    .and_then(Value::as_array)
                    && !outputs.is_empty()
                    && !outputs.iter().any(|m| m.as_str() == Some("text"))
                {
                    continue;
                }
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(id);
                let top = item.get("top_provider");
                let context_window = parse_u64(item, "context_length")
                    .or_else(|| top.and_then(|t| parse_u64(t, "context_length")))
                    .unwrap_or(128_000);
                let max_tokens = top
                    .and_then(|t| parse_u64(t, "max_completion_tokens"))
                    .unwrap_or_else(|| (context_window / 4).clamp(4096, 16_384));
                let supports_image = arch
                    .and_then(|a| a.get("input_modalities"))
                    .and_then(Value::as_array)
                    .is_some_and(|mods| mods.iter().any(|m| m.as_str() == Some("image")));
                let pricing = item.get("pricing");
                let cost = pricing.map_or(CatalogModelCost::default(), |p| CatalogModelCost {
                    input: parse_per_token_to_per_million(p, "prompt"),
                    output: parse_per_token_to_per_million(p, "completion"),
                    cache_read: parse_per_token_to_per_million(p, "input_cache_read"),
                    cache_write: parse_per_token_to_per_million(p, "input_cache_write"),
                });
                let id_lower = id.to_ascii_lowercase();
                let reasoning = item
                    .get("supported_parameters")
                    .and_then(Value::as_array)
                    .is_some_and(|params| {
                        params
                            .iter()
                            .filter_map(Value::as_str)
                            .any(|p| matches!(p, "reasoning" | "include_reasoning"))
                    })
                    || id_lower.contains("thinking")
                    || id_lower.contains("claude-sonnet-4")
                    || id_lower.contains("claude-opus-4")
                    || id_lower.contains("claude-sonnet-5")
                    || id_lower.contains("claude-opus-5")
                    || id_lower.contains("claude-haiku-5")
                    || id_lower.contains("claude-fable-5")
                    || id_lower.contains("claude-mythos-5")
                    || id_lower.contains("gemini-2.5")
                    || id_lower.contains("gemini-3")
                    || id_lower.contains("gemini-4")
                    || id_lower.contains("gpt-6");
                out.push(make_record(
                    spec,
                    id,
                    name,
                    reasoning,
                    supports_image,
                    cost,
                    context_window,
                    max_tokens,
                ));
            }
        }
        NativeProviderId::Anthropic => {
            let items =
                root.get("data")
                    .and_then(Value::as_array)
                    .ok_or(CatalogError::MissingField {
                        provider,
                        field: "data",
                    })?;
            for item in items {
                let Some(id) = item
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                else {
                    continue;
                };
                let name = item
                    .get("display_name")
                    .or_else(|| item.get("name"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(id);
                let lower = id.to_ascii_lowercase();
                let reasoning = lower.contains("claude-opus-5")
                    || lower.contains("claude-sonnet-5")
                    || lower.contains("claude-haiku-5")
                    || lower.contains("claude-fable-5")
                    || lower.contains("claude-mythos-5")
                    || lower.contains("claude-opus-4")
                    || lower.contains("claude-sonnet-4")
                    || lower.contains("claude-haiku-4-5")
                    || lower.contains("claude-3-7");
                out.push(make_record(
                    spec,
                    id,
                    name,
                    reasoning,
                    true,
                    CatalogModelCost::default(),
                    200_000,
                    64_000,
                ));
            }
        }
        NativeProviderId::Google => {
            let items =
                root.get("models")
                    .and_then(Value::as_array)
                    .ok_or(CatalogError::MissingField {
                        provider,
                        field: "models",
                    })?;
            for item in items {
                let Some(raw_name) = item.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let id = raw_name.strip_prefix("models/").unwrap_or(raw_name);
                if id.is_empty() {
                    continue;
                }
                if let Some(methods) = item
                    .get("supportedGenerationMethods")
                    .and_then(Value::as_array)
                    && !methods
                        .iter()
                        .any(|m| m.as_str() == Some("generateContent"))
                {
                    continue;
                }
                let display = item
                    .get("displayName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(id);
                let context_window = parse_u64(item, "inputTokenLimit").unwrap_or(1_048_576);
                let max_tokens = parse_u64(item, "outputTokenLimit").unwrap_or(65_536);
                let reasoning = item
                    .get("thinking")
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| {
                        let lower = id.to_ascii_lowercase();
                        lower.contains("gemini-4")
                            || lower.contains("gemini-3")
                            || lower.contains("2.5")
                            || lower.contains("thinking")
                    });
                out.push(make_record(
                    spec,
                    id,
                    display,
                    reasoning,
                    true,
                    CatalogModelCost::default(),
                    context_window,
                    max_tokens,
                ));
            }
        }
        NativeProviderId::OpenAi => {
            let items =
                root.get("data")
                    .and_then(Value::as_array)
                    .ok_or(CatalogError::MissingField {
                        provider,
                        field: "data",
                    })?;
            for item in items {
                let Some(id) = item
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                else {
                    continue;
                };
                let lower = id.to_ascii_lowercase();
                if lower.contains("embedding")
                    || lower.contains("whisper")
                    || lower.contains("tts")
                    || lower.contains("dall-e")
                    || lower.contains("moderation")
                {
                    continue;
                }
                let reasoning = lower.starts_with("gpt-6")
                    || lower.starts_with("gpt-5")
                    || lower.starts_with("o1")
                    || lower.starts_with("o3")
                    || lower.starts_with("o4");
                out.push(make_record(
                    spec,
                    id,
                    id,
                    reasoning,
                    true,
                    CatalogModelCost::default(),
                    200_000,
                    32_768,
                ));
            }
        }
        NativeProviderId::OpenAiCodex => {
            let items =
                root.get("models")
                    .and_then(Value::as_array)
                    .ok_or(CatalogError::MissingField {
                        provider,
                        field: "models",
                    })?;
            for item in items {
                let Some(id) = item
                    .get("slug")
                    .or_else(|| item.get("id"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                else {
                    continue;
                };
                if item
                    .get("visibility")
                    .and_then(Value::as_str)
                    .is_some_and(|v| !v.eq_ignore_ascii_case("list"))
                {
                    continue;
                }
                if item.get("supported_in_api").and_then(Value::as_bool) == Some(false) {
                    continue;
                }
                let name = item
                    .get("display_name")
                    .or_else(|| item.get("name"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(id);
                let context_window = parse_u64(item, "context_window").unwrap_or(272_000);
                let max_tokens = parse_u64(item, "max_output_tokens").unwrap_or(128_000);
                let reasoning = item
                    .get("supported_reasoning_levels")
                    .and_then(Value::as_array)
                    .is_some_and(|levels| !levels.is_empty())
                    || id.to_ascii_lowercase().starts_with("gpt-6")
                    || id.to_ascii_lowercase().starts_with("gpt-5");
                out.push(make_record(
                    spec,
                    id,
                    name,
                    reasoning,
                    true,
                    CatalogModelCost::default(),
                    context_window,
                    max_tokens,
                ));
            }
        }
    }
    for rec in &mut out {
        merge_builtin_model_metadata(rec);
    }
    Ok(out)
}

/// Fetches live chat model definitions from `provider`'s `/models` endpoint using
/// [`allen_http::safe_http_request`].
///
/// Uses [`EgressPolicy::PublicOnly`] by default and switches to
/// [`EgressPolicy::AllowPrivateLoopback`] only when `base_url_override` targets
/// `127.0.0.1`, `localhost`, or `::1`. Caps response size at 8 MiB.
///
/// # Errors
///
/// Returns [`CatalogError::MissingApiKey`] when `provider.spec().requires_auth_for_models`
/// is `true` and `api_key` is `None`; [`CatalogError::InvalidUrl`] or
/// [`CatalogError::InvalidHeader`] on malformed inputs; [`CatalogError::Http`] on transport
/// or SSRF failures; [`CatalogError::UpstreamStatus`] on HTTP status `>= 400`; or JSON
/// parse errors from [`parse_provider_models_response`].
///
/// # Examples
///
/// ```rust,no_run
/// use allen_model::catalog::{NativeProviderId, fetch_provider_models};
///
/// # async fn discover() -> Result<(), Box<dyn std::error::Error>> {
/// let models = fetch_provider_models(NativeProviderId::OpenRouter, None, None).await?;
/// assert!(!models.is_empty());
/// # Ok(())
/// # }
/// ```
#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
#[tracing::instrument(
    name = "allen_model.fetch_catalog",
    skip_all,
    fields(provider = provider.as_str())
)]
pub async fn fetch_provider_models(
    provider: NativeProviderId,
    api_key: Option<&SecretString>,
    base_url_override: Option<&HttpUrl>,
) -> Result<Vec<CatalogModelRecord>, CatalogError> {
    let spec = provider.spec();
    if spec.requires_auth_for_models && api_key.is_none() {
        return Err(CatalogError::MissingApiKey { provider });
    }
    let base = match base_url_override {
        Some(url) => url.clone(),
        None => HttpUrl::try_new(spec.default_base_url)?,
    };
    let url = base.join_path(spec.models_endpoint)?;
    let mut headers = vec![HeaderPair::try_new("Accept", "application/json")?];
    if let Some(key) = api_key {
        let secret = key.expose_secret().trim();
        match provider {
            NativeProviderId::OpenRouter | NativeProviderId::OpenAi => {
                headers.push(HeaderPair::try_new(
                    "Authorization",
                    format!("Bearer {secret}"),
                )?);
            }
            NativeProviderId::OpenAiCodex => {
                headers.push(HeaderPair::try_new(
                    "Authorization",
                    format!("Bearer {secret}"),
                )?);
                headers.push(HeaderPair::try_new("originator", "codex_cli_rs")?);
            }
            NativeProviderId::Anthropic => {
                headers.push(HeaderPair::try_new("x-api-key", secret)?);
                headers.push(HeaderPair::try_new("anthropic-version", ANTHROPIC_VERSION)?);
            }
            NativeProviderId::Google => {
                headers.push(HeaderPair::try_new("x-goog-api-key", secret)?);
            }
        }
    }
    let egress = if base_url_override.is_some_and(|u| {
        let host = u.host();
        host == "127.0.0.1" || host == "localhost" || host == "::1"
    }) {
        EgressPolicy::AllowPrivateLoopback
    } else {
        EgressPolicy::PublicOnly
    };
    let mut cfg = SafeHttpConfig {
        egress,
        ..SafeHttpConfig::default()
    };
    cfg.timeouts.max_response_bytes = NonZeroUsize::MIN.saturating_add(8 * 1024 * 1024 - 1);
    let resp = safe_http_request(&url, HttpMethod::Get, &headers, &[], cfg).await?;
    if resp.status >= 400 {
        return Err(CatalogError::UpstreamStatus {
            provider,
            status: resp.status,
        });
    }
    parse_provider_models_response(provider, &resp.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_aliases_and_fallbacks_are_complete() {
        assert_eq!(
            NativeProviderId::from_alias("claude"),
            Some(NativeProviderId::Anthropic)
        );
        assert_eq!(
            NativeProviderId::from_alias("gemini"),
            Some(NativeProviderId::Google)
        );
        assert_eq!(
            NativeProviderId::from_alias("gpt"),
            Some(NativeProviderId::OpenAi)
        );
        assert_eq!(
            NativeProviderId::from_alias("openrouter"),
            Some(NativeProviderId::OpenRouter)
        );
        assert_eq!(
            NativeProviderId::from_alias("openai-codex"),
            Some(NativeProviderId::OpenAiCodex)
        );
        assert_eq!(
            NativeProviderId::from_alias("codex"),
            Some(NativeProviderId::OpenAiCodex)
        );
        let codex_models = builtin_fallback_models(NativeProviderId::OpenAiCodex);
        for slug in [
            "gpt-6.3-astra",
            "gpt-6.2-sol",
            "gpt-6.2-astra",
            "gpt-6.1-terra",
            "gpt-6.1-sol",
            "gpt-6-astra",
            "gpt-6-sol",
            "gpt-6-luna",
            "gpt-5.6-luna",
            "gpt-5.6-sol",
        ] {
            let rec = codex_models
                .iter()
                .find(|m| m.id == slug)
                .unwrap_or_else(|| panic!("missing builtin codex model {slug}"));
            assert_eq!(rec.provider, "openai-codex");
            assert_eq!(rec.api, WireProtocol::OpenAiCodexResponses);
            assert_eq!(rec.base_url, "https://chatgpt.com/backend-api");
            assert!(rec.reasoning);
        }
        let all = all_builtin_fallback_models();
        assert!(all.len() >= 14);
        for rec in &all {
            assert!(rec.context_window > 0);
            assert!(rec.max_tokens > 0);
        }
    }

    #[test]
    fn parse_codex_models_response_extracts_slugs_and_skips_hidden_entries() {
        let body = json!({
            "models": [
                {
                    "slug": "gpt-6.3-astra",
                    "display_name": "GPT-6.3-Astra",
                    "context_window": 272000,
                    "visibility": "list",
                    "supported_in_api": true,
                    "supported_reasoning_levels": [{"effort": "low"}, {"effort": "high"}]
                },
                {
                    "slug": "gpt-6.2-sol",
                    "display_name": "GPT-6.2-Sol",
                    "context_window": 500000,
                    "supported_reasoning_levels": [{"effort": "low"}, {"effort": "medium"}]
                },
                {
                    "slug": "gpt-reserve",
                    "display_name": "GPT-Reserve",
                    "context_window": 272000,
                    "visibility": "hide"
                },
                {
                    "slug": "unsupported-codex",
                    "display_name": "Unsupported",
                    "visibility": "list",
                    "supported_in_api": false
                }
            ]
        })
        .to_string();
        let models =
            parse_provider_models_response(NativeProviderId::OpenAiCodex, body.as_bytes()).unwrap();
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].spec(), "openai-codex/gpt-6.3-astra");
        assert_eq!(models[1].spec(), "openai-codex/gpt-6.2-sol");
        assert_eq!(models[1].api, WireProtocol::OpenAiCodexResponses);
        assert_eq!(models[1].context_window, 500_000);
        assert!(models[1].reasoning);
    }

    #[test]
    fn catalog_record_rejects_unknown_wire_protocol_on_deserialize() {
        let bad = r#"{
            "id": "gpt-5",
            "name": "GPT-5",
            "api": "openai-completiions-typo",
            "provider": "openai",
            "baseUrl": "https://api.openai.com/v1"
        }"#;
        assert!(serde_json::from_str::<CatalogModelRecord>(bad).is_err());

        let good = r#"{
            "id": "gpt-5",
            "name": "GPT-5",
            "api": "openai-responses",
            "provider": "openai",
            "baseUrl": "https://api.openai.com/v1"
        }"#;
        let parsed: CatalogModelRecord = serde_json::from_str(good).unwrap();
        assert_eq!(parsed.api, WireProtocol::OpenAiResponses);
        assert_eq!(parsed.wire_protocol(), WireProtocol::OpenAiResponses);
    }

    #[test]
    fn parse_provider_models_returns_typed_errors() {
        assert!(matches!(
            parse_provider_models_response(NativeProviderId::OpenAi, b"not json"),
            Err(CatalogError::InvalidJson {
                provider: NativeProviderId::OpenAi,
                ..
            })
        ));
        assert!(matches!(
            parse_provider_models_response(NativeProviderId::Google, b"{}"),
            Err(CatalogError::MissingField {
                provider: NativeProviderId::Google,
                field: "models"
            })
        ));
    }

    #[test]
    fn parse_provider_models_preserves_builtin_pricing_and_context_limits() {
        // Anthropic /v1/models omits pricing; builtin pricing must be preserved for exact and dated IDs.
        let anthropic_body = json!({
            "data": [
                { "id": "claude-sonnet-4-5", "display_name": "Claude Sonnet 4.5" },
                { "id": "claude-sonnet-4-5-20250929", "display_name": "Claude Sonnet 4.5 (Dated)" }
            ]
        })
        .to_string();
        let anthropic =
            parse_provider_models_response(NativeProviderId::Anthropic, anthropic_body.as_bytes())
                .unwrap();
        assert_eq!(anthropic.len(), 2);
        for rec in &anthropic {
            assert_eq!(rec.cost.input, 3.0);
            assert_eq!(rec.cost.output, 15.0);
            assert_eq!(rec.cost.cache_read, 0.3);
            assert_eq!(rec.cost.cache_write, 3.75);
            assert_eq!(rec.context_window, 200_000);
            assert_eq!(rec.max_tokens, 64_000);
        }

        // OpenAI /models omits pricing and limits; builtin gpt-5 / gpt-4.1 keep their limits,
        // while distinct variant gpt-5-mini must NOT falsely inherit gpt-5 pricing.
        let openai_body = json!({
            "data": [
                { "id": "gpt-5" },
                { "id": "gpt-4.1" },
                { "id": "gpt-5-mini" }
            ]
        })
        .to_string();
        let openai =
            parse_provider_models_response(NativeProviderId::OpenAi, openai_body.as_bytes())
                .unwrap();
        let gpt5 = openai.iter().find(|m| m.id == "gpt-5").unwrap();
        assert_eq!(gpt5.cost.input, 1.25);
        assert_eq!(gpt5.cost.output, 10.0);
        assert_eq!(gpt5.context_window, 400_000);
        assert_eq!(gpt5.max_tokens, 128_000);

        let gpt41 = openai.iter().find(|m| m.id == "gpt-4.1").unwrap();
        assert_eq!(gpt41.cost.input, 2.0);
        assert_eq!(gpt41.context_window, 1_047_576);

        let gpt5_mini = openai.iter().find(|m| m.id == "gpt-5-mini").unwrap();
        assert!(gpt5_mini.cost.is_zero());

        // Google /models omits pricing; builtin Gemini 2.5 Pro keeps pricing.
        let google_body = json!({
            "models": [{
                "name": "models/gemini-2.5-pro",
                "displayName": "Gemini 2.5 Pro",
                "supportedGenerationMethods": ["generateContent"]
            }]
        })
        .to_string();
        let google =
            parse_provider_models_response(NativeProviderId::Google, google_body.as_bytes())
                .unwrap();
        assert_eq!(google[0].cost.input, 1.25);
        assert_eq!(google[0].cost.output, 10.0);

        // OpenRouter: missing/zero pricing & omitted max_completion_tokens preserve builtin values,
        // while explicit live non-zero pricing is respected.
        let or_body = json!({
            "data": [
                {
                    "id": "anthropic/claude-sonnet-5.5",
                    "name": "Anthropic: Claude Sonnet 5.5",
                    "pricing": { "prompt": "0", "completion": "0" }
                },
                {
                    "id": "openai/gpt-6.2-sol",
                    "name": "GPT-6.2 Sol Live",
                    "context_length": 1050000,
                    "top_provider": { "max_completion_tokens": 128000 },
                    "pricing": { "prompt": "0.0000025", "completion": "0.000011" }
                }
            ]
        })
        .to_string();
        let or_models =
            parse_provider_models_response(NativeProviderId::OpenRouter, or_body.as_bytes())
                .unwrap();
        let or_claude = or_models
            .iter()
            .find(|m| m.id == "anthropic/claude-sonnet-5.5")
            .unwrap();
        assert_eq!(or_claude.cost.input, 2.0);
        assert_eq!(or_claude.cost.output, 10.0);
        assert_eq!(or_claude.context_window, 1_000_000);
        assert_eq!(or_claude.max_tokens, 128_000);

        let or_gpt = or_models
            .iter()
            .find(|m| m.id == "openai/gpt-6.2-sol")
            .unwrap();
        assert_eq!(or_gpt.cost.input, 2.5);
        assert_eq!(or_gpt.cost.output, 11.0);
    }

    #[test]
    fn openrouter_pareto_default_filter_hides_non_pareto_until_prefix_search() {
        assert_eq!(OPENROUTER_PARETO_FRONTIER_MODEL_IDS.len(), 10);
        assert_eq!(OPENROUTER_PARETO_OPEN_WEIGHT_MODEL_IDS.len(), 6);
        assert_eq!(OPENROUTER_PARETO_DEFAULT_MODEL_IDS.len(), 16);
        assert_eq!(
            normalize_openrouter_model_id("  OpenRouter/Anthropic/Claude-Sonnet-5.5 "),
            "anthropic/claude-sonnet-5.5"
        );
        assert_eq!(
            openrouter_pareto_tier("openrouter/openai/gpt-6.3-astra"),
            Some(OpenRouterParetoTier::Frontier)
        );
        assert_eq!(
            openrouter_pareto_tier("deepseek/deepseek-v4.1-flash-1214"),
            Some(OpenRouterParetoTier::OpenWeight)
        );
        assert_eq!(openrouter_pareto_tier("openai/gpt-6.3-astra:batch"), None);
        assert_eq!(openrouter_pareto_tier("meta-llama/llama-4-maverick"), None);

        let spec = OPENROUTER_SPEC;
        let custom_cost = CatalogModelCost::default();
        let mut models = builtin_fallback_models(NativeProviderId::OpenRouter);
        models.push(make_record(
            &spec,
            "openai/gpt-6.3-astra:batch",
            "OpenAI: GPT-6.3 Astra (batch)",
            true,
            true,
            custom_cost,
            1_050_000,
            128_000,
        ));
        models.push(make_record(
            &spec,
            "meta-llama/llama-4-maverick",
            "Meta: Llama 4 Maverick",
            false,
            true,
            custom_cost,
            1_048_576,
            16_384,
        ));
        models.push(make_record(
            &spec,
            "mistralai/mistral-large-4-0",
            "Mistral: Mistral Large 4",
            true,
            true,
            custom_cost,
            262_144,
            32_768,
        ));
        models.extend(builtin_fallback_models(NativeProviderId::Anthropic));

        // Blank query shows only the 16 Pareto defaults (+ non-OpenRouter models) and hides
        // :batch / non-Pareto OpenRouter entries.
        let default_visible = filter_openrouter_catalog_for_query(&models, "   ", None);
        assert!(
            default_visible
                .iter()
                .any(|m| m.id == "anthropic/claude-opus-5.5")
        );
        assert!(default_visible.iter().any(|m| m.id == "z-ai/glm-5.4"));
        assert!(default_visible.iter().any(|m| m.provider == "anthropic"));
        assert!(
            !default_visible
                .iter()
                .any(|m| m.id == "openai/gpt-6.3-astra:batch")
        );
        assert!(
            !default_visible
                .iter()
                .any(|m| m.id == "meta-llama/llama-4-maverick")
        );
        assert!(
            !default_visible
                .iter()
                .any(|m| m.id == "mistralai/mistral-large-4-0")
        );

        // An already-selected non-Pareto active model stays visible when query is blank.
        let with_active = filter_openrouter_catalog_for_query(
            &models,
            "",
            Some("openrouter/mistralai/mistral-large-4-0"),
        );
        assert!(
            with_active
                .iter()
                .any(|m| m.id == "mistralai/mistral-large-4-0")
        );
        assert!(
            !with_active
                .iter()
                .any(|m| m.id == "meta-llama/llama-4-maverick")
        );

        // Searching an organization prefix unlocks the full OpenRouter catalog for that org.
        let mistral_search = filter_openrouter_catalog_for_query(&models, "mistralai/", None);
        assert_eq!(mistral_search.len(), 1);
        assert_eq!(mistral_search[0].id, "mistralai/mistral-large-4-0");

        // Searching a model name prefix unlocks matching non-Pareto models too.
        let llama_search = filter_openrouter_catalog_for_query(&models, "llama", None);
        assert_eq!(llama_search.len(), 1);
        assert_eq!(llama_search[0].id, "meta-llama/llama-4-maverick");

        // Small custom fallback with zero Pareto matches is preserved instead of emptied.
        let custom_only = vec![make_record(
            &spec,
            "mistralai/mistral-large-4-0",
            "Mistral: Mistral Large 4",
            true,
            true,
            custom_cost,
            262_144,
            32_768,
        )];
        assert_eq!(
            filter_openrouter_catalog_for_query(&custom_only, "", None).len(),
            1
        );
    }
}
