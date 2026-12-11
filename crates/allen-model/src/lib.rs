//! Streams LLM completions across five wire dialects, enforces answering-provider data
//! residency, and discovers provider model catalogs.
//!
//! `allen-model` owns the Layer 2 model-transport boundary of the Allen infrastructure
//! stack with zero `allen-policy`, zero SQL, zero local filesystem dependencies, zero
//! desktop OAuth, and `#![forbid(unsafe_code)]`.
//!
//! - For pure request rewriting (`policy_codec`) and spend guardrails, use `allen-policy`.
//! - For HTTP/1.1 + `rustls` transport streams and SSRF-guarded outbound HTTP (`safe_http_request`),
//!   use `allen-http`.
//!
//! # Cargo Features
//!
//! - `http` (enabled by default): Enables `allen-http`-backed streaming transports
//!   (`transports`), live catalog discovery (`catalog::fetch_provider_models`), and async
//!   provider traits and helpers in [`provider`].
//! - `--no-default-features`: Exposes the zero-I/O pure provider types, residency/caching
//!   contracts, and catalog parsers that compile cleanly for `wasm32-unknown-unknown`.
//!
//! # Module Guide
//!
//! - [`provider`] — Canonical boundary types re-exported from `allen-types`
//!   ([`SecretString`], [`PositiveDuration`], [`HttpUrl`], [`HeaderPair`],
//!   [`provider::ProviderPolicy`], [`ProviderRegistry`]), [`Temperature`], wire dialects,
//!   [`provider::ModelCatalog`], [`provider::StaticModelCatalog`], request/response types, and
//!   (with the `http` feature) async provider traits.
//! - [`catalog`] — [`catalog::NativeProviderId`], [`catalog::CatalogModelRecord`], built-in
//!   offline fallbacks, `/models` parsers, and (with the `http` feature) live discovery over
//!   `allen-http`.
//! - `transports` (`http` feature) — `MultiProtocolHttpProvider` streaming client across
//!   Anthropic, OpenAI Completions/OpenRouter, OpenAI Responses/Codex, and Google
//!   Generative AI, plus `evaluate_cache_warm` for prompt-cache keepalive.
//!
//! # Examples
//!
//! ```rust
//! use allen_model::provider::{ProviderPolicy, ResidencyPolicy, RestrictedRegion};
//! use allen_model::{HttpUrl, ProviderRegistry, SecretString};
//!
//! let endpoint = HttpUrl::try_new("https://api.anthropic.com")
//!     .unwrap()
//!     .join_path("/v1/messages")
//!     .unwrap();
//! assert!(endpoint.is_tls());
//! let secret = SecretString::try_new("sk-ant-example").unwrap();
//! assert_eq!(format!("{secret:?}"), "[REDACTED]");
//!
//! let registry = ProviderRegistry::default_regions()
//!     .with_entry("Acme-Inference/fp8", RestrictedRegion::Us);
//! let policy = ProviderPolicy {
//!     residency: ResidencyPolicy::us(),
//!     zero_data_retention: true,
//!     ..ProviderPolicy::default()
//! };
//! assert!(
//!     policy
//!         .verify_answering_provider_with_registry(Some("AcmeInference"), &registry)
//!         .is_ok()
//! );
//! assert!(
//!     policy
//!         .verify_answering_provider_with_registry(Some("deepseek-cn"), &registry)
//!         .is_err()
//! );
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod catalog;
pub mod provider;
#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
pub mod transports;

pub use catalog::{
    OPENROUTER_PARETO_DEFAULT_MODEL_IDS, OPENROUTER_PARETO_FRONTIER_MODEL_IDS,
    OPENROUTER_PARETO_OPEN_WEIGHT_MODEL_IDS, OpenRouterParetoTier,
    filter_openrouter_catalog_for_query, is_openrouter_pareto_default,
    normalize_openrouter_model_id, openrouter_pareto_tier,
};
pub use provider::{
    DurationError, HeaderError, HeaderPair, HttpUrl, InvalidUrlError, PositiveDuration,
    ProviderRegistry, RetryPolicy, SecretError, SecretString, Temperature, TemperatureError,
    normalize_provider_identity,
};
