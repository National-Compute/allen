//! Jurisdictional data residency, prompt-cache, service-tier, and provider routing policies.
//!
//! Pure configuration and answering-provider verification types shared across `allen-model`,
//! `allen-policy`, `allen-gateway`, `allen-runtime`, and `wasm32` policy workers.

use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

/// Jurisdictional data residency region for strictly enforced routing policies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestrictedRegion {
    /// United States data residency region.
    Us,
    /// European Union data residency region.
    Eu,
}

/// Data residency and answering-provider verification policy.
///
/// Encoding the region and optional allowlist inside [`Self::Enforced`] eliminates
/// contradictory configurations where residency is restricted without verification or
/// where an allowlist conflicts with global routing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ResidencyPolicy {
    /// Permits any answering provider without residency checks.
    #[default]
    Global,
    /// Requires the answering provider to be present and vetted for `region` (or in `allowlist`).
    Enforced {
        /// Required jurisdictional region when `allowlist` is `None`.
        region: RestrictedRegion,
        /// Optional narrower allowlist of upstream answering providers.
        ///
        /// When `None`, verification checks the active [`ProviderRegistry`] (by default
        /// [`DEFAULT_US_PROVIDERS`] or [`DEFAULT_EU_PROVIDERS`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowlist: Option<Vec<String>>,
    },
}

impl ResidencyPolicy {
    /// Creates an unrestricted [`Self::Global`] residency policy.
    #[must_use]
    pub const fn global() -> Self {
        Self::Global
    }

    /// Creates an enforced US residency policy using the active [`ProviderRegistry`].
    #[must_use]
    pub const fn us() -> Self {
        Self::Enforced {
            region: RestrictedRegion::Us,
            allowlist: None,
        }
    }

    /// Creates an enforced EU residency policy using the active [`ProviderRegistry`].
    #[must_use]
    pub const fn eu() -> Self {
        Self::Enforced {
            region: RestrictedRegion::Eu,
            allowlist: None,
        }
    }

    /// Creates an enforced residency policy for `region` with an optional narrower `allowlist`.
    #[must_use]
    pub fn enforced(region: RestrictedRegion, allowlist: Option<Vec<String>>) -> Self {
        Self::Enforced { region, allowlist }
    }

    /// Returns `true` when residency verification is active ([`Self::Enforced`]).
    #[must_use]
    pub const fn is_enforced(&self) -> bool {
        matches!(self, Self::Enforced { .. })
    }

    /// Returns the explicit answering-provider allowlist, if configured.
    #[must_use]
    pub fn allowlist(&self) -> Option<&[String]> {
        match self {
            Self::Global => None,
            Self::Enforced { allowlist, .. } => allowlist.as_deref(),
        }
    }
}

/// Requested provider execution tier controlling latency versus price trade-offs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceTier {
    /// Defers tier selection to the upstream provider default.
    #[default]
    Auto,
    /// Standard on-demand capacity tier.
    Standard,
    /// Lower-cost flexible / batch-oriented tier where supported.
    Flex,
    /// Higher-priority low-latency tier where supported.
    Priority,
}

/// Active prompt-cache time-to-live (TTL) when prompt caching is enabled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveCacheRetention {
    /// Standard ephemeral prompt cache (~5-minute TTL).
    #[default]
    Short,
    /// Extended prompt cache (~60-minute TTL where supported by the provider).
    Long,
}

/// Strategy controlling when callers send prompt-cache keepalive turns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheWarmingMode {
    /// Never issue synthetic keepalive turns.
    Off,
    /// Warm only while an agent turn is actively running (for example during long tool executions).
    #[default]
    Streaming,
    /// Warm both during active turns and while a session sits idle.
    Idle,
}

/// Prompt-caching policy. Disabling caching makes warming mode and TTL unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CachePolicy {
    /// Disables prompt-cache breakpoints and cache warming.
    Disabled,
    /// Enables prompt caching with explicit retention TTL and warming behavior.
    Enabled {
        /// Target cache TTL duration.
        retention: ActiveCacheRetention,
        /// When to issue keepalive warming turns ahead of TTL expiry.
        warming: CacheWarmingMode,
    },
}

impl Default for CachePolicy {
    fn default() -> Self {
        Self::Enabled {
            retention: ActiveCacheRetention::Short,
            warming: CacheWarmingMode::Streaming,
        }
    }
}

/// Typed upstream provider routing preference (for example OpenRouter `provider.sort`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSort {
    /// Prefer the lowest-priced upstream inference provider.
    Price,
    /// Prefer the highest token throughput upstream inference provider.
    Throughput,
    /// Prefer the lowest time-to-first-token latency upstream inference provider.
    Latency,
}

impl ProviderSort {
    /// Returns the lowercase wire string (`"price"`, `"throughput"`, or `"latency"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Price => "price",
            Self::Throughput => "throughput",
            Self::Latency => "latency",
        }
    }
}

impl fmt::Display for ProviderSort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Unified routing, privacy, caching, and residency policy attached to model requests.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProviderPolicy {
    /// Jurisdictional residency and answering-provider verification rule.
    pub residency: ResidencyPolicy,
    /// Requested provider execution tier.
    pub service_tier: ServiceTier,
    /// Requests zero-data-retention (ZDR) endpoints from upstream routers where supported.
    pub zero_data_retention: bool,
    /// Permits routers to fall back to secondary upstream providers when primary routes fail.
    pub allow_fallbacks: bool,
    /// Prompt-cache breakpoints and warming configuration.
    pub cache: CachePolicy,
    /// Preferred ordered list of upstream provider slugs for multi-provider routers.
    pub provider_order: Vec<String>,
    /// Optional tie-breaking sort metric for multi-provider routers.
    pub provider_sort: Option<ProviderSort>,
}

/// Default US-headquartered inference providers accepted under [`ResidencyPolicy::us`]
/// when no narrower `allowlist` overrides it.
pub const DEFAULT_US_PROVIDERS: &[&str] = &[
    "anthropic",
    "openai",
    "google",
    "google-vertex",
    "amazon-bedrock",
    "azure",
    "fireworks",
    "together",
    "groq",
    "cerebras",
    "xai",
    "parasail",
    "baseten",
    "crusoe",
    "novita",
    "atlas-cloud",
    "gmicloud",
];

/// Default EU-headquartered or EU-region providers accepted under [`ResidencyPolicy::eu`]
/// when no narrower `allowlist` overrides it.
pub const DEFAULT_EU_PROVIDERS: &[&str] = &[
    "mistral",
    "google-vertex-eu",
    "amazon-bedrock-eu",
    "azure-eu",
    "openai-eu",
];

/// Canonicalizes a provider route slug or answering display name for residency matching.
///
/// Strips any `/quant` or route variant suffix (such as `"/fp8"`, `"/bf16"`, or `"/turbo"`),
/// removes ASCII separators (`-`, `_`, and whitespace), and lowercases all characters so
/// OpenRouter route slugs like `"atlas-cloud/fp8"` match answering display names like
/// `"AtlasCloud"`.
///
/// # Examples
///
/// ```rust
/// use allen_types::residency::normalize_provider_identity;
///
/// assert_eq!(normalize_provider_identity("atlas-cloud/fp8"), "atlascloud");
/// assert_eq!(normalize_provider_identity("Atlas Cloud"), "atlascloud");
/// assert_eq!(normalize_provider_identity("/fp8"), "");
/// ```
#[must_use]
pub fn normalize_provider_identity(raw: &str) -> String {
    let base = raw.trim().split('/').next().unwrap_or("");
    base.chars()
        .filter(|c| !matches!(c, '-' | '_') && !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Error returned when an answering provider fails [`ProviderPolicy::verify_answering_provider`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResidencyError {
    /// Raw answering provider name or placeholder (such as `"<missing>"`).
    pub provider: String,
    /// Secret-safe diagnostic summary suitable for logs and error responses.
    pub safe_message: String,
}

impl fmt::Display for ResidencyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.safe_message)
    }
}

impl std::error::Error for ResidencyError {}

/// Pluggable registry mapping canonicalized provider identities to their vetted
/// headquarters or operating [`RestrictedRegion`].
///
/// [`Default::default`] loads the built-in US/EU vendor table ([`DEFAULT_US_PROVIDERS`]
/// and [`DEFAULT_EU_PROVIDERS`]). Consumers may start from [`Self::empty`] to supply a
/// purely custom allowlist or extend the built-in defaults via [`Self::register`],
/// [`Self::with_entry`], and [`Self::with_entries`].
///
/// # Examples
///
/// ```rust
/// use allen_types::residency::{ProviderPolicy, ProviderRegistry, ResidencyPolicy, RestrictedRegion};
///
/// let registry = ProviderRegistry::empty()
///     .with_entry("Acme-Inference/fp8", RestrictedRegion::Us)
///     .with_entry("Nordic_Compute/bf16", RestrictedRegion::Eu);
///
/// let us_policy = ProviderPolicy {
///     residency: ResidencyPolicy::us(),
///     ..ProviderPolicy::default()
/// };
/// assert!(
///     us_policy
///         .verify_answering_provider_with_registry(Some("AcmeInference"), &registry)
///         .is_ok()
/// );
/// assert!(
///     us_policy
///         .verify_answering_provider_with_registry(Some("NordicCompute"), &registry)
///         .is_err()
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProviderRegistry {
    entries: BTreeMap<String, RestrictedRegion>,
}

impl<'de> Deserialize<'de> for ProviderRegistry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = BTreeMap::<String, RestrictedRegion>::deserialize(deserializer)?;
        let mut registry = Self::empty();
        for (name, region) in raw {
            registry.register(&name, region);
        }
        Ok(registry)
    }
}

impl Default for ProviderRegistry {
    fn default() -> Self {
        Self::default_regions()
    }
}

impl ProviderRegistry {
    /// Creates an empty registry with no built-in vendor entries.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Creates a registry populated with [`DEFAULT_US_PROVIDERS`] and [`DEFAULT_EU_PROVIDERS`].
    #[must_use]
    pub fn default_regions() -> Self {
        let mut registry = Self::empty();
        for provider in DEFAULT_US_PROVIDERS {
            registry.register(provider, RestrictedRegion::Us);
        }
        for provider in DEFAULT_EU_PROVIDERS {
            registry.register(provider, RestrictedRegion::Eu);
        }
        registry
    }

    /// Returns a shared reference to the lazily initialized built-in US/EU registry.
    #[must_use]
    pub fn builtin() -> &'static Self {
        static BUILTIN: OnceLock<ProviderRegistry> = OnceLock::new();
        BUILTIN.get_or_init(Self::default_regions)
    }

    /// Registers a canonical or raw provider name for `region`.
    ///
    /// Empty or separator-only names are ignored.
    pub fn register(&mut self, provider: &str, region: RestrictedRegion) -> &mut Self {
        let canonical = normalize_provider_identity(provider);
        if !canonical.is_empty() {
            self.entries.insert(canonical, region);
        }
        self
    }

    /// Registers one `(provider, region)` entry and returns `self` for chaining.
    #[must_use]
    pub fn with_entry(mut self, provider: &str, region: RestrictedRegion) -> Self {
        self.register(provider, region);
        self
    }

    /// Registers every `(provider, region)` pair from `entries` and returns `self` for chaining.
    #[must_use]
    pub fn with_entries<I, S>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = (S, RestrictedRegion)>,
        S: AsRef<str>,
    {
        for (provider, region) in entries {
            self.register(provider.as_ref(), region);
        }
        self
    }

    /// Returns the registered [`RestrictedRegion`] for `provider`, if present.
    #[must_use]
    pub fn region_for(&self, provider: &str) -> Option<RestrictedRegion> {
        let canonical = normalize_provider_identity(provider);
        if canonical.is_empty() {
            return None;
        }
        self.entries.get(&canonical).copied()
    }

    /// Returns `true` when `provider` maps to `region` in this registry.
    #[must_use]
    pub fn allows(&self, provider: &str, region: RestrictedRegion) -> bool {
        self.region_for(provider) == Some(region)
    }

    /// Returns the number of canonical provider identities stored in this registry.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if this registry contains no provider entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl ProviderPolicy {
    /// Verifies `answering_provider` against `self.residency` using [`ProviderRegistry::builtin`].
    ///
    /// Fails closed when `self.residency` is [`ResidencyPolicy::Enforced`] and the answering
    /// provider is missing, normalizes to empty, or falls outside the configured allowlist or
    /// regional registry table.
    ///
    /// # Errors
    ///
    /// Returns [`ResidencyError`] when residency verification fails.
    pub fn verify_answering_provider(
        &self,
        answering_provider: Option<&str>,
    ) -> Result<(), ResidencyError> {
        self.verify_answering_provider_with_registry(
            answering_provider,
            ProviderRegistry::builtin(),
        )
    }

    /// Verifies `answering_provider` against `self.residency` using an explicit [`ProviderRegistry`].
    ///
    /// Normalizes names with [`normalize_provider_identity`] so route slugs like
    /// `"atlas-cloud/fp8"` match answering display names like `"AtlasCloud"`.
    ///
    /// # Errors
    ///
    /// Returns [`ResidencyError`] when `self.residency` is [`ResidencyPolicy::Enforced`] and
    /// `answering_provider` is absent or disallowed.
    pub fn verify_answering_provider_with_registry(
        &self,
        answering_provider: Option<&str>,
        registry: &ProviderRegistry,
    ) -> Result<(), ResidencyError> {
        let ResidencyPolicy::Enforced { region, allowlist } = &self.residency else {
            return Ok(());
        };
        let Some(raw) = answering_provider.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(ResidencyError {
                provider: "<missing>".to_owned(),
                safe_message: "answering provider missing under strict residency policy".to_owned(),
            });
        };
        let canonical = normalize_provider_identity(raw);
        if canonical.is_empty() {
            return Err(ResidencyError {
                provider: raw.to_owned(),
                safe_message:
                    "answering provider normalized to empty under strict residency policy"
                        .to_owned(),
            });
        }

        if let Some(list) = allowlist {
            let allowed = list
                .iter()
                .map(|p| normalize_provider_identity(p))
                .any(|entry| !entry.is_empty() && entry == canonical);
            if !allowed {
                return Err(ResidencyError {
                    provider: raw.to_owned(),
                    safe_message: format!("answering provider {raw:?} is outside allowlist"),
                });
            }
            return Ok(());
        }

        if !registry.allows(&canonical, *region) {
            let label = match region {
                RestrictedRegion::Us => "US",
                RestrictedRegion::Eu => "EU",
            };
            return Err(ResidencyError {
                provider: raw.to_owned(),
                safe_message: format!(
                    "answering provider {raw:?} is outside {label} residency allowlist"
                ),
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn residency_policy_rejects_non_us_and_missing_answering_provider() {
        let policy = ProviderPolicy {
            residency: ResidencyPolicy::us(),
            ..ProviderPolicy::default()
        };
        assert!(policy.verify_answering_provider(Some("anthropic")).is_ok());
        assert!(policy.verify_answering_provider(Some("OpenAI")).is_ok());
        assert!(
            policy
                .verify_answering_provider(Some("deepseek-cn"))
                .is_err()
        );
        assert!(policy.verify_answering_provider(None).is_err());

        let custom = ProviderPolicy {
            residency: ResidencyPolicy::enforced(
                RestrictedRegion::Us,
                Some(vec!["anthropic".to_owned()]),
            ),
            ..ProviderPolicy::default()
        };
        assert!(custom.verify_answering_provider(Some("anthropic")).is_ok());
        assert!(custom.verify_answering_provider(Some("openai")).is_err());
    }

    #[test]
    fn canonical_provider_residency_matches_openrouter_slugs_and_custom_registry() {
        assert_eq!(normalize_provider_identity("atlas-cloud/fp8"), "atlascloud");
        assert_eq!(normalize_provider_identity("AtlasCloud"), "atlascloud");
        assert_eq!(normalize_provider_identity("Atlas Cloud"), "atlascloud");
        assert_eq!(
            normalize_provider_identity("google_vertex/bf16"),
            "googlevertex"
        );
        assert_eq!(normalize_provider_identity("/fp8"), "");

        let us_policy = ProviderPolicy {
            residency: ResidencyPolicy::us(),
            ..ProviderPolicy::default()
        };
        for vendor in [
            "AtlasCloud",
            "atlas-cloud/fp8",
            "Novita",
            "novita/fp8",
            "GMICloud",
            "gmicloud/fp8",
            "Google Vertex",
            "Amazon Bedrock",
        ] {
            assert!(
                us_policy.verify_answering_provider(Some(vendor)).is_ok(),
                "expected US vendor {vendor:?} to pass"
            );
        }
        assert!(us_policy.verify_answering_provider(Some("/fp8")).is_err());
        assert!(
            us_policy
                .verify_answering_provider(Some("deepseek-cn/fp8"))
                .is_err()
        );

        let mut custom_registry = ProviderRegistry::empty()
            .with_entry("Acme-Inference/bf16", RestrictedRegion::Us)
            .with_entries([("Nordic_Compute/turbo", RestrictedRegion::Eu)]);
        custom_registry.register("Vetted-US-Host", RestrictedRegion::Us);

        assert!(
            us_policy
                .verify_answering_provider_with_registry(Some("AcmeInference"), &custom_registry)
                .is_ok()
        );
        assert!(
            us_policy
                .verify_answering_provider_with_registry(Some("anthropic"), &custom_registry)
                .is_err()
        );

        let decoded: ProviderRegistry =
            serde_json::from_str(r#"{"Custom-Vendor/fp8":"us","Euro_Cloud/bf16":"eu"}"#).unwrap();
        assert!(decoded.allows("CustomVendor", RestrictedRegion::Us));
        assert!(decoded.allows("EuroCloud", RestrictedRegion::Eu));
    }
}
