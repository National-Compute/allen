//! Profile-backed [`PricingCatalog`] construction from `models-store.json`, `models.json`,
//! and builtin fallback rates.
//!
//! Converts floating-point USD-per-million-token rates in [`CatalogModelCost`] into checked
//! integer [`MicroUsd`] [`ModelPricing`] entries using ceiling rounding so spend estimates
//! never undercharge.

use allen_credentials::profile_store::ProfileModelCatalog;
use allen_model::catalog::CatalogModelCost;
use allen_types::money::{MicroUsd, ModelPricing, PricingCatalog, StaticPricingCatalog};
use std::path::Path;
use std::sync::Arc;

/// Converts a floating-point [`CatalogModelCost`] (USD per 1M tokens) into a checked integer
/// [`ModelPricing`] entry.
///
/// Returns `None` when `cost.is_zero()` or when any rate is negative, NaN, or overflows
/// [`MicroUsd`]. When `cache_read` or `cache_write` is zero, that rate defaults to
/// `input_per_million` so unpriced cache entries fall back safely to standard input rates.
///
/// # Examples
///
/// ```rust
/// use allen_harness::pricing::catalog_cost_to_model_pricing;
/// use allen_model::catalog::CatalogModelCost;
///
/// let pricing = catalog_cost_to_model_pricing(CatalogModelCost {
///     input: 0.06,
///     output: 0.24,
///     cache_read: 0.012,
///     cache_write: 0.0,
/// })
/// .expect("valid non-zero rates");
/// assert_eq!(pricing.input_per_million.as_micros(), 60_000);
/// assert_eq!(pricing.output_per_million.as_micros(), 240_000);
/// assert_eq!(pricing.cache_read_per_million.as_micros(), 12_000);
/// assert_eq!(pricing.cache_write_per_million.as_micros(), 60_000);
/// ```
#[must_use]
pub fn catalog_cost_to_model_pricing(cost: CatalogModelCost) -> Option<ModelPricing> {
    if cost.is_zero() {
        return None;
    }
    let input_per_million = MicroUsd::try_from_usd_ceil(cost.input).ok()?;
    let output_per_million = MicroUsd::try_from_usd_ceil(cost.output).ok()?;
    let cache_read_per_million = if cost.cache_read > 0.0 {
        MicroUsd::try_from_usd_ceil(cost.cache_read).ok()?
    } else {
        input_per_million
    };
    let cache_write_per_million = if cost.cache_write > 0.0 {
        MicroUsd::try_from_usd_ceil(cost.cache_write).ok()?
    } else {
        input_per_million
    };
    Some(ModelPricing {
        input_per_million,
        output_per_million,
        cache_read_per_million,
        cache_write_per_million,
    })
}

/// Builds a [`PricingCatalog`] from `<agent_dir>/models-store.json` and
/// `<agent_dir>/models.json`, falling back to [`ProfileModelCatalog::builtin_fallback`] when
/// no profile catalog files exist.
///
/// Seeds `thinkingmachines/inkling-2-mini` (both bare and `openrouter/`-prefixed) so cold
/// profiles price Inkling-2-Mini accurately, and indexes every catalog model under both its
/// bare `id` and its `"{provider}/{id}"` specifier.
///
/// # Examples
///
/// ```rust
/// use allen_harness::pricing::build_profile_pricing_catalog;
/// use allen_types::money::{CostBasis, TokenUsage};
///
/// let dir = std::env::temp_dir().join(format!("allen-harness-doc-pricing-{}", std::process::id()));
/// std::fs::create_dir_all(&dir).unwrap();
/// let catalog = build_profile_pricing_catalog(&dir);
///
/// let usage = TokenUsage {
///     input_tokens: 100_000,
///     output_tokens: 10_000,
///     cache_read_tokens: 50_000,
///     cache_write_tokens: 0,
/// };
/// let settled = catalog.settle("thinkingmachines/inkling-2-mini", usage, None);
/// assert_eq!(settled.basis, CostBasis::EstimatedFromCatalog);
/// assert_eq!(settled.amount.as_micros(), 9_000);
///
/// let _ = std::fs::remove_dir_all(&dir);
/// ```
#[must_use]
pub fn build_profile_pricing_catalog(agent_dir: &Path) -> Arc<dyn PricingCatalog> {
    let mut pricing = StaticPricingCatalog::new();
    // Seed OpenRouter pricing for models that may run against a cold models-store.json.
    if let Some(inkling) = catalog_cost_to_model_pricing(CatalogModelCost {
        input: 0.06,
        output: 0.24,
        cache_read: 0.012,
        cache_write: 0.0,
    }) {
        pricing = pricing
            .with_model("thinkingmachines/inkling-2-mini", inkling)
            .with_model("openrouter/thinkingmachines/inkling-2-mini", inkling);
    }
    let loaded = ProfileModelCatalog::load_authoritative(agent_dir);
    for rec in loaded.catalog.entries() {
        if let Some(model_pricing) = catalog_cost_to_model_pricing(rec.cost) {
            pricing = pricing
                .with_model(rec.id.clone(), model_pricing)
                .with_model(format!("{}/{}", rec.provider, rec.id), model_pricing);
        }
    }
    Arc::new(pricing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_types::money::{CostBasis, TokenUsage};
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "allen-harness-pricing-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn profile_pricing_catalog_prices_inkling_and_builtin_models_accurately() {
        let tmp = scratch_dir("inkling");
        let catalog = build_profile_pricing_catalog(&tmp);

        let usage = TokenUsage {
            input_tokens: 100_000,
            output_tokens: 10_000,
            cache_read_tokens: 50_000,
            cache_write_tokens: 0,
        };
        let settled = catalog.settle("thinkingmachines/inkling-2-mini", usage, None);
        assert_eq!(settled.basis, CostBasis::EstimatedFromCatalog);
        // 0.1 * $0.06 ($0.006) + 0.01 * $0.24 ($0.0024) + 0.05 * $0.012 ($0.0006) = $0.0090 = 9000 MicroUsd
        assert_eq!(settled.amount.as_micros(), 9_000);

        // OpenRouter-prefixed Inkling-2-Mini specifier resolves identically.
        let prefixed = catalog.settle("openrouter/thinkingmachines/inkling-2-mini", usage, None);
        assert_eq!(prefixed.basis, CostBasis::EstimatedFromCatalog);
        assert_eq!(prefixed.amount.as_micros(), 9_000);

        // Builtin fallback catalog models settle under both bare and provider-prefixed IDs.
        let loaded = ProfileModelCatalog::load_authoritative(&tmp);
        let priced_builtin = loaded
            .catalog
            .entries()
            .find(|rec| !rec.cost.is_zero())
            .expect("builtin fallback catalog contains priced models");
        let bare = catalog.settle(&priced_builtin.id, usage, None);
        let full = catalog.settle(
            &format!("{}/{}", priced_builtin.provider, priced_builtin.id),
            usage,
            None,
        );
        assert_eq!(bare.basis, CostBasis::EstimatedFromCatalog);
        assert_eq!(bare.amount, full.amount);
        assert!(bare.amount.as_micros() > 0);

        // Provider-reported OpenRouter cost is accepted without triggering sub-floor fallback.
        let reported = MicroUsd::try_from_micros(45).unwrap();
        let settled_reported = catalog.settle(
            "thinkingmachines/inkling-2-mini",
            TokenUsage {
                input_tokens: 500,
                output_tokens: 60,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            Some(reported),
        );
        assert_eq!(settled_reported.basis, CostBasis::ProviderReported);
        assert_eq!(settled_reported.amount, reported);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn catalog_cost_rejects_zero_and_invalid_rates() {
        assert!(
            catalog_cost_to_model_pricing(CatalogModelCost {
                input: 0.0,
                output: 0.0,
                cache_read: 0.0,
                cache_write: 0.0,
            })
            .is_none()
        );
        assert!(
            catalog_cost_to_model_pricing(CatalogModelCost {
                input: -1.0,
                output: 1.0,
                cache_read: 0.0,
                cache_write: 0.0,
            })
            .is_none()
        );
        assert!(
            catalog_cost_to_model_pricing(CatalogModelCost {
                input: f64::NAN,
                output: 1.0,
                cache_read: 0.0,
                cache_write: 0.0,
            })
            .is_none()
        );
    }
}
