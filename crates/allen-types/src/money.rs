//! Checked integer [`MicroUsd`] money accounting, fail-closed pricing settlement,
//! token usage buckets, and billing classification primitives.
//!
//! All accumulated monetary totals use exact checked integer [`MicroUsd`]
//! (`$1.00 = 1_000_000`, upper bound [`MAX_MICRO_USD`] = `$1T`). Floating-point
//! inputs are validated and converted at boundaries (`from_usd`,
//! `try_from_usd_floor`, `try_from_usd_ceil`) so spend totals never drift or
//! overflow silently.
//!
//! For budget caps, `BudgetSnapshot`, `SpendVerdict`, and multi-scope spend
//! guardrails, see `allen-policy::spend`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

/// Number of microdollars in one US dollar (`$1.00 = 1_000_000 MicroUsd`).
pub const MICRO_USD_PER_USD: u64 = 1_000_000;

/// Maximum accepted USD figure (`$1,000,000,000,000` = `$1T`).
pub const MAX_FINITE_USD: u64 = 1_000_000_000_000;

/// Maximum representable checked amount in microdollars (`10^18`, well below `u64::MAX`).
pub const MAX_MICRO_USD: u64 = MAX_FINITE_USD * MICRO_USD_PER_USD;

/// Sub-floor bypass detection thresholds: if reported cost is below `$0.0001` (`100 MicroUsd`)
/// while the conservative catalog/fallback estimate is at least `$0.01` (`10_000 MicroUsd`),
/// reject the reported zero/sub-floor telemetry and settle conservatively.
pub const SUB_FLOOR_REPORTED_MAX_MICROS: u64 = 100;

/// Minimum conservative estimate (`$0.01`) at which sub-floor reported costs are rejected.
pub const SUB_FLOOR_CONSERVATIVE_MIN_MICROS: u64 = 10_000;

/// Basis points denominator (`10_000 = 100%`).
pub const BPS_SCALE: u128 = 10_000;

/// Returns `true` when `reported` is suspiciously below `$0.0001` while `estimated` is at least `$0.01`.
#[must_use]
pub const fn is_sub_floor_bypass(reported: MicroUsd, estimated: MicroUsd) -> bool {
    reported.as_micros() < SUB_FLOOR_REPORTED_MAX_MICROS
        && estimated.as_micros() >= SUB_FLOOR_CONSERVATIVE_MIN_MICROS
}

/// Error returned when validating or computing monetary amounts, token counts, or thresholds.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SpendError {
    /// A USD floating-point input was `NaN`, infinite, negative, or above [`MAX_FINITE_USD`].
    #[error("{0}")]
    InvalidUsd(String),
    /// A token count input was negative.
    #[error("{0}")]
    NegativeTokens(String),
    /// A budget ratio or multiplier threshold lay outside its valid domain.
    #[error("{0}")]
    InvalidThreshold(String),
    /// A monetary conversion or arithmetic operation exceeded [`MAX_MICRO_USD`] or `u64::MAX`.
    #[error("monetary calculation overflowed MicroUsd bounds")]
    Overflow,
    /// A basis-points value exceeded `10_000` (`100%`).
    #[error("basis points {0} must be in 0..=10000")]
    InvalidBps(u16),
}

/// Checked integer microdollars (`$1.00 = 1_000_000`), bounded to `0..=`[`MAX_MICRO_USD`].
///
/// Serializes transparently as a JSON integer (`u64`) and rejects any value
/// above [`MAX_MICRO_USD`] during deserialization.
///
/// # Examples
///
/// ```rust
/// use allen_types::money::{MicroUsd, SpendError};
///
/// let a = MicroUsd::from_usd(1.25)?;
/// let b = MicroUsd::try_from_micros(250_000)?;
/// assert_eq!(a.checked_add(b), Some(MicroUsd::try_from_micros(1_500_000)?));
/// assert_eq!(a.format_usd_2(), "$1.25");
/// assert_eq!(MicroUsd::MAX.checked_add(MicroUsd::try_from_micros(1)?), None);
/// assert!(matches!(MicroUsd::from_usd(-1.0), Err(SpendError::InvalidUsd(_))));
/// # Ok::<(), SpendError>(())
/// ```
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "u64", into = "u64")]
pub struct MicroUsd(u64);

impl MicroUsd {
    /// Zero microdollars (`$0.00`).
    pub const ZERO: Self = Self(0);
    /// Maximum representable amount ([`MAX_MICRO_USD`] = `$1,000,000,000,000.00`).
    pub const MAX: Self = Self(MAX_MICRO_USD);

    /// Wraps `micros` as a [`MicroUsd`] when `micros <= MAX_MICRO_USD`.
    ///
    /// # Errors
    ///
    /// Returns [`SpendError::Overflow`] if `micros > MAX_MICRO_USD`.
    pub const fn try_from_micros(micros: u64) -> Result<Self, SpendError> {
        if micros > MAX_MICRO_USD {
            Err(SpendError::Overflow)
        } else {
            Ok(Self(micros))
        }
    }

    /// Wraps `micros` as a [`MicroUsd`], clamping any value above [`MAX_MICRO_USD`] to [`Self::MAX`].
    #[must_use]
    pub const fn from_micros_clamped(micros: u64) -> Self {
        if micros > MAX_MICRO_USD {
            Self::MAX
        } else {
            Self(micros)
        }
    }

    /// Returns the exact integer microdollar count.
    #[must_use]
    pub const fn as_micros(self) -> u64 {
        self.0
    }

    /// Returns `true` when this amount is `$0.00`.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Adds `rhs` to `self`, returning `None` if the sum exceeds [`MAX_MICRO_USD`].
    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) if v <= MAX_MICRO_USD => Some(Self(v)),
            _ => None,
        }
    }

    /// Adds `rhs` to `self`, saturating at [`Self::MAX`] instead of overflowing.
    #[must_use]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        let sum = self.0.saturating_add(rhs.0);
        if sum > MAX_MICRO_USD {
            Self::MAX
        } else {
            Self(sum)
        }
    }

    /// Subtracts `rhs` from `self`, returning `None` if `rhs > self`.
    #[must_use]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Subtracts `rhs` from `self`, saturating at [`Self::ZERO`].
    #[must_use]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self(self.0.saturating_sub(rhs.0))
    }

    /// Multiplies `self` by `factor`, returning `None` if the product exceeds [`MAX_MICRO_USD`].
    #[must_use]
    pub const fn checked_mul(self, factor: u64) -> Option<Self> {
        match self.0.checked_mul(factor) {
            Some(v) if v <= MAX_MICRO_USD => Some(Self(v)),
            _ => None,
        }
    }

    /// Converts a non-negative finite USD float into checked integer microdollars rounded to the nearest microdollar.
    ///
    /// Equivalent to [`Self::try_from_usd_nearest`].
    ///
    /// # Errors
    ///
    /// Returns [`SpendError::InvalidUsd`] if `usd` is `NaN`, infinite,
    /// negative, or greater than [`MAX_FINITE_USD`], or [`SpendError::Overflow`]
    /// if the rounded value exceeds [`MAX_MICRO_USD`].
    pub fn from_usd(usd: f64) -> Result<Self, SpendError> {
        Self::try_from_usd_nearest(usd)
    }

    /// Converts a validated non-negative USD float to the nearest microdollar.
    ///
    /// # Errors
    ///
    /// Returns [`SpendError::InvalidUsd`] if `usd` is not finite or outside
    /// `[0, MAX_FINITE_USD]`, or [`SpendError::Overflow`] if rounding exceeds
    /// [`MAX_MICRO_USD`].
    pub fn try_from_usd_nearest(usd: f64) -> Result<Self, SpendError> {
        if !usd.is_finite() || usd < 0.0 || usd > MAX_FINITE_USD as f64 {
            return Err(SpendError::InvalidUsd(format!(
                "USD amount must be finite and within [0, {MAX_FINITE_USD}], got {usd}"
            )));
        }
        let rounded = (usd * MICRO_USD_PER_USD as f64).round();
        if !rounded.is_finite() || rounded < 0.0 || rounded > MAX_MICRO_USD as f64 {
            return Err(SpendError::Overflow);
        }
        Ok(Self(rounded as u64))
    }

    /// Converts a validated non-negative USD float to microdollars by flooring
    /// sub-microdollar fractions (so `< $0.000001` maps to [`Self::ZERO`]).
    ///
    /// # Errors
    ///
    /// Returns [`SpendError::InvalidUsd`] if `usd` is not finite or outside
    /// `[0, MAX_FINITE_USD]`, or [`SpendError::Overflow`] if the scaled value
    /// exceeds [`MAX_MICRO_USD`].
    pub fn try_from_usd_floor(usd: f64) -> Result<Self, SpendError> {
        if !usd.is_finite() || usd < 0.0 || usd > MAX_FINITE_USD as f64 {
            return Err(SpendError::InvalidUsd(format!(
                "USD amount must be finite and within [0, {MAX_FINITE_USD}], got {usd}"
            )));
        }
        if usd == 0.0 {
            return Ok(Self::ZERO);
        }
        let scaled = (usd * (MICRO_USD_PER_USD as f64) + 1e-9).floor();
        if !scaled.is_finite() || scaled < 0.0 || scaled > (MAX_MICRO_USD as f64) {
            return Err(SpendError::Overflow);
        }
        Ok(Self(scaled as u64))
    }

    /// Converts a validated non-negative USD float to microdollars, rounding up
    /// so any strictly positive USD figure produces at least `1 MicroUsd`.
    ///
    /// # Errors
    ///
    /// Returns [`SpendError::InvalidUsd`] if `usd` is not finite or outside
    /// `[0, MAX_FINITE_USD]`, or [`SpendError::Overflow`] if the ceiling value
    /// exceeds [`MAX_MICRO_USD`].
    pub fn try_from_usd_ceil(usd: f64) -> Result<Self, SpendError> {
        if !usd.is_finite() || usd < 0.0 || usd > MAX_FINITE_USD as f64 {
            return Err(SpendError::InvalidUsd(format!(
                "USD amount must be finite and within [0, {MAX_FINITE_USD}], got {usd}"
            )));
        }
        if usd == 0.0 {
            return Ok(Self::ZERO);
        }
        let scaled = (usd * (MICRO_USD_PER_USD as f64) - 1e-9).ceil().max(1.0);
        if !scaled.is_finite() || scaled > (MAX_MICRO_USD as f64) {
            return Err(SpendError::Overflow);
        }
        Ok(Self(scaled as u64))
    }

    /// Converts this amount to a USD `f64` for display or external JSON summaries.
    #[must_use]
    pub fn to_usd(self) -> f64 {
        self.0 as f64 / MICRO_USD_PER_USD as f64
    }

    /// Formats this amount to two decimal places (`$X.YY`) using exact integer half-up rounding.
    #[must_use]
    pub fn format_usd_2(self) -> String {
        let cents = (u128::from(self.0) + 5_000) / 10_000;
        format!("${}.{:02}", cents / 100, cents % 100)
    }

    /// Formats this amount to four decimal places (`$X.YYYY`) using exact integer half-up rounding.
    #[must_use]
    pub fn format_usd_4(self) -> String {
        let ten_thousandths = (u128::from(self.0) + 50) / 100;
        format!(
            "${}.{:04}",
            ten_thousandths / 10_000,
            ten_thousandths % 10_000
        )
    }
}

impl TryFrom<u64> for MicroUsd {
    type Error = SpendError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::try_from_micros(value)
    }
}

impl From<MicroUsd> for u64 {
    fn from(value: MicroUsd) -> Self {
        value.0
    }
}

impl fmt::Display for MicroUsd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_usd_2())
    }
}

/// Validated percentage expressed in basis points (`0..=10_000`, where `10_000 = 100%`).
///
/// Serializes transparently as a JSON `u16` and rejects values above `10_000`
/// during deserialization.
///
/// # Examples
///
/// ```rust
/// use allen_types::money::{BasisPoints, SpendError};
///
/// assert_eq!(BasisPoints::DEFAULT_SOFT_STOP.as_u16(), 8_500);
/// assert_eq!(BasisPoints::try_new(10_000)?.as_u16(), 10_000);
/// assert_eq!(BasisPoints::try_new(10_001), Err(SpendError::InvalidBps(10_001)));
/// # Ok::<(), SpendError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct BasisPoints(u16);

impl BasisPoints {
    /// `0` basis points (`0%`).
    pub const ZERO: Self = Self(0);
    /// `10_000` basis points (`100%`).
    pub const MAX: Self = Self(10_000);
    /// Default soft-stop threshold (`8_500` bps = `85%`), leaving `15%` for final synthesis.
    pub const DEFAULT_SOFT_STOP: Self = Self(8_500);

    /// Validates that `bps <= 10_000` and wraps it as [`BasisPoints`].
    ///
    /// # Errors
    ///
    /// Returns [`SpendError::InvalidBps`] if `bps > 10_000`.
    pub const fn try_new(bps: u16) -> Result<Self, SpendError> {
        if bps > 10_000 {
            Err(SpendError::InvalidBps(bps))
        } else {
            Ok(Self(bps))
        }
    }

    /// Returns the raw basis-points integer in `0..=10_000`.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.0
    }
}

impl Default for BasisPoints {
    fn default() -> Self {
        Self::DEFAULT_SOFT_STOP
    }
}

impl TryFrom<u16> for BasisPoints {
    type Error = SpendError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl From<BasisPoints> for u16 {
    fn from(value: BasisPoints) -> Self {
        value.0
    }
}

/// Disjoint token counts reported for one model invocation.
///
/// Every bucket represents a non-overlapping slice of billed tokens. In
/// particular, [`Self::input_tokens`] holds **non-cached input tokens only** —
/// it excludes tokens already counted in [`Self::cache_read_tokens`] or
/// [`Self::cache_write_tokens`]. Transport adapters for providers whose raw
/// `prompt_tokens` (or `input_tokens`) includes cached tokens must subtract
/// `cached_tokens` at the transport boundary before constructing `TokenUsage`,
/// so [`TokenUsage::total`] and [`ModelPricing::estimate`] never double-count
/// cached tokens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    /// Non-cached input prompt tokens billed at the standard input rate.
    pub input_tokens: u64,
    /// Generated completion and reasoning tokens billed at the output rate.
    pub output_tokens: u64,
    /// Prompt tokens served from provider prompt cache (disjoint from [`Self::input_tokens`]).
    pub cache_read_tokens: u64,
    /// Prompt tokens written into provider prompt cache (disjoint from [`Self::input_tokens`]).
    pub cache_write_tokens: u64,
}

/// Disjoint usage breakdown derived from [`TokenUsage`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageView {
    /// Prompt tokens billed at the full uncached input rate.
    pub uncached_input_tokens: u64,
    /// Prompt tokens served from provider prompt cache.
    pub cache_read_tokens: u64,
    /// Prompt tokens written into provider prompt cache.
    pub cache_write_tokens: u64,
    /// Generated output and reasoning tokens billed at the output rate.
    pub output_tokens: u64,
    /// Sum of uncached input, cache-read, and cache-write prompt tokens (saturating).
    pub total_prompt_tokens: u64,
}

impl TokenUsage {
    /// Normalizes usage from an inclusive-prompt provider (such as OpenAI or Google) whose
    /// `prompt_tokens` includes `cache_read_tokens`.
    ///
    /// Computes `uncached = prompt_tokens.saturating_sub(cache_read_tokens)` so cached reads are
    /// billed once at the cache-read rate rather than double-counted as uncached input tokens.
    #[must_use]
    pub const fn from_inclusive_prompt(
        prompt_tokens: u64,
        output_tokens: u64,
        cache_read_tokens: u64,
        cache_write_tokens: u64,
    ) -> Self {
        Self {
            input_tokens: prompt_tokens.saturating_sub(cache_read_tokens),
            output_tokens,
            cache_read_tokens,
            cache_write_tokens,
        }
    }

    /// Constructs usage from an exclusive-input provider (such as Anthropic) whose raw
    /// `input_tokens` already excludes `cache_read_tokens` and `cache_write_tokens`.
    #[must_use]
    pub const fn from_exclusive_prompt(
        uncached_input_tokens: u64,
        output_tokens: u64,
        cache_read_tokens: u64,
        cache_write_tokens: u64,
    ) -> Self {
        Self {
            input_tokens: uncached_input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens,
        }
    }

    /// Returns the prompt tokens billed at the full uncached input rate.
    #[must_use]
    pub const fn uncached_input_tokens(self) -> u64 {
        self.input_tokens
    }

    /// Returns the total prompt tokens across uncached input, cache reads, and cache writes,
    /// saturating at `u64::MAX`.
    #[must_use]
    pub const fn total_prompt_tokens(self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_write_tokens)
    }

    /// Returns a [`UsageView`] separating uncached input, cached prompt, and output buckets.
    #[must_use]
    pub const fn view(self) -> UsageView {
        UsageView {
            uncached_input_tokens: self.input_tokens,
            cache_read_tokens: self.cache_read_tokens,
            cache_write_tokens: self.cache_write_tokens,
            output_tokens: self.output_tokens,
            total_prompt_tokens: self.total_prompt_tokens(),
        }
    }

    /// Returns the sum of all four disjoint token buckets, saturating at `u64::MAX`.
    #[must_use]
    pub const fn total(self) -> u64 {
        self.total_prompt_tokens()
            .saturating_add(self.output_tokens)
    }
}

/// Per-million-token pricing table for one model in exact [`MicroUsd`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPricing {
    /// Cost per `1_000_000` uncached input tokens.
    pub input_per_million: MicroUsd,
    /// Cost per `1_000_000` output tokens.
    pub output_per_million: MicroUsd,
    /// Cost per `1_000_000` cache-read input tokens.
    pub cache_read_per_million: MicroUsd,
    /// Cost per `1_000_000` cache-write input tokens.
    pub cache_write_per_million: MicroUsd,
}

impl ModelPricing {
    /// Conservative fallback rate (`$15` input, `$75` output, `$15` cache read,
    /// `$19` cache write per 1M tokens) applied when a model is absent from the
    /// catalog so unrecognized models cannot bypass spend caps.
    pub const CONSERVATIVE_FALLBACK: Self = Self {
        input_per_million: MicroUsd(15 * MICRO_USD_PER_USD),
        output_per_million: MicroUsd(75 * MICRO_USD_PER_USD),
        cache_read_per_million: MicroUsd(15 * MICRO_USD_PER_USD),
        cache_write_per_million: MicroUsd(19 * MICRO_USD_PER_USD),
    };

    /// Computes ceiling-rounded microdollar cost for `usage`, clamping safely at [`MicroUsd::MAX`].
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_types::money::{MicroUsd, ModelPricing, TokenUsage};
    ///
    /// let pricing = ModelPricing {
    ///     input_per_million: MicroUsd::try_from_micros(150_000)?,
    ///     output_per_million: MicroUsd::try_from_micros(600_000)?,
    ///     cache_read_per_million: MicroUsd::ZERO,
    ///     cache_write_per_million: MicroUsd::ZERO,
    /// };
    /// let usage = TokenUsage {
    ///     input_tokens: 1,
    ///     output_tokens: 0,
    ///     cache_read_tokens: 0,
    ///     cache_write_tokens: 0,
    /// };
    /// assert_eq!(pricing.estimate(usage), MicroUsd::try_from_micros(1)?);
    /// # Ok::<(), allen_types::money::SpendError>(())
    /// ```
    #[must_use]
    pub fn estimate(self, usage: TokenUsage) -> MicroUsd {
        self.checked_estimate(usage).unwrap_or(MicroUsd::MAX)
    }

    /// Computes ceiling-rounded microdollar cost for `usage` using checked integer arithmetic,
    /// returning [`SpendError::Overflow`] if the total exceeds [`MAX_MICRO_USD`].
    ///
    /// # Errors
    ///
    /// Returns [`SpendError::Overflow`] when the computed microdollar amount exceeds
    /// [`MAX_MICRO_USD`].
    pub fn checked_estimate(self, usage: TokenUsage) -> Result<MicroUsd, SpendError> {
        let terms = [
            (usage.uncached_input_tokens(), self.input_per_million.0),
            (usage.output_tokens, self.output_per_million.0),
            (usage.cache_read_tokens, self.cache_read_per_million.0),
            (usage.cache_write_tokens, self.cache_write_per_million.0),
        ];
        let mut total_micros: u128 = 0;
        for (tokens, per_million) in terms {
            if tokens == 0 || per_million == 0 {
                continue;
            }
            let num = (tokens as u128)
                .checked_mul(per_million as u128)
                .ok_or(SpendError::Overflow)?;
            let micros = num.div_ceil(1_000_000);
            total_micros = total_micros
                .checked_add(micros)
                .ok_or(SpendError::Overflow)?;
        }
        MicroUsd::try_from_micros(u64::try_from(total_micros).map_err(|_| SpendError::Overflow)?)
    }
}

/// Provenance describing how a [`SettledCost`] was determined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostBasis {
    /// Accepted directly from provider billing telemetry.
    ProviderReported,
    /// Computed from a matching entry in the [`PricingCatalog`].
    EstimatedFromCatalog,
    /// Computed using [`ModelPricing::CONSERVATIVE_FALLBACK`] because the model was unknown.
    ConservativeFallback,
    /// Worst-case reservation settled when a call crashed or never returned final telemetry.
    WorstCaseUnsettled,
}

/// Final settled monetary amount together with its [`CostBasis`] provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledCost {
    /// Settled charge in exact [`MicroUsd`].
    pub amount: MicroUsd,
    /// Source or estimation rule that produced [`Self::amount`].
    pub basis: CostBasis,
}

/// Synchronous model pricing catalog and fail-closed cost settlement engine.
pub trait PricingCatalog: Send + Sync {
    /// Looks up exact per-million-token pricing for `model_id`, returning `None` if unknown.
    fn pricing_for(&self, model_id: &str) -> Option<ModelPricing>;

    /// Returns the conservative fallback pricing used when [`Self::pricing_for`] returns `None`.
    fn conservative_fallback(&self) -> ModelPricing {
        ModelPricing::CONSERVATIVE_FALLBACK
    }

    /// Settles cost for `model_id` and `usage`, rejecting sub-floor telemetry bypasses.
    ///
    /// If `reported` is `Some(rep)` with `rep < 100 MicroUsd` (`$0.0001`) while
    /// the catalog or conservative estimate is at least `10_000 MicroUsd`
    /// (`$0.01`), this method rejects `rep` and returns the estimated amount.
    fn settle(&self, model_id: &str, usage: TokenUsage, reported: Option<MicroUsd>) -> SettledCost {
        let (pricing, is_catalog) = match self.pricing_for(model_id) {
            Some(p) => (p, true),
            None => (self.conservative_fallback(), false),
        };
        let estimated = pricing.estimate(usage);
        match reported {
            Some(rep) => {
                if is_sub_floor_bypass(rep, estimated) {
                    SettledCost {
                        amount: estimated,
                        basis: if is_catalog {
                            CostBasis::EstimatedFromCatalog
                        } else {
                            CostBasis::ConservativeFallback
                        },
                    }
                } else {
                    SettledCost {
                        amount: rep,
                        basis: CostBasis::ProviderReported,
                    }
                }
            }
            None => SettledCost {
                amount: estimated,
                basis: if is_catalog {
                    CostBasis::EstimatedFromCatalog
                } else {
                    CostBasis::ConservativeFallback
                },
            },
        }
    }

    /// Estimates worst-case reservation cost assuming zero cache hits and `max_output_tokens` generated.
    fn worst_case_estimate(
        &self,
        model_id: &str,
        estimated_input_tokens: u64,
        max_output_tokens: u64,
    ) -> MicroUsd {
        let pricing = self
            .pricing_for(model_id)
            .unwrap_or_else(|| self.conservative_fallback());
        pricing.estimate(TokenUsage {
            input_tokens: estimated_input_tokens,
            output_tokens: max_output_tokens,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
        })
    }
}

/// In-memory [`PricingCatalog`] backed by an exact model-ID map plus a conservative fallback.
///
/// # Examples
///
/// ```rust
/// use allen_types::money::{
///     CostBasis, MicroUsd, PricingCatalog, StaticPricingCatalog, TokenUsage,
/// };
///
/// let catalog = StaticPricingCatalog::new();
/// let usage = TokenUsage {
///     input_tokens: 10_000,
///     output_tokens: 1_000,
///     ..TokenUsage::default()
/// };
/// let settled = catalog.settle("unlisted-model", usage, None);
/// assert_eq!(settled.basis, CostBasis::ConservativeFallback);
/// assert_eq!(settled.amount, MicroUsd::try_from_micros(225_000)?);
/// # Ok::<(), allen_types::money::SpendError>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct StaticPricingCatalog {
    models: BTreeMap<String, ModelPricing>,
    fallback: Option<ModelPricing>,
}

impl StaticPricingCatalog {
    /// Creates an empty [`StaticPricingCatalog`] using [`ModelPricing::CONSERVATIVE_FALLBACK`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers exact `pricing` for `model_id` and returns the updated catalog.
    #[must_use]
    pub fn with_model(mut self, model_id: impl Into<String>, pricing: ModelPricing) -> Self {
        self.models.insert(model_id.into(), pricing);
        self
    }

    /// Overrides the fallback [`ModelPricing`] returned for unlisted models.
    #[must_use]
    pub fn with_fallback(mut self, fallback: ModelPricing) -> Self {
        self.fallback = Some(fallback);
        self
    }
}

impl PricingCatalog for StaticPricingCatalog {
    fn pricing_for(&self, model_id: &str) -> Option<ModelPricing> {
        self.models.get(model_id).copied()
    }

    fn conservative_fallback(&self) -> ModelPricing {
        self.fallback.unwrap_or(ModelPricing::CONSERVATIVE_FALLBACK)
    }
}

/// Tagged resource category so LLM inference, remote sandbox compute, and external tools
/// settle through the same [`MicroUsd`] ledger without schema changes.
///
/// Serializes with an internal `"category"` tag (`snake_case`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "category", rename_all = "snake_case")]
pub enum SpendCategory {
    /// Model inference turn charged by token counts.
    Inference {
        /// Optional provider slug (for example `"anthropic"` or `"openai"`).
        provider: Option<String>,
        /// Model identifier billed for the call.
        model_id: String,
        /// Token counts across input, output, and cache buckets.
        usage: TokenUsage,
    },
    /// Remote sandbox or worker container compute billed by elapsed duration.
    SandboxCompute {
        /// Compute provider name (for example `"modal"` or `"fly"`).
        provider: String,
        /// Machine size or runtime profile class.
        runtime_class: String,
        /// Billed wall-clock duration in milliseconds.
        duration_ms: u64,
    },
    /// Paid external API or metered tool billed in discrete units.
    ExternalTool {
        /// Name of the external tool or API.
        tool_name: String,
        /// Number of billable units consumed (for example search queries or pages).
        units: u64,
    },
}

/// Distinguishes customer-billable agent runs from internal or scanner-only runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingClass {
    /// Standard customer-billable execution.
    #[default]
    Billable,
    /// Internal maintenance, evaluation, or scanner execution excluded from customer billing.
    InternalNonBillable,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn micros(v: u64) -> MicroUsd {
        MicroUsd::try_from_micros(v).unwrap()
    }

    #[test]
    fn checked_arithmetic_bounds_and_serde_validation_prevent_overflow() {
        assert_eq!(MicroUsd::from_usd(1.25).unwrap(), micros(1_250_000));
        assert!(MicroUsd::from_usd(-0.01).is_err());
        assert!(MicroUsd::from_usd(f64::NAN).is_err());
        assert!(MicroUsd::from_usd(f64::INFINITY).is_err());
        assert_eq!(MicroUsd::MAX.checked_add(micros(1)), None);
        assert_eq!(MicroUsd::ZERO.checked_sub(micros(1)), None);
        assert_eq!(
            MicroUsd::try_from_micros(MAX_MICRO_USD + 1),
            Err(SpendError::Overflow)
        );
        assert_eq!(MicroUsd::from_micros_clamped(u64::MAX), MicroUsd::MAX);
        assert!(serde_json::from_str::<MicroUsd>(&format!("{}", MAX_MICRO_USD + 1)).is_err());

        assert_eq!(BasisPoints::try_new(10_000).unwrap().as_u16(), 10_000);
        assert_eq!(
            BasisPoints::try_new(10_001),
            Err(SpendError::InvalidBps(10_001))
        );
        assert!(serde_json::from_str::<BasisPoints>("10001").is_err());
    }

    #[test]
    fn sub_floor_telemetry_bypass_is_rejected_and_settled_conservatively() {
        let catalog = StaticPricingCatalog::new().with_model(
            "claude-sonnet-4-5",
            ModelPricing {
                input_per_million: micros(3 * MICRO_USD_PER_USD),
                output_per_million: micros(15 * MICRO_USD_PER_USD),
                cache_read_per_million: micros(300_000),
                cache_write_per_million: micros(3_750_000),
            },
        );
        let usage = TokenUsage {
            input_tokens: 10_000,
            output_tokens: 1_000,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
        };
        let settled = catalog.settle("claude-sonnet-4-5", usage, Some(micros(10)));
        assert_eq!(settled.basis, CostBasis::EstimatedFromCatalog);
        assert_eq!(settled.amount, micros(45_000));

        let fallback = catalog.settle("unknown-model-x", usage, None);
        assert_eq!(fallback.basis, CostBasis::ConservativeFallback);
        assert_eq!(fallback.amount, micros(225_000));
    }

    #[test]
    fn micro_usd_arithmetic_laws() {
        let samples = [
            MicroUsd::ZERO,
            micros(1),
            micros(999),
            micros(MICRO_USD_PER_USD),
            micros(123_456_789),
            micros(MAX_MICRO_USD / 2),
        ];
        for &a in &samples {
            assert_eq!(a.checked_add(MicroUsd::ZERO), Some(a));
            assert_eq!(a.checked_sub(MicroUsd::ZERO), Some(a));
            assert_eq!(a.checked_sub(a), Some(MicroUsd::ZERO));
            assert_eq!(a.checked_mul(0), Some(MicroUsd::ZERO));
            assert_eq!(a.checked_mul(1), Some(a));
            for &b in &samples {
                assert_eq!(a.checked_add(b), b.checked_add(a));
                if let Some(sum) = a.checked_add(b) {
                    assert_eq!(sum.checked_sub(b), Some(a));
                    assert_eq!(sum.checked_sub(a), Some(b));
                    assert_eq!(a.saturating_add(b), sum);
                } else {
                    assert_eq!(a.saturating_add(b), MicroUsd::MAX);
                }
            }
        }
        assert_eq!(MicroUsd::MAX.checked_mul(2), None);
        assert!(MicroUsd::from_usd(MAX_FINITE_USD as f64 + 1.0).is_err());
    }

    #[test]
    fn inclusive_and_exclusive_prompt_usage_separation_and_checked_integer_pricing() {
        // Inclusive provider (OpenAI / Google): `prompt_tokens` already includes `cached_tokens`.
        // 1_200_000 prompt_tokens with 1_000_000 cached => 200_000 uncached + 1_000_000 cache_read.
        let openai = TokenUsage::from_inclusive_prompt(1_200_000, 100_000, 1_000_000, 0);
        assert_eq!(openai.uncached_input_tokens(), 200_000);
        assert_eq!(openai.input_tokens, 200_000);
        assert_eq!(openai.cache_read_tokens, 1_000_000);
        assert_eq!(openai.total_prompt_tokens(), 1_200_000);
        assert_eq!(openai.total(), 1_300_000);
        assert_eq!(
            openai.view(),
            UsageView {
                uncached_input_tokens: 200_000,
                cache_read_tokens: 1_000_000,
                cache_write_tokens: 0,
                output_tokens: 100_000,
                total_prompt_tokens: 1_200_000,
            }
        );

        // Edge case: provider reports cached_tokens > prompt_tokens; saturates safely to 0.
        let saturated = TokenUsage::from_inclusive_prompt(50, 10, 80, 0);
        assert_eq!(saturated.uncached_input_tokens(), 0);
        assert_eq!(saturated.cache_read_tokens, 80);

        // Exclusive provider (Anthropic): raw `input_tokens` already excludes cache read & write.
        let anthropic = TokenUsage::from_exclusive_prompt(200_000, 100_000, 1_000_000, 50_000);
        assert_eq!(anthropic.uncached_input_tokens(), 200_000);
        assert_eq!(anthropic.cache_read_tokens, 1_000_000);
        assert_eq!(anthropic.cache_write_tokens, 50_000);
        assert_eq!(anthropic.total_prompt_tokens(), 1_250_000);
        assert_eq!(anthropic.total(), 1_350_000);

        // Checked integer MicroUsd math (zero float rounding error):
        // input=$2.50/1M, output=$10.00/1M, cache_read=$0.25/1M, cache_write=$3.75/1M
        let pricing = ModelPricing {
            input_per_million: micros(2_500_000),
            output_per_million: micros(10_000_000),
            cache_read_per_million: micros(250_000),
            cache_write_per_million: micros(3_750_000),
        };
        // For OpenAI: 0.2M * $2.50 + 0.1M * $10 + 1.0M * $0.25 = $0.50 + $1.00 + $0.25 = $1.75
        assert_eq!(pricing.checked_estimate(openai), Ok(micros(1_750_000)));
        assert_eq!(pricing.estimate(openai), micros(1_750_000));
        // For Anthropic: + 0.05M * $3.75 = +$0.1875 => $1.9375
        assert_eq!(pricing.checked_estimate(anthropic), Ok(micros(1_937_500)));

        // Overflow is checked rather than silently wrapping.
        let huge = TokenUsage::from_exclusive_prompt(u64::MAX, 0, 0, 0);
        assert_eq!(pricing.checked_estimate(huge), Err(SpendError::Overflow));
        assert_eq!(pricing.estimate(huge), MicroUsd::MAX);
    }
}
