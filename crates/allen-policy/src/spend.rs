//! Checked integer [`MicroUsd`] budget limits, snapshot evaluation, conservative
//! model-family pricing, and multi-scope spend guardrails.
//!
//! Leaf money, pricing catalog, token usage, and billing classification primitives live
//! in [`allen_types::money`]. This module layers run-level budget enforcement
//! ([`BudgetLimits`], [`BudgetSnapshot`], [`SpendVerdict`]), conservative fallback pricing,
//! sub-floor telemetry bypass detection, and multi-scope organization/project/campaign
//! guardrails ([`evaluate_spend_guardrail_micros`]) on top.
//!
//! # Examples
//!
//! ```rust
//! use allen_policy::spend::{BudgetLimits, BudgetSnapshot, SpendVerdict};
//! use allen_types::money::{BasisPoints, MicroUsd};
//!
//! let limits = BudgetLimits {
//!     hard_cost_cap: Some(MicroUsd::from_usd(1.0)?),
//!     soft_stop_bps: BasisPoints::DEFAULT_SOFT_STOP,
//!     ..BudgetLimits::default()
//! };
//! let snapshot = BudgetSnapshot::evaluate(
//!     MicroUsd::try_from_micros(45_000)?,
//!     MicroUsd::ZERO,
//!     11_000,
//!     limits,
//! );
//! assert_eq!(snapshot.verdict, SpendVerdict::Allow);
//! # Ok::<(), allen_types::money::SpendError>(())
//! ```

use allen_types::money::{
    BPS_SCALE, BasisPoints, MICRO_USD_PER_USD, MicroUsd, SpendError, is_sub_floor_bypass,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Default warning threshold ratio (`0.8` = 80% utilization).
pub const DEFAULT_WARN_THRESHOLD_RATIO: f64 = 0.8;

/// Default burn-rate anomaly multiplier (`3.0` = 3.0x trailing hourly average).
pub const DEFAULT_BURN_RATE_MULTIPLIER: f64 = 3.0;

/// Default burn-rate minimum floor (`$5.00/hr`) below which small bursts do not trigger an anomaly.
pub const DEFAULT_BURN_RATE_MIN_FLOOR: MicroUsd =
    MicroUsd::from_micros_clamped(5 * MICRO_USD_PER_USD);

/// Paired trailing and current hourly spend rates passed to burn-rate anomaly detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnRateSample {
    /// Trailing baseline hourly spend rate.
    pub trailing_hourly: MicroUsd,
    /// Current observed hourly spend rate.
    pub current_hourly: MicroUsd,
}

/// Hard caps, soft-stop reserve, wall-clock limit, and burn-rate settings for one run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLimits {
    /// Optional hard monetary ceiling in [`MicroUsd`]; reaching or exceeding it produces [`SpendVerdict::DenyHardLimit`].
    pub hard_cost_cap: Option<MicroUsd>,
    /// Optional hard cumulative token ceiling; reaching or exceeding it produces [`SpendVerdict::DenyHardLimit`].
    pub hard_token_cap: Option<u64>,
    /// Soft-stop threshold in basis points (`0..=10_000`). Defaults to [`BasisPoints::DEFAULT_SOFT_STOP`] (`8_500` = 85%)
    /// so normal turns pause with 15% remaining for one final synthesis turn.
    pub soft_stop_bps: BasisPoints,
    /// Optional wall-clock duration cap enforced by the runtime loop.
    pub max_wall_clock: Option<Duration>,
    /// Optional burn-rate anomaly multiplier in basis points (`30_000` = 3.0x trailing hourly burn).
    pub burn_rate_multiplier_bps: Option<u32>,
    /// Minimum current hourly burn rate below which burn-rate anomaly breakers stay silent.
    pub burn_rate_min_floor: MicroUsd,
}

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            hard_cost_cap: None,
            hard_token_cap: None,
            soft_stop_bps: BasisPoints::DEFAULT_SOFT_STOP,
            max_wall_clock: None,
            burn_rate_multiplier_bps: None,
            burn_rate_min_floor: DEFAULT_BURN_RATE_MIN_FLOOR,
        }
    }
}

/// Budget admission verdict produced by [`BudgetSnapshot::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpendVerdict {
    /// Spend and token usage remain strictly below both soft-stop and hard limits.
    Allow,
    /// Projected spend or token usage reached the soft-stop threshold; grant one final synthesis turn.
    SoftStopForFinalTurn,
    /// Projected spend or token usage reached or exceeded a hard cap; deny further model calls.
    DenyHardLimit,
    /// Arithmetic overflow occurred while computing projected spend; fail closed.
    FailClosed,
}

/// Point-in-time accounting snapshot pairing committed spend, in-flight reservations, tokens, and [`SpendVerdict`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    /// Spend already settled and committed for the run.
    pub committed_cost: MicroUsd,
    /// Worst-case spend reserved for currently in-flight model or tool calls.
    pub reserved_in_flight: MicroUsd,
    /// Cumulative tokens settled across completed turns.
    pub committed_tokens: u64,
    /// Verdict computed against the active [`BudgetLimits`].
    pub verdict: SpendVerdict,
}

impl BudgetSnapshot {
    /// Returns `true` for every verdict other than [`SpendVerdict::Allow`].
    ///
    /// Deriving this flag directly from [`Self::verdict`] prevents soft-stop
    /// status from ever drifting out of sync with the verdict.
    #[must_use]
    pub const fn soft_stop_reached(&self) -> bool {
        !matches!(self.verdict, SpendVerdict::Allow)
    }

    /// Evaluates `committed_cost + reserved_in_flight` and `committed_tokens` against `limits`.
    ///
    /// Fails closed with [`SpendVerdict::FailClosed`] if `committed_cost + reserved_in_flight`
    /// overflows [`allen_types::money::MAX_MICRO_USD`].
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_policy::spend::{BudgetLimits, BudgetSnapshot, SpendVerdict};
    /// use allen_types::money::{BasisPoints, MicroUsd};
    ///
    /// let limits = BudgetLimits {
    ///     hard_cost_cap: Some(MicroUsd::try_from_micros(10_000)?),
    ///     soft_stop_bps: BasisPoints::DEFAULT_SOFT_STOP,
    ///     ..BudgetLimits::default()
    /// };
    /// assert_eq!(
    ///     BudgetSnapshot::evaluate(MicroUsd::try_from_micros(8_499)?, MicroUsd::ZERO, 0, limits).verdict,
    ///     SpendVerdict::Allow
    /// );
    /// assert_eq!(
    ///     BudgetSnapshot::evaluate(MicroUsd::try_from_micros(8_500)?, MicroUsd::ZERO, 0, limits).verdict,
    ///     SpendVerdict::SoftStopForFinalTurn
    /// );
    /// assert_eq!(
    ///     BudgetSnapshot::evaluate(MicroUsd::try_from_micros(10_000)?, MicroUsd::ZERO, 0, limits).verdict,
    ///     SpendVerdict::DenyHardLimit
    /// );
    /// assert_eq!(
    ///     BudgetSnapshot::evaluate(MicroUsd::MAX, MicroUsd::try_from_micros(1)?, 0, limits).verdict,
    ///     SpendVerdict::FailClosed
    /// );
    /// # Ok::<(), allen_types::money::SpendError>(())
    /// ```
    #[must_use]
    pub fn evaluate(
        committed_cost: MicroUsd,
        reserved_in_flight: MicroUsd,
        committed_tokens: u64,
        limits: BudgetLimits,
    ) -> Self {
        let Some(projected_cost) = committed_cost.checked_add(reserved_in_flight) else {
            return Self {
                committed_cost,
                reserved_in_flight,
                committed_tokens,
                verdict: SpendVerdict::FailClosed,
            };
        };

        let hard_cost_hit = limits
            .hard_cost_cap
            .is_some_and(|cap| projected_cost.as_micros() >= cap.as_micros());
        let hard_token_hit = limits
            .hard_token_cap
            .is_some_and(|cap| committed_tokens >= cap);
        if hard_cost_hit || hard_token_hit {
            return Self {
                committed_cost,
                reserved_in_flight,
                committed_tokens,
                verdict: SpendVerdict::DenyHardLimit,
            };
        }

        let soft_bps = u128::from(limits.soft_stop_bps.as_u16());
        let soft_cost_hit = limits.hard_cost_cap.is_some_and(|cap| {
            let threshold = u128::from(cap.as_micros()).saturating_mul(soft_bps) / BPS_SCALE;
            u128::from(projected_cost.as_micros()) >= threshold
        });
        let soft_token_hit = limits.hard_token_cap.is_some_and(|cap| {
            let threshold = u128::from(cap).saturating_mul(soft_bps) / BPS_SCALE;
            u128::from(committed_tokens) >= threshold
        });
        let soft_stop_reached = soft_cost_hit || soft_token_hit;
        Self {
            committed_cost,
            reserved_in_flight,
            committed_tokens,
            verdict: if soft_stop_reached {
                SpendVerdict::SoftStopForFinalTurn
            } else {
                SpendVerdict::Allow
            },
        }
    }
}
/// Multi-scope budget domains enforced across campaign, project window, and organization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BudgetScope {
    /// Spend ceiling for one delegated campaign.
    Campaign,
    /// Rolling or fixed-window spend ceiling for one project.
    ProjectWindow,
    /// Top-level spend ceiling across an entire organization.
    Organization,
}

/// Offending guardrail domain reported in [`SpendGuardrailVerdict::offending_scope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SpendScope {
    /// Campaign budget ceiling.
    Campaign,
    /// Project-window budget ceiling.
    ProjectWindow,
    /// Organization budget ceiling.
    Organization,
    /// Hourly burn-rate anomaly detector.
    BurnRate,
    /// Missing or invalid cost telemetry check.
    Telemetry,
}

/// Top-level decision returned by [`evaluate_spend_guardrail_micros`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schemars",
    derive(schemars::JsonSchema),
    schemars(rename = "SpendVerdictKind")
)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailVerdictKind {
    /// All configured budgets, telemetry checks, and burn-rate checks passed.
    Allow,
    /// At least one budget scope reached its warning threshold without exceeding its cap.
    Warn,
    /// A cap, burn-rate anomaly, or fail-closed telemetry check tripped; park execution for human approval.
    ParkAndRequireApproval,
}

/// Machine-readable reason code explaining why a [`SpendGuardrailVerdict`] was emitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schemars",
    derive(schemars::JsonSchema),
    schemars(rename = "SpendReasonCode")
)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailReasonCode {
    /// Every configured budget and anomaly check stayed within limits.
    WithinBudget,
    /// Campaign spend reached or passed its warning threshold ratio.
    ApproachingCampaignCap,
    /// Project-window spend reached or passed its warning threshold ratio.
    ApproachingProjectWindowCap,
    /// Organization spend reached or passed its warning threshold ratio.
    ApproachingOrgCap,
    /// Campaign spend reached or exceeded its hard budget cap.
    CampaignCapExceeded,
    /// Project-window spend reached or exceeded its hard budget cap.
    ProjectWindowCapExceeded,
    /// Organization spend reached or exceeded its hard budget cap.
    OrgCapExceeded,
    /// Current hourly burn rate exceeded the configured trailing multiplier above the minimum floor.
    BurnRateAnomaly,
    /// Provider omitted or spoofed cost telemetry while `fail_closed_on_missing_usage` was enabled.
    MissingCostTelemetry,
    /// Guardrail input contained invalid thresholds, invalid USD figures, or overflowed [`MicroUsd`] bounds.
    InvalidSpendTelemetry,
}

/// Containment action the orchestrator should execute when a spend guardrail trips.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ContainResourcesAction {
    /// Take no containment action.
    None,
    /// Reduce dispatch concurrency and emit a budget warning notification.
    ThrottleAndNotify,
    /// Pause the offending campaign and terminate its ephemeral worker sandboxes.
    PauseCampaignAndReleaseEphemeralWorkers,
    /// Pause the offending project and contain all workers running under it.
    PauseProjectAndContainWorkers,
    /// Freeze organization-wide spend and contain every active worker in the organization.
    FreezeOrgSpendAndContainAllWorkers,
}

/// Utilization status of one evaluated [`BudgetScope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ScopeStatus {
    /// Spend is strictly below the scope's warning threshold.
    Ok,
    /// Spend reached the warning threshold while remaining strictly below the hard cap.
    Warn,
    /// Spend reached or exceeded the scope's hard cap (or the cap itself is `$0.00`).
    Exceeded,
}

impl BudgetScope {
    /// Converts this budget scope into the corresponding [`SpendScope`].
    #[must_use]
    pub const fn as_spend_scope(self) -> SpendScope {
        match self {
            Self::Campaign => SpendScope::Campaign,
            Self::ProjectWindow => SpendScope::ProjectWindow,
            Self::Organization => SpendScope::Organization,
        }
    }

    /// Returns the canonical `snake_case` label used in logs and human summaries.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Campaign => "campaign",
            Self::ProjectWindow => "project_window",
            Self::Organization => "organization",
        }
    }

    /// Returns the configuration key name storing this scope's USD budget cap.
    #[must_use]
    pub const fn setting_key(self) -> &'static str {
        match self {
            Self::Campaign => "campaign_budget_usd",
            Self::ProjectWindow => "project_budget_usd",
            Self::Organization => "org_budget_usd",
        }
    }

    /// Returns the [`GuardrailReasonCode`] emitted when this scope exceeds its cap.
    #[must_use]
    pub const fn exceeded_reason(self) -> GuardrailReasonCode {
        match self {
            Self::Campaign => GuardrailReasonCode::CampaignCapExceeded,
            Self::ProjectWindow => GuardrailReasonCode::ProjectWindowCapExceeded,
            Self::Organization => GuardrailReasonCode::OrgCapExceeded,
        }
    }

    /// Returns the [`GuardrailReasonCode`] emitted when this scope crosses its warning ratio.
    #[must_use]
    pub const fn warn_reason(self) -> GuardrailReasonCode {
        match self {
            Self::Campaign => GuardrailReasonCode::ApproachingCampaignCap,
            Self::ProjectWindow => GuardrailReasonCode::ApproachingProjectWindowCap,
            Self::Organization => GuardrailReasonCode::ApproachingOrgCap,
        }
    }

    /// Returns the [`ContainResourcesAction`] required when this scope exceeds its cap.
    #[must_use]
    pub const fn contain_action(self) -> ContainResourcesAction {
        match self {
            Self::Organization => ContainResourcesAction::FreezeOrgSpendAndContainAllWorkers,
            Self::ProjectWindow => ContainResourcesAction::PauseProjectAndContainWorkers,
            Self::Campaign => ContainResourcesAction::PauseCampaignAndReleaseEphemeralWorkers,
        }
    }
}

// ---------------------------------------------------------------- conservative family pricing & worker guardrail evaluator

/// Input and output pricing rates in microdollars per `1_000_000` tokens (integer picodollars per token).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPricingRates {
    /// Cost in microdollars per `1_000_000` input tokens.
    pub input_micro_usd_per_million: u64,
    /// Cost in microdollars per `1_000_000` output tokens.
    pub output_micro_usd_per_million: u64,
}

impl ModelPricingRates {
    /// Constructs a [`ModelPricingRates`] from integer microdollar-per-million rates.
    #[must_use]
    pub const fn new(input_micro_usd_per_million: u64, output_micro_usd_per_million: u64) -> Self {
        Self {
            input_micro_usd_per_million,
            output_micro_usd_per_million,
        }
    }

    /// Returns the input rate converted to USD per `1_000_000` tokens.
    #[must_use]
    pub fn input_per_million_usd(self) -> f64 {
        (self.input_micro_usd_per_million as f64) / (MICRO_USD_PER_USD as f64)
    }

    /// Returns the output rate converted to USD per `1_000_000` tokens.
    #[must_use]
    pub fn output_per_million_usd(self) -> f64 {
        (self.output_micro_usd_per_million as f64) / (MICRO_USD_PER_USD as f64)
    }
}

/// Conservative upper-bound fallback rate (`$15` input / `$75` output per 1M tokens)
/// applied whenever cost telemetry is omitted for an unrecognized or blank model ID.
pub const CONSERVATIVE_UNKNOWN_MODEL_RATES: ModelPricingRates =
    ModelPricingRates::new(15_000_000, 75_000_000);

/// Resolves conservative model-family pricing rates from an optional model identifier.
///
/// Matches cheaper sub-variants (`haiku`, `mini`, `nano`, `flash-lite`, `flash`)
/// before broader model-family prefixes, and returns
/// [`CONSERVATIVE_UNKNOWN_MODEL_RATES`] for blank or unrecognized models.
///
/// # Examples
///
/// ```rust
/// use allen_policy::spend::{
///     CONSERVATIVE_UNKNOWN_MODEL_RATES, ModelPricingRates, resolve_conservative_model_rates,
/// };
///
/// assert_eq!(
///     resolve_conservative_model_rates(Some("claude-sonnet-4-5")),
///     ModelPricingRates::new(3_000_000, 15_000_000)
/// );
/// assert_eq!(
///     resolve_conservative_model_rates(Some("unknown-vendor/new-model")),
///     CONSERVATIVE_UNKNOWN_MODEL_RATES
/// );
/// ```
#[must_use]
pub fn resolve_conservative_model_rates(model_id: Option<&str>) -> ModelPricingRates {
    let normalized = model_id.map_or("", str::trim);
    if normalized.is_empty() {
        return CONSERVATIVE_UNKNOWN_MODEL_RATES;
    }
    let lower = normalized.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '.')
        .filter(|t| !t.is_empty())
        .collect();
    let has_token = |t: &str| tokens.contains(&t);

    if lower.contains("claude") {
        if lower.contains("haiku") {
            return ModelPricingRates::new(1_000_000, 5_000_000);
        }
        if lower.contains("sonnet") {
            return ModelPricingRates::new(3_000_000, 15_000_000);
        }
        if lower.contains("opus") {
            return ModelPricingRates::new(15_000_000, 75_000_000);
        }
    }

    if lower.contains("gpt") {
        let is_4o = lower.contains("4o");
        let is_41 = lower.contains("4.1");
        let is_5 = lower.contains("gpt-5")
            || lower.contains("gpt_5")
            || lower.contains("gpt.5")
            || lower.contains("gpt 5")
            || lower.contains("gpt5");
        if (is_4o || is_41 || is_5) && lower.contains("mini") {
            return ModelPricingRates::new(600_000, 2_400_000);
        }
        if (is_41 || is_5) && lower.contains("nano") {
            return ModelPricingRates::new(200_000, 800_000);
        }
        if is_4o || is_41 {
            return ModelPricingRates::new(5_000_000, 15_000_000);
        }
        if is_5 {
            return ModelPricingRates::new(10_000_000, 30_000_000);
        }
    }

    // Word-bounded OpenAI reasoning models (o1, o3, o4 + optional mini).
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(*tok, "o1" | "o3" | "o4") {
            if tokens.get(idx + 1).copied() == Some("mini") {
                return ModelPricingRates::new(3_000_000, 12_000_000);
            }
            if matches!(*tok, "o1" | "o3") {
                return ModelPricingRates::new(15_000_000, 60_000_000);
            }
        }
    }

    if lower.contains("gemini") {
        if lower.contains("flash") && lower.contains("lite") {
            return ModelPricingRates::new(150_000, 600_000);
        }
        if lower.contains("flash") {
            return ModelPricingRates::new(500_000, 3_000_000);
        }
        if lower.contains("pro") {
            return ModelPricingRates::new(2_500_000, 15_000_000);
        }
    }

    if lower.contains("grok") {
        if lower.contains("mini") || has_token("mini") {
            return ModelPricingRates::new(500_000, 1_500_000);
        }
        return ModelPricingRates::new(5_000_000, 15_000_000);
    }

    CONSERVATIVE_UNKNOWN_MODEL_RATES
}

/// Estimates conservative fallback cost in [`MicroUsd`] when a provider omits cost telemetry.
///
/// Uses ceiling division so any non-zero token count produces at least
/// `1 MicroUsd` rather than rounding down to `$0.00`.
///
/// # Errors
///
/// Returns [`SpendError::Overflow`] if the intermediate picodollar product or
/// resulting microdollar figure exceeds [`allen_types::money::MAX_MICRO_USD`].
///
/// # Examples
///
/// ```rust
/// use allen_policy::spend::estimate_conservative_cost_micros;
/// use allen_types::money::MicroUsd;
///
/// let cost = estimate_conservative_cost_micros(Some("claude-sonnet-4-5"), 1_000_000, 1_000_000)?;
/// assert_eq!(cost, MicroUsd::from_usd(18.0)?);
///
/// // Single token still rounds up to 1 MicroUsd.
/// let tiny = estimate_conservative_cost_micros(Some("gemini-2.5-flash-lite"), 1, 0)?;
/// assert_eq!(tiny, MicroUsd::try_from_micros(1)?);
/// # Ok::<(), allen_types::money::SpendError>(())
/// ```
pub fn estimate_conservative_cost_micros(
    model_id: Option<&str>,
    input_tokens: u64,
    output_tokens: u64,
) -> Result<MicroUsd, SpendError> {
    if input_tokens == 0 && output_tokens == 0 {
        return Ok(MicroUsd::ZERO);
    }
    let rates = resolve_conservative_model_rates(model_id);
    let input_pico = u128::from(input_tokens)
        .checked_mul(u128::from(rates.input_micro_usd_per_million))
        .ok_or(SpendError::Overflow)?;
    let output_pico = u128::from(output_tokens)
        .checked_mul(u128::from(rates.output_micro_usd_per_million))
        .ok_or(SpendError::Overflow)?;
    let total_pico = input_pico
        .checked_add(output_pico)
        .ok_or(SpendError::Overflow)?;
    let micros = total_pico.div_ceil(u128::from(MICRO_USD_PER_USD));
    let micros_u64 = u64::try_from(micros).map_err(|_| SpendError::Overflow)?;
    MicroUsd::try_from_micros(micros_u64)
}

/// Resolved worker spend delta comparing provider-reported telemetry against the conservative estimate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveWorkerCost {
    /// Final charge applied to spend totals (either reported or conservative fallback).
    pub effective: MicroUsd,
    /// Conservative model-family estimate computed from token counts.
    pub estimated: MicroUsd,
    /// Validated provider-reported cost rounded to the nearest microdollar, if supplied.
    pub reported: Option<MicroUsd>,
    /// `true` when omitted, sub-microdollar, or sub-floor-spoofed telemetry forced use of [`Self::estimated`].
    pub used_conservative_estimate: bool,
}

/// Resolves effective worker cost in checked [`MicroUsd`], rejecting missing or sub-floor telemetry.
///
/// When `input_tokens > 0 || output_tokens > 0`, this function substitutes the
/// conservative model-family estimate whenever `reported_cost_usd` is `None`,
/// floors to `MicroUsd::ZERO` (`< $0.000001`), or is below `$0.0001`
/// (`100 MicroUsd`) while the conservative estimate is at least `$0.01`
/// (`10_000 MicroUsd`).
///
/// # Errors
///
/// Returns [`SpendError::InvalidUsd`] if `reported_cost_usd` is negative,
/// non-finite, or above [`allen_types::money::MAX_FINITE_USD`], or [`SpendError::Overflow`] if cost
/// arithmetic exceeds [`allen_types::money::MAX_MICRO_USD`].
///
/// # Examples
///
/// ```rust
/// use allen_policy::spend::resolve_effective_worker_cost;
/// use allen_types::money::MicroUsd;
///
/// // Spoofed $0.000001 report for 10M Opus input tokens falls back to $150.00.
/// let spoofed = resolve_effective_worker_cost(Some("claude-opus-4-6"), 10_000_000, 0, Some(1e-6))?;
/// assert!(spoofed.used_conservative_estimate);
/// assert_eq!(spoofed.effective, MicroUsd::from_usd(150.0)?);
///
/// // Legitimate small charge is accepted as reported.
/// let legit = resolve_effective_worker_cost(Some("mini-model"), 100, 10, Some(0.00002))?;
/// assert!(!legit.used_conservative_estimate);
/// assert_eq!(legit.effective, MicroUsd::try_from_micros(20)?);
/// # Ok::<(), allen_types::money::SpendError>(())
/// ```
pub fn resolve_effective_worker_cost(
    model_id: Option<&str>,
    input_tokens: u64,
    output_tokens: u64,
    reported_cost_usd: Option<f64>,
) -> Result<EffectiveWorkerCost, SpendError> {
    let estimated = estimate_conservative_cost_micros(model_id, input_tokens, output_tokens)?;
    let has_tokens = input_tokens > 0 || output_tokens > 0;

    let (reported_nearest, reported_floor) = match reported_cost_usd {
        Some(usd) => (
            Some(MicroUsd::try_from_usd_nearest(usd)?),
            Some(MicroUsd::try_from_usd_floor(usd)?),
        ),
        None => (None, None),
    };

    let missing_or_spoofed = has_tokens
        && match (reported_floor, reported_nearest) {
            (None, _) | (_, None) => true,
            (Some(floor), Some(nearest)) => {
                floor.is_zero() || is_sub_floor_bypass(nearest, estimated)
            }
        };

    if missing_or_spoofed {
        Ok(EffectiveWorkerCost {
            effective: estimated,
            estimated,
            reported: reported_nearest,
            used_conservative_estimate: true,
        })
    } else {
        Ok(EffectiveWorkerCost {
            effective: reported_nearest.unwrap_or(MicroUsd::ZERO),
            estimated,
            reported: reported_nearest,
            used_conservative_estimate: false,
        })
    }
}

/// Alias for [`GuardrailVerdictKind`] used on [`SpendGuardrailVerdict`].
pub type SpendVerdictKind = GuardrailVerdictKind;

/// Alias for [`GuardrailReasonCode`] used on [`SpendGuardrailVerdict`].
pub type SpendReasonCode = GuardrailReasonCode;

/// Per-scope utilization breakdown included in [`SpendGuardrailVerdict::scopes`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schemars",
    derive(schemars::JsonSchema),
    schemars(rename = "SpendScopeEvaluation")
)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerScopeEvaluation {
    /// Budget domain evaluated by this entry.
    pub scope: BudgetScope,
    /// Total spend in USD after applying [`ScopeSpendDelta`].
    pub spent_usd: f64,
    /// Configured budget cap in USD for this scope.
    pub budget_usd: f64,
    /// Ratio `spent / budget` (`1.0` when `budget == 0`).
    pub utilization_ratio: f64,
    /// Unspent budget remaining in USD (`0.0` once at or above cap).
    pub remaining_usd: f64,
    /// Derived threshold status (`Ok`, `Warn`, or `Exceeded`).
    pub status: ScopeStatus,
}

/// Burn-rate anomaly check breakdown included in [`SpendGuardrailVerdict::burn_rate`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schemars",
    derive(schemars::JsonSchema),
    schemars(rename = "SpendBurnRateEvaluation")
)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkerBurnRateEvaluation {
    /// Trailing baseline hourly spend rate in USD.
    pub trailing_hourly_rate_usd: f64,
    /// Current observed hourly spend rate in USD.
    pub current_hourly_rate_usd: f64,
    /// Configured anomaly multiplier threshold (for example `3.0` for 3x trailing rate).
    pub multiplier_threshold: f64,
    /// Minimum current hourly rate in USD required before the anomaly breaker can trip.
    pub min_floor_usd: f64,
    /// Observed ratio `current / trailing`, or `None` when trailing rate is `$0.00` or non-finite.
    pub observed_multiplier: Option<f64>,
    /// `true` when the current hourly burn rate tripped the anomaly breaker.
    pub triggered: bool,
}

/// Summary of incoming turn telemetry resolved during [`evaluate_spend_guardrail_micros`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendTelemetrySummary {
    /// Validated provider-reported delta cost in USD, if supplied.
    pub reported_delta_cost_usd: Option<f64>,
    /// Conservative model-family estimate in USD for `input_tokens` and `output_tokens`.
    pub estimated_delta_cost_usd: f64,
    /// Effective delta cost in USD actually charged against configured scopes.
    pub effective_delta_cost_usd: f64,
    /// `true` when conservative estimation replaced omitted or sub-floor reported cost.
    pub used_conservative_estimate: bool,
    /// Input token count evaluated in this delta.
    pub input_tokens: u64,
    /// Output token count evaluated in this delta.
    pub output_tokens: u64,
    /// Trimmed non-empty model identifier used for conservative pricing lookup, if provided.
    pub model_id: Option<String>,
}

/// Complete multi-scope guardrail verdict returned by [`evaluate_spend_guardrail_micros`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendGuardrailVerdict {
    /// Overall admission decision (`Allow`, `Warn`, or `ParkAndRequireApproval`).
    pub verdict: SpendVerdictKind,
    /// Highest-priority reason code explaining [`Self::verdict`].
    pub reason_code: SpendReasonCode,
    /// Ordered list of every tripped reason code (broadest blast radius first when parking).
    pub reason_codes: Vec<SpendReasonCode>,
    /// Primary offending domain, or `None` when [`GuardrailVerdictKind::Allow`].
    pub offending_scope: Option<SpendScope>,
    /// Containment action the runtime should execute for this verdict.
    pub contain_resources: ContainResourcesAction,
    /// Plain-language explanation suitable for logs, alerts, and approval prompts.
    pub summary: String,
    /// Individual evaluation results for each configured budget scope.
    pub scopes: Vec<WorkerScopeEvaluation>,
    /// Burn-rate anomaly evaluation when [`SpendGuardrailMicrosInput::burn_rate`] was supplied.
    pub burn_rate: Option<WorkerBurnRateEvaluation>,
    /// Resolved incoming cost telemetry used in this evaluation.
    pub telemetry: SpendTelemetrySummary,
}

/// Controls whether pending delta spend is added on top of `campaign_spent`,
/// `project_window_spent`, and `org_spent` during guardrail evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeSpendDelta {
    /// Add the resolved worker cost (from token/reported telemetry) plus this extra [`MicroUsd`]
    /// delta to each configured scope total. Pass [`MicroUsd::ZERO`] when only the resolved
    /// telemetry cost applies.
    IncludeDelta(MicroUsd),
    /// Scope totals already include the incoming delta; add [`MicroUsd::ZERO`].
    AlreadyIncluded,
}

impl Default for ScopeSpendDelta {
    fn default() -> Self {
        Self::IncludeDelta(MicroUsd::ZERO)
    }
}

/// Input parameters for [`evaluate_spend_guardrail_micros`].
#[derive(Clone, Debug, Default)]
pub struct SpendGuardrailMicrosInput {
    /// Committed campaign spend prior to this delta (or inclusive when [`ScopeSpendDelta::AlreadyIncluded`]).
    pub campaign_spent: MicroUsd,
    /// Optional campaign budget cap in [`MicroUsd`].
    pub campaign_budget: Option<MicroUsd>,
    /// Committed project-window spend in [`MicroUsd`].
    pub project_window_spent: MicroUsd,
    /// Optional project-window budget cap in [`MicroUsd`].
    pub project_window_budget: Option<MicroUsd>,
    /// Committed organization-wide spend in [`MicroUsd`].
    pub org_spent: MicroUsd,
    /// Optional organization-wide budget cap in [`MicroUsd`].
    pub org_budget: Option<MicroUsd>,
    /// Optional provider-reported delta cost in USD for the current step.
    pub reported_delta_cost_usd: Option<f64>,
    /// Optional model identifier used for conservative pricing lookup.
    pub model_id: Option<String>,
    /// Input tokens consumed in the incoming delta.
    pub input_tokens: u64,
    /// Output tokens generated in the incoming delta.
    pub output_tokens: u64,
    /// When `true`, park with [`GuardrailReasonCode::MissingCostTelemetry`] whenever conservative fallback replaced missing or sub-floor cost.
    pub fail_closed_on_missing_usage: bool,
    /// Controls whether the incoming delta is added on top of the three `*_spent` fields.
    pub scope_spend_delta: ScopeSpendDelta,
    /// Optional trailing vs. current hourly burn-rate sample for anomaly detection.
    pub burn_rate: Option<BurnRateSample>,
    /// Optional warning utilization ratio strictly within `(0.0, 1.0)`; defaults to [`DEFAULT_WARN_THRESHOLD_RATIO`].
    pub warn_threshold_ratio: Option<f64>,
    /// Optional burn-rate anomaly multiplier strictly greater than `1.0`; defaults to [`DEFAULT_BURN_RATE_MULTIPLIER`].
    pub burn_rate_multiplier: Option<f64>,
    /// Optional minimum current hourly burn floor; defaults to [`DEFAULT_BURN_RATE_MIN_FLOOR`].
    pub burn_rate_min_floor: Option<MicroUsd>,
}

/// Builds a fail-closed [`SpendGuardrailVerdict`] for malformed thresholds, invalid USD values, or integer overflow.
#[must_use]
pub fn invalid_telemetry_verdict(detail: &str) -> SpendGuardrailVerdict {
    SpendGuardrailVerdict {
        verdict: SpendVerdictKind::ParkAndRequireApproval,
        reason_code: SpendReasonCode::InvalidSpendTelemetry,
        reason_codes: vec![SpendReasonCode::InvalidSpendTelemetry],
        offending_scope: Some(SpendScope::Telemetry),
        contain_resources: ContainResourcesAction::PauseCampaignAndReleaseEphemeralWorkers,
        summary: format!(
            "Parked spend guardrail (fail-closed): invalid spend telemetry ({detail})."
        ),
        scopes: Vec::new(),
        burn_rate: None,
        telemetry: SpendTelemetrySummary {
            reported_delta_cost_usd: None,
            estimated_delta_cost_usd: 0.0,
            effective_delta_cost_usd: 0.0,
            used_conservative_estimate: false,
            input_tokens: 0,
            output_tokens: 0,
            model_id: None,
        },
    }
}

fn eval_worker_budget_scope(
    scope: BudgetScope,
    spent: MicroUsd,
    budget: MicroUsd,
    warn_threshold_ratio: f64,
) -> WorkerScopeEvaluation {
    let remaining = budget.saturating_sub(spent);
    if budget.is_zero() {
        return WorkerScopeEvaluation {
            scope,
            spent_usd: spent.to_usd(),
            budget_usd: 0.0,
            utilization_ratio: 1.0,
            remaining_usd: 0.0,
            status: ScopeStatus::Exceeded,
        };
    }

    let utilization_ratio = (spent.as_micros() as f64) / (budget.as_micros() as f64);
    let is_warn = if (warn_threshold_ratio - DEFAULT_WARN_THRESHOLD_RATIO).abs() < f64::EPSILON {
        u128::from(spent.as_micros()) * 5 >= u128::from(budget.as_micros()) * 4
    } else {
        utilization_ratio >= warn_threshold_ratio
    };

    let status = if spent >= budget {
        ScopeStatus::Exceeded
    } else if is_warn {
        ScopeStatus::Warn
    } else {
        ScopeStatus::Ok
    };

    WorkerScopeEvaluation {
        scope,
        spent_usd: spent.to_usd(),
        budget_usd: budget.to_usd(),
        utilization_ratio,
        remaining_usd: remaining.to_usd(),
        status,
    }
}

fn eval_worker_burn_rate(
    sample: BurnRateSample,
    multiplier_threshold: f64,
    min_floor: MicroUsd,
) -> WorkerBurnRateEvaluation {
    let trailing = sample.trailing_hourly;
    let current = sample.current_hourly;
    let trailing_usd = trailing.to_usd();
    let current_usd = current.to_usd();
    let min_floor_usd = min_floor.to_usd();

    if current < min_floor {
        let observed_multiplier = if trailing.is_zero() {
            None
        } else {
            let ratio = (current.as_micros() as f64) / (trailing.as_micros() as f64);
            ratio.is_finite().then_some(ratio)
        };
        return WorkerBurnRateEvaluation {
            trailing_hourly_rate_usd: trailing_usd,
            current_hourly_rate_usd: current_usd,
            multiplier_threshold,
            min_floor_usd,
            observed_multiplier,
            triggered: false,
        };
    }

    if trailing.is_zero() {
        let cold_start_trip_micros = (min_floor.as_micros() as f64) * multiplier_threshold;
        let triggered = !cold_start_trip_micros.is_finite()
            || (current.as_micros() as f64) > cold_start_trip_micros;
        return WorkerBurnRateEvaluation {
            trailing_hourly_rate_usd: 0.0,
            current_hourly_rate_usd: current_usd,
            multiplier_threshold,
            min_floor_usd,
            observed_multiplier: None,
            triggered,
        };
    }

    let threshold_micros = (trailing.as_micros() as f64) * multiplier_threshold;
    let observed_multiplier = (current.as_micros() as f64) / (trailing.as_micros() as f64);
    let overflowed = !threshold_micros.is_finite() || !observed_multiplier.is_finite();
    WorkerBurnRateEvaluation {
        trailing_hourly_rate_usd: trailing_usd,
        current_hourly_rate_usd: current_usd,
        multiplier_threshold,
        min_floor_usd,
        observed_multiplier: observed_multiplier
            .is_finite()
            .then_some(observed_multiplier),
        triggered: overflowed || (current.as_micros() as f64) > threshold_micros,
    }
}

/// Evaluates organization, project-window, campaign, missing-telemetry, and burn-rate
/// guardrails using checked integer [`MicroUsd`] arithmetic.
///
/// Parking conditions take precedence over warnings and are prioritized by
/// widest blast radius: `Organization -> ProjectWindow -> Campaign -> Telemetry
/// -> BurnRate`. Invalid thresholds, invalid USD telemetry, or integer overflow
/// fail closed via [`invalid_telemetry_verdict`].
///
/// # Examples
///
/// ```rust
/// use allen_policy::spend::{
///     ContainResourcesAction, GuardrailReasonCode, GuardrailVerdictKind,
///     ScopeSpendDelta, SpendGuardrailMicrosInput, evaluate_spend_guardrail_micros,
/// };
/// use allen_types::money::MicroUsd;
///
/// let verdict = evaluate_spend_guardrail_micros(&SpendGuardrailMicrosInput {
///     campaign_spent: MicroUsd::from_usd(10.0)?,
///     campaign_budget: Some(MicroUsd::from_usd(10.0)?),
///     org_spent: MicroUsd::from_usd(100.0)?,
///     org_budget: Some(MicroUsd::from_usd(100.0)?),
///     scope_spend_delta: ScopeSpendDelta::AlreadyIncluded,
///     ..SpendGuardrailMicrosInput::default()
/// });
/// assert_eq!(verdict.verdict, GuardrailVerdictKind::ParkAndRequireApproval);
/// assert_eq!(verdict.reason_code, GuardrailReasonCode::OrgCapExceeded);
/// assert_eq!(
///     verdict.contain_resources,
///     ContainResourcesAction::FreezeOrgSpendAndContainAllWorkers
/// );
/// # Ok::<(), allen_types::money::SpendError>(())
/// ```
#[must_use]
pub fn evaluate_spend_guardrail_micros(input: &SpendGuardrailMicrosInput) -> SpendGuardrailVerdict {
    let warn_threshold_ratio = input
        .warn_threshold_ratio
        .unwrap_or(DEFAULT_WARN_THRESHOLD_RATIO);
    if !warn_threshold_ratio.is_finite()
        || warn_threshold_ratio <= 0.0
        || warn_threshold_ratio >= 1.0
    {
        return invalid_telemetry_verdict("warnThresholdRatio: must be strictly between 0 and 1");
    }

    let burn_rate_multiplier = input
        .burn_rate_multiplier
        .unwrap_or(DEFAULT_BURN_RATE_MULTIPLIER);
    if !burn_rate_multiplier.is_finite() || burn_rate_multiplier <= 1.0 {
        return invalid_telemetry_verdict("burnRateMultiplier: must be greater than 1");
    }

    let burn_rate_min_floor = input
        .burn_rate_min_floor
        .unwrap_or(DEFAULT_BURN_RATE_MIN_FLOOR);
    let normalized_model = input
        .model_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let effective_cost = match resolve_effective_worker_cost(
        normalized_model.as_deref(),
        input.input_tokens,
        input.output_tokens,
        input.reported_delta_cost_usd,
    ) {
        Ok(cost) => cost,
        Err(err) => return invalid_telemetry_verdict(&err.to_string()),
    };

    let telemetry = SpendTelemetrySummary {
        reported_delta_cost_usd: effective_cost.reported.map(MicroUsd::to_usd),
        estimated_delta_cost_usd: effective_cost.estimated.to_usd(),
        effective_delta_cost_usd: effective_cost.effective.to_usd(),
        used_conservative_estimate: effective_cost.used_conservative_estimate,
        input_tokens: input.input_tokens,
        output_tokens: input.output_tokens,
        model_id: normalized_model,
    };

    let scope_delta = match input.scope_spend_delta {
        ScopeSpendDelta::AlreadyIncluded => MicroUsd::ZERO,
        ScopeSpendDelta::IncludeDelta(extra) => {
            let Some(sum) = effective_cost.effective.checked_add(extra) else {
                return invalid_telemetry_verdict("scopeDelta: overflowed microdollar bounds");
            };
            sum
        }
    };

    let mut scopes = Vec::with_capacity(3);
    if let Some(budget) = input.campaign_budget {
        let Some(spent) = input.campaign_spent.checked_add(scope_delta) else {
            return invalid_telemetry_verdict("campaignSpend: overflowed microdollar bounds");
        };
        scopes.push(eval_worker_budget_scope(
            BudgetScope::Campaign,
            spent,
            budget,
            warn_threshold_ratio,
        ));
    }
    if let Some(budget) = input.project_window_budget {
        let Some(spent) = input.project_window_spent.checked_add(scope_delta) else {
            return invalid_telemetry_verdict("projectWindowSpend: overflowed microdollar bounds");
        };
        scopes.push(eval_worker_budget_scope(
            BudgetScope::ProjectWindow,
            spent,
            budget,
            warn_threshold_ratio,
        ));
    }
    if let Some(budget) = input.org_budget {
        let Some(spent) = input.org_spent.checked_add(scope_delta) else {
            return invalid_telemetry_verdict("orgSpend: overflowed microdollar bounds");
        };
        scopes.push(eval_worker_budget_scope(
            BudgetScope::Organization,
            spent,
            budget,
            warn_threshold_ratio,
        ));
    }

    let burn_rate = input
        .burn_rate
        .map(|sample| eval_worker_burn_rate(sample, burn_rate_multiplier, burn_rate_min_floor));

    let mut park_reasons: Vec<SpendReasonCode> = Vec::new();
    let mut primary_scope: Option<SpendScope> = None;
    let mut contain_resources: Option<ContainResourcesAction> = None;

    for scope_name in [
        BudgetScope::Organization,
        BudgetScope::ProjectWindow,
        BudgetScope::Campaign,
    ] {
        if let Some(scope_eval) = scopes.iter().find(|entry| entry.scope == scope_name)
            && scope_eval.status == ScopeStatus::Exceeded
        {
            park_reasons.push(scope_name.exceeded_reason());
            if primary_scope.is_none() {
                primary_scope = Some(scope_name.as_spend_scope());
                contain_resources = Some(scope_name.contain_action());
            }
        }
    }

    if effective_cost.used_conservative_estimate && input.fail_closed_on_missing_usage {
        park_reasons.push(SpendReasonCode::MissingCostTelemetry);
        if primary_scope.is_none() {
            primary_scope = Some(SpendScope::Telemetry);
            contain_resources =
                Some(ContainResourcesAction::PauseCampaignAndReleaseEphemeralWorkers);
        }
    }

    if let Some(ref br) = burn_rate
        && br.triggered
    {
        park_reasons.push(SpendReasonCode::BurnRateAnomaly);
        if primary_scope.is_none() {
            primary_scope = Some(SpendScope::BurnRate);
            contain_resources =
                Some(ContainResourcesAction::PauseCampaignAndReleaseEphemeralWorkers);
        }
    }

    if let (Some(&primary_reason), Some(offending), Some(contain)) =
        (park_reasons.first(), primary_scope, contain_resources)
    {
        let mut summary_parts: Vec<String> = Vec::new();
        if effective_cost.used_conservative_estimate && input.fail_closed_on_missing_usage {
            summary_parts.push(format!(
                "missing provider cost telemetry for {} input / {} output tokens (conservative estimate {})",
                input.input_tokens,
                input.output_tokens,
                effective_cost.estimated.format_usd_2(),
            ));
        }
        for scope_eval in &scopes {
            if scope_eval.status == ScopeStatus::Exceeded {
                summary_parts.push(format!(
                    "{} spend ${:.2} reached cap ${:.2}",
                    scope_eval.scope.label(),
                    scope_eval.spent_usd,
                    scope_eval.budget_usd,
                ));
            }
        }
        if let Some(ref br) = burn_rate
            && br.triggered
        {
            let mult_label = match br.observed_multiplier {
                Some(mult) => format!("{mult:.2}x"),
                None => format!(">{}x cold-start floor", br.multiplier_threshold),
            };
            summary_parts.push(format!(
                "burn rate ${:.2}/hr exceeded {}x trailing ${:.2}/hr ({mult_label})",
                br.current_hourly_rate_usd, br.multiplier_threshold, br.trailing_hourly_rate_usd,
            ));
        }

        return SpendGuardrailVerdict {
            verdict: SpendVerdictKind::ParkAndRequireApproval,
            reason_code: primary_reason,
            reason_codes: park_reasons,
            offending_scope: Some(offending),
            contain_resources: contain,
            summary: format!(
                "Parked and requires human approval: {}.",
                summary_parts.join("; ")
            ),
            scopes,
            burn_rate,
            telemetry,
        };
    }

    let mut warning_scopes: Vec<&WorkerScopeEvaluation> = scopes
        .iter()
        .filter(|entry| entry.status == ScopeStatus::Warn)
        .collect();
    warning_scopes.sort_by(|a, b| {
        b.utilization_ratio
            .total_cmp(&a.utilization_ratio)
            .then_with(|| a.scope.label().cmp(b.scope.label()))
    });

    if let Some(highest) = warning_scopes.first() {
        let warn_reason_codes: Vec<SpendReasonCode> = warning_scopes
            .iter()
            .map(|entry| entry.scope.warn_reason())
            .collect();
        let pct = (highest.utilization_ratio * 100.0).round() as u64;
        return SpendGuardrailVerdict {
            verdict: SpendVerdictKind::Warn,
            reason_code: highest.scope.warn_reason(),
            reason_codes: warn_reason_codes,
            offending_scope: Some(highest.scope.as_spend_scope()),
            contain_resources: ContainResourcesAction::ThrottleAndNotify,
            summary: format!(
                "Approaching {} cap ({pct}% used: ${:.2} of ${:.2}).",
                highest.scope.label(),
                highest.spent_usd,
                highest.budget_usd,
            ),
            scopes,
            burn_rate,
            telemetry,
        };
    }

    SpendGuardrailVerdict {
        verdict: SpendVerdictKind::Allow,
        reason_code: SpendReasonCode::WithinBudget,
        reason_codes: vec![SpendReasonCode::WithinBudget],
        offending_scope: None,
        contain_resources: ContainResourcesAction::None,
        summary: "Spend and burn rate are within configured guardrails.".to_owned(),
        scopes,
        burn_rate,
        telemetry,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn micros(v: u64) -> MicroUsd {
        MicroUsd::try_from_micros(v).unwrap()
    }

    #[test]
    fn budget_snapshot_enforces_soft_stop_hard_cap_and_fail_closed() {
        let limits = BudgetLimits {
            hard_cost_cap: Some(micros(1_000_000)),
            hard_token_cap: Some(100_000),
            soft_stop_bps: BasisPoints::DEFAULT_SOFT_STOP,
            ..BudgetLimits::default()
        };
        let ok = BudgetSnapshot::evaluate(micros(400_000), micros(100_000), 20_000, limits);
        assert_eq!(ok.verdict, SpendVerdict::Allow);
        assert!(!ok.soft_stop_reached());

        let soft = BudgetSnapshot::evaluate(micros(700_000), micros(150_000), 50_000, limits);
        assert_eq!(soft.verdict, SpendVerdict::SoftStopForFinalTurn);
        assert!(soft.soft_stop_reached());

        let hard = BudgetSnapshot::evaluate(micros(900_000), micros(100_000), 50_000, limits);
        assert_eq!(hard.verdict, SpendVerdict::DenyHardLimit);
        assert!(hard.soft_stop_reached());

        let overflow = BudgetSnapshot::evaluate(MicroUsd::MAX, micros(1), 0, limits);
        assert_eq!(overflow.verdict, SpendVerdict::FailClosed);
        assert!(overflow.soft_stop_reached());
    }

    #[test]
    fn spend_guardrail_enforces_blast_radius_burn_rate_and_fail_closed() {
        // 1. Org cap takes precedence over campaign cap (broadest blast radius first).
        let both_exceeded = evaluate_spend_guardrail_micros(&SpendGuardrailMicrosInput {
            campaign_spent: micros(10 * MICRO_USD_PER_USD),
            campaign_budget: Some(micros(10 * MICRO_USD_PER_USD)),
            org_spent: micros(100 * MICRO_USD_PER_USD),
            org_budget: Some(micros(100 * MICRO_USD_PER_USD)),
            scope_spend_delta: ScopeSpendDelta::AlreadyIncluded,
            ..SpendGuardrailMicrosInput::default()
        });
        assert_eq!(
            both_exceeded.verdict,
            GuardrailVerdictKind::ParkAndRequireApproval
        );
        assert_eq!(
            both_exceeded.reason_code,
            GuardrailReasonCode::OrgCapExceeded
        );
        assert_eq!(
            both_exceeded.contain_resources,
            ContainResourcesAction::FreezeOrgSpendAndContainAllWorkers
        );

        // 2. Project window at 85% warns and throttles.
        let warn = evaluate_spend_guardrail_micros(&SpendGuardrailMicrosInput {
            project_window_spent: micros(85 * MICRO_USD_PER_USD),
            project_window_budget: Some(micros(100 * MICRO_USD_PER_USD)),
            scope_spend_delta: ScopeSpendDelta::AlreadyIncluded,
            ..SpendGuardrailMicrosInput::default()
        });
        assert_eq!(warn.verdict, GuardrailVerdictKind::Warn);
        assert_eq!(
            warn.reason_code,
            GuardrailReasonCode::ApproachingProjectWindowCap
        );
        assert_eq!(
            warn.contain_resources,
            ContainResourcesAction::ThrottleAndNotify
        );

        // 3. Burn-rate anomaly above 3x trailing rate (and above $5 floor) parks run.
        let anomaly = evaluate_spend_guardrail_micros(&SpendGuardrailMicrosInput {
            burn_rate: Some(BurnRateSample {
                trailing_hourly: micros(2 * MICRO_USD_PER_USD),
                current_hourly: micros(7 * MICRO_USD_PER_USD),
            }),
            ..SpendGuardrailMicrosInput::default()
        });
        assert_eq!(
            anomaly.verdict,
            GuardrailVerdictKind::ParkAndRequireApproval
        );
        assert_eq!(anomaly.reason_code, GuardrailReasonCode::BurnRateAnomaly);

        // 4. Below $5 floor does not trigger burn-rate false alarm.
        let small = evaluate_spend_guardrail_micros(&SpendGuardrailMicrosInput {
            burn_rate: Some(BurnRateSample {
                trailing_hourly: micros(MICRO_USD_PER_USD),
                current_hourly: micros(4 * MICRO_USD_PER_USD),
            }),
            ..SpendGuardrailMicrosInput::default()
        });
        assert_eq!(small.verdict, GuardrailVerdictKind::Allow);

        // 5. Missing telemetry + fail_closed_on_missing_usage parks run.
        let missing = evaluate_spend_guardrail_micros(&SpendGuardrailMicrosInput {
            model_id: Some("claude-sonnet-4-5".into()),
            input_tokens: 1000,
            output_tokens: 500,
            reported_delta_cost_usd: None,
            fail_closed_on_missing_usage: true,
            ..SpendGuardrailMicrosInput::default()
        });
        assert_eq!(
            missing.reason_code,
            GuardrailReasonCode::MissingCostTelemetry
        );

        // 6. Overflow fails closed.
        let overflow = evaluate_spend_guardrail_micros(&SpendGuardrailMicrosInput {
            campaign_spent: MicroUsd::MAX,
            campaign_budget: Some(MicroUsd::MAX),
            scope_spend_delta: ScopeSpendDelta::IncludeDelta(micros(1)),
            ..SpendGuardrailMicrosInput::default()
        });
        assert_eq!(
            overflow.reason_code,
            GuardrailReasonCode::InvalidSpendTelemetry
        );
    }

    #[test]
    fn budget_boundary_laws() {
        // Exact soft-stop and hard-cap boundary verdicts
        let limits = BudgetLimits {
            hard_cost_cap: Some(micros(10_000)),
            hard_token_cap: None,
            soft_stop_bps: BasisPoints::DEFAULT_SOFT_STOP, // exact threshold = 8_500
            ..BudgetLimits::default()
        };
        assert_eq!(
            BudgetSnapshot::evaluate(micros(8_499), MicroUsd::ZERO, 0, limits).verdict,
            SpendVerdict::Allow
        );
        assert_eq!(
            BudgetSnapshot::evaluate(micros(8_500), MicroUsd::ZERO, 0, limits).verdict,
            SpendVerdict::SoftStopForFinalTurn
        );
        assert_eq!(
            BudgetSnapshot::evaluate(micros(9_999), MicroUsd::ZERO, 0, limits).verdict,
            SpendVerdict::SoftStopForFinalTurn
        );
        assert_eq!(
            BudgetSnapshot::evaluate(micros(10_000), MicroUsd::ZERO, 0, limits).verdict,
            SpendVerdict::DenyHardLimit
        );
        assert_eq!(
            BudgetSnapshot::evaluate(MicroUsd::MAX, micros(1), 0, limits).verdict,
            SpendVerdict::FailClosed
        );
    }

    #[test]
    fn conservative_model_families_and_worker_spend_guardrails_match_spec() {
        // Known model families: 1M input + 1M output tokens
        assert_eq!(
            estimate_conservative_cost_micros(Some("claude-opus-4-6"), 1_000_000, 1_000_000)
                .unwrap(),
            micros(90_000_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("claude-sonnet-4-5"), 1_000_000, 1_000_000)
                .unwrap(),
            micros(18_000_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("claude-3-5-haiku"), 1_000_000, 1_000_000)
                .unwrap(),
            micros(6_000_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("gpt-4o-mini"), 1_000_000, 1_000_000).unwrap(),
            micros(3_000_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("gpt-4.1-nano"), 1_000_000, 1_000_000).unwrap(),
            micros(1_000_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("gpt-4o"), 1_000_000, 1_000_000).unwrap(),
            micros(20_000_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("gpt-5"), 1_000_000, 1_000_000).unwrap(),
            micros(40_000_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("o3-mini"), 1_000_000, 1_000_000).unwrap(),
            micros(15_000_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("o3"), 1_000_000, 1_000_000).unwrap(),
            micros(75_000_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("gemini-2.5-flash-lite"), 1_000_000, 1_000_000)
                .unwrap(),
            micros(750_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("gemini-2.5-flash"), 1_000_000, 1_000_000)
                .unwrap(),
            micros(3_500_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("gemini-2.5-pro"), 1_000_000, 1_000_000)
                .unwrap(),
            micros(17_500_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("grok-3-mini"), 1_000_000, 1_000_000).unwrap(),
            micros(2_000_000)
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("grok-3"), 1_000_000, 1_000_000).unwrap(),
            micros(20_000_000)
        );
        assert_eq!(
            resolve_conservative_model_rates(Some("vendor/brand-new-model-x")),
            CONSERVATIVE_UNKNOWN_MODEL_RATES
        );
        assert_eq!(
            estimate_conservative_cost_micros(Some("gemini-2.5-flash-lite"), 1, 0).unwrap(),
            micros(1)
        );

        // Sub-microdollar spoofed telemetry blocked; legitimate $0.000001 charge accepted
        for spoofed in [0.0, 1e-12, 5e-7, 1e-6] {
            let v = evaluate_spend_guardrail_micros(&SpendGuardrailMicrosInput {
                org_spent: MicroUsd::ZERO,
                org_budget: Some(micros(50 * MICRO_USD_PER_USD)),
                reported_delta_cost_usd: Some(spoofed),
                model_id: Some("claude-opus-4-6".into()),
                input_tokens: 10_000_000,
                output_tokens: 0,
                fail_closed_on_missing_usage: false,
                ..Default::default()
            });
            assert_eq!(v.verdict, SpendVerdictKind::ParkAndRequireApproval);
            assert_eq!(v.reason_code, SpendReasonCode::OrgCapExceeded);
            assert!(v.telemetry.used_conservative_estimate);
            assert_eq!(v.telemetry.estimated_delta_cost_usd, 150.0);
        }

        let legit =
            resolve_effective_worker_cost(Some("mini-model"), 100, 10, Some(0.00002)).unwrap();
        assert!(!legit.used_conservative_estimate);
        assert_eq!(legit.effective, micros(20));

        // Burn-rate overflow fails closed
        let burn_overflow = evaluate_spend_guardrail_micros(&SpendGuardrailMicrosInput {
            burn_rate: Some(BurnRateSample {
                trailing_hourly: MicroUsd::from_usd(1e10).unwrap(),
                current_hourly: MicroUsd::from_usd(100.0).unwrap(),
            }),
            burn_rate_multiplier: Some(1e303),
            ..Default::default()
        });
        assert_eq!(
            burn_overflow.verdict,
            SpendVerdictKind::ParkAndRequireApproval
        );
        assert_eq!(burn_overflow.reason_code, SpendReasonCode::BurnRateAnomaly);
    }
}
