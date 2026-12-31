//! Out-of-band typed structured decision primitive (`decide()`).
//!
//! [`decide`] invokes a [`ModelProvider`] directly with zero [`allen_store::AgentStore`] reads
//! or writes, leaving durable session history untouched and executing cleanly even while a
//! session is idle. It enforces [`ProviderPolicy`] residency, validates every named answer
//! against its [`DecisionQuestion`] constraint (`Bool`, `Enum`, `Number`, or `JsonSchema`),
//! settles exact integer [`MicroUsd`] spend against [`PricingCatalog`] + [`BudgetLimits`], and
//! emits usage telemetry to [`UsageMetricsSink`].

use crate::hooks::{UsageMetricSample, UsageMetricsSink};
use crate::loop_engine::now_ms;
use allen_model::provider::{
    CompletionRequest, CompletionResponse, Message, ModelProvider, ProviderError,
    ProviderErrorKind, ProviderPolicy, ProviderRegistry, ResidencyError, RetryPolicy, Role,
    StopReason, StreamEvent, WireProtocol,
};
use allen_policy::spend::{BudgetLimits, BudgetSnapshot, SpendVerdict};
use allen_types::money::{CostBasis, MicroUsd, PricingCatalog, StaticPricingCatalog, TokenUsage};
use allen_types::residency::{ResidencyPolicy, normalize_provider_identity};
use allen_types::session::{ContentBlock, ThinkingLevel};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use thiserror::Error;

const MAX_SCHEMA_DEPTH: usize = 64;
const MAX_SCHEMA_VALIDATION_NODES: usize = 10_000;
static DECIDE_REQ_SEQ: AtomicU64 = AtomicU64::new(1);

/// Thread-safe spend ledger unifying in-band session turns and out-of-band [`decide()`] calls.
///
/// Attach the same [`Arc<SharedSpendLedger>`] to both
/// [`RuntimeOptions::with_external_spend`](crate::RuntimeOptions::with_external_spend) and
/// [`DecisionOptions::with_spend_ledger`] so combined spend and token usage are enforced against
/// one shared [`BudgetLimits`] cap without mutating [`allen_store::AgentStore`] history, and
/// concurrent [`decide()`] calls serialize across one async gate so limits cannot race.
#[derive(Default)]
pub struct SharedSpendLedger {
    state: Mutex<LedgerState>,
    decide_gate: tokio::sync::Mutex<()>,
}

#[derive(Debug, Default)]
struct LedgerState {
    session_cost: MicroUsd,
    session_tokens: u64,
    sessions: BTreeMap<String, (MicroUsd, u64)>,
    out_of_band_cost: MicroUsd,
    out_of_band_tokens: u64,
    inflight_reserved_cost: MicroUsd,
    cost_overflowed: bool,
    tokens_overflowed: bool,
}

impl LedgerState {
    fn checked_total_cost(&self) -> Option<MicroUsd> {
        if self.cost_overflowed {
            return None;
        }
        let mut total = self.session_cost.checked_add(self.out_of_band_cost)?;
        for &(cost, _) in self.sessions.values() {
            total = total.checked_add(cost)?;
        }
        Some(total)
    }

    fn checked_total_tokens(&self) -> Option<u64> {
        if self.tokens_overflowed {
            return None;
        }
        let mut total = self.session_tokens.checked_add(self.out_of_band_tokens)?;
        for &(_, tokens) in self.sessions.values() {
            total = total.checked_add(tokens)?;
        }
        Some(total)
    }

    fn saturating_totals(&self) -> (MicroUsd, u64) {
        let mut total_cost = self.session_cost.saturating_add(self.out_of_band_cost);
        let mut total_tokens = self.session_tokens.saturating_add(self.out_of_band_tokens);
        for &(cost, tokens) in self.sessions.values() {
            total_cost = total_cost.saturating_add(cost);
            total_tokens = total_tokens.saturating_add(tokens);
        }
        (total_cost, total_tokens)
    }
}

/// Typed failure returned by [`SharedSpendLedger::try_reserve`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum SpendReservationError {
    /// Adding `requested` to `committed + inflight` would exceed `cap`.
    #[error(
        "spend reservation refused: requested {requested} with committed {committed} and in-flight {inflight} exceeds cap {cap}"
    )]
    BudgetExceeded {
        /// Estimated spend requested for the new operation.
        requested: MicroUsd,
        /// Already committed spend across session turns and out-of-band calls.
        committed: MicroUsd,
        /// Spend currently reserved by other in-flight operations.
        inflight: MicroUsd,
        /// Hard spend cap enforced for the reservation.
        cap: MicroUsd,
    },
    /// Checked integer spend addition overflowed; fails closed.
    #[error("spend reservation refused: checked integer spend arithmetic overflowed")]
    ArithmeticOverflow,
}

/// RAII guard holding an in-flight [`MicroUsd`] reservation against a [`SharedSpendLedger`].
///
/// Call [`Self::settle`] when the provider call completes to atomically release the reservation
/// and record actual settled spend, or [`Self::release`] (or simply drop the guard) if the call
/// fails, cancels, or panics before incurring spend.
#[must_use = "dropping a SpendReservation immediately releases its reserved budget"]
pub struct SpendReservation {
    ledger: Arc<SharedSpendLedger>,
    reserved: MicroUsd,
    active: bool,
}

impl fmt::Debug for SpendReservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpendReservation")
            .field("reserved", &self.reserved)
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl SpendReservation {
    /// Returns the estimated [`MicroUsd`] amount held by this reservation.
    #[must_use]
    pub const fn reserved(&self) -> MicroUsd {
        self.reserved
    }

    /// Atomically releases this reservation and records `actual_cost` and `tokens` as committed
    /// out-of-band spend on the underlying [`SharedSpendLedger`].
    pub fn settle(mut self, actual_cost: MicroUsd, tokens: u64) {
        if self.active {
            self.active = false;
            self.ledger
                .settle_reservation(self.reserved, actual_cost, tokens);
        }
    }

    /// Releases this reservation back to the [`SharedSpendLedger`] without recording committed
    /// spend.
    pub fn release(mut self) {
        if self.active {
            self.active = false;
            self.ledger.release_reservation(self.reserved);
        }
    }
}

impl Drop for SpendReservation {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            self.ledger.release_reservation(self.reserved);
        }
    }
}

impl fmt::Debug for SharedSpendLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (cost, tokens) = self.totals();
        let inflight = self.inflight_reserved();
        f.debug_struct("SharedSpendLedger")
            .field("total_cost", &cost)
            .field("inflight_reserved", &inflight)
            .field("total_tokens", &tokens)
            .finish_non_exhaustive()
    }
}

impl SharedSpendLedger {
    /// Creates an empty [`SharedSpendLedger`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates the latest authoritative committed in-band session cost and token totals for an
    /// anonymous single session.
    ///
    /// Multi-session callers sharing one [`SharedSpendLedger`] should use
    /// [`Self::sync_session_committed_for`] so each session maintains its own slot without
    /// overwriting sibling sessions.
    pub fn sync_session_committed(&self, cost: MicroUsd, tokens: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.session_cost = cost;
        guard.session_tokens = tokens;
    }

    /// Updates the latest authoritative committed in-band cost and token totals for a specific
    /// `session_id`, allowing multiple concurrent or sequential sessions to share one
    /// [`SharedSpendLedger`] safely without overwriting each other's spend.
    pub fn sync_session_committed_for(&self, session_id: &str, cost: MicroUsd, tokens: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.sessions.insert(session_id.to_owned(), (cost, tokens));
    }

    /// Restore a verified historical active-branch lower bound without
    /// reducing a concurrent session's already known committed totals.
    pub fn ensure_session_committed_floor(&self, session_id: &str, cost: MicroUsd, tokens: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let slot = guard
            .sessions
            .entry(session_id.to_owned())
            .or_insert((MicroUsd::ZERO, 0));
        slot.0 = slot.0.max(cost);
        slot.1 = slot.1.max(tokens);
    }
    /// Adds settled out-of-band spend and tokens (used by [`decide()`] even when post-response
    /// validation or hard-cap checks reject the output).
    pub fn record_out_of_band(&self, cost: MicroUsd, tokens: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match guard.out_of_band_cost.checked_add(cost) {
            Some(next) => guard.out_of_band_cost = next,
            None => {
                guard.out_of_band_cost = MicroUsd::MAX;
                guard.cost_overflowed = true;
            }
        }
        match guard.out_of_band_tokens.checked_add(tokens) {
            Some(next) => guard.out_of_band_tokens = next,
            None => {
                guard.out_of_band_tokens = u64::MAX;
                guard.tokens_overflowed = true;
            }
        }
    }

    /// Returns `(out_of_band_cost, out_of_band_tokens)` accumulated outside [`allen_store::AgentStore`],
    /// returning `None` if an addition overflowed.
    #[must_use]
    pub fn checked_out_of_band(&self) -> (Option<MicroUsd>, Option<u64>) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cost = (!guard.cost_overflowed).then_some(guard.out_of_band_cost);
        let tokens = (!guard.tokens_overflowed).then_some(guard.out_of_band_tokens);
        (cost, tokens)
    }

    /// Returns saturating `(total_cost, total_tokens)` across in-band session turns and
    /// out-of-band [`decide()`] calls.
    #[must_use]
    pub fn totals(&self) -> (MicroUsd, u64) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.saturating_totals()
    }

    /// Returns checked `(total_cost, total_tokens)`, yielding `None` on arithmetic overflow so
    /// budget evaluators fail closed.
    #[must_use]
    pub fn checked_totals(&self) -> (Option<MicroUsd>, Option<u64>) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (guard.checked_total_cost(), guard.checked_total_tokens())
    }

    /// Atomically reserves `estimated_cost` against `hard_cap` for a concurrent in-flight call.
    ///
    /// Succeeds only when `committed + inflight_reserved + estimated_cost <= hard_cap` using
    /// checked integer arithmetic. The returned [`SpendReservation`] automatically releases its
    /// reserved budget on drop unless finalized via [`SpendReservation::settle`].
    ///
    /// # Errors
    ///
    /// Returns [`SpendReservationError::BudgetExceeded`] if reserving `estimated_cost` would
    /// exceed `hard_cap`, or [`SpendReservationError::ArithmeticOverflow`] if prior or projected
    /// spend totals overflow [`MicroUsd`].
    pub fn try_reserve(
        self: &Arc<Self>,
        estimated_cost: MicroUsd,
        hard_cap: MicroUsd,
    ) -> Result<SpendReservation, SpendReservationError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let committed = guard
            .checked_total_cost()
            .ok_or(SpendReservationError::ArithmeticOverflow)?;
        let inflight = guard.inflight_reserved_cost;
        let projected = committed
            .checked_add(inflight)
            .and_then(|sum| sum.checked_add(estimated_cost))
            .ok_or(SpendReservationError::ArithmeticOverflow)?;
        if projected > hard_cap {
            return Err(SpendReservationError::BudgetExceeded {
                requested: estimated_cost,
                committed,
                inflight,
                cap: hard_cap,
            });
        }
        guard.inflight_reserved_cost = inflight
            .checked_add(estimated_cost)
            .ok_or(SpendReservationError::ArithmeticOverflow)?;
        Ok(SpendReservation {
            ledger: Arc::clone(self),
            reserved: estimated_cost,
            active: true,
        })
    }

    /// Returns total [`MicroUsd`] currently held by active [`SpendReservation`] guards.
    #[must_use]
    pub fn inflight_reserved(&self) -> MicroUsd {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.inflight_reserved_cost
    }

    /// Returns remaining headroom under `hard_cap` after subtracting committed and in-flight
    /// reserved spend, failing closed to [`MicroUsd::ZERO`] on overflow or exhaustion.
    #[must_use]
    pub fn remaining_budget(&self, hard_cap: MicroUsd) -> MicroUsd {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(used) = guard
            .checked_total_cost()
            .and_then(|c| c.checked_add(guard.inflight_reserved_cost))
        else {
            return MicroUsd::ZERO;
        };
        MicroUsd::try_from_micros(hard_cap.as_micros().saturating_sub(used.as_micros()))
            .unwrap_or(MicroUsd::ZERO)
    }

    fn release_reservation(&self, reserved: MicroUsd) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let next = guard
            .inflight_reserved_cost
            .as_micros()
            .saturating_sub(reserved.as_micros());
        guard.inflight_reserved_cost = MicroUsd::try_from_micros(next).unwrap_or(MicroUsd::ZERO);
    }

    fn settle_reservation(&self, reserved: MicroUsd, actual_cost: MicroUsd, tokens: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let next_inflight = guard
            .inflight_reserved_cost
            .as_micros()
            .saturating_sub(reserved.as_micros());
        guard.inflight_reserved_cost =
            MicroUsd::try_from_micros(next_inflight).unwrap_or(MicroUsd::ZERO);
        match guard.out_of_band_cost.checked_add(actual_cost) {
            Some(next) => guard.out_of_band_cost = next,
            None => {
                guard.out_of_band_cost = MicroUsd::MAX;
                guard.cost_overflowed = true;
            }
        }
        match guard.out_of_band_tokens.checked_add(tokens) {
            Some(next) => guard.out_of_band_tokens = next,
            None => {
                guard.out_of_band_tokens = u64::MAX;
                guard.tokens_overflowed = true;
            }
        }
    }

    pub(crate) async fn lock_decide(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.decide_gate.lock().await
    }
}

fn next_decide_request_id() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_ok() {
        let mut out = String::with_capacity("decide:".len() + 32);
        out.push_str("decide:");
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        return out;
    }
    let seq = DECIDE_REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("decide:{}:{seq}", now_ms())
}

/// Typed constraint specifying the expected structured answer for one question in
/// [`DecisionRequest::questions`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "constraint", rename_all = "snake_case")]
pub enum DecisionQuestion {
    /// Expects a JSON boolean (`true` or `false`).
    Bool,
    /// Expects a JSON string equal to one of the listed choices.
    Enum(Vec<String>),
    /// Expects a finite JSON number (`f64`).
    Number,
    /// Expects a JSON value conforming to the supplied JSON Schema (`true`, `false`, or object).
    JsonSchema(serde_json::Value),
}

/// Validated typed answer returned inside [`DecisionResult::answers`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DecisionAnswer {
    /// Validated answer for [`DecisionQuestion::Bool`].
    Bool(bool),
    /// Validated answer for [`DecisionQuestion::Enum`].
    Enum(String),
    /// Validated answer for [`DecisionQuestion::Number`].
    Number(f64),
    /// Validated answer for [`DecisionQuestion::JsonSchema`].
    Json(serde_json::Value),
}

impl DecisionAnswer {
    /// Returns the boolean value if this answer is [`Self::Bool`].
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the string slice if this answer is [`Self::Enum`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Enum(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the finite `f64` number if this answer is [`Self::Number`].
    #[must_use]
    pub const fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns the JSON value if this answer is [`Self::Json`].
    #[must_use]
    pub const fn as_json(&self) -> Option<&serde_json::Value> {
        match self {
            Self::Json(v) => Some(v),
            _ => None,
        }
    }
}

/// Out-of-band structured decision request evaluated against a [`ModelProvider`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DecisionRequest {
    /// Context text or artifact for the decision model to evaluate.
    pub context: String,
    /// Provider-scoped model identifier (for example `"claude-sonnet-4-5"` or `"gpt-5"`).
    pub model: String,
    /// Wire protocol dialect spoken by the target [`ModelProvider`].
    pub protocol: WireProtocol,
    /// Named typed questions that every structured response must answer.
    pub questions: BTreeMap<String, DecisionQuestion>,
    /// Optional custom system instruction overriding the default classifier preamble.
    pub system_instruction: Option<String>,
    /// Optional upper bound on generated output tokens.
    pub max_output_tokens: Option<NonZeroU32>,
    /// Optional residency, zero-data-retention, caching, and routing policy.
    pub provider_policy: Option<ProviderPolicy>,
}

impl DecisionRequest {
    /// Constructs a [`DecisionRequest`] for `context`, `model`, and `protocol` with an empty
    /// question map.
    #[must_use]
    pub fn new(
        context: impl Into<String>,
        model: impl Into<String>,
        protocol: WireProtocol,
    ) -> Self {
        Self {
            context: context.into(),
            model: model.into(),
            protocol,
            questions: BTreeMap::new(),
            system_instruction: None,
            max_output_tokens: None,
            provider_policy: None,
        }
    }

    /// Inserts one named [`DecisionQuestion`] and returns the updated request.
    #[must_use]
    pub fn with_question(mut self, name: impl Into<String>, question: DecisionQuestion) -> Self {
        self.questions.insert(name.into(), question);
        self
    }

    /// Replaces [`Self::questions`] from `questions` and returns the updated request.
    #[must_use]
    pub fn with_questions(mut self, questions: BTreeMap<String, DecisionQuestion>) -> Self {
        self.questions = questions;
        self
    }

    /// Sets [`Self::system_instruction`] and returns the updated request.
    #[must_use]
    pub fn with_system_instruction(mut self, instruction: impl Into<String>) -> Self {
        self.system_instruction = Some(instruction.into());
        self
    }

    /// Sets [`Self::max_output_tokens`] and returns the updated request.
    #[must_use]
    pub const fn with_max_output_tokens(mut self, max_output_tokens: NonZeroU32) -> Self {
        self.max_output_tokens = Some(max_output_tokens);
        self
    }

    /// Sets [`Self::provider_policy`] and returns the updated request.
    #[must_use]
    pub fn with_provider_policy(mut self, policy: ProviderPolicy) -> Self {
        self.provider_policy = Some(policy);
        self
    }
}

/// Completed, schema-validated result returned by [`decide`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DecisionResult {
    /// Typed answers keyed by question name from [`DecisionRequest::questions`].
    pub answers: BTreeMap<String, DecisionAnswer>,
    /// Token usage reported by the provider for this call.
    pub usage: TokenUsage,
    /// Settled monetary cost in exact integer [`MicroUsd`].
    pub cost: MicroUsd,
    /// Attribution basis describing how [`Self::cost`] was settled.
    pub cost_basis: CostBasis,
    /// Model identifier reported by the provider.
    pub model_id: String,
    /// Upstream answering provider reported by the endpoint or router, if available.
    pub answering_provider: Option<String>,
}

impl DecisionResult {
    /// Looks up the typed [`DecisionAnswer`] for `question`.
    #[must_use]
    pub fn get(&self, question: &str) -> Option<&DecisionAnswer> {
        self.answers.get(question)
    }

    /// Returns the boolean answer for `question`, if present and [`DecisionAnswer::Bool`].
    #[must_use]
    pub fn get_bool(&self, question: &str) -> Option<bool> {
        self.answers.get(question).and_then(DecisionAnswer::as_bool)
    }

    /// Returns the enum string answer for `question`, if present and [`DecisionAnswer::Enum`].
    #[must_use]
    pub fn get_str(&self, question: &str) -> Option<&str> {
        self.answers.get(question).and_then(DecisionAnswer::as_str)
    }

    /// Returns the finite `f64` answer for `question`, if present and [`DecisionAnswer::Number`].
    #[must_use]
    pub fn get_f64(&self, question: &str) -> Option<f64> {
        self.answers.get(question).and_then(DecisionAnswer::as_f64)
    }

    /// Returns the JSON value answer for `question`, if present and [`DecisionAnswer::Json`].
    #[must_use]
    pub fn get_json(&self, question: &str) -> Option<&serde_json::Value> {
        self.answers.get(question).and_then(DecisionAnswer::as_json)
    }
}

/// Budget, pricing, residency registry, and telemetry configuration for [`decide`].
#[derive(Clone)]
pub struct DecisionOptions {
    /// Monetary and token limits enforced before and after the model call.
    pub limits: BudgetLimits,
    /// Pricing catalog used to settle exact integer [`MicroUsd`] spend.
    pub pricing: Arc<dyn PricingCatalog>,
    /// Prior committed spend evaluated alongside this call against [`Self::limits`].
    pub prior_cost: MicroUsd,
    /// Prior committed tokens evaluated alongside this call against [`Self::limits`].
    pub prior_tokens: u64,
    /// Optional custom [`ProviderRegistry`] for enforced [`ProviderPolicy`] residency checks.
    pub residency_registry: Option<Arc<ProviderRegistry>>,
    /// Optional host telemetry sink receiving a [`UsageMetricSample`] after the model call.
    pub usage_metrics_sink: Option<Arc<dyn UsageMetricsSink>>,
    /// Optional shared spend ledger coordinating budget caps and recording out-of-band spend
    /// across [`decide()`] calls and an active [`crate::SessionRuntime`].
    pub spend_ledger: Option<Arc<SharedSpendLedger>>,
    /// Tenant scope label attached to [`UsageMetricSample`] emissions. Defaults to `"local"`.
    pub telemetry_tenant_scope: String,
    /// Optional project identifier attached to [`UsageMetricSample`] emissions.
    pub telemetry_project_id: Option<String>,
    /// Optional user identifier attached to [`UsageMetricSample`] emissions.
    pub telemetry_user_id: Option<String>,
    /// Execution role label attached to [`UsageMetricSample`] emissions. Defaults to `"worker"`.
    pub telemetry_role: String,
    /// Source label attached to [`UsageMetricSample`] emissions. Defaults to `"decide"`.
    pub telemetry_source_kind: String,
    /// Optional bounded transient retry policy applied to pre-payload `429`/`5xx` provider errors.
    /// Defaults to `None` (no automatic retries).
    pub retry_policy: Option<RetryPolicy>,
}

impl Default for DecisionOptions {
    fn default() -> Self {
        Self {
            limits: BudgetLimits::default(),
            pricing: Arc::new(StaticPricingCatalog::new()),
            prior_cost: MicroUsd::ZERO,
            prior_tokens: 0,
            residency_registry: None,
            usage_metrics_sink: None,
            spend_ledger: None,
            telemetry_tenant_scope: "local".to_owned(),
            telemetry_project_id: None,
            telemetry_user_id: None,
            telemetry_role: "worker".to_owned(),
            telemetry_source_kind: "decide".to_owned(),
            retry_policy: None,
        }
    }
}

impl fmt::Debug for DecisionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecisionOptions")
            .field("limits", &self.limits)
            .field("prior_cost", &self.prior_cost)
            .field("prior_tokens", &self.prior_tokens)
            .field("has_residency_registry", &self.residency_registry.is_some())
            .field("has_usage_metrics_sink", &self.usage_metrics_sink.is_some())
            .field("has_spend_ledger", &self.spend_ledger.is_some())
            .field("telemetry_tenant_scope", &self.telemetry_tenant_scope)
            .field("telemetry_project_id", &self.telemetry_project_id)
            .field("telemetry_user_id", &self.telemetry_user_id)
            .field("telemetry_role", &self.telemetry_role)
            .field("telemetry_source_kind", &self.telemetry_source_kind)
            .field("retry_policy", &self.retry_policy)
            .finish_non_exhaustive()
    }
}

impl DecisionOptions {
    /// Creates [`DecisionOptions`] with conservative defaults (`StaticPricingCatalog`, no caps).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`Self::limits`] enforced on spend and token totals.
    #[must_use]
    pub const fn with_limits(mut self, limits: BudgetLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets [`Self::pricing`] used to settle token usage into [`MicroUsd`].
    #[must_use]
    pub fn with_pricing(mut self, pricing: Arc<dyn PricingCatalog>) -> Self {
        self.pricing = pricing;
        self
    }

    /// Sets [`Self::prior_cost`] already committed before this call.
    #[must_use]
    pub const fn with_prior_cost(mut self, prior_cost: MicroUsd) -> Self {
        self.prior_cost = prior_cost;
        self
    }

    /// Sets [`Self::prior_tokens`] already committed before this call.
    #[must_use]
    pub const fn with_prior_tokens(mut self, prior_tokens: u64) -> Self {
        self.prior_tokens = prior_tokens;
        self
    }

    /// Installs a custom [`ProviderRegistry`] for residency checks.
    #[must_use]
    pub fn with_residency_registry(mut self, registry: Arc<ProviderRegistry>) -> Self {
        self.residency_registry = Some(registry);
        self
    }

    /// Installs a [`UsageMetricsSink`] receiving usage and cost telemetry.
    #[must_use]
    pub fn with_usage_metrics_sink(mut self, sink: Arc<dyn UsageMetricsSink>) -> Self {
        self.usage_metrics_sink = Some(sink);
        self
    }

    /// Attaches a shared [`SharedSpendLedger`] so [`decide()`] serializes concurrent budget
    /// checks and records actual settled spend across all post-stream error paths.
    #[must_use]
    pub fn with_spend_ledger(mut self, ledger: Arc<SharedSpendLedger>) -> Self {
        self.spend_ledger = Some(ledger);
        self
    }

    /// Sets [`Self::telemetry_tenant_scope`] attached to emitted [`UsageMetricSample`] values.
    #[must_use]
    pub fn with_telemetry_tenant_scope(mut self, scope: impl Into<String>) -> Self {
        self.telemetry_tenant_scope = scope.into();
        self
    }

    /// Sets [`Self::telemetry_project_id`] attached to emitted [`UsageMetricSample`] values.
    #[must_use]
    pub fn with_telemetry_project_id(mut self, project_id: impl Into<String>) -> Self {
        self.telemetry_project_id = Some(project_id.into());
        self
    }

    /// Sets [`Self::telemetry_user_id`] attached to emitted [`UsageMetricSample`] values.
    #[must_use]
    pub fn with_telemetry_user_id(mut self, user_id: impl Into<String>) -> Self {
        self.telemetry_user_id = Some(user_id.into());
        self
    }

    /// Sets [`Self::telemetry_role`] attached to emitted [`UsageMetricSample`] values.
    #[must_use]
    pub fn with_telemetry_role(mut self, role: impl Into<String>) -> Self {
        self.telemetry_role = role.into();
        self
    }

    /// Sets [`Self::telemetry_source_kind`] attached to emitted [`UsageMetricSample`] values.
    #[must_use]
    pub fn with_telemetry_source_kind(mut self, source_kind: impl Into<String>) -> Self {
        self.telemetry_source_kind = source_kind.into();
        self
    }

    /// Configures [`Self::retry_policy`] for transient pre-payload provider retries during
    /// [`decide()`].
    #[must_use]
    pub const fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = Some(retry_policy);
        self
    }
}

/// Typed failure returned by [`decide`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum DecisionError {
    /// Request model, questions, or JSON Schema specification was invalid.
    #[error("invalid decision request: {0}")]
    InvalidRequest(String),
    /// Hard budget cap or monetary overflow check refused the decision call.
    #[error(
        "decision budget limit exceeded ({verdict:?}, cost={}, tokens={})",
        snapshot.committed_cost,
        snapshot.committed_tokens
    )]
    BudgetExceeded {
        /// Evaluated budget snapshot at refusal.
        snapshot: BudgetSnapshot,
        /// Verdict that triggered refusal (`DenyHardLimit` or `FailClosed`).
        verdict: SpendVerdict,
    },
    /// Answering provider failed [`ProviderPolicy`] residency verification.
    #[error("residency policy refused answering provider: {0}")]
    ResidencyRefused(#[from] ResidencyError),
    /// Model provider stream returned a transport, auth, or protocol error.
    #[error("decision provider error: {0}")]
    Provider(#[from] ProviderError),
    /// Model response was missing keys, not valid JSON, or violated a [`DecisionQuestion`] rule.
    #[error("invalid decision output: {0}")]
    InvalidOutput(String),
}

fn validate_request(req: &DecisionRequest) -> Result<(), DecisionError> {
    if req.model.trim().is_empty() {
        return Err(DecisionError::InvalidRequest(
            "model must not be empty".to_owned(),
        ));
    }
    if req.questions.is_empty() {
        return Err(DecisionError::InvalidRequest(
            "decision request must include at least one question".to_owned(),
        ));
    }
    for (name, question) in &req.questions {
        if name.trim().is_empty() {
            return Err(DecisionError::InvalidRequest(
                "question name must not be empty".to_owned(),
            ));
        }
        match question {
            DecisionQuestion::Bool | DecisionQuestion::Number => {}
            DecisionQuestion::Enum(choices) => {
                if choices.is_empty() {
                    return Err(DecisionError::InvalidRequest(format!(
                        "enum question '{name}' must define at least one choice"
                    )));
                }
            }
            DecisionQuestion::JsonSchema(schema) => {
                validate_schema_definition(schema).map_err(|reason| {
                    DecisionError::InvalidRequest(format!(
                        "invalid JSON Schema on question '{name}': {reason}"
                    ))
                })?;
            }
        }
    }
    Ok(())
}

fn validate_provider_policy_pre_call(
    policy: &mut ProviderPolicy,
    registry: &ProviderRegistry,
) -> Result<(), DecisionError> {
    if let ResidencyPolicy::Enforced { region, allowlist } = &policy.residency {
        policy.allow_fallbacks = false;
        if let Some(list) = allowlist {
            if !list
                .iter()
                .any(|entry| !normalize_provider_identity(entry).is_empty())
            {
                return Err(DecisionError::ResidencyRefused(ResidencyError {
                    provider: "<allowlist>".to_owned(),
                    safe_message: "residency allowlist is empty or contains no valid providers"
                        .to_owned(),
                }));
            }
        } else if !registry.has_any_for(*region) {
            return Err(DecisionError::ResidencyRefused(ResidencyError {
                provider: "<registry>".to_owned(),
                safe_message: format!(
                    "residency registry contains no providers for region {region:?}"
                ),
            }));
        }

        if !policy.provider_order.is_empty()
            && !policy.provider_order.iter().any(|candidate| {
                policy
                    .verify_answering_provider_with_registry(Some(candidate), registry)
                    .is_ok()
            })
        {
            return Err(DecisionError::ResidencyRefused(ResidencyError {
                provider: policy.provider_order.join(","),
                safe_message: "no provider in provider_order satisfies residency policy".to_owned(),
            }));
        }
    }
    Ok(())
}

fn validate_schema_definition(root: &serde_json::Value) -> Result<(), String> {
    let mut visited_nodes = Vec::new();
    validate_schema_syntax(root, root, 0, &mut visited_nodes)?;
    let mut safe = BTreeSet::new();
    for node in visited_nodes {
        let mut active = BTreeSet::new();
        check_same_value_cycle(root, node, &mut active, &mut safe, 0)?;
    }
    Ok(())
}

fn validate_schema_syntax<'a>(
    root: &'a serde_json::Value,
    schema: &'a serde_json::Value,
    depth: usize,
    nodes: &mut Vec<&'a serde_json::Value>,
) -> Result<(), String> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err("schema exceeds maximum nesting depth".to_owned());
    }
    nodes.push(schema);
    match schema {
        serde_json::Value::Bool(_) => Ok(()),
        serde_json::Value::Object(obj) => {
            if let Some(t) = obj.get("type") {
                match t {
                    serde_json::Value::String(s) => validate_schema_type_name(s)?,
                    serde_json::Value::Array(arr) => {
                        if arr.is_empty() {
                            return Err("`type` array must not be empty".to_owned());
                        }
                        for item in arr {
                            let s = item
                                .as_str()
                                .ok_or_else(|| "`type` array entries must be strings".to_owned())?;
                            validate_schema_type_name(s)?;
                        }
                    }
                    _ => return Err("`type` must be a string or array of strings".to_owned()),
                }
            }
            if let Some(props) = obj.get("properties") {
                let map = props
                    .as_object()
                    .ok_or_else(|| "`properties` must be an object".to_owned())?;
                for sub in map.values() {
                    validate_schema_syntax(root, sub, depth + 1, nodes)?;
                }
            }
            if let Some(req) = obj.get("required") {
                let arr = req
                    .as_array()
                    .ok_or_else(|| "`required` must be an array of strings".to_owned())?;
                for item in arr {
                    if !item.is_string() {
                        return Err("`required` entries must be strings".to_owned());
                    }
                }
            }
            if let Some(add) = obj.get("additionalProperties") {
                validate_schema_syntax(root, add, depth + 1, nodes)?;
            }
            if let Some(items) = obj.get("items") {
                match items {
                    serde_json::Value::Array(arr) => {
                        for sub in arr {
                            validate_schema_syntax(root, sub, depth + 1, nodes)?;
                        }
                    }
                    other => validate_schema_syntax(root, other, depth + 1, nodes)?,
                }
            }
            if let Some(add_items) = obj.get("additionalItems") {
                validate_schema_syntax(root, add_items, depth + 1, nodes)?;
            }
            if let Some(prefix_items) = obj.get("prefixItems") {
                let arr = prefix_items
                    .as_array()
                    .ok_or_else(|| "`prefixItems` must be an array".to_owned())?;
                for sub in arr {
                    validate_schema_syntax(root, sub, depth + 1, nodes)?;
                }
            }
            if let Some(contains) = obj.get("contains") {
                validate_schema_syntax(root, contains, depth + 1, nodes)?;
            }
            for comb in ["allOf", "anyOf", "oneOf"] {
                if let Some(val) = obj.get(comb) {
                    let arr = val
                        .as_array()
                        .ok_or_else(|| format!("`{comb}` must be an array"))?;
                    if arr.is_empty() {
                        return Err(format!("`{comb}` must not be empty"));
                    }
                    for sub in arr {
                        validate_schema_syntax(root, sub, depth + 1, nodes)?;
                    }
                }
            }
            if let Some(not_val) = obj.get("not") {
                validate_schema_syntax(root, not_val, depth + 1, nodes)?;
            }
            if let Some(enum_val) = obj.get("enum")
                && !enum_val.as_array().is_some_and(|arr| !arr.is_empty())
            {
                return Err("`enum` must be a non-empty array".to_owned());
            }
            if let Some(ref_val) = obj.get("$ref") {
                let ref_str = ref_val
                    .as_str()
                    .ok_or_else(|| "`$ref` must be a string".to_owned())?;
                let _ = resolve_local_ref(root, ref_str)?;
            }
            for defs_key in ["$defs", "definitions"] {
                if let Some(defs) = obj.get(defs_key) {
                    let map = defs
                        .as_object()
                        .ok_or_else(|| format!("`{defs_key}` must be an object"))?;
                    for sub in map.values() {
                        validate_schema_syntax(root, sub, depth + 1, nodes)?;
                    }
                }
            }
            Ok(())
        }
        _ => Err("schema must be a boolean or JSON object".to_owned()),
    }
}

fn check_same_value_cycle<'a>(
    root: &'a serde_json::Value,
    node: &'a serde_json::Value,
    active: &mut BTreeSet<usize>,
    safe: &mut BTreeSet<usize>,
    depth: usize,
) -> Result<(), String> {
    let addr = std::ptr::from_ref(node) as usize;
    if safe.contains(&addr) {
        return Ok(());
    }
    if !active.insert(addr) {
        return Err("cyclic `$ref` without value descent".to_owned());
    }
    if depth > MAX_SCHEMA_DEPTH {
        active.remove(&addr);
        return Err("schema reference chain exceeds maximum nesting depth".to_owned());
    }
    if let Some(obj) = node.as_object() {
        if let Some(ptr) = obj.get("$ref").and_then(|v| v.as_str()) {
            let target = resolve_local_ref(root, ptr)?;
            if let Err(e) = check_same_value_cycle(root, target, active, safe, depth + 1) {
                active.remove(&addr);
                return Err(e);
            }
        }
        for comb in ["allOf", "anyOf", "oneOf"] {
            if let Some(arr) = obj.get(comb).and_then(|v| v.as_array()) {
                for sub in arr {
                    if let Err(e) = check_same_value_cycle(root, sub, active, safe, depth + 1) {
                        active.remove(&addr);
                        return Err(e);
                    }
                }
            }
        }
        if let Some(not_sub) = obj.get("not")
            && let Err(e) = check_same_value_cycle(root, not_sub, active, safe, depth + 1)
        {
            active.remove(&addr);
            return Err(e);
        }
    }
    active.remove(&addr);
    safe.insert(addr);
    Ok(())
}

fn validate_schema_type_name(name: &str) -> Result<(), String> {
    if matches!(
        name,
        "null" | "boolean" | "object" | "array" | "number" | "integer" | "string"
    ) {
        Ok(())
    } else {
        Err(format!("unsupported JSON Schema type '{name}'"))
    }
}

fn escape_json_pointer_segment(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}

fn rewrite_local_refs_for_property(node: &mut serde_json::Value, prop_prefix: &str) {
    match node {
        serde_json::Value::Object(obj) => {
            if let Some(serde_json::Value::String(ptr)) = obj.get_mut("$ref") {
                if ptr == "#" {
                    prop_prefix.clone_into(ptr);
                } else if let Some(rest) = ptr.strip_prefix("#/") {
                    *ptr = format!("{prop_prefix}/{rest}");
                }
            }
            for val in obj.values_mut() {
                rewrite_local_refs_for_property(val, prop_prefix);
            }
        }
        serde_json::Value::Array(arr) => {
            for val in arr {
                rewrite_local_refs_for_property(val, prop_prefix);
            }
        }
        _ => {}
    }
}

fn question_to_json_schema(q: &DecisionQuestion) -> serde_json::Value {
    match q {
        DecisionQuestion::Bool => serde_json::json!({ "type": "boolean" }),
        DecisionQuestion::Enum(choices) => {
            serde_json::json!({ "type": "string", "enum": choices })
        }
        DecisionQuestion::Number => serde_json::json!({ "type": "number" }),
        DecisionQuestion::JsonSchema(schema) => schema.clone(),
    }
}

fn build_response_format(questions: &BTreeMap<String, DecisionQuestion>) -> serde_json::Value {
    let mut properties = serde_json::Map::new();
    let mut required = Vec::with_capacity(questions.len());
    for (name, q) in questions {
        let mut q_schema = question_to_json_schema(q);
        if matches!(q, DecisionQuestion::JsonSchema(_)) {
            let prop_prefix = format!("#/properties/{}", escape_json_pointer_segment(name));
            rewrite_local_refs_for_property(&mut q_schema, &prop_prefix);
        }
        properties.insert(name.clone(), q_schema);
        required.push(serde_json::Value::String(name.clone()));
    }
    serde_json::json!({
        "type": "json_schema",
        "json_schema": {
            "name": "decision_response",
            "strict": true,
            "schema": {
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": false
            }
        }
    })
}

fn build_messages(req: &DecisionRequest) -> Vec<Message> {
    let schema_doc = build_response_format(&req.questions);
    let keys: Vec<&str> = req.questions.keys().map(String::as_str).collect();
    let base_instruction = req
        .system_instruction
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(
            "You are a precise structured evaluation classifier. Evaluate the provided context and answer every question accurately.",
        );
    let system_text = format!(
        "{base_instruction}\n\nRespond ONLY with a single JSON object containing exact keys [{}]. Do not wrap in commentary.",
        keys.join(", ")
    );
    let user_text = format!(
        "Questions JSON Schema:\n{}\n\nContext:\n{}",
        schema_doc["json_schema"]["schema"], req.context
    );
    vec![
        Message {
            role: Role::System,
            content: vec![ContentBlock::text(system_text)],
        },
        Message {
            role: Role::User,
            content: vec![ContentBlock::text(user_text)],
        },
    ]
}

fn strip_single_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix("```")
        && let Some(first_newline) = after_open.find('\n')
    {
        let lang = after_open[..first_newline].trim();
        if (lang.is_empty() || lang.eq_ignore_ascii_case("json"))
            && let Some(body) = after_open[first_newline + 1..].strip_suffix("```")
        {
            return body.trim();
        }
    }
    trimmed
}

fn parse_and_validate_answers(
    resp: &CompletionResponse,
    questions: &BTreeMap<String, DecisionQuestion>,
) -> Result<BTreeMap<String, DecisionAnswer>, DecisionError> {
    if resp.stop_reason == StopReason::ToolUse {
        return Err(DecisionError::InvalidOutput(
            "provider returned tool calls instead of a structured JSON answer".to_owned(),
        ));
    }
    let raw_text = resp.text();
    let candidate = strip_single_json_fence(&raw_text);
    if candidate.is_empty() {
        return Err(DecisionError::InvalidOutput(
            "provider returned an empty decision response".to_owned(),
        ));
    }
    let root: serde_json::Value = serde_json::from_str(candidate)
        .map_err(|e| DecisionError::InvalidOutput(format!("response is not valid JSON: {e}")))?;
    let map = root.as_object().ok_or_else(|| {
        DecisionError::InvalidOutput("decision JSON root must be an object".to_owned())
    })?;

    for extra_key in map.keys() {
        if !questions.contains_key(extra_key) {
            return Err(DecisionError::InvalidOutput(format!(
                "unexpected extra key '{extra_key}' in decision response"
            )));
        }
    }

    let mut answers = BTreeMap::new();
    for (name, question) in questions {
        let val = map.get(name).ok_or_else(|| {
            DecisionError::InvalidOutput(format!("missing answer for question '{name}'"))
        })?;
        let typed = validate_answer(name, question, val)?;
        answers.insert(name.clone(), typed);
    }
    Ok(answers)
}

fn validate_answer(
    name: &str,
    question: &DecisionQuestion,
    val: &serde_json::Value,
) -> Result<DecisionAnswer, DecisionError> {
    match question {
        DecisionQuestion::Bool => match val {
            serde_json::Value::Bool(b) => Ok(DecisionAnswer::Bool(*b)),
            other => Err(DecisionError::InvalidOutput(format!(
                "question '{name}' expected boolean, got {}",
                json_kind_label(other)
            ))),
        },
        DecisionQuestion::Enum(choices) => match val {
            serde_json::Value::String(s) => {
                if choices.iter().any(|allowed| allowed == s) {
                    Ok(DecisionAnswer::Enum(s.clone()))
                } else {
                    Err(DecisionError::InvalidOutput(format!(
                        "question '{name}' enum value {s:?} is outside allowed choices {choices:?}"
                    )))
                }
            }
            other => Err(DecisionError::InvalidOutput(format!(
                "question '{name}' expected enum string, got {}",
                json_kind_label(other)
            ))),
        },
        DecisionQuestion::Number => match val.as_f64() {
            Some(n) if n.is_finite() => Ok(DecisionAnswer::Number(n)),
            _ => Err(DecisionError::InvalidOutput(format!(
                "question '{name}' expected finite number, got {}",
                json_kind_label(val)
            ))),
        },
        DecisionQuestion::JsonSchema(schema) => {
            validate_against_schema(schema, schema, val).map_err(|reason| {
                DecisionError::InvalidOutput(format!(
                    "question '{name}' violated JSON Schema: {reason}"
                ))
            })?;
            Ok(DecisionAnswer::Json(val.clone()))
        }
    }
}

const fn json_kind_label(val: &serde_json::Value) -> &'static str {
    match val {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

fn json_values_equal(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    match (a, b) {
        (serde_json::Value::Null, serde_json::Value::Null) => true,
        (serde_json::Value::Bool(x), serde_json::Value::Bool(y)) => x == y,
        (serde_json::Value::String(x), serde_json::Value::String(y)) => x == y,
        (serde_json::Value::Number(x), serde_json::Value::Number(y)) => {
            if let (Some(ix), Some(iy)) = (x.as_i64(), y.as_i64()) {
                return ix == iy;
            }
            if let (Some(ux), Some(uy)) = (x.as_u64(), y.as_u64()) {
                return ux == uy;
            }
            match (x.as_f64(), y.as_f64()) {
                (Some(fx), Some(fy)) => fx == fy,
                _ => false,
            }
        }
        (serde_json::Value::Array(xs), serde_json::Value::Array(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| json_values_equal(x, y))
        }
        (serde_json::Value::Object(xm), serde_json::Value::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| json_values_equal(xv, yv)))
        }
        _ => false,
    }
}

fn is_json_integer(val: &serde_json::Value) -> bool {
    val.as_i64().is_some()
        || val.as_u64().is_some()
        || val
            .as_f64()
            .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
}

fn matches_schema_type(type_name: &str, val: &serde_json::Value) -> bool {
    match type_name {
        "null" => val.is_null(),
        "boolean" => val.is_boolean(),
        "object" => val.is_object(),
        "array" => val.is_array(),
        "string" => val.is_string(),
        "number" => val.as_f64().is_some_and(f64::is_finite),
        "integer" => is_json_integer(val),
        _ => false,
    }
}

fn resolve_local_ref<'a>(
    root: &'a serde_json::Value,
    pointer: &str,
) -> Result<&'a serde_json::Value, String> {
    if pointer == "#" {
        return Ok(root);
    }
    let Some(path) = pointer.strip_prefix('#') else {
        return Err(format!("unsupported external `$ref` '{pointer}'"));
    };
    root.pointer(path)
        .ok_or_else(|| format!("unresolved `$ref` '{pointer}'"))
}

enum SchemaEvalError {
    Mismatch(String),
    Fault(String),
}

impl SchemaEvalError {
    fn into_message(self) -> String {
        match self {
            Self::Mismatch(msg) | Self::Fault(msg) => msg,
        }
    }

    fn with_path(self, segment: &str) -> Self {
        match self {
            Self::Mismatch(msg) => Self::Mismatch(format!("{segment}: {msg}")),
            Self::Fault(msg) => Self::Fault(format!("{segment}: {msg}")),
        }
    }
}

fn validate_against_schema(
    root: &serde_json::Value,
    schema: &serde_json::Value,
    val: &serde_json::Value,
) -> Result<(), String> {
    let mut nodes = 0usize;
    let mut same_val_refs = BTreeSet::new();
    eval_schema(root, schema, val, 0, &mut nodes, &mut same_val_refs)
        .map_err(SchemaEvalError::into_message)
}

fn eval_schema(
    root: &serde_json::Value,
    schema: &serde_json::Value,
    val: &serde_json::Value,
    depth: usize,
    nodes: &mut usize,
    same_val_refs: &mut BTreeSet<String>,
) -> Result<(), SchemaEvalError> {
    *nodes += 1;
    if *nodes > MAX_SCHEMA_VALIDATION_NODES {
        return Err(SchemaEvalError::Fault(format!(
            "schema evaluation exceeded node budget ({MAX_SCHEMA_VALIDATION_NODES})"
        )));
    }
    if depth > MAX_SCHEMA_DEPTH {
        return Err(SchemaEvalError::Fault(
            "schema evaluation exceeded maximum depth".to_owned(),
        ));
    }
    match schema {
        serde_json::Value::Bool(true) => Ok(()),
        serde_json::Value::Bool(false) => Err(SchemaEvalError::Mismatch(
            "schema is `false` (rejects all values)".to_owned(),
        )),
        serde_json::Value::Object(obj) => {
            if let Some(ref_val) = obj.get("$ref") {
                let ref_ptr = ref_val
                    .as_str()
                    .ok_or_else(|| SchemaEvalError::Fault("`$ref` must be a string".to_owned()))?;
                if !same_val_refs.insert(ref_ptr.to_owned()) {
                    return Err(SchemaEvalError::Fault(format!(
                        "cyclic `$ref` '{ref_ptr}' at same value"
                    )));
                }
                let target = resolve_local_ref(root, ref_ptr).map_err(SchemaEvalError::Fault)?;
                let res = eval_schema(root, target, val, depth + 1, nodes, same_val_refs);
                same_val_refs.remove(ref_ptr);
                res?;
            }

            if let Some(type_val) = obj.get("type") {
                let matches = match type_val {
                    serde_json::Value::String(t) => matches_schema_type(t, val),
                    serde_json::Value::Array(arr) => arr
                        .iter()
                        .filter_map(|v| v.as_str())
                        .any(|t| matches_schema_type(t, val)),
                    _ => {
                        return Err(SchemaEvalError::Fault(
                            "invalid `type` constraint in schema".to_owned(),
                        ));
                    }
                };
                if !matches {
                    return Err(SchemaEvalError::Mismatch(format!(
                        "expected type {}, got {}",
                        type_val,
                        json_kind_label(val)
                    )));
                }
            }

            if let Some(const_val) = obj.get("const")
                && !json_values_equal(val, const_val)
            {
                return Err(SchemaEvalError::Mismatch(format!(
                    "value must equal const {const_val}"
                )));
            }

            if let Some(enum_arr) = obj.get("enum").and_then(|v| v.as_array())
                && !enum_arr.iter().any(|item| json_values_equal(val, item))
            {
                return Err(SchemaEvalError::Mismatch(format!(
                    "value {val} is not in schema enum"
                )));
            }

            if let Some(s) = val.as_str() {
                let char_len = s.chars().count();
                if let Some(min_len) = obj.get("minLength").and_then(|v| v.as_u64())
                    && (char_len as u64) < min_len
                {
                    return Err(SchemaEvalError::Mismatch(format!(
                        "string length {char_len} < minLength {min_len}"
                    )));
                }
                if let Some(max_len) = obj.get("maxLength").and_then(|v| v.as_u64())
                    && (char_len as u64) > max_len
                {
                    return Err(SchemaEvalError::Mismatch(format!(
                        "string length {char_len} > maxLength {max_len}"
                    )));
                }
            }

            if let Some(num) = val.as_f64() {
                if !num.is_finite() {
                    return Err(SchemaEvalError::Mismatch(
                        "number must be finite".to_owned(),
                    ));
                }
                if let Some(min) = obj.get("minimum").and_then(|v| v.as_f64()) {
                    let exclusive = obj
                        .get("exclusiveMinimum")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if exclusive {
                        if num <= min {
                            return Err(SchemaEvalError::Mismatch(format!(
                                "number {num} <= exclusive minimum {min}"
                            )));
                        }
                    } else if num < min {
                        return Err(SchemaEvalError::Mismatch(format!(
                            "number {num} < minimum {min}"
                        )));
                    }
                }
                if let Some(excl_min) = obj.get("exclusiveMinimum").and_then(|v| v.as_f64())
                    && num <= excl_min
                {
                    return Err(SchemaEvalError::Mismatch(format!(
                        "number {num} <= exclusiveMinimum {excl_min}"
                    )));
                }
                if let Some(max) = obj.get("maximum").and_then(|v| v.as_f64()) {
                    let exclusive = obj
                        .get("exclusiveMaximum")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if exclusive {
                        if num >= max {
                            return Err(SchemaEvalError::Mismatch(format!(
                                "number {num} >= exclusive maximum {max}"
                            )));
                        }
                    } else if num > max {
                        return Err(SchemaEvalError::Mismatch(format!(
                            "number {num} > maximum {max}"
                        )));
                    }
                }
                if let Some(excl_max) = obj.get("exclusiveMaximum").and_then(|v| v.as_f64())
                    && num >= excl_max
                {
                    return Err(SchemaEvalError::Mismatch(format!(
                        "number {num} >= exclusiveMaximum {excl_max}"
                    )));
                }
                if let Some(mult) = obj.get("multipleOf").and_then(|v| v.as_f64())
                    && mult > 0.0
                {
                    let ratio = num / mult;
                    if (ratio - ratio.round()).abs() > 1e-9 {
                        return Err(SchemaEvalError::Mismatch(format!(
                            "number {num} is not a multiple of {mult}"
                        )));
                    }
                }
            }

            if let Some(arr) = val.as_array() {
                if let Some(min_items) = obj.get("minItems").and_then(|v| v.as_u64())
                    && (arr.len() as u64) < min_items
                {
                    return Err(SchemaEvalError::Mismatch(format!(
                        "array length {} < minItems {min_items}",
                        arr.len()
                    )));
                }
                if let Some(max_items) = obj.get("maxItems").and_then(|v| v.as_u64())
                    && (arr.len() as u64) > max_items
                {
                    return Err(SchemaEvalError::Mismatch(format!(
                        "array length {} > maxItems {max_items}",
                        arr.len()
                    )));
                }
                if obj.get("uniqueItems").and_then(|v| v.as_bool()) == Some(true) {
                    for i in 0..arr.len() {
                        for j in (i + 1)..arr.len() {
                            if json_values_equal(&arr[i], &arr[j]) {
                                return Err(SchemaEvalError::Mismatch(
                                    "array items must be unique".to_owned(),
                                ));
                            }
                        }
                    }
                }
                let mut prefix_count = 0usize;
                if let Some(prefix_arr) = obj.get("prefixItems").and_then(|v| v.as_array()) {
                    prefix_count = prefix_arr.len();
                    for (idx, sub) in prefix_arr.iter().enumerate() {
                        if let Some(elem) = arr.get(idx) {
                            let mut child_refs = BTreeSet::new();
                            eval_schema(root, sub, elem, depth + 1, nodes, &mut child_refs)
                                .map_err(|e| e.with_path(&format!("[{idx}]")))?;
                        }
                    }
                }
                if let Some(items_schema) = obj.get("items") {
                    match items_schema {
                        serde_json::Value::Array(tuple_schemas) => {
                            for (idx, sub) in tuple_schemas.iter().enumerate() {
                                if let Some(elem) = arr.get(idx) {
                                    let mut child_refs = BTreeSet::new();
                                    eval_schema(root, sub, elem, depth + 1, nodes, &mut child_refs)
                                        .map_err(|e| e.with_path(&format!("[{idx}]")))?;
                                }
                            }
                            if let Some(add_items) = obj.get("additionalItems") {
                                for (idx, elem) in arr.iter().enumerate().skip(tuple_schemas.len())
                                {
                                    let mut child_refs = BTreeSet::new();
                                    eval_schema(
                                        root,
                                        add_items,
                                        elem,
                                        depth + 1,
                                        nodes,
                                        &mut child_refs,
                                    )
                                    .map_err(|e| e.with_path(&format!("[{idx}]")))?;
                                }
                            }
                        }
                        sub => {
                            for (idx, elem) in arr.iter().enumerate().skip(prefix_count) {
                                let mut child_refs = BTreeSet::new();
                                eval_schema(root, sub, elem, depth + 1, nodes, &mut child_refs)
                                    .map_err(|e| e.with_path(&format!("[{idx}]")))?;
                            }
                        }
                    }
                }
                if let Some(contains_schema) = obj.get("contains") {
                    let mut matched = false;
                    for elem in arr {
                        let mut child_refs = BTreeSet::new();
                        match eval_schema(
                            root,
                            contains_schema,
                            elem,
                            depth + 1,
                            nodes,
                            &mut child_refs,
                        ) {
                            Ok(()) => {
                                matched = true;
                                break;
                            }
                            Err(SchemaEvalError::Mismatch(_)) => {}
                            Err(fault @ SchemaEvalError::Fault(_)) => return Err(fault),
                        }
                    }
                    if !matched {
                        return Err(SchemaEvalError::Mismatch(
                            "array failed `contains` constraint".to_owned(),
                        ));
                    }
                }
            }

            if let Some(map) = val.as_object() {
                if let Some(min_props) = obj.get("minProperties").and_then(|v| v.as_u64())
                    && (map.len() as u64) < min_props
                {
                    return Err(SchemaEvalError::Mismatch(format!(
                        "object property count {} < minProperties {min_props}",
                        map.len()
                    )));
                }
                if let Some(max_props) = obj.get("maxProperties").and_then(|v| v.as_u64())
                    && (map.len() as u64) > max_props
                {
                    return Err(SchemaEvalError::Mismatch(format!(
                        "object property count {} > maxProperties {max_props}",
                        map.len()
                    )));
                }
                if let Some(req_arr) = obj.get("required").and_then(|v| v.as_array()) {
                    for req_key in req_arr.iter().filter_map(|v| v.as_str()) {
                        if !map.contains_key(req_key) {
                            return Err(SchemaEvalError::Mismatch(format!(
                                "missing required property '{req_key}'"
                            )));
                        }
                    }
                }
                let defined_props = obj.get("properties").and_then(|v| v.as_object());
                let mut known_keys = BTreeSet::new();
                if let Some(props) = defined_props {
                    for (k, prop_schema) in props {
                        known_keys.insert(k.as_str());
                        if let Some(prop_val) = map.get(k) {
                            let mut child_refs = BTreeSet::new();
                            eval_schema(
                                root,
                                prop_schema,
                                prop_val,
                                depth + 1,
                                nodes,
                                &mut child_refs,
                            )
                            .map_err(|e| e.with_path(&format!(".{k}")))?;
                        }
                    }
                }
                if let Some(add_props) = obj.get("additionalProperties") {
                    for (k, v) in map {
                        if !known_keys.contains(k.as_str()) {
                            let mut child_refs = BTreeSet::new();
                            eval_schema(root, add_props, v, depth + 1, nodes, &mut child_refs)
                                .map_err(|e| e.with_path(&format!(".{k}")))?;
                        }
                    }
                }
            }

            if let Some(all_of) = obj.get("allOf").and_then(|v| v.as_array()) {
                for sub in all_of {
                    eval_schema(root, sub, val, depth + 1, nodes, same_val_refs)?;
                }
            }
            if let Some(any_of) = obj.get("anyOf").and_then(|v| v.as_array()) {
                let mut matched = false;
                for sub in any_of {
                    match eval_schema(root, sub, val, depth + 1, nodes, same_val_refs) {
                        Ok(()) => {
                            matched = true;
                            break;
                        }
                        Err(SchemaEvalError::Mismatch(_)) => {}
                        Err(fault @ SchemaEvalError::Fault(_)) => return Err(fault),
                    }
                }
                if !matched {
                    return Err(SchemaEvalError::Mismatch(
                        "value matched none of `anyOf` subschemas".to_owned(),
                    ));
                }
            }
            if let Some(one_of) = obj.get("oneOf").and_then(|v| v.as_array()) {
                let mut matches = 0usize;
                for sub in one_of {
                    match eval_schema(root, sub, val, depth + 1, nodes, same_val_refs) {
                        Ok(()) => matches += 1,
                        Err(SchemaEvalError::Mismatch(_)) => {}
                        Err(fault @ SchemaEvalError::Fault(_)) => return Err(fault),
                    }
                }
                if matches != 1 {
                    return Err(SchemaEvalError::Mismatch(format!(
                        "value must match exactly one `oneOf` subschema (matched {matches})"
                    )));
                }
            }
            if let Some(not_schema) = obj.get("not") {
                match eval_schema(root, not_schema, val, depth + 1, nodes, same_val_refs) {
                    Ok(()) => {
                        return Err(SchemaEvalError::Mismatch(
                            "value matched forbidden `not` subschema".to_owned(),
                        ));
                    }
                    Err(SchemaEvalError::Mismatch(_)) => {}
                    Err(fault @ SchemaEvalError::Fault(_)) => return Err(fault),
                }
            }

            Ok(())
        }
        _ => Err(SchemaEvalError::Fault("invalid schema node".to_owned())),
    }
}

fn emit_settled_telemetry(
    options: &DecisionOptions,
    resp: &CompletionResponse,
    cost: MicroUsd,
    basis: CostBasis,
    duration_ms: u64,
    succeeded: bool,
) {
    if let Some(sink) = options.usage_metrics_sink.as_ref() {
        let provider = resp.answering_provider.as_deref().unwrap_or("unknown");
        sink.record_usage(
            "allen.runtime.decide",
            &UsageMetricSample {
                tenant_scope: &options.telemetry_tenant_scope,
                project_id: options.telemetry_project_id.as_deref(),
                user_id: options.telemetry_user_id.as_deref(),
                source_kind: &options.telemetry_source_kind,
                provider,
                model_id: &resp.model_id,
                role: &options.telemetry_role,
                usage: resp.usage,
                cost,
                basis,
                duration_ms,
                succeeded,
            },
        );
    }
}

fn emit_failure_telemetry(
    options: &DecisionOptions,
    model_id: &str,
    provider: &str,
    duration_ms: u64,
) {
    if let Some(sink) = options.usage_metrics_sink.as_ref() {
        sink.record_usage(
            "allen.runtime.decide",
            &UsageMetricSample {
                tenant_scope: &options.telemetry_tenant_scope,
                project_id: options.telemetry_project_id.as_deref(),
                user_id: options.telemetry_user_id.as_deref(),
                source_kind: &options.telemetry_source_kind,
                provider,
                model_id,
                role: &options.telemetry_role,
                usage: TokenUsage::default(),
                cost: MicroUsd::ZERO,
                basis: CostBasis::WorstCaseUnsettled,
                duration_ms,
                succeeded: false,
            },
        );
    }
}

fn map_provider_err(err: ProviderError) -> DecisionError {
    match err.kind {
        ProviderErrorKind::PolicyViolationOutsideResidency { provider } => {
            DecisionError::ResidencyRefused(ResidencyError {
                provider,
                safe_message: err.safe_message,
            })
        }
        ProviderErrorKind::BudgetExhausted => DecisionError::BudgetExceeded {
            snapshot: BudgetSnapshot {
                committed_cost: MicroUsd::ZERO,
                reserved_in_flight: MicroUsd::ZERO,
                committed_tokens: 0,
                verdict: SpendVerdict::DenyHardLimit,
            },
            verdict: SpendVerdict::DenyHardLimit,
        },
        _ => DecisionError::Provider(err),
    }
}

/// Executes an out-of-band structured [`DecisionRequest`] directly against `provider` without
/// reading or mutating any [`allen_store::AgentStore`].
///
/// Enforces:
/// 1. Request and JSON Schema validity before calling `provider`.
/// 2. Pre-call [`BudgetLimits`] check (`DenyHardLimit` / `FailClosed` refuses immediately without
///    calling `provider`).
/// 3. [`ProviderPolicy`] residency verification against [`ProviderRegistry::builtin`] or
///    [`DecisionOptions::residency_registry`].
/// 4. Strict answer validation for every named [`DecisionQuestion`] (`Bool`, `Enum`, `Number`,
///    and `JsonSchema`).
/// 5. Exact integer [`MicroUsd`] cost settlement via [`PricingCatalog::settle`], post-call
///    [`BudgetLimits`] hard-cap enforcement, and [`UsageMetricsSink`] reporting.
///
/// # Errors
///
/// Returns [`DecisionError`] on invalid requests/schemas, budget limit refusal, residency
/// refusal, provider failure, or malformed/non-conforming structured model output.
#[tracing::instrument(
    name = "allen_runtime.decide",
    skip_all,
    fields(model = %request.model, protocol = ?request.protocol, questions = request.questions.len())
)]
pub async fn decide(
    provider: &dyn ModelProvider,
    request: DecisionRequest,
    options: DecisionOptions,
) -> Result<DecisionResult, DecisionError> {
    validate_request(&request)?;

    let mut policy = request.provider_policy.clone().unwrap_or_default();
    let active_registry = options
        .residency_registry
        .as_deref()
        .unwrap_or_else(|| ProviderRegistry::builtin());
    validate_provider_policy_pre_call(&mut policy, active_registry)?;

    let _decide_guard = match options.spend_ledger {
        Some(ref ledger) => Some(ledger.lock_decide().await),
        None => None,
    };

    let (prior_cost, prior_tokens, inflight_reserved) =
        if let Some(ref ledger) = options.spend_ledger {
            let (checked_cost, checked_tokens) = ledger.checked_totals();
            let inflight = ledger.inflight_reserved();
            let (Some(c), Some(t)) = (checked_cost, checked_tokens) else {
                let (fallback_cost, fallback_tokens) = ledger.totals();
                return Err(DecisionError::BudgetExceeded {
                    snapshot: BudgetSnapshot {
                        committed_cost: fallback_cost,
                        reserved_in_flight: inflight,
                        committed_tokens: fallback_tokens,
                        verdict: SpendVerdict::FailClosed,
                    },
                    verdict: SpendVerdict::FailClosed,
                });
            };
            (c, t, inflight)
        } else {
            (options.prior_cost, options.prior_tokens, MicroUsd::ZERO)
        };

    let pre_budget =
        BudgetSnapshot::evaluate(prior_cost, inflight_reserved, prior_tokens, options.limits);
    if matches!(
        pre_budget.verdict,
        SpendVerdict::DenyHardLimit | SpendVerdict::FailClosed
    ) {
        return Err(DecisionError::BudgetExceeded {
            snapshot: pre_budget,
            verdict: pre_budget.verdict,
        });
    }

    let messages = build_messages(&request);
    let response_format = build_response_format(&request.questions);
    let completion_req = CompletionRequest {
        request_id: next_decide_request_id(),
        session_id: None,
        model_id: request.model.clone(),
        protocol: request.protocol,
        messages,
        tools: Vec::new(),
        max_output_tokens: request.max_output_tokens,
        temperature: None,
        thinking_level: ThinkingLevel::Off,
        response_format: Some(response_format),
        policy: policy.clone(),
    };

    let started = Instant::now();
    let retry_policy = options.retry_policy.unwrap_or_else(RetryPolicy::disabled);
    let mut attempt: u32 = 0;
    let (done_resp, stream_err) = loop {
        let mut stream = provider.stream(completion_req.clone());
        let mut done_resp: Option<CompletionResponse> = None;
        let mut stream_err: Option<ProviderError> = None;
        let mut saw_payload = false;
        while let Some(ev) = stream.next().await {
            match ev {
                StreamEvent::Done(resp) => done_resp = Some(resp),
                StreamEvent::Error(err) => {
                    stream_err = Some(err);
                    break;
                }
                StreamEvent::TextDelta(_)
                | StreamEvent::ThinkingDelta(_)
                | StreamEvent::ToolCallDelta { .. } => {
                    saw_payload = true;
                }
                StreamEvent::Start => {}
            }
        }
        if let Some(ref err) = stream_err
            && !saw_payload
            && err.is_retryable()
            && attempt < retry_policy.max_retries()
        {
            let delay = retry_policy.delay_for_attempt(attempt, err.retry_after);
            attempt = attempt.saturating_add(1);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            continue;
        }
        break (done_resp, stream_err);
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    if let Some(err) = stream_err {
        emit_failure_telemetry(&options, &request.model, "unknown", duration_ms);
        return Err(map_provider_err(err));
    }

    let resp = done_resp.ok_or_else(|| {
        emit_failure_telemetry(&options, &request.model, "unknown", duration_ms);
        DecisionError::InvalidOutput(
            "provider stream closed without returning a completion response".to_owned(),
        )
    })?;

    if let Err(res_err) = policy.verify_answering_provider_with_registry(
        resp.answering_provider.as_deref(),
        active_registry,
    ) {
        emit_failure_telemetry(
            &options,
            &resp.model_id,
            resp.answering_provider.as_deref().unwrap_or("unknown"),
            duration_ms,
        );
        return Err(DecisionError::ResidencyRefused(res_err));
    }

    let settled = options
        .pricing
        .settle(&resp.model_id, resp.usage, resp.reported_cost);

    // Record real consumed spend onto the shared ledger BEFORE budget-cap or output validation
    // checks so retries after malformed outputs cannot bypass cumulative spend caps.
    if let Some(ref ledger) = options.spend_ledger {
        ledger.record_out_of_band(settled.amount, resp.usage.total());
    }

    let Some(new_tokens) = prior_tokens.checked_add(resp.usage.total()) else {
        emit_settled_telemetry(
            &options,
            &resp,
            settled.amount,
            settled.basis,
            duration_ms,
            false,
        );
        let fail_snapshot = BudgetSnapshot {
            committed_cost: prior_cost,
            reserved_in_flight: settled.amount,
            committed_tokens: u64::MAX,
            verdict: SpendVerdict::FailClosed,
        };
        return Err(DecisionError::BudgetExceeded {
            snapshot: fail_snapshot,
            verdict: SpendVerdict::FailClosed,
        });
    };
    let Some(new_cost) = prior_cost.checked_add(settled.amount) else {
        emit_settled_telemetry(
            &options,
            &resp,
            settled.amount,
            settled.basis,
            duration_ms,
            false,
        );
        let fail_snapshot = BudgetSnapshot {
            committed_cost: prior_cost,
            reserved_in_flight: settled.amount,
            committed_tokens: new_tokens,
            verdict: SpendVerdict::FailClosed,
        };
        return Err(DecisionError::BudgetExceeded {
            snapshot: fail_snapshot,
            verdict: SpendVerdict::FailClosed,
        });
    };
    let post_budget =
        BudgetSnapshot::evaluate(new_cost, MicroUsd::ZERO, new_tokens, options.limits);
    if matches!(
        post_budget.verdict,
        SpendVerdict::DenyHardLimit | SpendVerdict::FailClosed
    ) {
        emit_settled_telemetry(
            &options,
            &resp,
            settled.amount,
            settled.basis,
            duration_ms,
            false,
        );
        return Err(DecisionError::BudgetExceeded {
            snapshot: post_budget,
            verdict: post_budget.verdict,
        });
    }

    let answers = match parse_and_validate_answers(&resp, &request.questions) {
        Ok(ans) => ans,
        Err(err) => {
            emit_settled_telemetry(
                &options,
                &resp,
                settled.amount,
                settled.basis,
                duration_ms,
                false,
            );
            return Err(err);
        }
    };

    emit_settled_telemetry(
        &options,
        &resp,
        settled.amount,
        settled.basis,
        duration_ms,
        true,
    );

    Ok(DecisionResult {
        answers,
        usage: resp.usage,
        cost: settled.amount,
        cost_basis: settled.basis,
        model_id: resp.model_id,
        answering_provider: resp.answering_provider,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::StaticToolRegistry;
    use crate::{PromptPrefix, RuntimeOptions, SessionRuntime};
    use allen_model::provider::{CompletionResponse, ScriptedProvider, StopReason};
    use allen_policy::policy::{
        Allowlist, EffectClass, ExecutionRole, PolicyCeiling, StaticPolicyGate,
    };
    use allen_store::{InMemoryStore, LeaseStore, OwnerId, SessionStore, SpendStore};
    use allen_types::ids::{SessionId, TenantId};
    use allen_types::money::{MICRO_USD_PER_USD, ModelPricing};
    use allen_types::residency::{ResidencyPolicy, RestrictedRegion};
    use futures_util::stream;
    use serde_json::json;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::sync::watch;

    #[derive(Default)]
    struct RecordingSink {
        samples: Mutex<Vec<(String, MicroUsd, bool, String)>>,
    }

    impl UsageMetricsSink for RecordingSink {
        fn record_usage(&self, scope: &'static str, sample: &UsageMetricSample<'_>) {
            self.samples.lock().unwrap().push((
                scope.to_owned(),
                sample.cost,
                sample.succeeded,
                sample.source_kind.to_owned(),
            ));
        }
    }

    fn resp_with_json(val: &serde_json::Value, cost_micros: u64) -> CompletionResponse {
        CompletionResponse {
            content: vec![ContentBlock::text(val.to_string())],
            stop_reason: StopReason::Stop,
            usage: TokenUsage {
                input_tokens: 120,
                output_tokens: 40,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(cost_micros).unwrap()),
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        }
    }

    #[tokio::test]
    async fn decide_validates_all_question_types_settles_spend_and_touches_zero_store_entries() {
        let store = Arc::new(InMemoryStore::new());
        let tenant = TenantId::try_new("org:decide").unwrap();
        let session = SessionId::try_new("sess:decide").unwrap();
        let owner = OwnerId::try_new("worker-1").unwrap();
        store.create_session(&tenant, &session, None).await.unwrap();
        let lease = store
            .acquire_session_lease(&tenant, &session, &owner, Duration::from_secs(30))
            .await
            .unwrap();

        let provider = Arc::new(ScriptedProvider::new());
        // Turn 1 in SessionRuntime (produces durable entries)
        provider.push_response(CompletionResponse {
            content: vec![ContentBlock::text("Session ready.")],
            stop_reason: StopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });
        // Out-of-band decide response
        provider.push_response(resp_with_json(
            &json!({
                "needs_review": true,
                "severity": "high",
                "confidence": 0.94,
                "finding": {
                    "category": "ssrf",
                    "line": 42,
                    "tags": ["network", "egress"]
                }
            }),
            2_500,
        ));

        let ceiling = PolicyCeiling::try_new(
            ExecutionRole::Auditor,
            vec![EffectClass::ReadFs],
            Allowlist::deny_all(),
            Allowlist::Any,
            Allowlist::deny_all(),
            None,
            0,
        )
        .unwrap();
        let runtime = SessionRuntime::builder(
            Arc::clone(&store),
            Arc::clone(&provider) as Arc<dyn ModelProvider>,
            Arc::new(StaticPolicyGate::new(ceiling, 1)),
            Arc::new(StaticToolRegistry::try_new(vec![]).unwrap()),
        )
        .build();

        let (_tx, cancel) = watch::channel(false);
        let run_out = runtime
            .run_once(
                lease,
                PromptPrefix::stable_only("Inspect workspace."),
                vec![ContentBlock::text("Start")],
                RuntimeOptions::new("claude-sonnet-4-5", WireProtocol::AnthropicMessages),
                cancel,
            )
            .await
            .unwrap();
        assert_eq!(run_out.turns, 1);

        let branch_before = store.load_branch(&tenant, &session, None).await.unwrap();
        let spend_before = store.sum_spend_since(&tenant, 0, None).await.unwrap();

        let sink = Arc::new(RecordingSink::default());
        let finding_schema = json!({
            "type": "object",
            "properties": {
                "category": { "type": "string", "minLength": 2 },
                "line": { "type": "integer", "minimum": 1 },
                "tags": {
                    "type": "array",
                    "minItems": 1,
                    "uniqueItems": true,
                    "items": { "type": "string" }
                }
            },
            "required": ["category", "line"],
            "additionalProperties": false
        });

        let req = DecisionRequest::new(
            "Diff touches egress.rs socket binding.",
            "claude-sonnet-4-5",
            WireProtocol::OpenAiCompletions,
        )
        .with_question("needs_review", DecisionQuestion::Bool)
        .with_question(
            "severity",
            DecisionQuestion::Enum(vec!["low".into(), "medium".into(), "high".into()]),
        )
        .with_question("confidence", DecisionQuestion::Number)
        .with_question("finding", DecisionQuestion::JsonSchema(finding_schema))
        .with_max_output_tokens(NonZeroU32::new(256).unwrap());

        let result = runtime
            .decide(
                req,
                DecisionOptions::new()
                    .with_usage_metrics_sink(Arc::clone(&sink) as Arc<dyn UsageMetricsSink>)
                    .with_limits(BudgetLimits {
                        hard_cost_cap: Some(MicroUsd::try_from_micros(50_000).unwrap()),
                        ..BudgetLimits::default()
                    }),
            )
            .await
            .unwrap();

        assert_eq!(result.get_bool("needs_review"), Some(true));
        assert_eq!(result.get_str("severity"), Some("high"));
        assert!((result.get_f64("confidence").unwrap() - 0.94).abs() < 1e-9);
        assert_eq!(result.get_json("finding").unwrap()["line"], json!(42));
        assert_eq!(result.cost, MicroUsd::try_from_micros(2_500).unwrap());
        assert_eq!(result.answering_provider.as_deref(), Some("anthropic"));

        // Strictly zero AgentStore reads/writes or conversation mutations
        let branch_after = store.load_branch(&tenant, &session, None).await.unwrap();
        let spend_after = store.sum_spend_since(&tenant, 0, None).await.unwrap();
        assert_eq!(branch_before.revision, branch_after.revision);
        assert_eq!(branch_before.entries.len(), branch_after.entries.len());
        assert_eq!(spend_before, spend_after);

        // Request carried session_id = None and response_format json_schema
        let recorded = provider.recorded_requests();
        assert_eq!(recorded.len(), 2);
        assert!(recorded[1].session_id.is_none());
        assert!(recorded[1].tools.is_empty());
        assert_eq!(
            recorded[1].response_format.as_ref().unwrap()["type"],
            json!("json_schema")
        );

        let samples = sink.samples.lock().unwrap();
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].0, "allen.runtime.decide");
        assert_eq!(samples[0].1, MicroUsd::try_from_micros(2_500).unwrap());
        assert!(samples[0].2);
        assert_eq!(samples[0].3, "decide");
    }

    #[tokio::test]
    async fn decide_rejects_missing_keys_wrong_types_enum_and_schema_violations() {
        let provider = ScriptedProvider::new();

        let base_req = || {
            DecisionRequest::new("ctx", "gpt-5", WireProtocol::OpenAiResponses)
                .with_question("ok", DecisionQuestion::Bool)
                .with_question("tier", DecisionQuestion::Enum(vec!["a".into(), "b".into()]))
                .with_question("score", DecisionQuestion::Number)
                .with_question(
                    "meta",
                    DecisionQuestion::JsonSchema(json!({
                        "type": "object",
                        "properties": {
                            "count": { "type": "integer", "minimum": 1 }
                        },
                        "required": ["count"],
                        "additionalProperties": false
                    })),
                )
        };

        // 1. Missing key
        provider.push_response(resp_with_json(
            &json!({"ok": true, "tier": "a", "score": 1.0}),
            100,
        ));
        let err = decide(&provider, base_req(), DecisionOptions::new())
            .await
            .unwrap_err();
        assert!(matches!(err, DecisionError::InvalidOutput(ref m) if m.contains("meta")));

        // 2. Wrong type for Bool ("true" string instead of boolean)
        provider.push_response(resp_with_json(
            &json!({"ok": "true", "tier": "a", "score": 1.0, "meta": {"count": 1}}),
            100,
        ));
        let err = decide(&provider, base_req(), DecisionOptions::new())
            .await
            .unwrap_err();
        assert!(matches!(err, DecisionError::InvalidOutput(ref m) if m.contains("boolean")));

        // 3. Out-of-range Enum
        provider.push_response(resp_with_json(
            &json!({"ok": true, "tier": "c", "score": 1.0, "meta": {"count": 1}}),
            100,
        ));
        let err = decide(&provider, base_req(), DecisionOptions::new())
            .await
            .unwrap_err();
        assert!(
            matches!(err, DecisionError::InvalidOutput(ref m) if m.contains("outside allowed choices"))
        );

        // 4. Wrong type for Number
        provider.push_response(resp_with_json(
            &json!({"ok": true, "tier": "a", "score": "1.0", "meta": {"count": 1}}),
            100,
        ));
        let err = decide(&provider, base_req(), DecisionOptions::new())
            .await
            .unwrap_err();
        assert!(matches!(err, DecisionError::InvalidOutput(ref m) if m.contains("number")));

        // 5. Invalid JSON Schema answer (minimum violation + additional property)
        provider.push_response(resp_with_json(
            &json!({"ok": true, "tier": "a", "score": 2.5, "meta": {"count": 0}}),
            100,
        ));
        let err = decide(&provider, base_req(), DecisionOptions::new())
            .await
            .unwrap_err();
        assert!(matches!(err, DecisionError::InvalidOutput(ref m) if m.contains("JSON Schema")));

        // 6. Malformed non-JSON output
        provider.push_response(CompletionResponse {
            content: vec![ContentBlock::text("not json at all")],
            stop_reason: StopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: Some("openai".to_owned()),
            model_id: "gpt-5".to_owned(),
        });
        let err = decide(&provider, base_req(), DecisionOptions::new())
            .await
            .unwrap_err();
        assert!(matches!(err, DecisionError::InvalidOutput(_)));
    }

    struct UncheckedResidencyProvider(CompletionResponse);

    impl ModelProvider for UncheckedResidencyProvider {
        fn stream(
            &self,
            _request: CompletionRequest,
        ) -> futures_util::stream::BoxStream<'static, StreamEvent> {
            Box::pin(stream::iter([StreamEvent::Done(self.0.clone())]))
        }
    }

    #[tokio::test]
    async fn decide_enforces_provider_policy_residency_and_budget_hard_cap() {
        let req = DecisionRequest::new("ctx", "claude-sonnet-4-5", WireProtocol::AnthropicMessages)
            .with_question("ok", DecisionQuestion::Bool)
            .with_provider_policy(ProviderPolicy {
                residency: ResidencyPolicy::us(),
                ..ProviderPolicy::default()
            });

        // Residency refusal via ScriptedProvider
        let scripted = ScriptedProvider::new();
        scripted.push_response(CompletionResponse {
            content: vec![ContentBlock::text(r#"{"ok": true}"#)],
            stop_reason: StopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: Some("deepseek-cn".to_owned()),
            model_id: "deepseek-r1".to_owned(),
        });
        let res_err = decide(&scripted, req.clone(), DecisionOptions::new())
            .await
            .unwrap_err();
        assert!(matches!(res_err, DecisionError::ResidencyRefused(_)));

        // Residency refusal even if a custom provider failed to self-verify
        let unchecked = UncheckedResidencyProvider(CompletionResponse {
            content: vec![ContentBlock::text(r#"{"ok": true}"#)],
            stop_reason: StopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: Some("deepseek-cn".to_owned()),
            model_id: "deepseek-r1".to_owned(),
        });
        let res_err2 = decide(&unchecked, req.clone(), DecisionOptions::new())
            .await
            .unwrap_err();
        assert!(matches!(res_err2, DecisionError::ResidencyRefused(_)));

        // Pre-call BudgetLimits hard cap refuses before touching provider
        let empty_provider = ScriptedProvider::new();
        let pre_err = decide(
            &empty_provider,
            req.clone(),
            DecisionOptions::new()
                .with_prior_cost(MicroUsd::try_from_micros(5_000).unwrap())
                .with_limits(BudgetLimits {
                    hard_cost_cap: Some(MicroUsd::try_from_micros(5_000).unwrap()),
                    ..BudgetLimits::default()
                }),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            pre_err,
            DecisionError::BudgetExceeded {
                verdict: SpendVerdict::DenyHardLimit,
                ..
            }
        ));
        assert!(empty_provider.recorded_requests().is_empty());

        // Post-call BudgetLimits hard cap settles catalog cost and refuses when cap is hit
        let catalog = Arc::new(StaticPricingCatalog::new().with_model(
            "claude-sonnet-4-5",
            ModelPricing {
                input_per_million: MicroUsd::try_from_micros(3 * MICRO_USD_PER_USD).unwrap(),
                output_per_million: MicroUsd::try_from_micros(15 * MICRO_USD_PER_USD).unwrap(),
                cache_read_per_million: MicroUsd::ZERO,
                cache_write_per_million: MicroUsd::ZERO,
            },
        ));
        let post_provider = ScriptedProvider::new();
        post_provider.push_response(CompletionResponse {
            content: vec![ContentBlock::text(r#"{"ok": true}"#)],
            stop_reason: StopReason::Stop,
            usage: TokenUsage {
                input_tokens: 10_000,
                output_tokens: 1_000,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(1).unwrap()), // sub-floor spoof rejected!
            answering_provider: Some("anthropic".to_owned()),
            model_id: "claude-sonnet-4-5".to_owned(),
        });
        let post_err = decide(
            &post_provider,
            DecisionRequest::new("ctx", "claude-sonnet-4-5", WireProtocol::AnthropicMessages)
                .with_question("ok", DecisionQuestion::Bool),
            DecisionOptions::new()
                .with_pricing(catalog)
                .with_limits(BudgetLimits {
                    hard_cost_cap: Some(MicroUsd::try_from_micros(40_000).unwrap()),
                    ..BudgetLimits::default()
                }),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            post_err,
            DecisionError::BudgetExceeded {
                verdict: SpendVerdict::DenyHardLimit,
                snapshot,
            } if snapshot.committed_cost == MicroUsd::try_from_micros(45_000).unwrap()
        ));
    }

    #[tokio::test]
    async fn decide_validates_nested_json_schema_refs_and_combinators() {
        let provider = ScriptedProvider::new();
        let schema = json!({
            "$defs": {
                "step": {
                    "type": "object",
                    "properties": {
                        "action": { "enum": ["read", "write"] },
                        "retries": { "type": "integer", "minimum": 0, "maximum": 5 }
                    },
                    "required": ["action", "retries"],
                    "additionalProperties": false
                }
            },
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "$ref": "#/$defs/step" }
                },
                "mode": {
                    "oneOf": [
                        { "const": "fast" },
                        { "const": "thorough" }
                    ]
                }
            },
            "required": ["steps", "mode"],
            "additionalProperties": false
        });

        provider.push_response(resp_with_json(
            &json!({
                "plan": {
                    "steps": [{ "action": "read", "retries": 2 }],
                    "mode": "fast"
                }
            }),
            500,
        ));
        let req = DecisionRequest::new("Plan task", "gpt-5", WireProtocol::OpenAiResponses)
            .with_question("plan", DecisionQuestion::JsonSchema(schema.clone()));
        let ok = decide(&provider, req.clone(), DecisionOptions::new())
            .await
            .unwrap();
        assert_eq!(ok.get_json("plan").unwrap()["mode"], json!("fast"));

        // Invalid nested $ref field (`retries` exceeds maximum 5)
        provider.push_response(resp_with_json(
            &json!({
                "plan": {
                    "steps": [{ "action": "read", "retries": 9 }],
                    "mode": "fast"
                }
            }),
            500,
        ));
        let bad = decide(&provider, req, DecisionOptions::new())
            .await
            .unwrap_err();
        assert!(matches!(bad, DecisionError::InvalidOutput(ref m) if m.contains("maximum")));
    }

    #[tokio::test]
    async fn decide_hardened_schema_and_policy_checks_and_invalid_output_tracks_spend() {
        let provider = ScriptedProvider::new();

        // 1. Cyclic `$ref` inside `not` is caught pre-flight BEFORE calling provider.
        let cyclic_not = json!({ "not": { "$ref": "#" } });
        let req_cycle = DecisionRequest::new("ctx", "gpt-5", WireProtocol::OpenAiResponses)
            .with_question("q", DecisionQuestion::JsonSchema(cyclic_not));
        let err = decide(&provider, req_cycle, DecisionOptions::new())
            .await
            .unwrap_err();
        assert!(matches!(err, DecisionError::InvalidRequest(_)));
        assert!(provider.recorded_requests().is_empty());

        // 2. Dangling `$ref` and invalid `additionalItems` schema caught pre-flight.
        let dangling = json!({ "$ref": "#/$defs/DoesNotExist" });
        let req_dangling = DecisionRequest::new("ctx", "gpt-5", WireProtocol::OpenAiResponses)
            .with_question("q", DecisionQuestion::JsonSchema(dangling));
        assert!(matches!(
            decide(&provider, req_dangling, DecisionOptions::new())
                .await
                .unwrap_err(),
            DecisionError::InvalidRequest(_)
        ));
        let bad_add_items = json!({
            "type": "array",
            "items": [{ "type": "string" }],
            "additionalItems": { "$ref": "#/$defs/Missing" }
        });
        let req_add_items = DecisionRequest::new("ctx", "gpt-5", WireProtocol::OpenAiResponses)
            .with_question("q", DecisionQuestion::JsonSchema(bad_add_items));
        assert!(matches!(
            decide(&provider, req_add_items, DecisionOptions::new())
                .await
                .unwrap_err(),
            DecisionError::InvalidRequest(_)
        ));
        assert!(provider.recorded_requests().is_empty());

        // 3. Direct runtime schema validator propagates Faults through `not` (never fail-open!)
        // and enforces `MAX_SCHEMA_VALIDATION_NODES` against exponential combinator blowup.
        assert!(
            validate_against_schema(&json!({}), &json!({ "not": { "$ref": "#" } }), &json!(1))
                .is_err()
        );

        // Build a 25-level diamond DAG (2^25 > MAX_SCHEMA_VALIDATION_NODES if unchecked) inside `not`.
        let mut defs = serde_json::Map::new();
        defs.insert("leaf".to_owned(), json!({ "const": "never-matches" }));
        for i in (0..20).rev() {
            let child = if i == 19 {
                "#/$defs/leaf".to_owned()
            } else {
                format!("#/$defs/n{}", i + 1)
            };
            defs.insert(
                format!("n{i}"),
                json!({ "anyOf": [{ "$ref": child }, { "$ref": child }] }),
            );
        }
        let blowup_schema = json!({
            "$defs": defs,
            "not": { "$ref": "#/$defs/n0" }
        });
        let err_msg =
            validate_against_schema(&blowup_schema, &blowup_schema, &json!("ok")).unwrap_err();
        assert!(
            err_msg.contains("node budget"),
            "unexpected error: {err_msg}"
        );

        // 4. `build_response_format` rewrites `#/$defs/...` to `#/properties/<escaped>/$defs/...`.
        let mut qs = BTreeMap::new();
        qs.insert(
            "triage/v1~draft".to_owned(),
            DecisionQuestion::JsonSchema(json!({
                "$defs": { "Tag": { "type": "string" } },
                "type": "object",
                "properties": {
                    "tag": { "$ref": "#/$defs/Tag" },
                    "self": { "$ref": "#" }
                }
            })),
        );
        let fmt_json = build_response_format(&qs);
        let root_schema = &fmt_json["json_schema"]["schema"];
        let rewritten_tag =
            root_schema["properties"]["triage/v1~draft"]["properties"]["tag"]["$ref"]
                .as_str()
                .unwrap();
        assert_eq!(rewritten_tag, "#/properties/triage~1v1~0draft/$defs/Tag");
        assert!(
            root_schema
                .pointer(rewritten_tag.strip_prefix('#').unwrap())
                .is_some(),
            "rewritten pointer must resolve in response_format root schema"
        );
        let rewritten_self =
            root_schema["properties"]["triage/v1~draft"]["properties"]["self"]["$ref"]
                .as_str()
                .unwrap();
        assert_eq!(rewritten_self, "#/properties/triage~1v1~0draft");
        assert!(
            root_schema
                .pointer(rewritten_self.strip_prefix('#').unwrap())
                .is_some()
        );

        // 5. Empty allowlist and incompatible `provider_order` refused pre-call (0 stream calls).
        let empty_allow_req =
            DecisionRequest::new("ctx", "claude-sonnet-4-5", WireProtocol::AnthropicMessages)
                .with_question("ok", DecisionQuestion::Bool)
                .with_provider_policy(ProviderPolicy {
                    residency: ResidencyPolicy::enforced(RestrictedRegion::Us, Some(vec![])),
                    ..ProviderPolicy::default()
                });
        assert!(matches!(
            decide(&provider, empty_allow_req, DecisionOptions::new())
                .await
                .unwrap_err(),
            DecisionError::ResidencyRefused(_)
        ));
        assert!(provider.recorded_requests().is_empty());

        // 6. Unexpected extra keys in JSON response are rejected (`additionalProperties: false`).
        let ledger = Arc::new(SharedSpendLedger::new());
        let opts = DecisionOptions::new()
            .with_spend_ledger(Arc::clone(&ledger))
            .with_limits(BudgetLimits {
                hard_cost_cap: Some(MicroUsd::try_from_micros(900).unwrap()),
                ..BudgetLimits::default()
            });
        provider.push_response(resp_with_json(&json!({ "ok": true, "extra": 1 }), 500));
        let req_simple =
            DecisionRequest::new("ctx", "claude-sonnet-4-5", WireProtocol::AnthropicMessages)
                .with_question("ok", DecisionQuestion::Bool);
        let extra_err = decide(&provider, req_simple.clone(), opts.clone())
            .await
            .unwrap_err();
        assert!(matches!(extra_err, DecisionError::InvalidOutput(ref m) if m.contains("extra")));

        // Even though `InvalidOutput` failed, real spent cost (500) was charged to `ledger`!
        assert_eq!(ledger.totals().0, MicroUsd::try_from_micros(500).unwrap());

        // Second `InvalidOutput` spending 400 hits 900 -> refused cleanly with `BudgetExceeded` and
        // third attempt never even touches the provider.
        provider.push_response(resp_with_json(&json!({ "ok": "not_bool" }), 400));
        let hit_cap = decide(&provider, req_simple.clone(), opts.clone())
            .await
            .unwrap_err();
        assert!(matches!(hit_cap, DecisionError::BudgetExceeded { .. }));
        assert_eq!(ledger.totals().0, MicroUsd::try_from_micros(900).unwrap());

        let before_count = provider.recorded_requests().len();
        let blocked_pre = decide(&provider, req_simple, opts).await.unwrap_err();
        assert!(matches!(blocked_pre, DecisionError::BudgetExceeded { .. }));
        assert_eq!(provider.recorded_requests().len(), before_count);
    }

    #[tokio::test]
    async fn shared_spend_ledger_concurrent_reservations_enforce_cap_and_release_on_drop() {
        use tokio::sync::Barrier;

        let ledger = Arc::new(SharedSpendLedger::new());
        let cap = MicroUsd::try_from_micros(50_000).unwrap();
        let per_call = MicroUsd::try_from_micros(10_000).unwrap();
        let tasks = 32usize;
        let barrier = Arc::new(Barrier::new(tasks));

        let mut handles = Vec::with_capacity(tasks);
        for _ in 0..tasks {
            let ledger = Arc::clone(&ledger);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                ledger.try_reserve(per_call, cap)
            }));
        }

        let mut held = Vec::new();
        let mut rejected = 0usize;
        for h in handles {
            match h.await.unwrap() {
                Ok(res) => held.push(res),
                Err(SpendReservationError::BudgetExceeded { .. }) => rejected += 1,
                Err(other) => panic!("unexpected reservation error: {other}"),
            }
        }
        assert_eq!(held.len(), 5);
        assert_eq!(rejected, tasks - 5);
        assert_eq!(ledger.inflight_reserved(), cap);
        assert_eq!(ledger.remaining_budget(cap), MicroUsd::ZERO);

        // Active reservations block parallel `decide()` pre-call with zero provider requests.
        let provider = ScriptedProvider::new();
        let req = DecisionRequest::new("ctx", "claude-sonnet-4-5", WireProtocol::AnthropicMessages)
            .with_question("ok", DecisionQuestion::Bool);
        let opts = DecisionOptions::new()
            .with_spend_ledger(Arc::clone(&ledger))
            .with_limits(BudgetLimits {
                hard_cost_cap: Some(cap),
                ..BudgetLimits::default()
            });
        let blocked = decide(&provider, req.clone(), opts.clone())
            .await
            .expect_err("in-flight reservations must block decide()");
        assert!(matches!(blocked, DecisionError::BudgetExceeded { .. }));
        assert!(provider.recorded_requests().is_empty());

        // Drop 2 reservations (simulating failure/cancel) and settle 3 at 8_000 each.
        let r0 = held.pop().unwrap();
        let r1 = held.pop().unwrap();
        drop(r0);
        r1.release();
        for res in held {
            res.settle(MicroUsd::try_from_micros(8_000).unwrap(), 100);
        }
        assert_eq!(ledger.inflight_reserved(), MicroUsd::ZERO);
        assert_eq!(
            ledger.totals(),
            (MicroUsd::try_from_micros(24_000).unwrap(), 300)
        );
        assert_eq!(
            ledger.remaining_budget(cap),
            MicroUsd::try_from_micros(26_000).unwrap()
        );

        // Now `decide()` succeeds cleanly within remaining headroom.
        provider.push_response(resp_with_json(&json!({ "ok": true }), 1_000));
        let ok = decide(&provider, req, opts).await.unwrap();
        assert_eq!(ok.get_bool("ok"), Some(true));
        assert_eq!(
            ledger.totals().0,
            MicroUsd::try_from_micros(25_000).unwrap()
        );

        // Overflow fails closed.
        let overflow_ledger = Arc::new(SharedSpendLedger::new());
        overflow_ledger.sync_session_committed(MicroUsd::MAX, 0);
        let overflow_err = overflow_ledger
            .try_reserve(MicroUsd::try_from_micros(1).unwrap(), MicroUsd::MAX)
            .expect_err("overflow must fail closed");
        assert_eq!(overflow_err, SpendReservationError::ArithmeticOverflow);
        assert_eq!(
            overflow_ledger.remaining_budget(MicroUsd::MAX),
            MicroUsd::ZERO
        );
    }

    #[tokio::test]
    async fn decide_honors_optional_retry_policy_for_transient_errors_only() {
        use std::time::Duration;

        let req = DecisionRequest::new("ctx", "claude-sonnet-4-5", WireProtocol::AnthropicMessages)
            .with_question("ok", DecisionQuestion::Bool);

        // 1. Default options do not retry a 429.
        let p_default = ScriptedProvider::new();
        p_default.push_events(vec![StreamEvent::Error(ProviderError {
            kind: ProviderErrorKind::TransientRateLimit,
            http_status: Some(429),
            retry_after: Some(Duration::from_millis(1)),
            safe_message: "rate limited".to_owned(),
        })]);
        p_default.push_response(resp_with_json(&json!({ "ok": true }), 200));
        assert!(matches!(
            decide(&p_default, req.clone(), DecisionOptions::new())
                .await
                .unwrap_err(),
            DecisionError::Provider(ProviderError {
                kind: ProviderErrorKind::TransientRateLimit,
                ..
            })
        ));
        assert_eq!(p_default.recorded_requests().len(), 1);

        // 2. With RetryPolicy, 429 recovers and settles spend once.
        let ledger = Arc::new(SharedSpendLedger::new());
        let p_retry = ScriptedProvider::new();
        p_retry.push_events(vec![StreamEvent::Error(ProviderError {
            kind: ProviderErrorKind::TransientRateLimit,
            http_status: Some(429),
            retry_after: Some(Duration::from_millis(1)),
            safe_message: "rate limited".to_owned(),
        })]);
        p_retry.push_response(resp_with_json(&json!({ "ok": true }), 250));
        let retry_opts = DecisionOptions::new()
            .with_spend_ledger(Arc::clone(&ledger))
            .with_retry_policy(RetryPolicy::new(2).with_base_backoff(Duration::from_millis(1)));
        let res = decide(&p_retry, req.clone(), retry_opts.clone())
            .await
            .unwrap();
        assert_eq!(res.get_bool("ok"), Some(true));
        assert_eq!(p_retry.recorded_requests().len(), 2);
        assert_eq!(ledger.totals().0, MicroUsd::try_from_micros(250).unwrap());

        // 3. Fatal 401 is never retried even when retry_policy is configured.
        let p_auth = ScriptedProvider::new();
        p_auth.push_events(vec![StreamEvent::Error(ProviderError {
            kind: ProviderErrorKind::FatalAuthOrCredit,
            http_status: Some(401),
            retry_after: None,
            safe_message: "bad key".to_owned(),
        })]);
        p_auth.push_response(resp_with_json(&json!({ "ok": true }), 100));
        assert!(matches!(
            decide(&p_auth, req, retry_opts).await.unwrap_err(),
            DecisionError::Provider(ProviderError {
                kind: ProviderErrorKind::FatalAuthOrCredit,
                ..
            })
        ));
        assert_eq!(p_auth.recorded_requests().len(), 1);
    }
}
