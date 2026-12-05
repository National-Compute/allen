//! Pure `wasm32`-ready separation-of-duties policy gates, spend guardrails, and
//! chat-completions request-policy codec for Allen.
//!
//! `allen-policy` depends exclusively on [`allen_types`], performs zero filesystem,
//! network, clock, or database I/O, enforces `#![forbid(unsafe_code)]`, and
//! compiles cleanly for `wasm32-unknown-unknown`.
//!
//! # Module Map
//!
//! | Module | Responsibility |
//! | --- | --- |
//! | [`policy`] | Three-way separation of duties ([`policy::ExecutionRole`]), monotonic [`policy::PolicyCeiling`] narrowing, unforgeable [`policy::Permit`] verification, [`policy::CampaignGrant`], and [`policy::FrozenQualification`]. |
//! | [`spend`] | [`spend::BudgetLimits`], [`spend::BudgetSnapshot`], conservative model-family pricing, sub-floor bypass rejection, and multi-scope spend guardrails. |
//! | [`policy_codec`] | Pure chat-completions request validation/rewriting (preserving lone UTF-16 surrogates), `RequestHook`/`SettlementHook` contracts, and JSON/SSE metadata extraction. |
//! | [`prelude`] | Convenience re-exports of the primary policy, guardrail, and codec types. |
//!
//! # Feature Flags
//!
//! - `schemars` (optional): Derives `schemars::JsonSchema` on spend guardrail wire types and enables `allen-types/schemars`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod policy;
pub mod policy_codec;
pub mod prelude;
pub mod spend;
