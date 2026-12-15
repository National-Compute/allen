//! Leaf domain vocabulary, validated boundary primitives, finite state machines,
//! integer money/pricing primitives, and wire contracts for Allen.
//!
//! `allen-types` is the dependency-free root crate of the Allen Open Agent
//! Infrastructure Standard. It compiles with `#![forbid(unsafe_code)]`, performs no
//! filesystem, network, or database I/O, depends on no async runtime or internal
//! workspace crate, and compiles cleanly for `wasm32-unknown-unknown`.
//!
//! # Module Map
//!
//! | Module | Responsibility |
//! | --- | --- |
//! | [`ids`] | Validated multi-tenant string identifiers ([`ids::TenantId`], [`ids::SessionId`], [`ids::RunId`], [`ids::CommandId`], [`ids::EntryId`], [`ids::EffectId`], [`ids::ModelId`], [`ids::ProviderId`]), [`ids::OwnerFence`], [`ids::SessionRevision`], and [`ids::ScopeEpochs`]. |
//! | [`secret`] | Zero-dependency redacted [`secret::SecretString`] wrapper (`Debug`/`Display` emit `"[REDACTED]"`, never implements `Serialize`). |
//! | [`text`] | Shared pure [`text::hex_lower`], [`text::sha256_hex`], and UTF-8 boundary [`text::truncate_utf8_prefix`] helpers. |
//! | [`time`] | Strictly positive [`time::PositiveDuration`] wrapper for timeouts, retry intervals, and lease TTLs. |
//! | [`http`] | Validated [`http::HttpUrl`], CRLF/NUL-safe [`http::HeaderPair`], and [`http::HttpTimeouts`]. |
//! | [`money`] | Checked integer [`money::MicroUsd`], [`money::BasisPoints`], [`money::TokenUsage`], [`money::UsageView`], [`money::ModelPricing`], [`money::PricingCatalog`], [`money::SpendCategory`], and [`money::BillingClass`]. |
//! | [`residency`] | Jurisdictional [`residency::ResidencyPolicy`], [`residency::ProviderPolicy`], [`residency::ProviderRegistry`], and [`residency::CachePolicy`]. |
//! | [`tool`] | Model-visible [`tool::ToolDeclaration`] schema and deterministic `schema_sha256` digest. |
//! | [`lifecycle`] | Session lifecycle FSM ([`lifecycle::transition_session_lifecycle`]), [`lifecycle::classify_submit`], and [`lifecycle::CommandSettlement`]. |
//! | [`journal`] | Crash-recoverable external effect journal FSM ([`journal::transition_effect`]) and [`journal::EffectRecord`]. |
//! | [`session`] | Durable session-tree entries, multimodal [`session::ContentBlock`] values, typed [`session::SessionCommand`] payloads, and [`session::RunStatus`]. |
//! | [`prelude`] | Convenience re-exports of the primary leaf types. |
//!
//! # Feature Flags
//!
//! - `schemars` (optional): Derives `schemars::JsonSchema` on public wire types
//!   for client SDK and schema generation.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod http;
pub mod ids;
pub mod journal;
pub mod lifecycle;
pub mod money;
pub mod prelude;
pub mod residency;
pub mod secret;
pub mod session;
pub mod text;
pub mod time;
pub mod tool;
