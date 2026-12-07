//! HTTP/1.1 + HTTP/2 + `rustls` (`aws-lc-rs`) transport streams, connection pooling,
//! `CONNECT` proxy support, and SSRF-hardened outbound web requests for Allen.
//!
//! `allen-http` owns the Layer 1 network transport boundary with `#![forbid(unsafe_code)]`,
//! depending only on [`allen_types`] and async socket/TLS crates. LLM providers
//! (`allen-model`), the loopback gateway (`allen-gateway`), web tools (`allen-runtime`),
//! and MCP clients (`allen-harness`) share this single HTTP/TLS implementation.
//!
//! # Modules
//!
//! - [`client`] — Streaming HTTP/1.1 + HTTP/2 + `rustls` client (`open_http_stream_classified`,
//!   `open_http_stream_classified_with_proxy`, `open_http_stream_with_mode`,
//!   `send_http_request`, `HttpResponseStream`, `HttpProxyConfig`, `ProxyEnv`,
//!   `install_default_tls_provider`).
//! - [`egress`] — SSRF-hardened egress client (`safe_http_request`, `is_public_ip`,
//!   `EgressPolicy`, `SafeHttpConfig`, `SafeHttpError`, `SafeHttpResponse`, `HttpMethod`).
//! - [`grants`] — Origin-pinned write-only HTTP credential grants (`CredentialGrant`,
//!   `CredentialGrantStore`, `InMemoryGrantStore`, `granted_http_request`) with response
//!   secret scrubbing.
//! - `pool` (re-exported at crate root) — Connection pooling, `TransportMode`, `HttpVersion`,
//!   and per-phase [`RequestTimings`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod client;
pub mod egress;
pub mod grants;
mod pool;

pub use client::{
    HttpBodyError, HttpProxyConfig, HttpResponseParts, HttpResponseStream, HttpStreamError,
    ProxyEnv, install_default_tls_provider, open_http_stream_classified,
    open_http_stream_classified_with_proxy, open_http_stream_with_mode,
    open_http_stream_with_timeouts, send_http_request,
};
pub use egress::{
    EgressPolicy, HttpMethod, InvalidHttpMethodError, PublicUrlError, SafeHttpConfig,
    SafeHttpError, SafeHttpResponse, is_forbidden_hostname, is_public_ip, safe_http_request,
    validate_public_http_url,
};
pub use grants::{
    CredentialGrant, CredentialGrantStore, GrantAllowPolicy, GrantError, GrantFuture, GrantKind,
    GrantName, GrantPolicy, GrantedHttpRequest, InMemoryGrantStore, MAX_CALLER_ID_LEN,
    MAX_GRANT_NAME_LEN, MAX_GRANT_ORIGINS, MIN_GRANT_SECRET_LEN, OriginPattern,
    granted_http_request,
};
pub use pool::{HttpVersion, RequestTimings, TransportMode, clear_http_connection_pool};

/// Builds a `tracing-tracy` subscriber layer when `allen-http` is compiled with `--features tracy`.
#[cfg(feature = "tracy")]
#[cfg_attr(docsrs, doc(cfg(feature = "tracy")))]
#[must_use]
pub fn tracy_layer() -> tracing_tracy::TracyLayer {
    tracing_tracy::TracyLayer::default()
}

/// Emits a primary Tracy continuous frame mark if a Tracy client is running.
#[cfg(feature = "tracy")]
#[cfg_attr(docsrs, doc(cfg(feature = "tracy")))]
#[inline]
pub fn tracy_frame_mark() {
    if let Some(client) = tracing_tracy::client::Client::running() {
        client.frame_mark();
    }
}

/// Returns `true` when `allen-http` is built with `tracy` and an external Tracy profiler is
/// connected.
#[cfg(feature = "tracy")]
#[cfg_attr(docsrs, doc(cfg(feature = "tracy")))]
#[must_use]
#[inline]
pub fn is_tracy_connected() -> bool {
    tracing_tracy::client::Client::is_connected()
}
