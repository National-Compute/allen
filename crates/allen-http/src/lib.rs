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
//! - `pool` (re-exported at crate root) — Connection pooling, `TransportMode`, `HttpVersion`,
//!   and per-phase [`RequestTimings`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod client;
pub mod egress;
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
pub use pool::{HttpVersion, RequestTimings, TransportMode, clear_http_connection_pool};
