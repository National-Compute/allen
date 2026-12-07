# `allen-http`

HTTP/1.1 + HTTP/2 + `rustls` (`aws-lc-rs`, post-quantum `X25519MLKEM768`) connection-pooled transport plumbing, `CONNECT` proxy support, and SSRF-hardened outbound HTTP client for the [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md).

- **Boundary:** `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, depends only on [`allen-types`](https://crates.io/crates/allen-types) plus Tokio/`hyper`/`rustls`/`httparse`/`url`/`base64`, zero LLM dialect or persistence dependencies.
- **Specification:** [Layer 1 — Persistence, Transport & Protocol](https://github.com/National-Compute/allen/blob/main/docs/standard/layer-1-store.md)
- **Modules:** `client` (`open_http_stream_classified`, `open_http_stream_classified_with_proxy`, `open_http_stream_with_mode`, `send_http_request`, `HttpBodyError`, `HttpResponseStream`, `HttpProxyConfig`, `ProxyEnv`, `install_default_tls_provider`), `egress` (`safe_http_request`, `validate_public_http_url`, `is_public_ip`, `EgressPolicy`, `PublicUrlError`, `SafeHttpConfig`, `SafeHttpError`, `SafeHttpResponse`, `HttpMethod`), `grants` (origin-pinned write-only `CredentialGrant`, `GrantName`, `GrantKind`, `OriginPattern`, `GrantAllowPolicy`, `GrantPolicy`, `CredentialGrantStore`, `InMemoryGrantStore`, `GrantedHttpRequest`, `GrantError`, `MIN_GRANT_SECRET_LEN`, `granted_http_request` with `Accept-Encoding: identity`, compressed response rejection, cross-origin redirect blocking, and raw/`%XX`/Base64/JSON-`\/`/`Basic` response secret scrubbing), and crate-root timing/pool exports (`RequestTimings`, `TransportMode`, `HttpVersion`, `clear_http_connection_pool`).
- **Features & Observability:** Core HTTP/TLS/pool/SSRF paths emit structured `tracing` spans (`allen_http.*`). Optional `tracy` feature enables `tracing-tracy` support (`ondemand`, localhost-only) for the `transport_bench` example and downstream profilers.
- **License:** Dual-licensed under [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT) OR [Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE)

## Verification

```sh
cargo test -p allen-http --all-features
```
