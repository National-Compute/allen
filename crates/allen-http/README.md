# `allen-http`

HTTP/1.1 + `rustls` transport plumbing, `CONNECT` proxy support, and SSRF-hardened outbound HTTP client for the [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md).

- **Boundary:** `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, depends only on [`allen-types`](https://crates.io/crates/allen-types) plus Tokio/`hyper`/`rustls`/`httparse`/`url`/`base64`, zero LLM dialect or persistence dependencies.
- **Specification:** [Layer 1 — Persistence, Transport & Protocol](https://github.com/National-Compute/allen/blob/main/docs/standard/layer-1-store.md)
- **Modules:** `client` (`open_http_stream_classified`, `open_http_stream_classified_with_proxy`, `send_http_request`, `HttpResponseStream`, `HttpProxyConfig`, `ProxyEnv`, `install_default_tls_provider`), `egress` (`safe_http_request`, `is_public_ip`, `EgressPolicy`, `SafeHttpConfig`, `SafeHttpError`, `SafeHttpResponse`, `HttpMethod`).
- **License:** Dual-licensed under [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT) OR [Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE)

## Verification

```sh
cargo test -p allen-http --all-features
```
