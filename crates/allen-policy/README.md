# `allen-policy`

Pure `wasm32`-ready governance, 7x7 separation-of-duties policy gates, monotonic `PolicyCeiling::narrow`, checked `MicroUsd` spend guardrails, and chat-completions request-policy codec & request/settlement hook contracts (`policy_codec`) for the [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md).

- **Boundary:** `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, depends only on [`allen-types`](https://crates.io/crates/allen-types), zero Tokio/SQL/HTTP I/O, compiles cleanly for `wasm32-unknown-unknown`.
- **Specification:** [Layer 0 — Pure Domain Core & Policy](https://github.com/National-Compute/allen/blob/main/docs/standard/layer-0-core.md)
- **Modules:** `policy`, `spend`, `policy_codec`, `prelude`.
- **Feature:** `schemars` (optional) derives `schemars::JsonSchema` on guardrail wire types and enables `allen-types/schemars`.
- **License:** Dual-licensed under [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT) OR [Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE)

## Verification

```sh
cargo test -p allen-policy --all-features
cargo check -p allen-policy --target wasm32-unknown-unknown
```

Consumers that require a monotonic delegation proof can query
`PolicyGate::effective_ceiling`. The static gate returns its effective
ceiling. External gate implementations default to no exposed ceiling; the
queued-child typed delegation tool rejects such a gate rather than assuming
a wider host configuration is authorized.
