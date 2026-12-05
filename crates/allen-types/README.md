# `allen-types`

Layer 0 leaf domain vocabulary, validated boundary primitives, deterministic finite state machines (`SessionLifecycleMachine`, `EffectMachine`), checked integer money/pricing primitives, and residency/tool schemas for the [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md).

- **Boundary:** `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero Tokio/SQL/HTTP/network I/O, zero internal workspace dependencies, `wasm32-unknown-unknown`-ready.
- **Specification:** [Layer 0 — Pure Domain Core & Policy](https://github.com/National-Compute/allen/blob/main/docs/standard/layer-0-core.md)
- **Modules:** `ids`, `secret`, `text`, `time`, `http`, `money`, `residency`, `tool`, `session`, `lifecycle`, `journal`, `prelude`.
- **Feature:** `schemars` (optional) derives `schemars::JsonSchema` on public wire contracts.
- **License:** Dual-licensed under [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT) OR [Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE)

## Verification

```sh
cargo test -p allen-types --all-features
cargo check -p allen-types --target wasm32-unknown-unknown
```
