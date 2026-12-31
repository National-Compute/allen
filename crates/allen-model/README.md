# `allen-model`

Headless LLM wire protocols, multi-protocol incremental SSE transports, residency/ZDR/caching contracts, and provider `ModelCatalog` for the [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md).

- **Boundary:** `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, depends on [`allen-types`](https://crates.io/crates/allen-types) (and [`allen-http`](https://crates.io/crates/allen-http) under the default `http` feature), zero `allen-policy`, zero SQL, zero local FS, zero desktop OAuth.
- **Specification:** [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md)
- **Companion crates:** Pure request rewriting (`policy_codec`) lives in [`allen-policy`](https://crates.io/crates/allen-policy); HTTP transport and egress filtering live in [`allen-http`](https://crates.io/crates/allen-http).
- **Features:**
  - `http` (default): Enables `MultiProtocolHttpProvider`, `RetryingModelProvider`, `collect_completion`, `OpenAiCompatHttpProvider`, `ScriptedProvider`, `ModelProvider`, `CredentialProvider`, and `catalog::fetch_provider_models` over `allen-http`.
  - `--no-default-features`: Exposes the zero-I/O provider contracts, `WireProtocol`, `RetryPolicy`, and offline catalog parsers (`wasm32-unknown-unknown`-ready).
- [`catalog`](https://docs.rs/allen-model) (`builtin_fallback_models`, `filter_openrouter_catalog_for_query`, `OPENROUTER_PARETO_DEFAULT_MODEL_IDS`) and `--no-default-features` (`wasm32-unknown-unknown`-ready).
- **License:** `MIT OR Apache-2.0` ([Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE), [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT))

## Verification

```sh
cargo test -p allen-model --all-features
cargo test -p allen-model --no-default-features
cargo check -p allen-model --no-default-features --target wasm32-unknown-unknown
```

Explicit unknown, refusal, cancelled or incomplete provider finish metadata
is normalized to an aborted response, not a natural stop. Output-limit
metadata remains Length. Available text is preserved for review; an SSE
termination marker alone does not establish a complete answer. Chat
Completions and Google responses with structured tool calls and no finish
reason remain ToolUse; explicit unknown or filtered outcomes do not execute
those calls.
