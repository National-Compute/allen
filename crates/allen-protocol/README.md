# `allen-protocol`

Pure wire contracts, generic protocol envelopes, command admission preflight, delta validation, and session authority port traits shared across Allen host and client crates.

- **Boundary:** `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, depends only on [`allen-types`](https://crates.io/crates/allen-types), zero async runtime (`tokio`), zero SQL drivers, zero HTTP servers, zero filesystem I/O, `wasm32-unknown-unknown`-ready.
- **Specification:** [Layer 1 — Persistence, Transport & Protocol](https://github.com/National-Compute/allen/blob/main/docs/standard/layer-1-store.md)
- **License:** Dual-licensed under [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT) OR [Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE)

## Modules

- `contracts`: Closed wire vocabulary (`Fact`, `FactKind`, `Delta`, `Snapshot`, `CommandEnvelope`, `Counter`, `Digest`, `WireCommandReceipt`).
- `protocol`: Generic socket/HTTP RPC envelopes (`Request<Ext>`, `Response<Ext>`, `ProtocolSchema<ExtReq, ExtRes>`, `protocol_schema()`, `protocol_schema_for()`).
- `admission`: `AuthenticatedClient`, `CurrentAuthority`, and `preflight`.
- `authority`: `SessionState`, `SessionAuthorityPort`, `project_core_entry`, `project_history_entry`, capability derivation.
- `clients`: Pure client subscription helpers (`reconnect`, `validate_delta`).
- `chat_upload`, `workspace_browse`, `native_authority`, `native_console`, `native_history`: Typed upload, descriptor browsing, native console, and history pagination contracts.

## Features

- `default` (empty): Pure serde wire types with zero JSON Schema dependencies.
- `schemars`: Derives `schemars::JsonSchema` on `ProtocolSchema`, `Fact`, `Request`, `Response`, and supporting contracts for TypeScript and client schema generation.

## Verification

```sh
cargo test -p allen-protocol --all-features
cargo check -p allen-protocol --all-features --target wasm32-unknown-unknown
```
