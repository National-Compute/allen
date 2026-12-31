# `allen-store-sqlite`

Local single-node SQLite backend implementing [`allen-store::AgentStore`](https://crates.io/crates/allen-store) for the [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md).

- **Boundary:** `#![forbid(unsafe_code)]`, single-owner Tokio actor over `sqlx` SQLite (`BEGIN IMMEDIATE`, `PRAGMA synchronous = FULL`, optional `WAL`).
- **Specification:** [Layer 1 — Atomic Persistence](https://github.com/National-Compute/allen/blob/main/docs/standard/layer-1-store.md)
- **License:** Dual-licensed under [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT) OR [Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE)

## Guarantees

- Serializes all writes through one Tokio actor over a bounded `mpsc` channel, preventing `SQLITE_BUSY` write contention.
- Executes every `commit_step` inside `BEGIN IMMEDIATE` with atomic rollback on `StaleFence`, `RevisionConflict`, `TenantMismatch`, `IllegalTransition`, or `DuplicateIdempotencyKey`.
- Verifies SHA-256 checksums of append-only SQL migrations on startup and fails closed with `StoreError::SchemaDrift`.
- Passes `allen_store::conformance::{run_all, run_concurrency}`, simulated process-restart durability tests, corrupt JSON payload tests, and multi-tenant interleaving stress tests.

## Verification

```sh
cargo test -p allen-store-sqlite --all-features
```

The optional `ChildJobStore` implementation uses the same native run and
session tables. Migration 0002 adds scoped terminal-result receipts with
wake reservation and acknowledgment; creation, settlement, cancellation and
receipt mutations use atomic transactions. This is only used by explicit
child coordinators, and does not start a worker service or replay ambiguous
in-flight inference.
