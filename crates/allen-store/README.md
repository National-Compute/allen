# `allen-store`

Layer 1 storage-agnostic persistence typeclass (`AgentStore`), `InMemoryStore`, and shared backend conformance suites for the [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md).

- **Boundary:** `#![forbid(unsafe_code)]`, zero SQL drivers, zero filesystem I/O.
- **Specification:** [Layer 1 — Atomic Persistence](https://github.com/National-Compute/allen/blob/main/docs/standard/layer-1-store.md)
- **License:** Dual-licensed under [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT) OR [Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE)

## Traits & Implementations

- `LeaseStore`: On-demand interactive session leasing (`acquire_session_lease`), multi-replica pull queues (`enqueue_run`, `claim_queued_run`), heartbeat renewal (`renew_lease`), terminal settlement (`finish_run`), and crash recovery (`recover_expired_run`).
- `CommandStore`: Idempotent `CommandId` receipt lookups (`lookup_receipt`), single-transaction `commit_step`, and effect inspection (`list_unknown_effects`, `list_claimed_effects`).
- `SessionStore`: Session creation and root-to-leaf branch loading with cycle detection (`load_branch`).
- `SpendStore`: Checked integer `MicroUsd` queries (`sum_spend_since`, `sum_run_spend`).
- `AgentStore`: Blanket supertrait unifying all four sub-traits.
- `InMemoryStore`: Reference implementation for single-shot CLI runs and offline tests.
- `conformance::{run_all, run_concurrency}`: Shared backend invariant and race suites run identically against `InMemoryStore`, `SqliteAgentStore`, and external custom backends.

## Verification

```sh
cargo test -p allen-store --all-features
```

`ChildJobStore` is an optional extension, not a new requirement for
`AgentStore` implementations. Native child creation is atomic: the immutable
dispatch descriptor, scoped child session and queued run are committed
together; matching replay reuses the run, and conflicting bindings or parent
backpressure reject without partial writes. Reserved child pools cannot be
populated through the legacy enqueue API. Terminal transitions atomically
append scoped result events. Acknowledgment and wake reservation use atomic
backend operations and explicit identity checks. The in-memory implementation
provides process-local semantics; durable restart recovery requires a
persistent implementation.
