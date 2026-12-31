# Allen Open Agent Infrastructure Standard

Allen defines a modular, zero-`unsafe` Rust foundation for durable, policy-gated AI agent systems. All **11 crates** across Layers 0–4 live under [`crates/`](../../crates/) under dual `MIT OR Apache-2.0` licensing, with automated dependency isolation, deterministic state machines, checked integer spend accounting, and shared backend conformance suites.

## Design Goals

1. **Deterministic pure core & policy:** Domain vocabulary, validated IDs, `SecretString`, UTF-8/hex helpers (`allen_types::text`), `PositiveDuration`, `MicroUsd` money math, `SessionLifecycleMachine`, and `EffectMachine` live in `allen-types` (zero internal workspace dependencies), while separation-of-duties `PolicyGate`, spend guardrails, and pure `policy_codec` request rewriting live in `allen-policy`. Both compile cleanly to `wasm32-unknown-unknown` with zero async runtime, zero I/O, zero system clock reads, and zero SQL dependencies.
2. **Atomic durability without lock contention:** `allen-store` defines the storage-agnostic `AgentStore` supertrait (`LeaseStore + CommandStore + SessionStore + SpendStore`) and atomic `StepCommit` semantics fenced by `OwnerFence` and optimistic `SessionRevision` CAS. `InMemoryStore` and `SqliteAgentStore` pass the identical conformance and concurrency suites.
3. **Hardened network transport & generic wire protocol:** `allen-http` provides a shared `hyper` v1 connection-pooled HTTP/1.1 + HTTP/2 + `rustls` (`aws-lc-rs`, post-quantum `X25519MLKEM768`) client, per-phase `RequestTimings`, typed errors (`HttpBodyError`, `PublicUrlError`), `CONNECT` proxy support, and SSRF-hardened outbound egress (`is_public_ip`, `EgressPolicy`). `allen-protocol` supplies closed core session wire contracts (`Fact`, `FactKind`, `Delta`, `Snapshot`, `CommandEnvelope`) and generic `Request<Ext>` / `Response<Ext>` / `ProtocolSchema<ExtReq, ExtRes>` extension envelopes.
4. **Multi-dialect model transports & isolated credentials:** `allen-model` abstracts five LLM wire dialects, prompt caching, and US/ZDR residency enforcement, while `allen-credentials` isolates workstation/profile `0600` stores and OAuth expiry-skew refresh behind `CredentialProvider`.
5. **Headless durable runtime, client-agnostic harness, and opt-in profiling:** `allen-runtime` drives interactive command streams and batch runs with crash recovery, live mid-turn steer/follow-up/priority-stop canceling, generic `Tool`/`TypedTool`/`ToolRegistry` abstractions, composable `RuntimeHook`/`UsageMetricsSink` traits, SSRF web tools, Harbor ATIF-v1.8 export, and structured `tracing` spans (with opt-in `profiling` subscriber setup and `tracy` zone capture); `allen-harness` supplies static prompt catalogs, tool-accurate prompt assembly, shell/path approval guards, `SkillWorkspace`-confined recursive skills, `AskTool`/`TodoTool`, native HTTP/stdio MCP, settings CAS, model catalog sync, and Git/GitHub tools.
6. **High-level fluent Layer 4 SDK (`allen-agent`):** Wraps `allen-runtime` and `allen-harness` into `Agent::builder()`, `Agent`, and `AgentSession` with workspace-confined Pi-style coding tools (`read`, `write`, `edit`, `bash`), cache-stable system prompts loading bounded root `AGENTS.md`/`CLAUDE.md`, `InMemoryStore` by default (zero SQLite, opt-in `sqlite`), and pause/resume guard approvals (`StopReason::AwaitingApproval`).

## Layered Architecture (11 Crates across Layers 0–4)

```mermaid
flowchart TB
    subgraph L4["Layer 4 — High-Level Agent SDK"]
        Agent["allen-agent (Agent/AgentBuilder/AgentSession, WorkspaceFs coding tools, Pi prompt, GuardApprovalHook pauses, optional queued child coordinator)"]
    end

    subgraph L3["Layer 3 — Headless Runtime & Client-Agnostic Harness"]
        Harness["allen-harness (prompts, GuardApprovalHook, SkillWorkspace skills, ask/todo, MCP, git tools, settings)"]
        Runtime["allen-runtime (SessionRuntime, turn_fsm, Tool/ToolRegistry, UsageMetricsSink, web_tools, ATIF)"]
    end

    subgraph L2["Layer 2 — Model Transports & Credentials"]
        Credentials["allen-credentials (LayeredCredentialProvider, AuthFileStore, OAuthRefresher)"]
        Model["allen-model (5 wire protocols, residency/ZDR, offline/live ModelCatalog)"]
    end

    subgraph L1["Layer 1 — Persistence, Wire Transport & Protocol"]
        Sqlite["allen-store-sqlite (SqliteAgentStore, optional durable sessions_index)"]
        Store["allen-store (AgentStore typeclass, optional ChildJobStore, InMemoryStore, conformance)"]
        Http["allen-http (HTTP/1.1 + HTTP/2 + rustls pool, CONNECT proxy, SSRF egress)"]
        Protocol["allen-protocol (ProtocolSchema<ExtReq, ExtRes>, Request/Response<Ext>, Fact/Delta, admission)"]
    end

    subgraph L0["Layer 0 — Pure Core & Policy (wasm32-ready, zero I/O, zero Tokio, zero SQL)"]
        Policy["allen-policy (7x7 ExecutionRole, PolicyCeiling, spend guardrails, policy_codec)"]
        Types["allen-types (ids, secret, time, http, money, residency, tool, lifecycle, journal, session)"]
    end

    Agent --> Harness & Runtime & Credentials & Model & Store & Policy & Http & Types
    Agent -. "sqlite" .-> Sqlite
    Harness --> Runtime & Credentials & Model & Protocol & Policy & Http & Types
    Runtime --> Store & Model & Policy & Http & Types
    Credentials --> Model & Http & Types
    Model -. "http (default)" .-> Http
    Model --> Types
    Sqlite --> Store & Types
    Sqlite -. "durable" .-> Protocol
    Store --> Types
    Http --> Types
    Protocol --> Types
    Policy --> Types
```

Host applications supply concrete persistence backends, specialized execution sandboxes, product-specific session actors, or OpenTelemetry exporters through the traits in `allen-store`, `allen-runtime`, and `allen-harness` without modifying the core workspace crates.

## Specification Index

| Document | Layer | Crates Covered | Scope |
| --- | --- | --- | --- |
| [Layer 0 — Pure Core & Policy](layer-0-core.md) | Layer 0 | `allen-types`, `allen-policy` | Validated IDs, `SecretString`, `PositiveDuration`, `MicroUsd` checked arithmetic & guardrails, `SessionLifecycleMachine`, `EffectMachine`, `ExecutionRole` 7x7 separation of duties, `PolicyCeiling::narrow`, and `wasm32`-ready `policy_codec` |
| [Layer 1 — Persistence, Transport & Protocol](layer-1-store.md) | Layer 1 | `allen-store`, `allen-store-sqlite`, `allen-http`, `allen-protocol` | `AgentStore` supertrait, atomic `StepCommit`, `OwnerFence` fencing, CAS, SQLite single-actor model & `durable` index, SSRF-guarded HTTP/TLS, and generic `ProtocolSchema` wire contracts |
| [Layer 2 — Model Transport & Credentials](layer-2-model.md) | Layer 2 | `allen-model`, `allen-credentials` | Five-dialect incremental LLM streaming, ZDR/US residency enforcement, prompt caching, `/models` discovery, `LayeredCredentialProvider`, `0600` file stores, and OAuth refresh |
| [Layer 3 & 4 — Headless Runtime, Harness & Agent SDK](layer-3-runtime-harness.md) | Layer 3–4 | `allen-runtime`, `allen-harness`, `allen-agent` | `SessionRuntime` interactive/batch engine, `turn_fsm`, crash recovery, `Tool`/`ToolRegistry`, `RuntimeHook`/`UsageMetricsSink`, Harbor ATIF-v1.8 export, prompts, approval guards, `SkillWorkspace`, MCP, settings CAS, Git tools, and `allen-agent` |
| [Conformance & Security](conformance-and-security.md) | Cross-cutting | All 11 crates | Threat model, security invariant matrix, automated boundary verification (`scripts/check-boundaries.sh`), `wasm32-unknown-unknown` purity checks, MSRV & publishing checklist |

## Crate & Feature Matrix

All 11 crates enforce `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, `warnings = "deny"`, `edition = "2024"`, `rust-version = "1.94"`, and `license = "MIT OR Apache-2.0"`.

| Layer | Crate | README | Optional Features | Default Features |
| --- | --- | --- | --- | --- |
| L0 | `allen-types` | [crates/allen-types/README.md](../../crates/allen-types/README.md) | `schemars` | none |
| L0 | `allen-policy` | [crates/allen-policy/README.md](../../crates/allen-policy/README.md) | `schemars` | none |
| L1 | `allen-store` | [crates/allen-store/README.md](../../crates/allen-store/README.md) | `conformance` | none |
| L1 | `allen-store-sqlite` | [crates/allen-store-sqlite/README.md](../../crates/allen-store-sqlite/README.md) | `durable` | none |
| L1 | `allen-http` | [crates/allen-http/README.md](../../crates/allen-http/README.md) | `tracy` | none |
| L1 | `allen-protocol` | [crates/allen-protocol/README.md](../../crates/allen-protocol/README.md) | `schemars` | none |
| L2 | `allen-model` | [crates/allen-model/README.md](../../crates/allen-model/README.md) | `http` | `http` |
| L2 | `allen-credentials` | [crates/allen-credentials/README.md](../../crates/allen-credentials/README.md) | none | none |
| L3 | `allen-runtime` | [crates/allen-runtime/README.md](../../crates/allen-runtime/README.md) | `profiling`, `schemars`, `tracy` | none |
| L3b | `allen-harness` | [crates/allen-harness/README.md](../../crates/allen-harness/README.md) | `profiling`, `schemars`, `tracy` | none |
| L4 | `allen-agent` | [crates/allen-agent/README.md](../../crates/allen-agent/README.md) | `coding-tools`, `sqlite`, `profiling`, `tracy` | `coding-tools` |

## Versioning & Wire Compatibility

- Every public wire type in `allen-types`, `allen-policy`, `allen-protocol`, and `allen-runtime` events/FSM is locked by golden JSON and schema tests.
- SQL migrations in `allen-store-sqlite` are strictly append-only and SHA-256 checksummed on startup; drifted databases fail closed with `StoreError::SchemaDrift`.
- Any breaking wire-format, migration, or trait contract change increments the crate major/minor version according to SemVer.
