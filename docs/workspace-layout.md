# Workspace Layout

Allen splits across 11 crates in Layers 0–4 so host applications can adopt the fluent Layer 4 `allen-agent` SDK or compose pure core and policy primitives, storage, model transports, or runtime orchestration independently. Every crate under [`crates/`](../crates/) enforces `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, `warnings = "deny"`, Rust edition `2024`, and MSRV `1.94`.

## Dependency Graph

Dependencies flow strictly downward from Layer 4 to Layer 0, verified automatically by [`scripts/check-boundaries.sh`](../scripts/check-boundaries.sh):

```mermaid
flowchart TB
    subgraph L4["Layer 4 — Fluent Agent SDK"]
        Agent["allen-agent (Agent/AgentBuilder/AgentSession, decide, WorkspaceFs coding tools, Pi prompt, GuardApprovalHook, optional queued child coordinator)"]
    end

    subgraph L3["Layer 3 — Headless Runtime & Client-Agnostic Harness"]
        Harness["allen-harness (prompts, GuardApprovalHook, SkillWorkspace, ask/todo, MCP, git, settings)"]
        Runtime["allen-runtime (SessionRuntime, turn_fsm, decide, Tool/ToolRegistry, RuntimeHook, web_tools, ATIF)"]
    end

    subgraph L2["Layer 2 — Model Transports & Credentials"]
        Credentials["allen-credentials (LayeredCredentialProvider, AuthFileStore, OAuthRefresher, grant loader)"]
        Model["allen-model (5 wire dialects, residency/ZDR, ModelCatalog)"]
    end

    subgraph L1["Layer 1 — Persistence, Wire Transport & Protocol"]
        Sqlite["allen-store-sqlite (SqliteAgentStore, optional durable sessions_index)"]
        Store["allen-store (AgentStore typeclass, optional ChildJobStore, InMemoryStore, conformance)"]
        Http["allen-http (HTTP/1.1 + HTTP/2 + rustls pool, CONNECT proxy, SSRF egress, CredentialGrant)"]
        Protocol["allen-protocol (ProtocolSchema<ExtReq, ExtRes>, Request/Response<Ext>, Fact/Delta)"]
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

## Crates

| Layer | Crate | Role | Features | Specification |
| --- | --- | --- | --- | --- |
| Layer 0 | [`allen-types`](../crates/allen-types/README.md) | Validated IDs, `SecretString`, `text` UTF-8/hex helpers, `PositiveDuration`, HTTP primitives, checked integer `MicroUsd` money/pricing math, residency policy, tool declarations, `SessionLifecycleMachine`, `EffectMachine`, and session entries (`wasm32`-ready, zero workspace deps) | `schemars` | [Layer 0](standard/layer-0-core.md) |
| Layer 0 | [`allen-policy`](../crates/allen-policy/README.md) | Three-way separation of duties (`ExecutionRole` 7×7 delegation matrix), monotonic `PolicyCeiling::narrow`, signed `Permit` verification, `CampaignGrant`, `FrozenQualification`, multi-scope spend guardrails, and pure `policy_codec` with `RequestHook` / `SettlementHook` contracts (`wasm32`-ready) | `schemars` | [Layer 0](standard/layer-0-core.md) |
| Layer 1 | [`allen-store`](../crates/allen-store/README.md) | Storage-agnostic `AgentStore` persistence typeclass (`LeaseStore + CommandStore + SessionStore + SpendStore`), `InMemoryStore`, atomic `StepCommit`, and shared backend conformance/concurrency suites | `conformance` | [Layer 1](standard/layer-1-store.md) |
| Layer 1 | [`allen-store-sqlite`](../crates/allen-store-sqlite/README.md) | Single-owner Tokio actor SQLite backend (`BEGIN IMMEDIATE`, `PRAGMA synchronous = FULL`, SHA-256 migrations, `tracing`, and optional `durable` session-index store) | `durable` | [Layer 1](standard/layer-1-store.md) |
| Layer 1 | [`allen-http`](../crates/allen-http/README.md) | Pooled `hyper` v1 HTTP/1.1 + HTTP/2 + `rustls` (`aws-lc-rs`, post-quantum `X25519MLKEM768`) transport streams, `RequestTimings`, `CONNECT` proxy support, `tracing`, SSRF-hardened outbound HTTP client, and origin-pinned `CredentialGrant` injection with response scrubbing | `tracy` | [Layer 1](standard/layer-1-store.md) |
| Layer 1 | [`allen-protocol`](../crates/allen-protocol/README.md) | Pure `wasm32`-ready wire contracts (`Fact`, `FactKind`, `Delta`, `Snapshot`, `CommandEnvelope`), generic RPC envelopes (`Request<Ext>`, `Response<Ext>`, `ProtocolSchema<ExtReq, ExtRes>`), admission preflight, delta validation, and `SessionAuthorityPort` | `schemars` | [Layer 1](standard/layer-1-store.md) |
| Layer 2 | [`allen-model`](../crates/allen-model/README.md) | Five-dialect incremental LLM streaming (`AnthropicMessages`, `OpenAiResponses`, `OpenAiCompletions`, `OpenAiCodexResponses`, `GoogleGenerativeAi`), ZDR/US residency enforcement, prompt caching, and live `/models` discovery (`--no-default-features` compiles to `wasm32`) | `http` (default) | [Layer 2](standard/layer-2-model.md) |
| Layer 2 | [`allen-credentials`](../crates/allen-credentials/README.md) | Layered `CredentialProvider` resolution, `0600` per-profile `auth.json` + model catalog persistence, `$VAR` expansion rejecting command substitution, `0600` `InMemoryGrantStore` JSON loading, `tracing`, and OAuth expiry-skew refresh | — | [Layer 2](standard/layer-2-model.md) |
| Layer 3 | [`allen-runtime`](../crates/allen-runtime/README.md) | Unified headless interactive & batch `SessionRuntime`, deterministic `turn_fsm`, out-of-band typed `decide()`, crash recovery, mid-turn steer/follow-up/priority-stop canceling, `Tool`/`TypedTool`/`ToolRegistry`, composable `RuntimeHook`/`UsageMetricsSink`, `tracing`, optional `profiling`, SSRF web tools, and Harbor ATIF-v1.8 export | `profiling`, `schemars`, `tracy` | [Layer 3](standard/layer-3-runtime-harness.md) |
| Layer 3b | [`allen-harness`](../crates/allen-harness/README.md) | Client-agnostic harness primitives on `allen-runtime`: static prompt catalog (`prompts`), tool-accurate prompt builder + shell/path `GuardApprovalHook` (`prompt`), `SkillWorkspace`-confined skill discovery + `ReadSkillTool` (`skills`), `AskTool`/`TodoTool`, `GitReadTool`/`GithubReadTool`/`GithubWriteTool` with `PublicRepoWriteGate`, native HTTP/stdio MCP client, profile settings CAS, `tracing`, and pricing catalogs | `profiling`, `schemars`, `tracy` | [Layer 3](standard/layer-3-runtime-harness.md) |
| Layer 4 | [`allen-agent`](../crates/allen-agent/README.md) | High-level fluent agent SDK (`Agent::builder`, `Agent`, `AgentSession`, `decide`) over `allen-runtime` + `allen-harness`: `WorkspaceFs`-confined `read`/`write`/`edit`/`bash` coding tools, cache-stable Pi system prompt with root `AGENTS.md`/`CLAUDE.md` discovery, default `GuardApprovalHook` pause/resume approvals, `InMemoryStore` default (zero SQLite), and opt-in `sqlite` sessions | `coding-tools` (default), `sqlite`, `profiling`, `tracy` | [Layer 3 & 4](standard/layer-3-runtime-harness.md) |

## Standard Specification

- [Standard Overview](standard/README.md) — layered architecture, feature matrix, and compatibility guarantees.
- [Layer 0 — Pure Core & Policy](standard/layer-0-core.md) — boundary types, `MicroUsd` arithmetic, separation-of-duties policy, and FSMs.
- [Layer 1 — Persistence, Transport & Protocol](standard/layer-1-store.md) — `AgentStore`, atomic `StepCommit`, SQLite backend, SSRF-guarded HTTP, and protocol extension envelopes.
- [Layer 2 — Model Transport & Credentials](standard/layer-2-model.md) — five-dialect LLM streaming, residency/ZDR contracts, offline/live catalogs, and layered `CredentialProvider` resolution.
- [Layer 3 & 4 — Headless Runtime, Harness & Agent SDK](standard/layer-3-runtime-harness.md) — `SessionRuntime`, `ToolRegistry`, `RuntimeHook`/`UsageMetricsSink`, `GuardApprovalHook`, `SkillWorkspace`, MCP discovery, Git/GitHub tools, and Layer 4 `allen-agent`.
- [Conformance & Security](standard/conformance-and-security.md) — threat model, layer boundary enforcement, and release verification gates.
