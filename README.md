<p align="center">
  <a href="https://nationalcompute.io">
    <img src="https://raw.githubusercontent.com/National-Compute/allen/main/docs/assets/allen-banner.png" width="1200" alt="Allen 1.7: open-source Rust agent runtime and SDK. 11 crates across Layers 0 to 4, 0.25 microsecond policy checks, 12.5 microsecond turn loop, 17.5 MiB RSS at 100 SQLite sessions, and 8.1 ms cold start.">
  </a>
</p>

<h1 align="center">Allen</h1>

<p align="center">
  Open-source Rust agent runtime and SDK for production AI workflows — compiled policy guardrails, exact integer spend caps, SQLite crash recovery, and five-dialect LLM streaming across 11 crates.
</p>

<p align="center">
  <a href="https://crates.io/crates/allen-agent"><img alt="Crates.io" src="https://img.shields.io/crates/v/allen-agent.svg?color=C04500"></a>
  <a href="https://docs.rs/allen-agent"><img alt="docs.rs" src="https://img.shields.io/docsrs/allen-agent?color=C04500"></a>
  <a href="https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-C04500.svg"></a>
  <a href="https://github.com/National-Compute/allen/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/National-Compute/allen/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Rust 1.94+ | Edition 2024" src="https://img.shields.io/badge/rust-1.94%2B%20%7C%20edition%202024-141413.svg">
</p>

<p align="center">
  <a href="#why-allen">Why Allen</a> &nbsp;·&nbsp;
  <a href="#layered-architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#systems-benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="docs/workspace-layout.md">Crates</a> &nbsp;·&nbsp;
  <a href="docs/standard/README.md">Standard Spec</a> &nbsp;·&nbsp;
  <a href="docs/skill.md">Skill Cookbook</a> &nbsp;·&nbsp;
  <a href="#security--invariants">Security</a> &nbsp;·&nbsp;
  <a href="#built-with-allen">Built With Allen</a> &nbsp;·&nbsp;
  <a href="#license">License</a>
</p>

Most AI agent frameworks break down once you run them in production: prompt rules slip under untrusted tool output, floating-point spend counters drift, crashed workers replay live HTTP or repository mutations, and unguarded HTTP clients follow redirects to internal metadata hosts.

**Allen 1.7** is an open-source Rust agent runtime and SDK built by [National Compute](https://nationalcompute.io) for predictable memory use, compiled state-machine guardrails, durable append-only execution, single-owner Tokio actors, HTTP/2 pooled transport with post-quantum hybrid TLS, and DNS-pinned egress. Every crate enforces `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, `warnings = "deny"`, Rust edition `2024`, and MSRV `1.94`.

## Why Allen

- **Fail-closed crash recovery and atomic step commits ([`allen-runtime`](crates/allen-runtime/README.md), [`allen-store`](crates/allen-store/README.md), [`allen-store-sqlite`](crates/allen-store-sqlite/README.md)):** Every message, model turn, tool claim, spend entry, and idempotent `CommandId` receipt commits in one atomic `StepCommit` fenced by `OwnerFence` leases and `SessionRevision` CAS. If a worker crashes mid-request, startup recovery marks interrupted `Claimed` effects `Unknown` and pauses resume until the host reconciles them, stopping duplicate execution of non-idempotent side effects.
- **Compiled guardrails and exact integer spend caps ([`allen-policy`](crates/allen-policy/README.md), [`allen-types`](crates/allen-types/README.md)):** A 7-role `ExecutionRole` matrix separates authorities (`Sponsor`, `Manager`), builders (`Worker`, `Support`), and read-only verifiers (`Reviewer`, `Verifier`, `Auditor`) so builders cannot approve their own work, while child agents can only narrow their parent `PolicyCeiling`. Exact integer `MicroUsd` accounting (`$1 = 1_000_000`) eliminates floating-point drift, conservative fallback pricing replaces low cost reports, and `BudgetLimits` stops turns before side effects exceed spend caps.
- **Five-dialect streaming, post-quantum TLS, and SSRF defense ([`allen-model`](crates/allen-model/README.md), [`allen-credentials`](crates/allen-credentials/README.md), [`allen-http`](crates/allen-http/README.md)):** Streams SSE across `AnthropicMessages`, `OpenAiResponses`, `OpenAiCompletions`, `OpenAiCodexResponses`, and `GoogleGenerativeAi` over pooled `hyper` v1 HTTP/1.1 and HTTP/2 connections with `rustls` on `aws-lc-rs` (`X25519MLKEM768`) and per-phase `RequestTimings`. `ProviderPolicy` verifies zero-data-retention and residency rules before releasing chunks, `LayeredCredentialProvider` reads `0600` credential files without shell expansion, and `safe_http_request` pins the validated `SocketAddr` across redirect hops to block DNS-rebinding attacks.
- **Pure `wasm32` policy core and a 20-line Rust SDK ([`allen-protocol`](crates/allen-protocol/README.md), [`allen-harness`](crates/allen-harness/README.md), [`allen-agent`](crates/allen-agent/README.md)):** `allen-types`, `allen-policy`, `allen-protocol`, and default-free `allen-model` compile to `wasm32-unknown-unknown` with zero Tokio, SQL drivers, or filesystem I/O, enforced in CI by [`scripts/check-boundaries.sh`](scripts/check-boundaries.sh). At the top of the stack, [`allen-agent`](crates/allen-agent/README.md) wraps those primitives in a fluent builder and session API with confined workspace tools and pause/resume guard approvals.

- **Opt-in queued read-only children ([`allen-agent`](crates/allen-agent/README.md)):** A bounded parent coordinator admits host-approved profiles through native queued runs, atomic child creation, durable terminal events and source-linked parent wake receipts. Output-limit, blank and interrupted child answers are explicitly incomplete rather than successful results. Hosts set capacity and share provider admission and spend; no implicit daemon, child tool access or distributed scheduler is enabled.

## Layered Architecture

Dependencies flow strictly downward from Layer 4 ([`allen-agent`](crates/allen-agent/README.md)) through Layers 3–0 so application orchestration, headless runtimes, model transports, persistence, HTTP egress, and pure policy stay decoupled:

<p align="center">
  <img src="https://raw.githubusercontent.com/National-Compute/allen/main/docs/assets/allen-architecture.png" width="1040" alt="Allen 1.7 layered crate architecture flowing strictly downward across all five layers and 11 crates from allen-agent at Layer 4 down to allen-types and allen-policy at Layer 0">
</p>

See [`docs/workspace-layout.md`](docs/workspace-layout.md) for the full 11-crate dependency graph, feature flags, module breakdown, and crate README links.

### Standard Specification & Coding-Agent Guides

- [Standard Overview](docs/standard/README.md) — layered architecture, feature matrix, and compatibility guarantees.
- [Layer 0 — Pure Core & Policy](docs/standard/layer-0-core.md) — boundary types, `MicroUsd` arithmetic, separation-of-duties policy, and FSMs.
- [Layer 1 — Persistence, Transport & Protocol](docs/standard/layer-1-store.md) — `AgentStore`, atomic `StepCommit`, SQLite backend, SSRF-guarded HTTP, and protocol extension envelopes.
- [Layer 2 — Model Transport & Credentials](docs/standard/layer-2-model.md) — five-dialect LLM streaming, residency/ZDR contracts, offline/live catalogs, and layered `CredentialProvider` resolution.
- [Layer 3 & 4 — Headless Runtime, Harness & High-Level Agent SDK](docs/standard/layer-3-runtime-harness.md) — `SessionRuntime`, `ToolRegistry`, `RuntimeHook`/`UsageMetricsSink`, `GuardApprovalHook`, `SkillWorkspace`, MCP discovery, Git/GitHub tools, and Layer 4 `allen-agent`.
- [Conformance & Security](docs/standard/conformance-and-security.md) — threat model, layer boundary enforcement, and release verification gates.
- [Agent Service Cookbook (`docs/skill.md`)](docs/skill.md) — single-pass guide for scaffolding a self-hosted Rust service on `allen-agent` with `GuardApprovalHook`, `MicroUsd` budgets, origin-pinned `CredentialGrant` calls, and out-of-band `decide()`.
- [Full Documentation Bundle (`docs/llms-full.txt`)](docs/llms-full.txt) — compact single-file context aggregating the overview, standard specification, fluent SDK examples, `CredentialGrant`, and `decide()`.

## Systems Benchmarks

The numbers below measure **local runtime overhead, memory footprint, and cold start** on Allen `1.7.0` using the included [`tools/allen-bench`](tools/allen-bench/README.md) harness (these are runtime systems benchmarks, not end-to-end LLM task evaluations). All runs executed on Apple M2 Max (`macOS 27.2.1`, `rustc 1.100.0`, `--release`, `tikv-jemallocator`): `2,000` measured iterations after `200` warmup iterations for latency, median of `3` runs for RSS, and median of `5` child processes for cold start.

<p align="center">
  <img src="https://raw.githubusercontent.com/National-Compute/allen/main/docs/assets/bench-memory.png" width="1040" alt="Resident memory comparison from tools/allen-bench showing Allen 1.7.0 using 10.20 MiB idle, 17.45 MiB at 100 SQLite WAL sessions, and 44.14 MiB at 1,000 in-memory sessions compared to empty 0-session interpreter floors of 22.34 MiB for Python 3.13 plus asyncio and 41.50 MiB for Node.js v24">
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/National-Compute/allen/main/docs/assets/bench-latency.png" width="1040" alt="Log-scale latency chart from tools/allen-bench showing Allen 1.7.0 p50 and p99 overhead from 0.25 microseconds for Layer 0 policy checks and 12.5 microseconds for an in-memory turn loop up to 573.8 microseconds for loopback SSE decode, sitting two to five orders of magnitude below typical 50 to 200 ms LLM first-token latency">
</p>

| Benchmark (`tools/allen-bench`, v1.7.0) | p50 / Median | p99 / Range | Throughput / Notes |
| --- | ---: | ---: | --- |
| Layer 0 policy + budget + effect FSM | **0.25 µs** | 0.38 µs | `3.74M ops/s` (`StaticPolicyGate` + `BudgetSnapshot` + `EffectMachine`) |
| Incremental SSE metadata scan (Layer 0) | **3.63 µs** | 3.79 µs | `274.5k ops/s` (`SseMetadataAccumulator` split-chunk scan) |
| Full in-memory turn loop (Layer 3) | **12.50 µs** | 13.79 µs | `79.6k ops/s` (`SessionRuntime::run_once` + `InMemoryStore`) |
| Durable SQLite WAL `StepCommit` (Layer 1) | **367.5 µs** | 6.59 ms | `1.55k ops/s` (`WAL` + `PRAGMA synchronous=FULL`; raw APFS `fsync` p50 `5.07 ms`) |
| Loopback HTTP + SSE wire decode (Layer 2) | **573.8 µs** | 2.46 ms | `1.53k ops/s` (`MultiProtocolHttpProvider` over loopback HTTP) |
| Cold start (1-session child worker) | **8.08 ms** | 6.06–10.79 ms | `11.55 MiB` process RSS across `5` child spawns |
| Resident memory: 100 active sessions | **16.63 MiB** / **17.45 MiB** | In-memory / SQLite WAL | Lower than bare `0`-session Python (`22.34 MiB`) and Node.js (`41.50 MiB`) |
| Resident memory: 1,000 active sessions | **44.14 MiB** | `+34.8 KiB` / session | `10.20 MiB` idle baseline (`0` sessions) |

Reproduce every number locally on your own hardware:

```sh
cargo run --manifest-path tools/allen-bench/Cargo.toml --release -- --scenario all
```

## Quickstart

### Consuming via Cargo

Add `allen-agent` (`1.7.3` on [crates.io](https://crates.io/crates/allen-agent)) for the batteries-included builder and confined workspace tools, or pick lower-layer crates directly in `Cargo.toml`:

```toml
[dependencies]
allen-agent = "1.7"
tokio = { version = "1.48", features = ["rt-multi-thread", "macros"] }
```

**New in Allen 1.7:** transient HTTP/SSE EOF and inline-error retry hardening with `retry_count` receipt and ATIF reporting, separate cached vs. uncached input token accounting (`TokenUsage::from_inclusive_prompt`, `from_exclusive_prompt`, `UsageView`, `ModelPricing::checked_estimate`), one-shot `final_turn_prompt` synthesis at `max_turns`, SHA-256 prompt-prefix cache stability checks (`prefix_sha256` / `assert_prefix_stable`), and `ToolDeclaration::strict` forwarding on OpenAI Responses wires — building on 1.6's confined read-only tools, `JsonOutputCheck`, full `AgentBuilder` controls, and multi-session `SharedSpendLedger`.

Or wire Layers 0–3 directly:

```toml
[dependencies]
allen-types = "1.7"
allen-policy = "1.7"
allen-store = "1.7"
allen-model = "1.7"
allen-runtime = "1.7"
allen-harness = "1.7"
tokio = { version = "1.48", features = ["rt", "macros", "sync"] }
```

Add `allen-store-sqlite = "1.7"` (or `allen-agent = { version = "1.7", features = ["sqlite"] }`) when persisting sessions to SQLite instead of `InMemoryStore`.

### Minimal Layer 4 Agent Example

```rust,no_run
use allen_agent::prelude::*;

#[tokio::main]
async fn main() -> Result<(), AgentError> {
    let agent = Agent::builder()
        .in_dir(".")
        .with_coding_tools()
        .with_model_from_env()
        .build()?;

    let mut session = agent.start().await?;
    let mut out = session.send("Inspect Cargo.toml and summarize dependencies.").await?;
    while let StopReason::AwaitingApproval(pending) = out.stop_reason {
        out = session.deny(&pending.approval_id, "dry-run").await?;
    }
    println!("{}", out.text);
    session.close().await?;
    Ok(())
}
```

### Minimal Runtime and Harness Example

```rust
use allen_harness::prelude::*;
use allen_model::provider::{CompletionResponse, ScriptedProvider, StopReason, WireProtocol};
use allen_policy::policy::{Allowlist, EffectClass, ExecutionRole, PolicyCeiling, StaticPolicyGate};
use allen_policy::spend::BudgetLimits;
use allen_runtime::prelude::*;
use allen_store::{InMemoryStore, LeaseStore, OwnerId, SessionStore};
use allen_types::ids::{SessionId, TenantId};
use allen_types::money::{MicroUsd, TokenUsage};
use allen_types::session::{ContentBlock, ThinkingLevel};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = Arc::new(InMemoryStore::new());
    let tenant = TenantId::try_new("org:demo")?;
    let session = SessionId::try_new("sess:1")?;
    let owner = OwnerId::try_new("worker-1")?;
    store.create_session(&tenant, &session, None).await?;
    let lease = store
        .acquire_session_lease(&tenant, &session, &owner, Duration::from_secs(30))
        .await?;

    let provider = Arc::new(ScriptedProvider::new());
    provider.push_response(CompletionResponse {
        content: vec![ContentBlock::text("All checks green.")],
        stop_reason: StopReason::Stop,
        usage: TokenUsage::default(),
        reported_cost: None,
        answering_provider: Some("anthropic".into()),
        model_id: "claude-sonnet-4-5".into(),
    });

    let ceiling = PolicyCeiling::try_new(
        ExecutionRole::Auditor,
        vec![EffectClass::ReadFs],
        Allowlist::deny_all(),                // allowed_tools
        Allowlist::Any,                       // read_roots
        Allowlist::deny_all(),                // write_roots
        Some(MicroUsd::try_from_micros(1_000_000)?), // max_spend ($1.00)
        0,                                    // max_depth
    )?;
    let gate = Arc::new(StaticPolicyGate::new(ceiling, /* revision */ 1));
    let tools = Arc::new(StaticToolRegistry::try_new(vec![])?);
    let system_prompt = build_stable_system_prompt(SessionMode::Code, false, &[]);

    let runtime = SessionRuntime::builder(store, provider, gate, tools).build();
    let options = RuntimeOptions::new("claude-sonnet-4-5", WireProtocol::AnthropicMessages)
        .with_thinking(ThinkingLevel::Low)
        .with_limits(BudgetLimits {
            hard_cost_cap: Some(MicroUsd::try_from_micros(1_000_000)?),
            ..BudgetLimits::default()
        })
        .with_approval_hook(Arc::new(GuardApprovalHook));

    let (_tx, cancel) = watch::channel(false);
    let outcome = runtime
        .run_once(
            lease,
            PromptPrefix::stable_only(system_prompt),
            vec![ContentBlock::text("Verify status")],
            options,
            cancel,
        )
        .await?;
    assert_eq!(outcome.stop_reason, TurnStopReason::Completed);
    Ok(())
}
```

Run the included workspace examples directly:

```sh
cargo run -p allen-policy --example policy_and_budget
cargo run -p allen-http --example transport_bench -- --local
cargo run -p allen-runtime --example in_memory_turn_loop
cargo run -p allen-harness --example skills_and_prompt
cargo run -p allen-agent --example headless_agent -- --demo
cargo run -p allen-agent --example readonly_review
```

### Verification Suite

Run the full local verification and boundary suite from the repository root:

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps --all-features
cargo test --locked --workspace --all-features
cargo test --locked --workspace --doc --all-features
cargo test --locked -p allen-store-sqlite
bash scripts/check-boundaries.sh
gitleaks detect --source . --config .gitleaks.toml --redact
bash scripts/gitleaks-canary.sh
```

## Transport, Cryptography & Supply Chain

- **Post-quantum hybrid TLS and HTTP/2 pooling (`allen-http`):** Outbound connections use `hyper` v1 (`HTTP/1.1` + `HTTP/2` ALPN multiplexing with warm connection reuse) over `tokio-rustls` / `rustls 0.23` backed by `aws-lc-rs` with `prefer-post-quantum` (`X25519MLKEM768` hybrid key exchange) and report DNS, TCP, proxy `CONNECT`, TLS handshake, response-header, and setup timings in `RequestTimings`.
- **Curated minimal supply chain:** Workspace versions are centralized in root [`Cargo.toml`](Cargo.toml) (`hyper`, `http`, `http-body-util`, `httparse`, `url`, `base64`, `thiserror`, `strum`, `tempfile`, `rustix`, `tracing`), while gating `tracing-subscriber` (`profiling`) and `tracing-tracy` (`tracy`) behind opt-in features so default builds stay lean.
- **Verified layer isolation:** `allen-harness` confines workspace file reads via `rustix` `openat` + `O_NOFOLLOW`, `allen-types::text` provides one shared UTF-8 boundary truncation and hex helper, and CI checks `wasm32-unknown-unknown` builds plus zero-SQL/zero-Tokio isolation rules on every pull request.

## Built With Allen

[National Compute](https://nationalcompute.io) builds both [SentryTower](https://sentrytower.com) and the open-source [SentryTower Scanner 1.0](https://github.com/National-Compute/sentrytower-scanner) on Allen `1.7.0`. SentryTower Scanner runs its confined read-only audit loop, OpenAI Codex OAuth token refresh, exact `MicroUsd` spend caps, transient SSE retry handling, and prompt-prefix cache stability checks directly on Allen's crates ([launch write-up](https://sentrytower.com/blog/open-sourcing-sentrytower-scanner-1-0)).

## Security & Invariants

Every Allen crate enforces `#![forbid(unsafe_code)]`, fences state mutations with `OwnerFence` leases and `SessionRevision` CAS, and verifies SQLite migrations with SHA-256 checksums. Runtime and transport boundaries redact `SecretString` values, store local credentials in `0600` files, pin validated `SocketAddr` connections across redirects in `allen-http`, reject duplicate JSON top-level keys in `allen-policy::policy_codec`, and confine skill paths via `SkillWorkspace`. Automated layer isolation and secret-scanning gates are documented in [Conformance & Security](docs/standard/conformance-and-security.md).

Report suspected security vulnerabilities privately to [security@nationalcompute.io](mailto:security@nationalcompute.io) rather than opening a public issue.

## Contributing

Read [`AGENTS.md`](AGENTS.md) and [`docs/standard/README.md`](docs/standard/README.md) before opening a pull request. Contributors must preserve `#![forbid(unsafe_code)]`, layer boundaries, zero-warning `clippy` and `rustdoc` checks, and SHA-pinned workflows.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
