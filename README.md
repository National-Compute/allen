<p align="center">
  <img src="docs/assets/allen-banner.png" alt="Allen — Zero-unsafe Rust runtime and policy stack for durable AI agents" width="100%" />
</p>

<h1 align="center">Allen</h1>
<p align="center">
  Zero-<code>unsafe</code> Rust runtime, policy, and persistence stack for durable, policy-gated AI agents.<br />
  Dual-licensed under <code>MIT OR Apache-2.0</code> · Rust 2024 · MSRV <code>1.94</code> · Built by <a href="https://nationalcompute.io">National Compute</a>
</p>

<p align="center">
  <a href="#why-allen">Why Allen</a> ·
  <a href="#layered-architecture">Architecture</a> ·
  <a href="docs/workspace-layout.md">Crates</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="docs/standard/README.md">Standard Spec</a> ·
  <a href="#security--invariants">Security</a> ·
  <a href="#license">License</a>
</p>

Production agents fail in the surrounding harness, not in the model weights: authorization checks written in prompts break, floating-point spend counters drift, crashed workers replay live HTTP or repository mutations, and unguarded fetchers follow redirects to internal metadata hosts.

**Allen** is a modular 10-crate Rust library workspace across Layers 0–3 for teams building agent runtimes, backend services, and custom harnesses. Adopt an individual crate—such as DNS-pinned HTTP egress or integer policy math—or embed the full turn loop. Each of the 10 Allen crates enforces `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, `warnings = "deny"`, Rust edition `2024`, and MSRV `1.94`.

## Why Allen

- **Fail-closed crash recovery and atomic step commits ([`allen-runtime`](crates/allen-runtime/README.md), [`allen-store`](crates/allen-store/README.md), [`allen-store-sqlite`](crates/allen-store-sqlite/README.md)):** Every message, model turn, tool claim, spend entry, and idempotent `CommandId` receipt commits in a single atomic `StepCommit` fenced by `OwnerFence` leases and `SessionRevision` CAS. When a worker crashes mid-request, startup recovery transitions interrupted `Claimed` effects to `Unknown` and fails closed on resume until the host reconciles them externally, blocking blind double-execution of non-idempotent side effects.
- **Compiled separation of duties and integer spend caps ([`allen-policy`](crates/allen-policy/README.md), [`allen-types`](crates/allen-types/README.md)):** A 7-role `ExecutionRole` delegation matrix separates authorities (`Sponsor`, `Manager`), builders (`Worker`, `Support`), and read-only verifiers (`Reviewer`, `Verifier`, `Auditor`) so builders cannot approve their own work, while child agents monotonically narrow their parent `PolicyCeiling`. Exact integer `MicroUsd` accounting (`$1 = 1_000_000`) eliminates floating-point drift, conservative fallback pricing substitutes safe rates for artificially low cost reports, and `BudgetLimits` halts turns before effects exceed spend caps.
- **Five-dialect streaming, isolated auth, and DNS-pinned SSRF defense ([`allen-model`](crates/allen-model/README.md), [`allen-credentials`](crates/allen-credentials/README.md), [`allen-http`](crates/allen-http/README.md)):** Streams SSE across `AnthropicMessages`, `OpenAiResponses`, `OpenAiCompletions`, `OpenAiCodexResponses`, and `GoogleGenerativeAi`. `ProviderPolicy` attaches routing and zero-data-retention (ZDR) preferences to requests and buffers incoming stream chunks until `ProviderRegistry` verifies the answering provider—halting and discarding unverified streams before downstream delivery. `LayeredCredentialProvider` loads `0600` credential stores without shell command substitution, and `safe_http_request` resolves DNS up front, validates redirect hops, and pins the validated `SocketAddr` (preserving TLS hostname verification) to stop DNS-rebinding TOCTOU.
- **Pure `wasm32` policy cores and swappable host traits ([`allen-protocol`](crates/allen-protocol/README.md), [`allen-harness`](crates/allen-harness/README.md)):** `allen-types`, `allen-policy`, `allen-protocol`, and default-free `allen-model` compile to `wasm32-unknown-unknown` with zero Tokio, SQL drivers, or filesystem I/O, checked by [`scripts/check-boundaries.sh`](scripts/check-boundaries.sh). Host services plug in their own databases (`AgentStore`), sandboxed tool executors (`Tool`), skill workspaces (`SkillWorkspace`), and telemetry (`UsageMetricsSink`) without editing the core crates.

## Layered Architecture

Dependencies flow strictly downward from Layer 3 to Layer 0 so host applications can adopt pure policy, wire contracts, persistence, or headless runtime orchestration independently:

<p align="center">
  <img src="docs/assets/allen-architecture.png" alt="Allen 4-layer crate architecture flowing downward from Runtime & Harness (Layer 3) to Core & Policy (Layer 0)" width="100%" />
</p>

See [`docs/workspace-layout.md`](docs/workspace-layout.md) for the full 10-crate dependency graph, feature flags, module breakdown, and crate README links.

### Standard Specification

- [Standard Overview](docs/standard/README.md) — layered architecture, feature matrix, and compatibility guarantees.
- [Layer 0 — Pure Core & Policy](docs/standard/layer-0-core.md) — boundary types, `MicroUsd` arithmetic, separation-of-duties policy, and FSMs.
- [Layer 1 — Persistence, Transport & Protocol](docs/standard/layer-1-store.md) — `AgentStore`, atomic `StepCommit`, SQLite backend, SSRF-guarded HTTP, and protocol extension envelopes.
- [Layer 2 — Model Transport & Credentials](docs/standard/layer-2-model.md) — five-dialect LLM streaming, residency/ZDR contracts, offline/live catalogs, and layered `CredentialProvider` resolution.
- [Layer 3 — Headless Runtime & Agent Harness](docs/standard/layer-3-runtime-harness.md) — `SessionRuntime`, `ToolRegistry`, `RuntimeHook`/`UsageMetricsSink`, `GuardApprovalHook`, `SkillWorkspace`, MCP discovery, and Git/GitHub tools.
- [Conformance & Security](docs/standard/conformance-and-security.md) — threat model, layer boundary enforcement, and release verification gates.

## Quickstart

### Consuming via Cargo

Add the Allen crates you need as Git dependencies in `Cargo.toml`:

```toml
[dependencies]
allen-types = { git = "https://github.com/National-Compute/allen", branch = "main" }
allen-policy = { git = "https://github.com/National-Compute/allen", branch = "main" }
allen-store = { git = "https://github.com/National-Compute/allen", branch = "main" }
allen-model = { git = "https://github.com/National-Compute/allen", branch = "main" }
allen-runtime = { git = "https://github.com/National-Compute/allen", branch = "main" }
allen-harness = { git = "https://github.com/National-Compute/allen", branch = "main" }
tokio = { version = "1.48", features = ["rt", "macros", "sync"] }
```

> Crates are not yet published on crates.io. Pin `rev = "<commit-sha>"` instead of `branch = "main"` in production manifests. Add `allen-store-sqlite` when persisting sessions to SQLite instead of `InMemoryStore`.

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
cargo run -p allen-runtime --example in_memory_turn_loop
cargo run -p allen-harness --example skills_and_prompt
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

## Built With Allen

[National Compute](https://nationalcompute.io) builds [SentryTower](https://sentrytower.com) on the Allen runtime, policy, and persistence crates.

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
