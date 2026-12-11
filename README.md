<p align="center">
  <img src="docs/assets/allen-banner.png" alt="Allen — Lightweight, durable Rust agent harness" width="100%" />
</p>

<h1 align="center">Allen 1.6</h1>
<p align="center">
  Lightweight, durable Rust agent harness for production AI workflows.<br />
  Dual-licensed under <code>MIT OR Apache-2.0</code> · Rust 2024 · MSRV <code>1.94</code> · Built by <a href="https://nationalcompute.io">National Compute</a>
</p>

<p align="center">
  <a href="#why-allen">Why Allen</a> ·
  <a href="#transport-cryptography--supply-chain">Transport &amp; Supply Chain</a> ·
  <a href="#layered-architecture">Architecture</a> ·
  <a href="docs/workspace-layout.md">Crates</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="docs/standard/README.md">Standard Spec</a> ·
  <a href="docs/skill.md">Skill Cookbook</a> ·
  <a href="docs/llms-full.txt">llms-full.txt</a> ·
  <a href="#security--invariants">Security</a> ·
  <a href="#license">License</a>
</p>

Most AI agent frameworks break down once you run them in production: prompt rules slip under untrusted tool output, floating-point spend counters drift, crashed workers replay live HTTP or repository mutations, and unguarded fetchers follow redirects to internal metadata hosts.

**Allen 1.6** is an open-source Rust agent harness engineered for lightweight memory use, compiled state-machine policy guards, durable append-only execution, single-owner Tokio actors, HTTP/2 pooled transport with post-quantum TLS, and DNS-pinned HTTP egress. Every crate enforces `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, `warnings = "deny"`, Rust edition `2024`, and MSRV `1.94`.

## Why Allen

- **Fail-closed crash recovery and atomic step commits ([`allen-runtime`](crates/allen-runtime/README.md), [`allen-store`](crates/allen-store/README.md), [`allen-store-sqlite`](crates/allen-store-sqlite/README.md)):** Every message, model turn, tool claim, spend entry, and idempotent `CommandId` receipt commits in a single atomic `StepCommit` fenced by `OwnerFence` leases and `SessionRevision` CAS. When a worker crashes mid-request, startup recovery transitions interrupted `Claimed` effects to `Unknown` and fails closed on resume until the host reconciles them externally, blocking blind double-execution of non-idempotent side effects.
- **Compiled separation of duties and integer spend caps ([`allen-policy`](crates/allen-policy/README.md), [`allen-types`](crates/allen-types/README.md)):** A 7-role `ExecutionRole` delegation matrix separates authorities (`Sponsor`, `Manager`), builders (`Worker`, `Support`), and read-only verifiers (`Reviewer`, `Verifier`, `Auditor`) so builders cannot approve their own work, while child agents monotonically narrow their parent `PolicyCeiling`. Exact integer `MicroUsd` accounting (`$1 = 1_000_000`) eliminates floating-point drift, conservative fallback pricing substitutes safe rates for artificially low cost reports, and `BudgetLimits` halts turns before effects exceed spend caps.
- **Five-dialect streaming, post-quantum HTTP/2 transport, and DNS-pinned SSRF defense ([`allen-model`](crates/allen-model/README.md), [`allen-credentials`](crates/allen-credentials/README.md), [`allen-http`](crates/allen-http/README.md)):** Streams SSE across `AnthropicMessages`, `OpenAiResponses`, `OpenAiCompletions`, `OpenAiCodexResponses`, and `GoogleGenerativeAi` over pooled `hyper` v1 HTTP/1.1 and HTTP/2 connections with `rustls` on `aws-lc-rs` (`X25519MLKEM768`) and per-phase `RequestTimings`. `ProviderPolicy` enforces ZDR and residency verification before delivering unverified chunks, `LayeredCredentialProvider` loads `0600` credential stores without shell command substitution, and `safe_http_request` pins the validated `SocketAddr` across redirect hops to stop DNS-rebinding TOCTOU.
- **Pure `wasm32` policy cores, typed boundaries, and fluent Layer 4 SDK ([`allen-protocol`](crates/allen-protocol/README.md), [`allen-harness`](crates/allen-harness/README.md), [`allen-agent`](crates/allen-agent/README.md)):** `allen-types`, `allen-policy`, `allen-protocol`, and default-free `allen-model` compile to `wasm32-unknown-unknown` with zero Tokio, SQL drivers, or filesystem I/O, checked by [`scripts/check-boundaries.sh`](scripts/check-boundaries.sh). Runtime and I/O crates emit structured `tracing` spans (`profiling` and `tracy` stay opt-in) and surface typed `thiserror` error contracts while leaving storage, sandboxes, and telemetry swappable via traits, and [`allen-agent`](crates/allen-agent/README.md) wraps those primitives into a minimal builder/session API with confined `read`/`write`/`edit`/`bash` tools and pause/resume guard approvals.

## Transport, Cryptography & Supply Chain

- **Post-quantum hybrid TLS and HTTP/2 pooling (`allen-http`):** Outbound connections use `hyper` v1 (`HTTP/1.1` + `HTTP/2` ALPN multiplexing with warm connection reuse) over `tokio-rustls` / `rustls 0.23` backed by `aws-lc-rs` with `prefer-post-quantum` (`X25519MLKEM768` hybrid key exchange) and report DNS, TCP, proxy `CONNECT`, TLS handshake, response-header, and setup timings in `RequestTimings`.
- **Curated minimal supply chain:** Workspace versions are centralized in root [`Cargo.toml`](Cargo.toml) (`hyper`, `http`, `http-body-util`, `httparse`, `url`, `base64`, `thiserror`, `strum`, `tempfile`, `rustix`, `tracing`), replacing ad-hoc framing and shell/path wrappers with audited primitives while gating `tracing-subscriber` (`profiling`) and `tracing-tracy` (`tracy`) behind opt-in features so default builds stay lean.
- **Verified layer isolation:** `allen-harness` confines workspace file reads via `rustix` `openat` + `O_NOFOLLOW`, `allen-types::text` provides one shared UTF-8 boundary truncation and hex helper, and CI verifies `wasm32-unknown-unknown` builds plus zero-SQL/zero-Tokio isolation rules on every pull request.

## Layered Architecture

Dependencies flow strictly downward from Layer 4 ([`allen-agent`](crates/allen-agent/README.md)) through Layers 3–0 so application orchestration, headless runtimes, model transports, persistence, HTTP egress, and pure policy stay cleanly separated:

<p align="center">
  <img src="docs/assets/allen-architecture.png" alt="Allen crate architecture flowing downward from Runtime & Harness (Layer 3) to Core & Policy (Layer 0), extended by Layer 4 (allen-agent)" width="100%" />
</p>

See [`docs/workspace-layout.md`](docs/workspace-layout.md) for the full 11-crate dependency graph (including Layer 4 [`allen-agent`](crates/allen-agent/README.md)), feature flags, module breakdown, and crate README links.

### Standard Specification

- [Standard Overview](docs/standard/README.md) — layered architecture, feature matrix, and compatibility guarantees.
- [Layer 0 — Pure Core & Policy](docs/standard/layer-0-core.md) — boundary types, `MicroUsd` arithmetic, separation-of-duties policy, and FSMs.
- [Layer 1 — Persistence, Transport & Protocol](docs/standard/layer-1-store.md) — `AgentStore`, atomic `StepCommit`, SQLite backend, SSRF-guarded HTTP, and protocol extension envelopes.
- [Layer 2 — Model Transport & Credentials](docs/standard/layer-2-model.md) — five-dialect LLM streaming, residency/ZDR contracts, offline/live catalogs, and layered `CredentialProvider` resolution.
- [Layer 3 & 4 — Headless Runtime, Harness & High-Level Agent SDK](docs/standard/layer-3-runtime-harness.md) — `SessionRuntime`, `ToolRegistry`, `RuntimeHook`/`UsageMetricsSink`, `GuardApprovalHook`, `SkillWorkspace`, MCP discovery, Git/GitHub tools, and Layer 4 `allen-agent`.
- [Conformance & Security](docs/standard/conformance-and-security.md) — threat model, layer boundary enforcement, and release verification gates.

### Coding-Agent Guides

- [Agent Service Cookbook (`docs/skill.md`)](docs/skill.md) — single-pass guide for scaffolding a self-hosted Rust service on `allen-agent` with `GuardApprovalHook`, `MicroUsd` budgets, origin-pinned `CredentialGrant` calls, and out-of-band `decide()`.
- [Full Documentation Bundle (`docs/llms-full.txt`)](docs/llms-full.txt) — compact single-file context aggregating the overview, standard specification, fluent SDK examples, `CredentialGrant`, and `decide()`.

## Quickstart

### Consuming via Cargo

Add `allen-agent` (`1.6.0` on [crates.io](https://crates.io)) for the batteries-included builder and confined workspace coding tools, or pick lower-layer Allen crates directly in `Cargo.toml`:

```toml
[dependencies]
allen-agent = "1.6"
tokio = { version = "1.48", features = ["rt-multi-thread", "macros"] }
```

`Allen 1.6` expands Layer 4 (`allen-agent`) with confined read-only workspace inspection tools (`ls`, `find`, `grep` with `.gitignore` support and symlink rejection), optional 1-based line-numbered `read`, structured `JsonOutputCheck` + `extract_json_object`, full `AgentBuilder` controls (`with_provider_policy`, `with_temperature`, `with_max_output_tokens`, `with_pricing`, `with_retry_policy`, `with_final_check`, `with_shared_spend_ledger`, `with_soft_stop_ratio`, `with_final_turn_prompt`), `AgentSession::last_thinking()`, and multi-session `SharedSpendLedger` accounting alongside `Allen 1.5`'s direct OpenAI ZDR wire parity, `RetryingModelProvider`, and RAII `SpendReservation`.

Or wire Layers 0–3 directly:

```toml
[dependencies]
allen-types = "1.6"
allen-policy = "1.6"
allen-store = "1.6"
allen-model = "1.6"
allen-runtime = "1.6"
allen-harness = "1.6"
tokio = { version = "1.48", features = ["rt", "macros", "sync"] }
```

Add `allen-store-sqlite = "1.6"` (or `allen-agent = { version = "1.6", features = ["sqlite"] }`) when persisting sessions to SQLite instead of `InMemoryStore`.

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
