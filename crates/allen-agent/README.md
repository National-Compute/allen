# `allen-agent`

High-level, fluent Rust agent SDK built on [`allen-runtime`](https://crates.io/crates/allen-runtime) and [`allen-harness`](https://crates.io/crates/allen-harness) (Layer 4 of the [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md)).

- **Boundary:** `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero SQLite dependencies in default builds (`InMemoryStore`), and no host-specific or proprietary coupling.
- **Built on:** [`allen-types`](https://crates.io/crates/allen-types), [`allen-policy`](https://crates.io/crates/allen-policy), [`allen-http`](https://crates.io/crates/allen-http), [`allen-store`](https://crates.io/crates/allen-store), [`allen-model`](https://crates.io/crates/allen-model), [`allen-credentials`](https://crates.io/crates/allen-credentials), [`allen-runtime`](https://crates.io/crates/allen-runtime), and [`allen-harness`](https://crates.io/crates/allen-harness), plus optional [`allen-store-sqlite`](https://crates.io/crates/allen-store-sqlite) behind the `sqlite` feature.
- **License:** `MIT OR Apache-2.0` ([Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE), [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT))

## Capabilities

- **Fluent builder and session handle (`agent`):** Configure workspace root, coding/read-only/custom tools, model spec (`provider/model`) or environment resolution (`ALLEN_MODEL` / provider API keys), spend caps (`MicroUsd`) and shared multi-session `SharedSpendLedger`, `ProviderPolicy` / `ResidencyPolicy`, sampling (`Temperature`, `max_output_tokens`), retry policy (`RetryPolicy`), custom `PricingCatalog`, `JsonOutputCheck` / `FinalAnswerCheck`, wall-clock soft-stop ratio and final-turn prompt, turn limits, `ToolLoopGuardConfig` (`with_tool_loop_guard`), `SteerInterruptPolicy` (`with_steer_interrupt_policy`), skills (`with_skills`), `TodoTool`, `AskTool`, `SessionHistoryTool` (`with_history_tool`), `GitReadTool`, profile and programmatic HTTP MCP discovery (`with_mcp_from_profile`, `with_http_mcp_server`), usage telemetry (`with_usage_metrics_sink`), and live event callbacks via `Agent::builder()`. Run single-shot prompts with `agent.run(prompt)` or hold multi-turn conversations with `agent.start()` / `session.send(prompt)` / `session.control_handle()` (`SessionControlHandle` for live `steer`, `follow_up`, and `interrupt`) / `session.last_thinking()`.
- **Out-of-band structured `decide()` (`decide`, `decide_request`):** Call `agent.decide(context, questions)` or `session.decide(context, questions)` (`decide_request` for full `DecisionRequest` control) to obtain schema-checked `Bool`, `Enum`, `Number`, and `JsonSchema` answers without reading or writing `AgentStore` conversation entries. Decisions enforce the configured `ResidencyPolicy`, settle exact `MicroUsd` spend against `AgentSession`'s remaining budget cap, and emit `UsageMetricsSink` samples.
- **Fail-closed approval pauses by default:** Installs `GuardApprovalHook` by default so destructive shell commands (`rm -rf`, force pushes, raw disk writes) and sensitive writes (`.env`, `.ssh/`, `auth.json`, `.git/hooks/`) pause cleanly with `StopReason::AwaitingApproval(PendingApproval)` until `session.approve(&id)` or `session.deny(&id, reason)` is called—or route directly through `.on_approval(...)`. Opt out explicitly with `.allow_unguarded_effects()` for isolated containers.
- **Confined workspace filesystem (`fs`) and workspace tools (`tools`):** Exposes Pi-style `read` (with optional 1-based line numbers), `write`, `edit`, `bash`, `ls`, `find`, and `grep` (regex via `regex-lite` and literal search). `WorkspaceFs` accepts relative and in-root absolute paths while normalizing to `SkillRelPath`, enforcing UTF-8 / size caps, rejecting NUL bytes and symlinks on every path component via `rustix::fs` (`openat`, `mkdirat`, `renameat`, `O_NOFOLLOW`), respecting root and nested `.gitignore` rules during walks, and performing atomic writes and exact unique `edit` replacements. `bash` delegates directly to `allen_harness::process::{BashTool, LocalProcessManager}`.
- **Structured JSON final-answer verification (`json_output`):** `JsonOutputCheck` (`FinalAnswerCheck`) and `extract_json_object` validate final assistant JSON objects (raw, fenced, or embedded) with required top-level keys, custom validator closures, and bounded retry counts.
- **Short, cache-stable Pi system prompt (`prompt`):** `build_pi_system_prompt` advertises only registered tools, avoids wall-clock timestamps in the prefix, and optionally loads bounded `AGENTS.md` (falling back to `CLAUDE.md`) from the workspace root.

## Cargo Features

- `default = ["coding-tools"]`: Includes `fs` and `tools` (`read`, `write`, `edit`, `bash`, `ls`, `find`, `grep`) on `allen_store::InMemoryStore` with zero SQLite dependencies.
- `coding-tools`: Enables the `fs` and `tools` modules and `AgentBuilder::with_coding_tools` / `with_read_only_tools`.
- `sqlite`: Enables `AgentBuilder::with_sqlite(path)` backed by `allen_store_sqlite::SqliteAgentStore`.
- `profiling`: Forwards `allen-harness/profiling` for optional `tracing-subscriber` setup.
- `tracy`: Enables `profiling` and forwards `allen-harness/tracy`.

## Quickstart

```toml
[dependencies]
allen-agent = "1.7"
tokio = { version = "1.48", features = ["rt-multi-thread", "macros"] }
```

```rust,no_run
use allen_agent::prelude::*;

#[tokio::main]
async fn main() -> Result<(), AgentError> {
    let agent = Agent::builder()
        .in_dir(".")
        .with_coding_tools()
        .with_model_from_env()
        .with_max_spend(MicroUsd::from_usd(1.0)?)
        .build()?;

    let mut session = agent.start().await?;
    let mut output = session.send("Inspect Cargo.toml and summarize dependencies.").await?;

    while let StopReason::AwaitingApproval(pending) = output.stop_reason {
        // Inspect pending.tool_name, pending.summary, and pending.targets before deciding.
        output = session.deny(&pending.approval_id, "dry-run session").await?;
    }

    println!("{}", output.text);
    session.close().await?;
    Ok(())
}
```

## Example & Verification

Run the offline headless CLI demo (exercising `write`, `read`, `edit`, and `bash` with an in-memory `ScriptedProvider`, no API keys required):

```sh
cargo run --locked -p allen-agent --example headless_agent -- --show-prompt
cargo run --locked -p allen-agent --example headless_agent -- --demo
cargo run --locked -p allen-agent --example headless_agent -- --demo --json
cargo run --locked -p allen-agent --example readonly_review
```

Run the crate checks across all feature profiles:

```sh
cargo test --locked -p allen-agent --no-default-features
cargo test --locked -p allen-agent
cargo test --locked -p allen-agent --all-features
cargo test --locked -p allen-agent --doc --all-features
cargo clippy --locked -p allen-agent --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked -p allen-agent --no-deps --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked -p allen-agent --no-deps --no-default-features
```

## Opt-in queued read-only child jobs

`queued_children::ReadOnlyChildCoordinator` exposes a provider-independent
native queue for a single conversational parent. Supply an existing parent
session, a shared spend ledger and one shared host admission semaphore (leave
capacity for the interactive parent). The host approves 0–20 worker slots and
named `ChildProfile` values with model/provider, protocol, role, reasoning,
output/token/spend limits and shared resource admission. The model may select
only a permitted profile, stable key and bounded assignment via the typed
`submit_child` Delegate tool. A zero-worker coordinator rejects submission and
dispatch but can inspect prior jobs.

Each job atomically receives an independent child session and queued native run.
The host calls `run_next` in its service loop; concurrent calls dispatch
rolling jobs fairly across available profiles without waiting for an entire
batch. `status`, `list`, `result` and `events` are parent-scoped. Results
contain a bounded preview and immutable native entry ID and digest. A child
that stops on output length, is interrupted, returns no visible answer or
has unknown/incomplete finish metadata settles as a distinct failed event;
budget, wall-clock or turn limits park it. Do not reserve a parent wake for
an incomplete answer. The host may explicitly acknowledge the incomplete
notification after retaining its reason and original transcript, then
submit a new independently authorized job rather than replaying the old run. Register
`result_tool` separately under a read ceiling if the parent needs the answer;
its contents remain untrusted. The host may cancel queued jobs durably or
request cancellation of a running job it owns. Only recorded settlement
confirms cancellation.

For a completed child, an explicit host `prepare_wake` reservation creates a
typed peer-origin follow-up. A host serializes idle wake delivery through
`AgentSession::deliver_child_wake_and_wait` alongside human sends; the awaited
driver drains output before accepting the next prompt. Enable
`AgentBuilder::with_lease_heartbeat` to maintain the parent lease during idle
periods. After completion,
`acknowledge_wake` checks the exact stored parent command receipt; reading
events or receiving a provisional notification never acknowledges a wake.
The parent must independently review results. A crash with uncertain delivery
or unknown spend must be reconciled by the host, not blindly restarted.
A reserved wake may be explicitly abandoned only after the parent run is
closed and the store atomically verifies no matching command receipt or
peer-origin input in any branch. The abandoned marker does not imply
delivery or parent review; stale in-memory handles cannot subsequently send.
The host owns parent writer exclusivity, scheduling, service lifetime,
provider permits and any external notification or approval experience.

This first implementation permits **no child tools**, no nested delegation,
and bounds assignment text to 16 KiB. It is not a full multi-tool skill runner
or a context-window extension; adding read tools requires explicit narrow
allowlists and provenance policy. The coordinator assumes one process owns
its parent and shares admission/ledger across its providers. It does not
implement distributed aggregate admission or multi-tenant scheduling. It
never infers provider capacity, and does not supply a daemon or GUI. Persistent
stores are required for restart recovery; memory storage is process-local.

Offline reproducible SDK and backend conformance:

```sh
cargo test --locked -p allen-agent --features sqlite --test queued_child_sdk --test queued_child_holdout
```

The current runtime's normal model-turn cost/token limits are checks against
committed totals, not atomic reservations of a provider's maximum possible
charge. Concurrent calls can overshoot a committed threshold. Each active profile must declare explicit host charging authority:
`NoCharge` certifies a local or mock route; `HostEnforcedReservation` certifies
a host-provided conservative reservation adapter across parent and child paid
calls. Missing authority rejects the profile; the SDK does not itself prove
a host adapter's external provider maximum. Profile token thresholds use the shared committed ledger, not
separate multiplied budgets. A recovered parent must reconcile its full
prior spend and token history, including any abandoned branches and unknown
provider usage, before resuming.
