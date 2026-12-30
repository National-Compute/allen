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
