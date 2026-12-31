# `allen-runtime`

Layer 3 headless interactive and batch agent runtime generic over `AgentStore`, `ModelProvider`, `PolicyGate`, and `ToolRegistry` for the [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md).

- **Boundary:** `#![forbid(unsafe_code)]`, zero SQL drivers, zero UI, zero product prose.
- **Built on:** [`allen-types`](https://crates.io/crates/allen-types), [`allen-policy`](https://crates.io/crates/allen-policy), [`allen-store`](https://crates.io/crates/allen-store), [`allen-http`](https://crates.io/crates/allen-http), and [`allen-model`](https://crates.io/crates/allen-model).
- **License:** `MIT OR Apache-2.0` ([Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE), [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT))

## Capabilities

- **Unified FSM engine & `turn_fsm`:** `SessionRuntime::builder(store, provider, gate, tools).build()` drives `allen_types::lifecycle` and `allen_runtime::turn_fsm::decide_next_step` across interactive command streams (`serve_session` / `serve_session_with_outcome`) and single-shot/resumed batch runs (`run_once`, `resume_from_store`).
- **Interactive controls & interruption:** Idempotent `CommandId` receipts, optimistic `SessionRevision` CAS, live mid-turn `Steer` / `FollowUp` / `PriorityStop` (`SteerInterruptPolicy::AtToolBoundary` and `SteerInterruptPolicy::AbortModelStream` for immediate stream cancellation and retry-sleep wakeups), `/tree` `SwitchLeaf`, `external_soft_stop`, and `Running -> Waiting -> Running` human approval and dialog parking.
- **Tool-failure classification & loop guard (`ToolLoopGuardConfig`):** Sliding-window `ToolFailureClass` classification (`PermissionOrBoundary`, `NotFound`, `InvalidInput`, `Other`) across varied arguments and interleaved zero-exit probes, `LoopGuardAction` (`HintOnly`, `SoftStopForFinalTurn`, `CancelTurn`), durable `allen:loop_guard_triggered:v1` journal entries, and `RuntimeHook::on_tool_loop_guard`.
- **Crash recovery & resilience:** Startup `Claimed -> Unknown` effect reconciliation, optional background `LeaseHeartbeat` halting immediately on `StaleFence`, bounded transient retries without duplicate turns or spend drift, non-destructive recency-preserving compaction (`CompactionSummarizer::summarize_with_context`, `fold_compaction_summary`), scoped active-branch history recovery (`SessionHistoryTool`), and idle prompt-cache warming.
- **Composable middleware (`RuntimeHook`):** Inspect or modify model requests (`max_output_tokens`, `temperature`, `response_format`), observe settled model responses, observe tool calls, and append guidance hints to tool results via `RuntimeOptions::with_runtime_hook`.
- **Out-of-band typed `decide()` & concurrent spend reservations (`decide`):** `decide()` and `SessionRuntime::decide()` evaluate structured questions (`DecisionQuestion`: `Bool`, `Enum`, `Number`, `JsonSchema`) directly through `ModelProvider` without reading or writing `AgentStore` entries, with optional `RetryPolicy` retries, `ProviderPolicy` residency checks, `SharedSpendLedger::try_reserve` RAII in-flight `MicroUsd` reservations (`SpendReservation`) shared across concurrent callers and session turns, exact `MicroUsd` cost settlement against `PricingCatalog` + `BudgetLimits`, and `UsageMetricsSink` reporting.
- **Harbor ATIF-v1.8 export (`atif`) & SSRF web tools (`web_tools`):** Export durable `SessionEntry` branches into schema-valid ATIF-v1.8 JSON trajectories with automatic secret redaction, and run native `WebTool` (consolidated `fetch` + optional `search`), `WebFetchTool`, or `WebSearchTool` over `allen-http`.
- **Host usage metrics sink (`UsageMetricsSink`) & tracing (`profiling`):** Optional [`RuntimeOptions::usage_metrics_sink`] emits per-turn `UsageMetricSample` snapshots (`token` counts, settled micro-USD cost, duration, and role/source metadata) to host telemetry backends without pulling OpenTelemetry dependencies into `allen-runtime`. Core runtime loops emit `tracing` spans (`allen_runtime.*`); enabling `profiling` unlocks `profiling::init_profiling` (`tracing-subscriber`), and enabling `tracy` attaches `tracing-tracy` (`ondemand`, localhost-only) alongside `profiling::frame_mark`.
- **Features:** `profiling` (`tracing-subscriber`), `schemars` (`tools::json_schema_for`), `tracy` (`profiling` + `tracing-tracy` + `allen-http/tracy`).

## Verification

```sh
cargo test -p allen-runtime --all-features
cargo test -p allen-runtime --no-default-features
```

Managed native child sessions use the existing terminal run/outbox settlement
boundary but require a final substantive assistant entry from that exact run
with natural provider stop and nonblank visible output. Length, abort,
unknown stop, blank or pending tools produce a failed terminal child event;
hard budget, turn or wall-clock limitations park the child. The original
assistant entry and spend remain persisted. Ordinary interactive parent
terminal behavior is unchanged.
