# Layer 3 — Headless Runtime & Client-Agnostic Agent Harness

Layer 3 separates durable turn orchestration (`allen-runtime`) from reusable client-facing harness primitives (`allen-harness`) behind trait ports (`AgentStore`, `ModelProvider`, `PolicyGate`, `ToolRegistry`, `RuntimeHook`, `UsageMetricsSink`, `SkillWorkspace`, and `PublicRepoWriteGate`).

## `allen-runtime`

- **Unified FSM & command loop (`SessionRuntime`, `turn_fsm`):** Drives interactive command streams (`serve_session`, `serve_session_with_outcome`) and batch runs (`run_once`, `resume_from_store`) against any `AgentStore` with optimistic `SessionRevision` CAS, idempotent `CommandId` receipts, crash-safe `Claimed -> Unknown` recovery, and background `LeaseHeartbeat`.
- **Live control & bounded safety:** Handles mid-turn `Steer`, `FollowUp`, `PriorityStop`, `/tree` branch switches (`SwitchLeaf`), external soft-stop, `Running -> Waiting -> Running` dialog/approval pauses, bounded transient retries without duplicate spend or turns, non-destructive compaction (`CompactionSummarizer`), and idle cache warmup.
- **Tool & hook abstractions (`tools`, `hooks`):** Defines `Tool`, `TypedTool`, `TypedToolAdapter`, `ToolRegistry`, `StaticToolRegistry`, `ExecutionMode`, `RuntimeHook` (four interception points around model and tool steps), `EffectApprovalHook`, `FinalAnswerCheck`, `ChildOrchestrator`, and host telemetry callbacks via `UsageMetricsSink` (`UsageMetricSample`).
- **Built-in web tools & trajectories (`web_tools`, `atif`):** Provides SSRF-hardened `WebFetchTool` and `WebSearchTool` on `allen-http`, plus Harbor ATIF-v1.8 trajectory export with secret redaction (`atif::redact_json_secrets`).

## `allen-harness` (Layer 3b)

- **Compiled prompt catalog & assembler (`prompts`, `prompt`):** Compiles static guidelines and tool prose into `TextId` / `CATALOG` constants at build time and assembles cache-stable system prompts (`build_stable_system_prompt_with_options`) scoped strictly to active tool names alongside `GuardApprovalHook` for shell pipelines and sensitive paths.
- **Confined skills (`skills`):** Scans curated profile skill directories and workspace trees through `SkillWorkspace` (defaulting to `#![forbid(unsafe_code)]` `ConfinedFsWorkspace` with per-segment `symlink_metadata` rejection), serves `ReadSkillTool`, and supports caller-supplied built-ins (`with_builtin_skills`) and disabled-skill filters.
- **Interactive tools, MCP, settings & Git (`tools`, `mcp`, `settings`, `model_catalog`, `pricing`, `profile`, `git_read`):** Provides `AskTool`, `TodoTool`, HTTP/stdio MCP discovery with SSRF/env isolation, `SettingsService` CAS over `<agent_dir>/settings.json`, catalog sync, integer pricing catalogs, and read/write Git/GitHub tools (`GitReadTool`, `GithubReadTool`, `GithubWriteTool` delegating public-repo writes to `PublicRepoWriteGate`).
