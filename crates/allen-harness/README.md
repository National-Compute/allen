# `allen-harness`

Reusable, client-agnostic agent harness primitives built on [`allen-runtime`](https://crates.io/crates/allen-runtime) (Layer 3b of the [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md)).

- **Boundary:** `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero HTTP server or host-product dependencies.
- **Built on:** [`allen-types`](https://crates.io/crates/allen-types), [`allen-policy`](https://crates.io/crates/allen-policy), [`allen-protocol`](https://crates.io/crates/allen-protocol), [`allen-http`](https://crates.io/crates/allen-http), [`allen-credentials`](https://crates.io/crates/allen-credentials), [`allen-model`](https://crates.io/crates/allen-model), and [`allen-runtime`](https://crates.io/crates/allen-runtime).
- **License:** `MIT OR Apache-2.0` ([Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE), [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT))

## Capabilities

- **Prompt catalog (`prompts`):** Typed build-time prompt and tool catalog compiled from `assets/text-catalog.json` (`TextId`, `CATALOG`, `render_with`, `render`, `tools`, `ENGINEERING_GUIDELINES`, `COMMIT_GUIDELINE`, `TODO_GUIDELINE`).
- **Prompt assembly & approval guards (`prompt`):** `SessionMode`, `build_stable_system_prompt`, `build_stable_system_prompt_with_options`, and `GuardApprovalHook` (implementing `allen_runtime::EffectApprovalHook` to gate destructive shell commands and writes to sensitive credential paths).
- **Recursive skills & instructions (`skills`):** `InstructionsRuntimeSettings`, `DiscoveredSkill`, `ReadSkillTool`, `parse_skill_frontmatter`, `collect_skills_from_trusted_dir`, `collect_workspace_skills_guarded`, `load_instructions_runtime_settings`, `profile_prompt_fingerprint`, and `read_trusted_file_capped_utf8`.
- **Interactive checklist & dialog tools (`tools`):** `AskTool` (`"ask"`) for structured 1–6 question human dialogs and `TodoTool` (`"todo"`) backed by `TodoItem` and `TodoStatus`.
- **Async process management & shell tools (`process`):** `ProcessManager`, `LocalProcessManager`, `BashTool`, `JobsTool`, `BashToolConfig`, and `ProcessManagerConfig` for confined workspace `bash` execution with automatic backgrounding, bounded head/tail capture, and `jobs` inspection/control.
- **Profile, settings & catalog (`profile`, `settings`, `model_catalog`, `pricing`):** `0700` org/user profile paths without copying `auth.json`, SHA-256 CAS `SettingsService` on `<agent_dir>/settings.json`, unified model catalog sync, and checked `MicroUsd` pricing (`build_profile_pricing_catalog`).
- **Native MCP discovery & execution (`mcp`):** `McpServerSpec`, `McpClientOptions`, `McpToolNaming`, `McpToolFilter`, `McpTrustMode`, `McpDiscoveryReport`, `LoadedMcpTools`, `discover_http_mcp_tools`, `load_profile_mcp_tools`, and `load_profile_mcp_tools_with_config` for SSRF-guarded HTTP (JSON + SSE) and env-isolated stdio MCP servers with bounded `nextCursor` pagination and cycle detection.

## Cargo Features

- `default` (empty): Builds prompt, guard, skill, tool, MCP, profile, settings, catalog, git, and pricing modules with zero JSON Schema codegen, subscriber, or profiler dependencies.
- `profiling`: Enables `allen-runtime/profiling` (`tracing-subscriber` initialization helper).
- `schemars`: Derives `schemars::JsonSchema` on `SessionMode`, `TodoItem`, and `TodoStatus` and enables `allen-types/schemars`, `allen-policy/schemars`, `allen-protocol/schemars`, and `allen-runtime/schemars`.
- `tracy`: Enables `profiling` and forwards the opt-in Tracy profiling feature to `allen-runtime/tracy` and `allen-http/tracy`.

## Verification

```sh
RUSTDOCFLAGS="-D warnings" cargo doc -p allen-harness --no-deps --all-features
RUSTDOCFLAGS="-D warnings" cargo doc -p allen-harness --no-deps
cargo test -p allen-harness --all-features
cargo clippy -p allen-harness --all-targets --all-features -- -D warnings
cargo fmt -p allen-harness -- --check
```
