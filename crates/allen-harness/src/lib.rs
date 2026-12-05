//! Reusable, client-agnostic agent harness primitives built on [`allen_runtime`].
//!
//! `allen-harness` owns **Layer 3b** of the Allen Open Agent Infrastructure Standard. It
//! provides the prompt assembly, shell and file approval guards, recursive skill discovery,
//! interactive dialog and checklist tools, profile directory resolution, native MCP
//! discovery, profile-backed model pricing, unified model catalog sync, and settings CAS
//! service that any CLI, TUI, desktop shell, or server needs to run an interactive or headless
//! agent on [`allen_runtime::SessionRuntime`].
//!
//! The crate enforces `#![forbid(unsafe_code)]` and links zero HTTP server or host-product crates.
//!
//! # Architecture & Layer Role
//!
//! Layer 3 (`allen-runtime`) executes durable sessions against caller-supplied prompts,
//! approval hooks, tools, and pricing catalogs without prescribing any client's prompt text
//! or workflow tools. `allen-harness` builds directly on `allen-runtime` so host daemons,
//! CLIs, and external Rust consumers share one verified harness stack instead of duplicating
//! shell parsers, skill scanners, or MCP clients:
//!
//! - **Tool-accurate prompt assembly ([`prompt`]):** Builds cache-stable system prompts from
//!   [`prompts`] guidelines plus tool rules generated strictly from the active toolset.
//! - **Shell and sensitive-path guards ([`prompt::GuardApprovalHook`]):** Implements
//!   [`allen_runtime::EffectApprovalHook`] to pause destructive shell commands (including
//!   pipelines, subshells, `sh -c`, `eval`, and `env -S`) and writes to secret files.
//! - **Recursive skills and `read_skill` ([`skills`]):** Loads `settings.json` instruction
//!   overrides, scans curated profile skill trees and [`skills::SkillWorkspace`]-confined
//!   workspace skills, and exposes [`skills::ReadSkillTool`] without widening workspace access.
//! - **Interactive `ask` and `todo` tools ([`tools`]):** Validates structured human dialogs
//!   ([`tools::AskTool`]) and shared in-memory checklists ([`tools::TodoTool`]) before
//!   policy authorization.
//! - **Async process management & shell tools ([`process`]):** Runs workspace `bash`
//!   commands through [`process::ProcessManager`] / [`process::LocalProcessManager`] with
//!   process-group isolation, automatic backgrounding, and [`process::JobsTool`] supervision.
//! - **Deterministic profile layout ([`profile`]), settings ([`settings`]), and catalog ([`model_catalog`]):**
//!   Resolves validated organization and per-user profile paths and seeds non-secret defaults
//!   (`settings.json`, `models.json`, `models-store.json`) without copying `auth.json`.
//! - **Native MCP client ([`mcp`]):** Discovers and invokes HTTP (JSON and SSE) and stdio
//!   MCP servers from profile and per-user `mcp.json` files with SSRF guards and cleared
//!   child environments.
//! - **Profile-backed pricing ([`pricing`]):** Builds an [`allen_types::money::PricingCatalog`]
//!   from `models-store.json`, `models.json`, builtin fallback models, and Inkling-2-Mini
//!   rates using checked integer [`allen_types::money::MicroUsd`] math.
//!
//! # Cargo Features
//!
//! | Feature | Default | Description |
//! | --- | --- | --- |
//! | `default` | Yes (empty) | Builds every harness module with zero JSON Schema, subscriber, or profiler dependencies. |
//! | `profiling` | No | Enables `allen-runtime/profiling` (`tracing-subscriber` initialization helper). |
//! | `schemars` | No | Derives `schemars::JsonSchema` on [`prompt::SessionMode`], [`tools::TodoItem`], and [`tools::TodoStatus`], and enables `allen-types/schemars`, `allen-policy/schemars`, `allen-protocol/schemars`, and `allen-runtime/schemars`. |
//! | `tracy` | No | Enables `profiling` plus `allen-runtime/tracy` and `allen-http/tracy` for live Tracy capture. |
//!
//! # Module Map
//!
//! - [`prompts`]: Static text catalog, [`prompts::TextId`], [`prompts::render_with`],
//!   [`prompts::render`], and model-facing [`prompts::tools`] descriptions.
//! - [`prompt`]: [`prompt::SessionMode`], [`prompt::build_stable_system_prompt`],
//!   [`prompt::build_stable_system_prompt_with_options`], and [`prompt::GuardApprovalHook`].
//! - [`skills`]: [`skills::DiscoveredSkill`], [`skills::InstructionsRuntimeSettings`],
//!   [`skills::ReadSkillTool`], [`skills::SkillWorkspace`], [`skills::ConfinedFsWorkspace`],
//!   [`skills::SkillRelPath`], [`skills::parse_skill_frontmatter`],
//!   [`skills::collect_skills_from_trusted_dir`], [`skills::collect_workspace_skills_guarded`],
//!   [`skills::load_instructions_runtime_settings`], [`skills::profile_prompt_fingerprint`],
//!   and [`skills::read_trusted_file_capped_utf8`].
//! - [`tools`]: [`tools::AskTool`], [`tools::ASK_TOOL_NAME`], [`tools::TodoTool`],
//!   [`tools::TODO_TOOL_NAME`], [`tools::TodoItem`], [`tools::TodoStatus`], and
//!   [`tools::parse_todo_items`].
//! - [`profile`]: [`profile::validate_profile_segment`], [`profile::resolve_org_profile_dir`],
//!   [`profile::resolve_user_profile_dir`], and [`profile::ensure_org_profile_dir`].
//! - [`settings`]: SHA-256 CAS [`settings::SettingsService`] for `<agent_dir>/settings.json`.
//! - [`model_catalog`]: Unified model catalog reader and sync (`read_model_catalog`, `sync_model_catalog`).
//! - [`git_read`]: [`git_read::GitReadTool`], [`git_read::GithubReadTool`],
//!   [`git_read::GithubWriteTool`], [`git_read::PublicRepoWriteGate`], [`git_read::PublicGithubWriteRequest`],
//!   [`git_read::RepoWriteMeta`], [`git_read::GitReadAction`], [`git_read::GithubReadAction`],
//!   [`git_read::GithubWriteAction`], [`git_read::GIT_READ_TOOL_NAME`],
//!   [`git_read::GITHUB_READ_TOOL_NAME`], and [`git_read::GITHUB_WRITE_TOOL_NAME`].
//! - [`mcp`]: [`mcp::McpServerSpec`], [`mcp::LoadedMcpTools`], [`mcp::load_profile_mcp_tools`],
//!   and [`mcp::load_profile_mcp_tools_with_config`].
//! - [`pricing`]: [`pricing::catalog_cost_to_model_pricing`] and
//!   [`pricing::build_profile_pricing_catalog`].
//! - [`process`]: [`process::ProcessManager`], [`process::LocalProcessManager`],
//!   [`process::BashTool`], [`process::JobsTool`], [`process::BashToolConfig`], and
//!   [`process::ProcessManagerConfig`].
//! - [`prelude`]: Re-exports the primary types and constructors for ergonomic wiring.
//!
//! # Quick Start
//!
//! Assemble a tool-accurate system prompt, check a shell command with
//! [`prompt::GuardApprovalHook`], validate `ask` and `todo` tool calls, and settle token
//! usage through a profile pricing catalog:
//!
//! ```rust
//! use allen_harness::prelude::*;
//! use allen_policy::policy::{ActionDescriptor, EffectClass, ToolIdentity};
//! use allen_runtime::EffectApprovalHook;
//! use allen_runtime::tools::Tool;
//! use allen_types::money::{CostBasis, TokenUsage};
//! use serde_json::json;
//! use std::sync::{Arc, Mutex};
//!
//! // 1. Assemble a cache-stable system prompt scoped strictly to enabled tools.
//! let active_tools = vec![
//!     "read".to_owned(),
//!     "ask".to_owned(),
//!     "todo".to_owned(),
//!     "read_skill".to_owned(),
//! ];
//! let system_prompt = build_stable_system_prompt(SessionMode::Code, false, &active_tools);
//! assert!(system_prompt.contains("Available tools in this session: ask, read, read_skill, todo."));
//! assert!(!system_prompt.contains("`bash`"));
//!
//! // 2. Evaluate shell commands through GuardApprovalHook before execution.
//! let guard = GuardApprovalHook;
//! let bash_ident = ToolIdentity {
//!     name: "bash".to_owned(),
//!     implementation_id: "example::bash".to_owned(),
//!     schema_sha256: "0".repeat(64),
//! };
//! let risky = ActionDescriptor::new(
//!     bash_ident,
//!     EffectClass::SpawnProcess,
//!     vec!["rm -rf target".to_owned()],
//!     &json!({ "command": "rm -rf target" }),
//! );
//! assert!(guard.requires_approval(&risky).is_some());
//!
//! // 3. Validate structured `ask` and `todo` payloads before authorization.
//! let ask = AskTool::new();
//! let ask_action = ask
//!     .describe(&json!({
//!         "questions": [{ "id": "mode", "prompt": "Run full suite?", "options": ["yes", "no"] }]
//!     }))
//!     .unwrap();
//! assert_eq!(ask_action.targets(), &["dialog:mode".to_owned()]);
//!
//! let checklist = Arc::new(Mutex::new(Vec::<TodoItem>::new()));
//! let todo = TodoTool::new(checklist);
//! let todo_action = todo
//!     .describe(&json!({
//!         "items": [{ "label": "Verify docs", "status": "in_progress" }]
//!     }))
//!     .unwrap();
//! assert_eq!(todo_action.targets(), &["checklist:1 items".to_owned()]);
//!
//! // 4. Build a profile pricing catalog and settle token usage with checked integer math.
//! let profile_dir = std::env::temp_dir().join(format!("allen-harness-qs-{}", std::process::id()));
//! std::fs::create_dir_all(&profile_dir).unwrap();
//! let catalog = build_profile_pricing_catalog(&profile_dir);
//! let settled = catalog.settle(
//!     "thinkingmachines/inkling-2-mini",
//!     TokenUsage {
//!         input_tokens: 100_000,
//!         output_tokens: 10_000,
//!         cache_read_tokens: 50_000,
//!         cache_write_tokens: 0,
//!     },
//!     None,
//! );
//! assert_eq!(settled.basis, CostBasis::EstimatedFromCatalog);
//! assert_eq!(settled.amount.as_micros(), 9_000);
//! let _ = std::fs::remove_dir_all(&profile_dir);
//! ```
//!
//! # Security Invariants
//!
//! - **Memory safety:** `#![forbid(unsafe_code)]` across the entire crate.
//! - **Fail-closed path validation:** [`profile::validate_profile_segment`] rejects `.`, `..`,
//!   path separators, and non-ASCII bytes; [`profile::ensure_org_profile_dir`] creates `0700`
//!   directories on Unix and never copies `auth.json`.
//! - **Containment on skill reads:** [`skills::collect_workspace_skills_guarded`] and
//!   [`skills::ReadSkillTool`] open every file through [`skills::SkillWorkspace`]
//!   ([`skills::ConfinedFsWorkspace`] by default), blocking `..` traversal and symlink escapes.
//! - **SSRF and environment isolation for MCP:** HTTP MCP calls flow through
//!   [`allen_http::safe_http_request`]; stdio MCP processes run with `.env_clear()`,
//!   minimal inherited variables (`PATH`, `HOME`, `TMPDIR`), `kill_on_drop(true)`, bounded
//!   timeouts, and 1 MiB response line limits.
//! - **No secret leakage in diagnostics:** [`mcp::McpServerSpec`] and [`mcp::LoadedMcpTools`]
//!   omit header values and environment secrets from `Debug` output and warnings.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod git_read;
pub mod mcp;
pub mod model_catalog;
pub mod prelude;
pub mod pricing;
pub mod process;
pub mod profile;
pub mod prompt;
pub mod prompts;
pub mod settings;
pub mod skills;
pub mod tools;
