# Changelog

All notable changes to the Allen workspace (`allen-types` through `allen-agent`) are documented in this file.

## [1.6.0] - 2026-12-11

### Added
- **`allen-agent` read-only inspection tools (`ls`, `find`, `grep`):** Added `WorkspaceFs::resolve_dir_path`, `WorkspaceFs::list_dir`, `WorkspaceFs::walk_files` (with root and nested `.gitignore` filtering, symlink rejection/skipping, and `.git/` exclusion), `path_glob_match`, `LsTool`, `FindTool`, and `GrepTool` (regex via `regex-lite` behind `coding-tools`, literal mode, case-insensitive mode, context lines, binary skipping, and 50 KiB output caps).
- **`allen-agent` line-numbered file reads:** Added `ReadTool::with_line_numbers(bool)`, `read_only_tools_with_line_numbers`, `coding_tools_with_line_numbers`, and `AgentBuilder::with_line_numbered_reads(bool)`. `read_only_tools` now includes `[read, ls, find, grep]` and `coding_tools` includes `[read, write, edit, bash, ls, find, grep]`.
- **`allen-agent` structured JSON output validation:** Added `JsonOutputCheck` (implementing `FinalAnswerCheck`) and `extract_json_object` (handling raw JSON, fenced ```` ```json ```` blocks, and embedded balanced objects with string-escape awareness), wired via `AgentBuilder::with_json_output_check` and `AgentBuilder::with_final_check`.
- **`allen-agent` builder and session controls:** Added `AgentBuilder::with_provider_policy` (preserving any stricter `ResidencyPolicy` floor), `with_temperature`, `with_max_output_tokens`, `with_pricing`, `with_retry_policy`, `with_shared_spend_ledger`, `with_soft_stop_ratio`, `with_final_turn_prompt`, and `AgentSession::last_thinking()`.
- **`allen-agent` offline read-only example:** Added `crates/allen-agent/examples/readonly_review.rs` demonstrating `with_read_only_tools()`, line-numbered reads, `JsonOutputCheck`, and `SharedSpendLedger`.
- **`allen-runtime` multi-session `SharedSpendLedger`:** Added `SharedSpendLedger::sync_session_committed_for(session_id, cost, tokens)` so multiple concurrent or sequential `SessionRuntime` / `Agent` sessions share one atomic spend ledger without overwriting each other's committed totals.
- **`allen-model` unsized `RetryingModelProvider`:** Widened `RetryingModelProvider<P: ?Sized>` so `RetryingModelProvider::from_arc` wraps `Arc<dyn ModelProvider>` directly.

## [1.5.0] - 2026-12-11

### Added
- **`allen-model` direct OpenAI ZDR wire parity:** Direct OpenAI Responses and Chat Completions requests send `store: false` when `zero_data_retention` is enabled, translate `response_format` into Responses `text.format`, handle reasoning-model temperature constraints, and surface sanitized structured HTTP 4xx diagnostics.
- **`allen-model` reusable retry wrapper:** Added `RetryPolicy`, `RetryingModelProvider`, and `collect_completion` with bounded exponential backoff, `Retry-After` capping, and pre-payload transient retry semantics.
- **`allen-runtime` concurrent spend reservations:** Added `SharedSpendLedger::try_reserve`, `SpendReservation` (RAII settle/release), `SpendReservationError`, `inflight_reserved()`, `remaining_budget()`, and optional `DecisionOptions::with_retry_policy`.
- **`allen-model` & `allen-harness` catalog updates:** Curated OpenRouter fallback defaults and pricing metadata.
- **`scripts/check-boundaries.sh`:** Added manifest dependency boundary verification alongside workspace crate isolation and `wasm32` checks.

## [1.4.0] - 2026-04-20

### Added
- **`allen-http` & `allen-credentials` write-only credential grants:** Added origin-pinned `CredentialGrant`, `GrantStore`, and `load_grant_store_from_file` so HTTP tools inject credentials without exposing secrets to model context.
- **`allen-runtime` & `allen-agent` out-of-band `decide()`:** Added schema-checked typed `Bool`, `Enum`, `Number`, and `JsonSchema` decisions without mutating session history, sharing budget caps and residency enforcement with active sessions.
- **Documentation bundles:** Added `docs/skill.md` and `docs/llms-full.txt`.

## [1.3.0] - 2026-04-17

### Added
- **`allen-agent` (Layer 4):** Added the fluent `Agent` / `AgentBuilder` / `AgentSession` SDK with `WorkspaceFs`, confined `read`/`write`/`edit`/`bash` tools, cache-stable Pi system prompt assembly, pause/resume `GuardApprovalHook` approvals, and optional `sqlite` persistence.
- **Post-quantum TLS & HTTP/2 pooling (`allen-http`):** Migrated outbound HTTP transport to pooled `hyper` v1 + `rustls` on `aws-lc-rs` with `prefer-post-quantum` and per-phase `RequestTimings`.

## [1.2.0] - 2026-04-06

### Added
- **Initial crates.io multi-crate workspace (`allen-types` through `allen-harness`):** Layers 0–3 with `#![forbid(unsafe_code)]`, `wasm32-unknown-unknown` policy cores, atomic `StepCommit` persistence, SQLite backend, five-dialect streaming, and headless `SessionRuntime`.
