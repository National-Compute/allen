# Changelog

All notable changes to the Allen workspace (`allen-types` through `allen-agent`) are documented in this file.

## [Unreleased]

## [1.7.1] - 2026-12-27

### Fixed
- **Reasoning kept between turns over OpenAI Responses (`allen-model`, `allen-types`):** An answer with encrypted reasoning, whose events carry their output index and whose messages finish in that order, returns to the model as the items it arrived in: every reasoning item, message and tool call unchanged. An answer whose messages finish out of order may return without its reasoning. Codex requests with reasoning ask for the encrypted content. Only the provider, endpoint, dialect and model that wrote an answer receive its reasoning. An answer that was changed since, or whose tool arguments broke off, returns without it. Earlier versions dropped every reasoning item, so a model saw its tool calls without the reasoning behind them.
- **Error text beside reasoning (`allen-model`):** When a request over OpenAI Responses carries encrypted reasoning, or the failed answer holds a reasoning event, a reasoning item or encrypted content, the error holds the HTTP status and the kind of the error in place of the provider's words, which may repeat the encrypted content. `Debug` output of a `ContentBlock` shows `[redacted]` in place of a thinking signature.
- **Several messages in one answer over OpenAI Responses (`allen-model`):** When events carry their output index, a message without text deltas keeps the text of its finished item. Earlier versions dropped it once another message had text.

## [1.7.0] - 2026-12-14

### Added
- **Separate cached and uncached input token accounting (`allen-types`, `allen-model`, `allen-policy`):** Added `UsageView`, `TokenUsage::from_inclusive_prompt`, `TokenUsage::from_exclusive_prompt`, `TokenUsage::uncached_input_tokens`, `TokenUsage::total_prompt_tokens`, `TokenUsage::view`, and checked integer `ModelPricing::checked_estimate`. OpenAI Chat Completions, OpenAI Responses, Google `generateContent`, Anthropic Messages, and `allen_policy::policy_codec::extract_json_metadata` parsers normalize cached reads via `from_inclusive_prompt` or `from_exclusive_prompt` so cached reads are billed once without double-counting uncached input tokens.
- **One-shot `max_turns` synthesis turn (`allen-runtime`):** When `RuntimeOptions::final_turn_prompt` is configured and a run reaches `max_turns`, `SessionRuntime` records skipped unresolved tool calls, appends the synthesis prompt once with tool declarations stripped, and exits with `TurnStopReason::MaxTurns`.
- **Prefix-cache invariance verification (`allen-types`, `allen-runtime`, `allen-harness`):** Added `allen_types::text::sha256_hex` and `allen_runtime::{PrefixStabilityOptions, PrefixStabilitySummary, prefix_sha256, assert_prefix_stable, assert_prefix_stable_with_options}` (re-exported in `allen_runtime::prelude` and `allen_harness::prelude`) to verify immutable `(tools, prefix_messages)` SHA-256 digests across turns with configurable trailing volatile messages and compaction epoch boundaries.
- **OpenAI Responses `strict` tool schema forwarding & web tool schema parity (`allen-model`, `allen-runtime`):** `OpenAiResponses` and `OpenAiCodexResponses` request bodies forward `ToolDeclaration::strict` when specified, and `WebFetchTool` / `WebSearchTool` set `strict: Some(false)` to match their optional schema fields (`max_bytes`, `max_results`).

### Changed
- **Transient HTTP and SSE retry hardening (`allen-model`, `allen-runtime`):** `ProviderError::is_retryable` rejects all client `4xx` responses except `408 Request Timeout` and `429 Too Many Requests`; `execute_openai_chat_completion` delegates non-2xx responses to `classify_http_error`; `classify_inline_sse_error` handles generic `type: "error"` SSE frames, string numeric codes, and policy refusal messages across OpenAI Chat Completions and OpenAI Responses streams; `validate_live_stream_completion`, `RetryingModelProvider`, and `SessionRuntime` classify pre-payload live SSE EOF before protocol completion as `ProviderErrorKind::TransientUpstream`; and `SessionRuntime` records `retry_count` in command receipts and `export_entries_to_atif_json` step/final metrics alongside `provider_retry_count`.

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
