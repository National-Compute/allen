# Changelog

All notable changes to the Allen workspace (`allen-types` through `allen-agent`) are documented in this file.

## [Unreleased]

### Fixed
- **Provider finish reasons (`allen-model`):** Preserve output-limit and tool-use classifications, including compatible Chat Completions and Google responses that omit a finish reason but provide tool calls. Refusal, filtering, and unknown or incomplete terminal metadata no longer become a natural stop.

## [1.7.4] - 2026-12-30

### Fixed
- **Session lease with several running runs (`allen-store-sqlite`, `allen-store`):** `acquire_session_lease` now fails with `LeaseHeldByOther` while any running run on the session has a live lease of another owner. `SqliteAgentStore` checked a single row and could grant a second owner the session. Without a conflict, both stores renew the caller's own run first. Contributed by [@QuentinCody](https://github.com/QuentinCody) in [#26](https://github.com/National-Compute/allen/pull/26).
- **`InMemoryStore` behaves like SQLite (`allen-store`):** An `entry_id` used in one session is refused in every other session, and a generated interactive run ID no longer overwrites a queued run with the same ID. The conformance suite now checks the lease and `entry_id` rules, so another `AgentStore` that breaks them fails it. Contributed by [@QuentinCody](https://github.com/QuentinCody) in [#26](https://github.com/National-Compute/allen/pull/26).

### Security
- **Public address checks (`allen-http`):** `is_public_ip` accepts IPv6 only from global unicast space (`2000::/3`) without its special-purpose blocks, so 6to4, Teredo, local-use NAT64, IPv4-translated, site-local and discard-only addresses are refused. `validate_public_http_url` and `safe_http_request` read an IP address with a trailing dot, such as `169.254.169.254.`, as that address. `validate_public_http_url` refuses hosts with percent-encoding or non-ASCII characters, which other clients can turn into an internal address; write international domain names in Punycode. Reported by [@QuentinCody](https://github.com/QuentinCody).
- **Review records (`allen-policy`):** `FrozenQualification` ignores surrounding whitespace when it compares the evaluator with the subject, and a passing verdict needs at least one evidence path that is not blank. Reported by [@QuentinCody](https://github.com/QuentinCody).

## [1.7.3] - 2026-12-29

### Added
- **Programmatic, policy-controlled HTTP/SSE MCP discovery (`allen-harness`, `allen-agent`):** Added `McpClientOptions`, `McpToolNaming` (`Prefixed` and `RawValidated`), `McpToolFilter` (`All`, `AllowPrefixes`, `AllowExact`, `DenyPrefixes`), `McpTrustMode` (`UntrustedExternal` and `TrustedHost`), `McpDiscoveryReport`, and `discover_http_mcp_tools` (plus `AgentBuilder::with_http_mcp_server`), with multi-prefix allowlists, explicit `filtered_out` / `rejected_invalid` / `truncated_by_limit` diagnostics, configurable protocol version (`2025-03-26` default), timeouts, response/output limits, and bounded `tools/list` `nextCursor` pagination with cycle detection across both HTTP and stdio MCP clients.
- **Failure-class-aware tool loop guard (`allen-runtime`, `allen-agent`):** Added `ToolFailureClass` (`PermissionOrBoundary`, `NotFound`, `InvalidInput`, `Other`), `ToolLoopGuardConfig`, `LoopGuardAction` (`HintOnly`, `SoftStopForFinalTurn`, `CancelTurn`), `ToolFailureSnapshot`, `ToolLoopGuardContext`, `RuntimeHook::on_tool_loop_guard`, and `AgentBuilder::with_tool_loop_guard`. Tracks sliding-window permission/sandbox/policy denials and varied-argument same-class failures across interleaved zero-exit probes, emits non-probing boundary guidance instead of encouraging further inspection, records durable `allen:loop_guard_triggered:v1` entries, and defaults to bounded `SoftStopForFinalTurn` synthesis.
- **Mid-stream steer interruption & concurrent session control handle (`allen-runtime`, `allen-agent`):** Added `SteerInterruptPolicy` (`AtToolBoundary` and `AbortModelStream`) on `RuntimeOptions` and `AgentBuilder::with_steer_interrupt_policy`, enabling immediate cancellation of slow in-flight model streams (and transient retry backoff sleeps) on `InputBehavior::Steer` with `RuntimeEvent::StreamReset` and zero uncommitted partial turns. Added `SessionControlHandle` (`AgentSession::control_handle()`) with `steer()`, `follow_up()`, and `interrupt()` so concurrent tasks can steer or stop an active `AgentSession::send()`.

## [1.7.2] - 2026-12-29

### Added
- **Scoped active-branch session history tool (`allen-runtime`, `allen-agent`):** Added `SessionHistoryTool` (`session_history`, enabled on `AgentBuilder` via `with_history_tool()`) to search and read durable entries and tool outputs on the current `(tenant_id, session_id)` active branch after compaction. Results follow active parent-chain order (preserving order on same-millisecond ties and excluding abandoned branches and other sessions), support Unicode case-insensitive search newest-first, and omit `ContentBlock::Thinking`.
- **Context-aware compaction folding (`allen-runtime`, `allen-types`):** Added `CompactionSummarizer::summarize_with_context`, `fold_compaction_summary`, `MAX_PRIOR_COMPACTION_SUMMARY_CHARS`, `MAX_COMPACTION_BASE_SUMMARY_CHARS`, and `allen_types::text::truncate_utf8_suffix`.

### Fixed
- **Repeat-compaction recency, header stacking, and tool payload preservation (`allen-runtime`):** Replaced head-truncation (`prev_text.chars().take(16_000)`) with tail-biased recency folding (`fold_compaction_summary`) so newer corrections survive repeated compactions while superseded older prefixes are evicted first. Stripped redundant nested `[prior compacted history]` and `[compaction instructions: ...]` wrappers, collapsed multiline compaction instructions onto one header line, fell back to `DeterministicCompactionSummarizer` when a custom summarizer returns empty output, and updated `DeterministicCompactionSummarizer` to retain `[entry:<id>]` / `call:<call_id>` recovery pointers, bounded head+tail excerpts of `ToolResult` outputs, and `HumanApproval` / `DialogAnswer` decisions.
- **Compaction and branch-switch edge cases (`allen-runtime`):** Preserved the latest `allen:allowed_tools:v1` notice across compaction, prevented `Aborted`/`Length` turns from emitting spurious interrupted tool results or triggering double auto-compaction, prevented `keep_recent_entries == 0` automatic compaction from erasing an active trailing tool-result batch, aligned missing `summarizes_up_to` fallback to `comp_idx + 1`, supported empty-system-prompt compaction epochs in `assert_prefix_stable_with_options`, and replayed `model_id`, `thinking_level`, and host-bounded `allowed_tools` on `SwitchLeaf`.
- **UTF-8 char-boundary panics and truncated tail corruption (`allen-http`, `allen-model`, `allen-harness`):** Eliminated raw byte-index slicing panics on non-ASCII inputs in `OriginPattern::try_new` and `normalize_direct_openai_model_id`, and fixed incomplete trailing UTF-8 trimming in `StreamBuffer`, `read_trusted_file_capped_utf8`, and `ReadSkillTool` (including small caps `< 64` and cuts where `len - 4` lands mid-character).
- **Process manager safety and concurrency (`allen-harness`):** Stopped `LocalProcessManager::drop` from deleting caller-supplied `temp_log_dir` directories, added atomic `pending_spawns` reservation to prevent TOCTOU bypass of `max_concurrent_jobs`, and preserved tail output on small `StreamBuffer` caps (`64..512` bytes).
- **Skill lookup and frontmatter parsing (`allen-harness`):** Added unambiguous ASCII case-insensitive fallback in `ReadSkillTool` (failing closed on ambiguous case collisions and letting disk skills override built-ins case-insensitively), trimmed case-insensitive `with_disabled_skills`, normalized `./SKILL.md` for built-ins and action targets, stopped `collect_guarded_skill_root` from descending past a root `SKILL.md`, allowed overrides at `MAX_DISCOVERED_SKILLS`, and fixed UTF-8 BOM, `----` horizontal rules, nested indented YAML keys, quoted inner whitespace, and folded/literal multiline `description` parsing in `parse_skill_frontmatter`.
- **Provider ZDR, streaming bounds, and secret scrubbing (`allen-model`, `allen-policy`, `allen-runtime`, `allen-harness`):** Sent `store: false` on all non-OpenRouter OpenAI-compatible gateways under ZDR/residency and `include: ["reasoning.encrypted_content"]` on ZDR `OpenAiResponses` requests with reasoning enabled; capped unterminated lines and empty `data:` floods in `SseFrameDecoder` and `SseMetadataAccumulator`; sanitized inline SSE errors, compact JSON/URL secrets, case-insensitive `Bearer`/`Basic`, `github_pat_`, PEM private keys (including unclosed/mismatched blocks), JSON object keys, and `HTTP`/`SSH`/`GIT` URL credentials; and fixed ATIF pairing for colliding fallback `call_id`s plus `total_cache_write_tokens` tracking.
- **Durable store isolation and ordering (`allen-store`, `allen-store-sqlite`):** Rejected duplicate `entry_id` overwrites in `InMemoryStore::commit_step`, switched cycle detection to `HashSet` in both stores, enforced strict monotonic FIFO in `InMemoryStore::claim_queued_run`, deserialized only active-branch entries in `SqliteAgentStore::load_branch` (isolating corrupt abandoned forks), and aligned `sessions_meta.tenant_id` and non-`NotFound` error propagation in `durable.rs`.
- **Agent SDK ergonomics and lease safety (`allen-agent`):** Always closed `Agent::run` sessions (including after `StopReason::AwaitingApproval`) so SQLite leases are released immediately, preserved CRLF line endings when `EditTool` receives LF-normalized snippets from `ReadTool`, propagated oversized-file truncation and exact emitted match counts in `GrepTool`, reset `JsonOutputCheck` retry counters across turns, and switched `extract_json_object` to linear-time brace scanning with line-start fence matching.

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
