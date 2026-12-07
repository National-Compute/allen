# Repository Guide for Contributors and Agents

Read [README.md](README.md) and [docs/standard/README.md](docs/standard/README.md) before editing. Run all commands from the repository root unless noted otherwise.

## Repository Map

| Path | Layer / Role | Contents |
| --- | --- | --- |
| [`crates/allen-types`](crates/allen-types/README.md) | Layer 0 | Validated IDs, `SecretString`, `text` UTF-8/hex helpers, `PositiveDuration`, HTTP primitives, checked integer `MicroUsd` pricing/money math, residency types, tool declarations, `SessionLifecycleMachine`, `EffectMachine`, and session entries (zero internal workspace dependencies; `wasm32`-ready) |
| [`crates/allen-policy`](crates/allen-policy/README.md) | Layer 0 | Three-way separation of duties (`ExecutionRole` 7×7 delegation matrix), monotonic `PolicyCeiling::narrow`, signed `Permit` verification, `CampaignGrant`, `FrozenQualification`, multi-scope spend guardrails, and pure `policy_codec` (depends only on `allen-types`; `wasm32`-ready) |
| [`crates/allen-store`](crates/allen-store/README.md) | Layer 1 | Storage-agnostic `AgentStore` persistence typeclass (`LeaseStore + CommandStore + SessionStore + SpendStore`), `InMemoryStore`, atomic `StepCommit`, and shared `conformance` suites |
| [`crates/allen-store-sqlite`](crates/allen-store-sqlite/README.md) | Layer 1 | Single-owner Tokio actor SQLite backend (`BEGIN IMMEDIATE`, `PRAGMA synchronous = FULL`, append-only SHA-256 [`migrations`](crates/allen-store-sqlite/migrations/), and optional `durable` session-index store) |
| [`crates/allen-http`](crates/allen-http/README.md) | Layer 1 | Pooled `hyper` v1 HTTP/1.1 + HTTP/2 + TLS 1.3-only `rustls` (`aws-lc-rs`, post-quantum `X25519MLKEM768`) transport streams, `RequestTimings`, `CONNECT` proxy support, `tracing`, opt-in `tracy`, and SSRF-hardened outbound HTTP client |
| [`crates/allen-protocol`](crates/allen-protocol/README.md) | Layer 1 | Pure `wasm32`-ready wire contracts (`Fact`, `FactKind`, `Delta`, `Snapshot`, `CommandEnvelope`), generic RPC envelopes (`Request<Ext>`, `Response<Ext>`, `ProtocolSchema<ExtReq, ExtRes>`), admission preflight, delta validation, and `SessionAuthorityPort` |
| [`crates/allen-model`](crates/allen-model/README.md) | Layer 2 | Five-dialect incremental LLM streaming (`AnthropicMessages`, `OpenAiResponses`, `OpenAiCompletions`, `OpenAiCodexResponses`, `GoogleGenerativeAi`), ZDR/US residency enforcement, prompt caching, and live `/models` discovery (`--no-default-features` compiles to `wasm32`) |
| [`crates/allen-credentials`](crates/allen-credentials/README.md) | Layer 2 | Layered `CredentialProvider` resolution, `0600` per-profile `auth.json` + model catalog persistence, `$VAR` expansion rejecting command substitution, and OAuth expiry-skew refresh |
| [`crates/allen-runtime`](crates/allen-runtime/README.md) | Layer 3 | Headless interactive and batch `SessionRuntime`, `turn_fsm`, crash recovery, mid-turn steer/follow-up/priority-stop canceling, `Tool`/`TypedTool`/`ToolRegistry`, composable `RuntimeHook`/`UsageMetricsSink`, `tracing`, optional `profiling`/`tracy`, Harbor ATIF-v1.8 export, and SSRF web tools |
| [`crates/allen-harness`](crates/allen-harness/README.md) | Layer 3b | Client-agnostic harness primitives on `allen-runtime`: build-time prompt catalog (`prompts`), tool-accurate prompt assembly + `GuardApprovalHook`, `SkillWorkspace`-confined skill discovery (`ReadSkillTool`), `AskTool`/`TodoTool`, `GitReadTool`/`GithubReadTool`/`GithubWriteTool` with `PublicRepoWriteGate`, native HTTP/stdio MCP client, settings CAS, catalog sync, pricing catalogs, and optional `profiling`/`tracy` |
| [`crates/allen-agent`](crates/allen-agent/README.md) | Layer 4 | High-level fluent Rust agent SDK (`Agent::builder`, `Agent`, `AgentSession`) over `allen-runtime` and `allen-harness` with `WorkspaceFs`-confined coding tools (`read`, `write`, `edit`, `bash`), cache-stable Pi system prompts, `GuardApprovalHook` pause/resume approvals, `InMemoryStore` default (zero SQLite), and opt-in `sqlite` persistence |
| [`docs/standard/`](docs/standard/README.md) | Documentation | Layered standard specification (`README.md`, `layer-0-core.md`, `layer-1-store.md`, `layer-2-model.md`, `layer-3-runtime-harness.md`, `conformance-and-security.md`) |
| [`docs/workspace-layout.md`](docs/workspace-layout.md) | Documentation | Detailed 11-crate workspace table, feature flags, module breakdown, and Mermaid dependency graph |
| [`docs/publishing.md`](docs/publishing.md) | Release Runbook | Topological crates.io publishing runbook, dry-run/execute commands, HTTP 429 resumption, and OIDC Trusted Publishing |
| [`docs/assets/`](docs/assets/allen-banner.png) | Visual Assets | Repository README banner (`allen-banner.png`, `2560×720`) and layered architecture diagram ([`allen-architecture.png`](docs/assets/allen-architecture.png), `2400×1040`) |
| [`scripts/`](scripts/check-boundaries.sh) | Verification & Release Scripts | Automated layer isolation + `wasm32` boundary check (`check-boundaries.sh`), Gitleaks rule canary (`gitleaks-canary.sh`), and topological crates.io release script (`publish-crates.sh`) |
| [`.github/workflows/`](.github/workflows/ci.yml) | CI & Security | GitHub Actions CI (`ci.yml`: formatting, clippy, rustdoc, boundaries, workspace + doctest suites) and secret/action pinning verification (`security.yml`) |

## Non-Negotiable Invariants

- **Memory safety and compiler strictness:** Every crate root must keep `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]`. `[workspace.lints.rust]` in [`Cargo.toml`](Cargo.toml) enforces `unsafe_code = "forbid"` and `warnings = "deny"`. Rust edition is `2024`, MSRV is `1.94` (CI toolchain pinned in [`rust-toolchain.toml`](rust-toolchain.toml)), and `RUSTDOCFLAGS="-D warnings"` must pass across all crates and features.
- **Strict layer isolation:**
  - `allen-types`, `allen-policy`, `allen-protocol` (default and `--all-features`), and `allen-model --no-default-features` must compile cleanly to `wasm32-unknown-unknown` with zero Tokio, zero SQL drivers, zero HTTP/TLS stacks, and zero filesystem I/O.
  - `allen-protocol` depends only on `allen-types` and exposes generic `Request<Ext = serde_json::Value>`, `Response<Ext = serde_json::Value>`, and `ProtocolSchema<ExtReq = serde_json::Value, ExtRes = serde_json::Value>` extension envelopes (`protocol_schema()` and `protocol_schema_for::<ExtReq, ExtRes>()`). Downstream application DTOs live outside this repository; never hardcode application-specific request/response enums into `allen-protocol`.
  - Every `$defs` key emitted by `protocol_schema()` and `protocol_schema_for::<ExtReq, ExtRes>()` must remain a valid identifier matching `^[A-Za-z_$][A-Za-z0-9_$]*$` (keep `#[schemars(rename = "...")]` on generic envelopes).
  - `allen-store`, `allen-model`, `allen-credentials`, `allen-runtime`, `allen-harness`, and default-feature `allen-agent` carry zero SQL drivers (`sqlx`, `libsqlite3-sys`, `rusqlite`; SQLite support in `allen-agent` stays behind opt-in feature `sqlite`).
  - `allen-http` carries zero policy, protocol, store, model, runtime, or harness dependencies.
  - `allen-runtime` remains host-agnostic via trait ports (`AgentStore`, `ModelProvider`, `PolicyGate`, `ToolRegistry`, `UsageMetricsSink`, `RuntimeHook`, `CompactionSummarizer`, `EffectApprovalHook`, `FinalAnswerCheck`, `ChildOrchestrator`). Never couple `allen-runtime`, `allen-harness`, or `allen-agent` to host-specific RPC types, database drivers, or proprietary sandboxes.
- **Append-only SQL migrations:** Never edit or delete an applied migration file under `crates/allen-store-sqlite/migrations/`. Add the next numbered `.sql` file and register it in the crate's migration list. Startup checksum verification fails closed on drift with `StoreError::SchemaDrift`.
- **Semver crate dependencies:** Internal workspace crate dependencies in `crates/allen-*/Cargo.toml` must include both a semver caret `version` and `path` so each crate remains publishable. Never add `=` exact version pins.
- **SHA-pinned GitHub Actions:** Every third-party action in `.github/workflows/` must be pinned to a 40-character commit SHA with its release tag in a trailing comment (`uses: owner/action@<sha> # vX.Y.Z`). [`.github/workflows/security.yml`](.github/workflows/security.yml) fails the build on unpinned actions.
- **Plain literal prose, zero secrets, and zero AI attribution:** Write direct technical descriptions without slogans, hedging, or internal planning labels. Never commit secrets, and keep [`.gitleaks.toml`](.gitleaks.toml) strict (`scripts/gitleaks-canary.sh` must detect all planted secrets across every directory with tracked files). Never add AI attribution in commits, pull requests, code comments, or documentation.

## OSS Contributor & PR Expectations

- **Branch and pull request workflow:** Work on a feature branch and open a pull request against `main`; never push directly to `main`. Ready pull requests (not drafts) trigger [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [`.github/workflows/security.yml`](.github/workflows/security.yml).
- **Explicit release tag correspondence:** Every crates.io workspace release must be tagged with an annotated `v<X.Y.Z>` tag (or `<crate>-v<X.Y.Z>` for single-crate additive releases such as `allen-agent-v1.3.0`) on the exact merged `main` commit and pushed to `origin` before publishing ([`docs/publishing.md`](docs/publishing.md)). [`scripts/publish-crates.sh`](scripts/publish-crates.sh) `--execute` enforces local and remote tag parity against `HEAD`.
- **Keep documentation aligned:** Whenever public traits, crate modules, feature flags, or layer edges change, update the affected crate `README.md`, [`README.md`](README.md), and the corresponding document under [`docs/standard/`](docs/standard/README.md) in the same pull request.
- **Zero downstream or proprietary coupling:** Never reference or depend on private downstream crates, proprietary sandboxes, internal roadmaps, internal wave/phase/sprint labels, or confidential company details in code, comments, documentation, commit messages, or pull requests.
- **Zero secret-scanner weakening:** [`.github/workflows/security.yml`](.github/workflows/security.yml) reads `.gitleaks.toml` and `scripts/gitleaks-canary.sh` from the pull request base commit and warns on new `.gitleaksignore` or `gitleaks:allow` exceptions. Do not add allowlist patterns matching tracked files.
- **Zero AI attribution:** Do not include AI tool names, model names, co-author trailers, or attribution notes in commit messages, pull request titles/descriptions, code comments, or documentation.

## Required Verification

Run all checks from the repository root after edits (with the `wasm32-unknown-unknown` target installed via `rustup target add wasm32-unknown-unknown`):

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
