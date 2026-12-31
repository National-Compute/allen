# Conformance, Threat Model & Security Invariants

This document specifies the threat model, automated boundary checks, conformance suites, and pre-publish verification gates for all 11 crates (`allen-*`, Layers 0–4) of the Allen Open Agent Infrastructure Standard.

---

## 1. Threat Model & Trust Boundaries

| Adversary / Failure Mode | Trust Boundary | Enforced Mitigation | Automated Proof |
| --- | --- | --- | --- |
| **HTTP smuggling, CRLF injection, SSRF, JSON key smuggling** | Layer 1 (`allen-http`) + Layer 0 (`allen-policy::policy_codec`, `allen-types::http`) + Layer 3 (`allen-runtime::web_tools`) | Rejects CRLF/NUL in headers, validates URLs, blocks private/loopback/link-local/metadata IPs (`is_public_ip`, `EgressPolicy`), rejects duplicate top-level JSON keys on raw surrogate paths, and enforces explicit timeouts | `allen-http`, `allen-types`, `allen-policy`, and `allen-runtime` tests |
| **Split-brain worker / stale lease / partial commit** | Layer 1 (`allen-store*`) + Layer 3 (`allen-runtime`) | Monotonic `OwnerFence` + `SessionRevision` CAS inside single `BEGIN IMMEDIATE` transaction; crash recovery transitions `Claimed -> Unknown` atomically | `conformance::{run_all, run_concurrency}`, `durability_and_isolation.rs`, `allen-runtime` recovery tests |
| **Cross-tenant data or spend leakage** | Layer 1 (`allen-store*`) + Layer 3 (`allen-runtime`) | Every table keys on `tenant_id`; cross-tenant session, lease, branch, receipt, and effect queries return `StoreError::TenantMismatch` | `conformance::run_all`, `multi_tenant_concurrent_interleaving_keeps_spend_branches_and_effects_isolated` |
| **Privilege escalation / self-review / budget bypass** | Layer 0 (`allen-types` + `allen-policy`) + Layer 3 (`allen-runtime::tools`, `allen-harness::prompt`) | Exhaustive 7x7 `ExecutionRole` matrix, monotonic `PolicyCeiling::narrow`, checked integer `MicroUsd`, conservative unknown-model fallback, sub-floor bypass rejection, signed `Permit` verification, and `GuardApprovalHook` | `allen-types`, `allen-policy`, `allen-runtime`, and `allen-harness` tests |
| **Skill/workspace path traversal / symlink escape / env leaks / unguarded shell writes** | Layer 3b (`allen-harness::skills`, `allen-harness::mcp`) + Layer 4 (`allen-agent`) | `SkillRelPath` + `ConfinedFsWorkspace` / `WorkspaceFs` (`rustix` `openat`/`mkdirat`/`renameat` + `O_NOFOLLOW` on Unix and `symlink_metadata` per segment elsewhere) block `..`, out-of-root absolute paths, and symlink escapes; stdio MCP processes run with `.env_clear()`; `GuardApprovalHook` pauses flagged `bash`/`write`/`edit` calls unless approved or explicitly opted out | `allen-harness::skills`, `allen-harness::mcp`, and `allen-agent` tests |
| **Cryptographic downgrade & supply-chain bloat** | Layer 1 (`allen-http`) + Workspace (`Cargo.toml`) | Explicit `rustls 0.23` on `aws-lc-rs` with `prefer-post-quantum` (`X25519MLKEM768`) + explicit ALPN, centralized `[workspace.dependencies]`, opt-in `profiling`/`tracy` features, and `wasm32` / dependency-tree gates | `allen-http` TLS tests, `scripts/check-boundaries.sh` |
| **Secret leakage in logs, errors, or trajectories** | Layer 0 (`allen-types::secret`) + Layer 2 (`allen-credentials`) + Layer 3 (`allen-runtime::atif`) | `SecretString` redacts `Debug`/`Display` as `"[REDACTED]"` and omits `Serialize`; `LayeredCredentialProvider` avoids shell interpolation; ATIF export scrubs known token formats | `allen-types`, `allen-credentials`, and `allen-runtime` tests |
| **Client schema drift / invalid TS identifiers** | Layer 1 (`allen-protocol`) + Layer 3 (`allen-runtime::events`) | `FactKind::ALL` closed-set parity check, `#[serde(deny_unknown_fields)]`, `#[schemars(rename = "...")]` on generic envelopes, and golden wire tests | `crates/allen-protocol/tests/fact_kinds.rs`, `crates/allen-runtime/tests/wire_format_golden.rs` |

| **Untrusted child results or duplicate background effects** | Layer 1 (`ChildJobStore`) + Layer 4 (`ReadOnlyChildCoordinator`) | Native session/revision/leaf binding, immutable dispatch, fenced terminal event, bounded result text and exact peer wake receipt. Expired or unsettled work is parked, not replayed. Child profiles must have no tools or recursive delegation. Host owns admission, explicit charging authority and one parent actor; committed spend thresholds are not concurrent hard reservations. | `queued_child_sdk.rs`, `queued_child_holdout.rs` |

---

## 2. Automated Layer Boundary Enforcement

[`scripts/check-boundaries.sh`](../../scripts/check-boundaries.sh) enforces:

1. `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]` at the crate root of all 11 crates.
2. Compilation of optional feature profiles (`allen-store-sqlite --features durable`, `allen-protocol --all-features`, `allen-model --no-default-features`, `allen-runtime --all-features`, `allen-harness --all-features`, `allen-agent --no-default-features`, `allen-agent`, `allen-agent --all-features`, etc.).
3. `wasm32-unknown-unknown` target purity checks on `allen-types`, `allen-policy`, `allen-protocol` (default and `--all-features`), and `allen-model --no-default-features`.
4. Strict dependency graph isolation via `cargo tree -e normal`:
   - `allen-types`: zero `tokio`, `sqlx`, `rustls`, or any other workspace crate
   - `allen-policy`: zero `tokio`, `sqlx`, `rustls`, or Layer 1–3 crates (`allen-types` only)
   - `allen-protocol` (default and `--all-features`): zero `tokio`, `sqlx`, `sqlx-sqlite`, `libsqlite3-sys`, `rusqlite`, `hyper`, `rustls`, `allen-policy`, `allen-http`, `allen-store*`, `allen-model`, `allen-credentials`, `allen-runtime`, or `allen-harness`
   - `allen-http`: zero `sqlx`, `allen-policy`, `allen-protocol`, `allen-store*`, `allen-model`, `allen-credentials`, `allen-runtime`, or `allen-harness`
   - `allen-store`: zero `sqlx`, `allen-policy`, `allen-protocol`, `allen-http`, `allen-store-sqlite`, `allen-model`, `allen-credentials`, `allen-runtime`, or `allen-harness`
   - `allen-store-sqlite` (default): zero `allen-policy`, `allen-protocol`, `allen-http`, `allen-model`, `allen-credentials`, `allen-runtime`, or `allen-harness`; `--all-features` keeps zero `allen-http`, `allen-model`, `allen-credentials`, `allen-runtime`, or `allen-harness`
   - `allen-model --no-default-features`: zero `tokio`, `sqlx`, `rustls`, `allen-http`, `allen-policy`, `allen-protocol`, `allen-store*`, `allen-credentials`, `allen-runtime`, or `allen-harness`
   - `allen-credentials`: zero `sqlx`, `allen-policy`, `allen-protocol`, `allen-store*`, `allen-runtime`, or `allen-harness`
   - `allen-runtime --all-features`: zero `sqlx`, `sqlx-sqlite`, `libsqlite3-sys`, `allen-protocol`, `allen-credentials`, or `allen-harness`
   - `allen-harness --all-features`: zero `sqlx`, `sqlx-sqlite`, or `libsqlite3-sys`
   - `allen-agent` (default and `--no-default-features`): zero `allen-store-sqlite`, `sqlx`, `sqlx-sqlite`, `libsqlite3-sys`, `rusqlite`, `clap`, `tracing-subscriber`, or `tracing-tracy`

---

## 3. Standard Compliance Verification Commands

Run all conformance, boundary, documentation, and security gates from the repository root:

```sh
# 1. Layer isolation, #![forbid(unsafe_code)], wasm32, and feature profiles
bash scripts/check-boundaries.sh

# 2. Formatting and zero-warning Clippy across all 11 workspace crates and features
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

# 3. Unit, golden wire-format, schema, conformance, durability & restart suites
cargo test --locked --workspace --all-features
cargo test --locked --workspace --doc --all-features
cargo test --locked -p allen-store-sqlite
cargo test --locked -p allen-agent --no-default-features

# 4. Executable Rustdoc examples & zero-warning API docs across all 11 crates
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps --all-features

# 5. Secret-leak verification
gitleaks detect --source . --config .gitleaks.toml --redact
bash scripts/gitleaks-canary.sh
```

---

## 4. Publishing Checklist

Each publishable `allen-*` crate includes:

- Dual `MIT OR Apache-2.0` licensing (`license.workspace = true`), `publish = true`, `edition = "2024"`, `rust-version = "1.94"`, `repository.workspace = true`, `readme = "README.md"`, `keywords`, `categories`, and `description`.
- Semver caret (`^`) dependencies (including `version = "1.7.3"` alongside `path = "../..."` for internal workspace crates, with no `=` exact pins).
- Crate-level `README.md`, zero-warning rustdoc (`RUSTDOCFLAGS="-D warnings"`), and passing `cargo test --doc` examples.
- Zero `unsafe` code (`#![forbid(unsafe_code)]`) and zero `clippy` warnings (`-D warnings`).
