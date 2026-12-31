# Layer 1 — Persistence, Transport & Protocol (`allen-store`, `allen-store-sqlite`, `allen-http`, `allen-protocol`)

Layer 1 defines one storage-agnostic persistence typeclass (`AgentStore`) implemented by an in-memory reference backend and a local single-node SQLite actor, alongside the shared HTTP/TLS client boundary (`allen-http`) and wire protocol contracts (`allen-protocol`).

- **Trait & Reference:** [crates/allen-store/](../../crates/allen-store/) (depends only on `allen-types`; zero SQL drivers)
- **SQLite Backend:** [crates/allen-store-sqlite/](../../crates/allen-store-sqlite/) (`sqlx` SQLite; optional `durable` feature for `sessions_index.sqlite`)
- **HTTP/TLS & SSRF Egress:** [crates/allen-http/](../../crates/allen-http/) (pooled HTTP/1.1 + HTTP/2 + `rustls`/`aws-lc-rs`, `CONNECT` proxy, and SSRF-hardened egress)
- **Wire Contracts & Envelopes:** [crates/allen-protocol/](../../crates/allen-protocol/) (pure `wasm32`-ready schemas, generic `ProtocolSchema<ExtReq, ExtRes>`, `Request<Ext>`/`Response<Ext>`, `FactKind`, admission preflight)

---

## 1. The `AgentStore` Typeclass

`AgentStore` is a blanket supertrait over four focused traits (`LeaseStore + CommandStore + SessionStore + SpendStore`):

| Sub-Trait | Methods | Responsibility |
| --- | --- | --- |
| `LeaseStore` | `enqueue_run`, `acquire_session_lease`, `claim_queued_run`, `reclaim_expired_run`, `renew_lease`, `finish_run`, `recover_expired_run`, `force_recover_run` | On-demand interactive session leasing, pull-queue claiming, heartbeat renewal, and crash recovery (`Claimed -> Unknown` + `OwnerFence` bump) |
| `CommandStore` | `lookup_receipt`, `commit_step`, `list_unknown_effects`, `list_claimed_effects` | Idempotent `CommandId` receipt lookup, single-transaction boundary commits, and effect inspection |
| `SessionStore` | `create_session`, `load_branch` | Tree-structured session creation and root-to-leaf branch loading with cycle detection |
| `SpendStore` | `sum_spend_since`, `sum_run_spend` | Integer `MicroUsd` spend queries filtered by tenant, timestamp window, `BillingClass`, or `RunId` |

---

The optional `ChildJobStore` extension leaves the four-trait contract unchanged.
For opt-in coordinators, the existing native queue and lease remain
authoritative. A single atomic operation creates the scoped child session,
immutable descriptor and queued run; exact replay returns the original run.
Terminal child settlement and cancellation atomically append a scoped result
event. Wake reservation and acknowledgment are mutually exclusive atomic
operations with explicit receipt identity. SQLite migration 0002 adds the
outbox; the in-memory reference provides the same process-local transitions.

## 2. Single-Transaction Atomic `StepCommit`

Every durable boundary commits through one `StepCommit` payload:

```rust
pub struct StepCommit {
    pub expected_revision: SessionRevision,
    pub entries: Vec<SessionEntry>,
    pub new_leaf: Option<EntryId>,
    pub bump_branch_epoch: bool,
    pub bump_activity_epoch: bool,
    pub prepare_effects: Vec<NewEffect>,
    pub effect_transitions: Vec<EffectTransition>,
    pub spend: Vec<NewSpendEntry>,
    pub receipt: Option<PendingCommandReceipt>,
}
```

### Required Atomicity & Fencing Guarantees

Inside one transaction (`BEGIN IMMEDIATE` on SQLite):

1. Verify the run belongs to `(lease.tenant_id, lease.session_id)` and `runs.owner_epoch == lease.fence.0`; otherwise fail with `StoreError::TenantMismatch` or `StoreError::StaleFence` and roll back.
2. Verify `sessions.revision == commit.expected_revision.0`; otherwise fail with `StoreError::RevisionConflict` and roll back **all** entries, effects, spend rows, and receipts.
3. Enforce tenant ownership on every entry, effect, spend row, and receipt; reject duplicate effect `idempotency_key` or duplicate `command_id` with `StoreError::DuplicateIdempotencyKey`.
4. Validate every `EffectTransition` through `allen_types::journal::transition_effect`; illegal edges fail with `StoreError::IllegalTransition` and roll back.
5. Advance `sessions.revision`, update `branch_epoch`/`activity_epoch`/`active_leaf`, and commit atomically.

---

## 3. Concrete Backends

### `InMemoryStore` (`allen-store`)
Synchronous `Mutex`-backed reference implementation for ephemeral runs and offline unit tests.

### `SqliteAgentStore` (`allen-store-sqlite`)
- Owns a single `SqliteConnection` inside a dedicated Tokio actor over a bounded `mpsc` channel (eliminating lock contention and `SQLITE_BUSY` write races).
- Configures `PRAGMA foreign_keys = ON`, `PRAGMA synchronous = FULL`, optional `WAL` journal mode, `busy_timeout = 5s`, and executes every mutation inside `BEGIN IMMEDIATE`.
- Verifies SHA-256 checksums of append-only migrations in `schema_migrations` on startup and refuses drifted schemas with `StoreError::SchemaDrift`.
- Under `--features durable`, `allen_store_sqlite::durable` exposes `AuthorityDatabases`, `ActorSessionStore`, and typed `DurableStoreError`, pairing `sessions.sqlite` with `sessions_index.sqlite` (session catalog metadata, unsent drafts, idempotent command receipts, and chat upload receipts).

---

## 4. Shared Conformance & Stress Suites

Every backend MUST pass the identical shared conformance and concurrency suites in [crates/allen-store/src/conformance.rs](../../crates/allen-store/src/conformance.rs):

- `conformance::run_all`: lease fencing, `RevisionConflict` full rollback of entries and spend, cross-tenant `TenantMismatch` enforcement on sessions, leases, `list_claimed_effects`, and `list_unknown_effects`, duplicate `CommandId` rejection, `recover_expired_run` atomic `Claimed -> Unknown` + fence advance, `/tree` branching & leaf switching, `BillingClass` spend filtering, and `enqueue_run` / `claim_queued_run` / `renew_lease` / `finish_run`.
- `conformance::run_concurrency`: 10 concurrent workers racing 5 queued runs (strictly 5 unique wins, 0 double-claims) and 8 concurrent `commit_step` writers targeting revision 0 (strictly 1 winner, 7 `RevisionConflict`, exact single entry & spend row).
- SQLite backend tests verify process-restart durability, corrupt JSON payload rejection, and 20-session multi-tenant interleaving ([crates/allen-store-sqlite/tests/durability_and_isolation.rs](../../crates/allen-store-sqlite/tests/durability_and_isolation.rs)).

---

## 5. Network Transport (`allen-http`) & Wire Protocol (`allen-protocol`)

- **`allen-http`:** Owns the shared `hyper` v1 connection-pooled HTTP/1.1 + HTTP/2 + `rustls` (`aws-lc-rs` with `prefer-post-quantum` / `X25519MLKEM768`) transport plumbing (`client::open_http_stream_classified`, `open_http_stream_classified_with_proxy`, `open_http_stream_with_mode`, `send_http_request`, `HttpBodyError`, `RequestTimings`, `TransportMode`, `HttpVersion`, `clear_http_connection_pool`, `HttpProxyConfig`, redacted `ProxyEnv`, `install_default_tls_provider`), typed SSRF egress errors (`egress::safe_http_request`, `validate_public_http_url`, `PublicUrlError`, `is_public_ip`, `EgressPolicy`), write-only origin-pinned HTTP credential grants (`grants::CredentialGrant`, `GrantName`, `GrantKind`, `OriginPattern`, `GrantAllowPolicy`, `GrantPolicy`, `CredentialGrantStore`, `InMemoryGrantStore`, `GrantedHttpRequest`, `GrantError`, `MIN_GRANT_SECRET_LEN`, `granted_http_request` preserving DNS-pinned SSRF checks, enforcing `Accept-Encoding: identity` / rejecting compressed responses, blocking cross-origin redirects, and scrubbing raw/`%XX`/Base64/JSON-`\/`/`Basic` secret echoes from responses), structured `tracing` spans (`allen_http.*`), and optional `tracy` frame-mark helpers.
- **`allen-protocol`:** Pure, `wasm32`-ready crate defining closed session wire contracts (`contracts::Fact`, `FactKind`, `Delta`, `Snapshot`, `CommandEnvelope`), generic extension envelopes (`protocol::Request<Ext = serde_json::Value>`, `protocol::Response<Ext = serde_json::Value>`, `protocol::ProtocolSchema<ExtReq, ExtRes>`, `protocol_schema()`, `protocol_schema_for::<ExtReq, ExtRes>()`), `admission::preflight`, `clients::{reconnect, validate_delta}`, `authority::{SessionAuthorityPort, project_core_entry, project_history_entry}`, `chat_upload`, and `workspace_browse`. Both `Request::Extension(Box<Ext>)` and `Response::Extension(Box<Ext>)` serialize with `"type": "extension"` while preserving clean identifier `$defs` keys (`Request`, `Response`, `ProtocolSchema`) for schema-driven code generation. Locked by [crates/allen-protocol/tests/fact_kinds.rs](../../crates/allen-protocol/tests/fact_kinds.rs).
