//! Implements [`allen_store::AgentStore`] on local SQLite through a single-owner Tokio
//! actor that enforces `BEGIN IMMEDIATE`, `PRAGMA synchronous = FULL`, and SHA-256
//! checksummed startup migrations.
//!
//! # Architecture & Layer Role
//!
//! Within the Allen Open Agent Infrastructure Standard, `allen-store-sqlite` is the
//! single-node Layer 1 persistence backend. Local binaries (the host authority daemon,
//! `allen`, and standalone CLI consumers) pair it with `allen-runtime` for durable
//! sessions, fenced run leases, effect journals, command deduplication receipts, and
//! checked integer spend tracking without an external database service. It satisfies
//! the same `allen_store::conformance` invariants as [`allen_store::InMemoryStore`] and
//! external custom backends.
//!
//! # Quick Start
//!
//! Pass `":memory:"` for an isolated in-memory SQLite database (useful in tests) or a
//! filesystem path for durable on-disk storage:
//!
//! ```rust
//! use allen_store::{CommandStore, LeaseStore, OwnerId, SessionStore, StepCommit};
//! use allen_store_sqlite::{JournalMode, SqliteAgentStore, SqliteStoreConfig};
//! use allen_types::ids::{SessionId, SessionRevision, TenantId};
//! use std::time::Duration;
//!
//! # tokio::runtime::Runtime::new().unwrap().block_on(async {
//! let cfg = SqliteStoreConfig::try_new(":memory:")
//!     .unwrap()
//!     .with_journal_mode(JournalMode::Wal);
//! let store = SqliteAgentStore::connect_and_migrate(cfg).await.unwrap();
//!
//! let tenant = TenantId::try_new("org:local").unwrap();
//! let session = SessionId::try_new("sess:1").unwrap();
//! let owner = OwnerId::try_new("node-1").unwrap();
//!
//! store.create_session(&tenant, &session, None).await.unwrap();
//! let lease = store
//!     .acquire_session_lease(&tenant, &session, &owner, Duration::from_secs(30))
//!     .await
//!     .unwrap();
//! let committed = store
//!     .commit_step(&lease, StepCommit::empty(SessionRevision::INITIAL))
//!     .await
//!     .unwrap();
//! assert_eq!(committed.new_revision, SessionRevision::from_u64(1));
//! # });
//! ```
//!
//! # API Guide
//!
//! - [`SqliteStoreConfig`]: Validated database path and [`JournalMode`] configuration.
//! - [`JournalMode`]: Choice between [`JournalMode::Wal`] (default) and
//!   [`JournalMode::Delete`].
//! - [`SqliteAgentStore`]: Cheaply cloneable handle to the single-owner SQLite actor
//!   implementing [`allen_store::LeaseStore`], [`allen_store::CommandStore`],
//!   [`allen_store::SessionStore`], [`allen_store::SpendStore`], and
//!   [`allen_store::AgentStore`].
//!
//! # Durability & Concurrency Invariants
//!
//! - Enforces `#![forbid(unsafe_code)]`.
//! - Owns one `sqlx::SqliteConnection` inside a dedicated Tokio task fed by a bounded
//!   `mpsc` channel (capacity 256), serializing all writes to avoid `SQLITE_BUSY`
//!   contention across concurrent tasks.
//! - Configures `PRAGMA foreign_keys = ON`, `PRAGMA synchronous = FULL`, a 5-second
//!   `busy_timeout`, and the requested [`JournalMode`] on startup.
//! - Runs every mutating operation inside `BEGIN IMMEDIATE` with full rollback on
//!   [`StoreError::StaleFence`], [`StoreError::RevisionConflict`],
//!   [`StoreError::TenantMismatch`], [`StoreError::IllegalTransition`], or
//!   [`StoreError::DuplicateIdempotencyKey`].
//! - Applies append-only SQL migrations tracked in `schema_migrations` with SHA-256
//!   checksums; any modified or mismatched applied migration fails closed on startup with
//!   [`StoreError::SchemaDrift`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "durable")]
#[cfg_attr(docsrs, doc(cfg(feature = "durable")))]
pub mod durable;

use allen_store::{
    ChildJobSnapshot, ChildJobSpec, ChildJobStore, ChildResultEvent, CommandReceipt, CommandStore,
    LeaseStore, LeaseToken, LoadedBranch, OwnerId, PoolName, SessionStore, SpendStore, StepCommit,
    StepCommitResult, StoreError, TerminalRunStatus,
};
use allen_types::ids::{
    CommandId, EffectId, EntryId, OwnerFence, RunId, ScopeEpochs, SessionId, SessionRevision,
    TenantId,
};
use allen_types::journal::{EffectEvent, EffectRecord, EffectState, transition_effect};
use allen_types::lifecycle::CommandSettlement;
use allen_types::money::{BillingClass, MicroUsd};
use allen_types::session::{RunStatus, SessionEntry, SessionEntryPayload};
use futures_util::future::BoxFuture;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};
use sqlx::{ConnectOptions, Row, SqliteConnection};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};

static RUN_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) struct RuntimeMigration {
    pub(crate) version: i64,
    pub(crate) name: &'static str,
    pub(crate) sql: &'static str,
}

pub(crate) const SQLITE_MIGRATIONS: &[RuntimeMigration] = &[
    RuntimeMigration {
        version: 1,
        name: "0001_initial",
        sql: include_str!("../migrations/0001_initial.sql"),
    },
    RuntimeMigration {
        version: 2,
        name: "0002_child_result_events",
        sql: include_str!("../migrations/0002_child_result_events.sql"),
    },
];

/// SQLite journal mode configured on the actor's database connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum JournalMode {
    /// Write-ahead logging (`PRAGMA journal_mode = WAL`), the default for local durability
    /// and low-latency checkpoint commits.
    #[default]
    Wal,
    /// Rollback journal deleted after each transaction (`PRAGMA journal_mode = DELETE`),
    /// avoiding `-wal` and `-shm` sidecar files on filesystems that disallow them.
    Delete,
}

/// Validated connection configuration for [`SqliteAgentStore::connect_and_migrate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqliteStoreConfig {
    path: PathBuf,
    journal_mode: JournalMode,
}

impl SqliteStoreConfig {
    /// Creates a configuration targeting `path` with [`JournalMode::Wal`].
    ///
    /// Pass `":memory:"` for an ephemeral in-memory database or a file path for durable
    /// on-disk storage. Missing parent directories are created when
    /// [`SqliteAgentStore::connect_and_migrate`] runs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Backend`] when `path` is empty.
    pub fn try_new(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(StoreError::Backend(
                "sqlite database path must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            path,
            journal_mode: JournalMode::default(),
        })
    }

    /// Selects the SQLite [`JournalMode`] applied when opening the database connection.
    #[must_use]
    pub fn with_journal_mode(mut self, mode: JournalMode) -> Self {
        self.journal_mode = mode;
        self
    }

    /// Returns the configured SQLite database file path (or `":memory:"`).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the configured SQLite [`JournalMode`].
    #[must_use]
    pub const fn journal_mode(&self) -> JournalMode {
        self.journal_mode
    }
}

enum ActorReq {
    EnqueueChild {
        spec: ChildJobSpec,
        reply: oneshot::Sender<Result<ChildJobSnapshot, StoreError>>,
    },
    ChildJob {
        tenant: TenantId,
        parent: SessionId,
        run: RunId,
        reply: oneshot::Sender<Result<ChildJobSnapshot, StoreError>>,
    },
    ListChildren {
        tenant: TenantId,
        parent: SessionId,
        after: Option<RunId>,
        limit: u32,
        reply: oneshot::Sender<Result<Vec<ChildJobSnapshot>, StoreError>>,
    },
    ChildEvents {
        tenant: TenantId,
        parent: SessionId,
        after: Option<u64>,
        limit: u32,
        reply: oneshot::Sender<Result<Vec<ChildResultEvent>, StoreError>>,
    },
    ChildTerminalEvent {
        tenant: TenantId,
        parent: SessionId,
        run: RunId,
        reply: oneshot::Sender<Result<ChildResultEvent, StoreError>>,
    },
    AbandonChildWake {
        tenant: TenantId,
        parent: SessionId,
        sequence: u64,
        run: RunId,
        command: CommandId,
        reply: oneshot::Sender<Result<ChildResultEvent, StoreError>>,
    },
    ReserveChildWake {
        tenant: TenantId,
        parent: SessionId,
        sequence: u64,
        run: RunId,
        reply: oneshot::Sender<Result<ChildResultEvent, StoreError>>,
    },
    AckChildEvent {
        tenant: TenantId,
        parent: SessionId,
        sequence: u64,
        run: RunId,
        reserved_wake: bool,
        reply: oneshot::Sender<Result<ChildResultEvent, StoreError>>,
    },
    CancelQueuedChild {
        tenant: TenantId,
        parent: SessionId,
        run: RunId,
        reply: oneshot::Sender<Result<ChildJobSnapshot, StoreError>>,
    },
    EnqueueRun {
        tenant_id: TenantId,
        session_id: SessionId,
        run_id: RunId,
        pool_name: PoolName,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    AcquireSessionLease {
        tenant_id: TenantId,
        session_id: SessionId,
        owner_id: OwnerId,
        ttl: Duration,
        reply: oneshot::Sender<Result<LeaseToken, StoreError>>,
    },
    ClaimQueuedRun {
        owner_id: OwnerId,
        pool_name: PoolName,
        ttl: Duration,
        reply: oneshot::Sender<Result<Option<LeaseToken>, StoreError>>,
    },
    ReclaimExpiredRun {
        owner_id: OwnerId,
        pool_name: PoolName,
        ttl: Duration,
        reply: oneshot::Sender<Result<Option<LeaseToken>, StoreError>>,
    },
    RenewLease {
        lease: LeaseToken,
        ttl: Duration,
        reply: oneshot::Sender<Result<LeaseToken, StoreError>>,
    },
    FinishRun {
        lease: LeaseToken,
        status: TerminalRunStatus,
        summary_code: Option<String>,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    RecoverExpiredRun {
        tenant_id: TenantId,
        run_id: RunId,
        new_owner_id: OwnerId,
        ttl: Duration,
        reply: oneshot::Sender<Result<(LeaseToken, Vec<EffectRecord>), StoreError>>,
    },
    ForceRecoverRun {
        tenant_id: TenantId,
        run_id: RunId,
        new_owner_id: OwnerId,
        ttl: Duration,
        reply: oneshot::Sender<Result<LeaseToken, StoreError>>,
    },
    LookupReceipt {
        tenant_id: TenantId,
        session_id: SessionId,
        command_id: CommandId,
        reply: oneshot::Sender<Result<Option<CommandReceipt>, StoreError>>,
    },
    CommitStep {
        lease: LeaseToken,
        commit: Box<StepCommit>,
        reply: oneshot::Sender<Result<StepCommitResult, StoreError>>,
    },
    ListUnknownEffects {
        tenant_id: TenantId,
        run_id: RunId,
        reply: oneshot::Sender<Result<Vec<EffectRecord>, StoreError>>,
    },
    ListClaimedEffects {
        tenant_id: TenantId,
        run_id: RunId,
        reply: oneshot::Sender<Result<Vec<EffectRecord>, StoreError>>,
    },
    CreateSession {
        tenant_id: TenantId,
        session_id: SessionId,
        parent_session_id: Option<SessionId>,
        reply: oneshot::Sender<Result<StepCommitResult, StoreError>>,
    },
    LoadBranch {
        tenant_id: TenantId,
        session_id: SessionId,
        leaf: Option<EntryId>,
        reply: oneshot::Sender<Result<LoadedBranch, StoreError>>,
    },
    SumSpendSince {
        tenant_id: TenantId,
        since_ms: i64,
        billing_class: Option<BillingClass>,
        reply: oneshot::Sender<Result<MicroUsd, StoreError>>,
    },
    SumRunSpend {
        tenant_id: TenantId,
        run_id: RunId,
        reply: oneshot::Sender<Result<MicroUsd, StoreError>>,
    },
}

/// Cloneable handle to the single-owner SQLite Tokio actor implementing
/// [`allen_store::AgentStore`].
///
/// Cloning this handle shares the same bounded command channel to the single actor task.
/// When all clones are dropped, the channel closes and the actor exits cleanly after
/// finishing any in-flight transaction.
#[derive(Clone)]
pub struct SqliteAgentStore {
    tx: mpsc::Sender<ActorReq>,
    path: Arc<Path>,
    journal_mode: JournalMode,
}

impl fmt::Debug for SqliteAgentStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteAgentStore")
            .field("path", &self.path)
            .field("journal_mode", &self.journal_mode)
            .field("closed", &self.tx.is_closed())
            .finish()
    }
}

impl SqliteAgentStore {
    /// Opens the SQLite database described by `config`, spawns the single-owner Tokio
    /// actor, and verifies or applies all append-only SQL migrations before returning.
    ///
    /// Creates missing parent directories for file-backed paths, enables foreign keys and
    /// `PRAGMA synchronous = FULL`, and verifies SHA-256 checksums for every previously
    /// applied migration in `schema_migrations`.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`StoreError::SchemaDrift`] if an already-applied migration's name or SHA-256
    ///   checksum differs from the compiled migration set.
    /// - [`StoreError::Backend`] if creating parent directories, opening SQLite, applying
    ///   migrations, or initializing the actor task fails.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_store_sqlite::{SqliteAgentStore, SqliteStoreConfig};
    ///
    /// # tokio::runtime::Runtime::new().unwrap().block_on(async {
    /// let store = SqliteAgentStore::connect_and_migrate(
    ///     SqliteStoreConfig::try_new(":memory:").unwrap(),
    /// )
    /// .await
    /// .unwrap();
    /// assert!(format!("{store:?}").contains("SqliteAgentStore"));
    /// # });
    /// ```
    #[tracing::instrument(
        name = "allen_sqlite.connect_and_migrate",
        skip_all,
        fields(journal_mode = ?config.journal_mode)
    )]
    pub async fn connect_and_migrate(config: SqliteStoreConfig) -> Result<Self, StoreError> {
        if let Some(parent) = config.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| StoreError::Backend(format!("create sqlite dir failed: {e}")))?;
        }
        let sqlx_mode = match config.journal_mode {
            JournalMode::Wal => SqliteJournalMode::Wal,
            JournalMode::Delete => SqliteJournalMode::Delete,
        };
        let opts = SqliteConnectOptions::new()
            .filename(&config.path)
            .create_if_missing(true)
            .foreign_keys(true)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(Duration::from_secs(5))
            .journal_mode(sqlx_mode);

        let path: Arc<Path> = Arc::from(config.path.as_path());
        let journal_mode = config.journal_mode;

        let (tx, mut rx) = mpsc::channel::<ActorReq>(256);
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), StoreError>>();
        tokio::spawn(async move {
            let mut conn = match opts.connect().await {
                Ok(c) => c,
                Err(e) => {
                    let _ = ready_tx.send(Err(StoreError::Backend(format!(
                        "sqlite connect failed: {e}"
                    ))));
                    return;
                }
            };
            if let Err(e) = run_migrations(&mut conn).await {
                let _ = ready_tx.send(Err(e));
                return;
            }
            let _ = ready_tx.send(Ok(()));
            let mut actor = SqliteActor { conn };
            while let Some(req) = rx.recv().await {
                actor.handle(req).await;
            }
        });

        ready_rx
            .await
            .map_err(|_| StoreError::Backend("sqlite actor init task terminated".to_owned()))??;

        Ok(Self {
            tx,
            path,
            journal_mode,
        })
    }

    async fn call<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T, StoreError>>) -> ActorReq,
    ) -> Result<T, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(build(reply_tx))
            .await
            .map_err(|_| StoreError::Backend("sqlite actor closed".to_owned()))?;
        reply_rx
            .await
            .map_err(|_| StoreError::Backend("sqlite actor dropped reply".to_owned()))?
    }
}

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

fn expires_at_from(now: i64, ttl: Duration) -> i64 {
    let ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
    now.saturating_add(ttl_ms)
}

fn parse_u64_col(raw: i64, col: &str) -> Result<u64, StoreError> {
    u64::try_from(raw)
        .map_err(|_| StoreError::Backend(format!("corrupt negative {col} in sqlite: {raw}")))
}

fn to_sql_i64(value: u64, col: &str) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::Backend(format!("{col} exceeds sqlite i64 range: {value}")))
}

fn parse_owner_fence(raw: i64) -> Result<OwnerFence, StoreError> {
    u64::try_from(raw)
        .ok()
        .and_then(OwnerFence::try_new)
        .ok_or_else(|| StoreError::Backend(format!("invalid owner_epoch in sqlite: {raw}")))
}

fn advance_owner_fence(cur_epoch: i64) -> Result<(OwnerFence, i64), StoreError> {
    let next = if cur_epoch == 0 {
        OwnerFence::INITIAL
    } else {
        parse_owner_fence(cur_epoch)?
            .next()
            .ok_or_else(|| StoreError::Backend("fence overflow".to_owned()))?
    };
    let next_i64 = to_sql_i64(next.as_u64(), "owner_epoch")?;
    Ok((next, next_i64))
}

fn sha256_hex(sql: &str) -> String {
    allen_types::text::hex_lower(&Sha256::digest(sql.as_bytes()))
}

#[allow(clippy::needless_pass_by_value)]
fn db_err(e: sqlx::Error) -> StoreError {
    if let sqlx::Error::Database(ref db_err) = e
        && matches!(db_err.code().as_deref(), Some("1555" | "2067"))
    {
        return StoreError::DuplicateIdempotencyKey(db_err.message().to_owned());
    }
    StoreError::Backend(e.to_string())
}

fn verify_running_run_fence(
    run_id: &RunId,
    status: &str,
    actual_epoch: i64,
    expected: OwnerFence,
) -> Result<(), StoreError> {
    if actual_epoch > 0 {
        let actual_fence = parse_owner_fence(actual_epoch)?;
        if actual_fence != expected {
            return Err(StoreError::StaleFence {
                expected,
                actual: actual_fence,
            });
        }
    }
    if status != "running" {
        return Err(StoreError::Backend(format!(
            "run {run_id} is not running (status: {status})"
        )));
    }
    if actual_epoch <= 0 {
        return Err(StoreError::Backend(format!(
            "invalid owner_epoch in sqlite: {actual_epoch}"
        )));
    }
    Ok(())
}

async fn transition_claimed_effects_tx(
    conn: &mut SqliteConnection,
    tenant: &TenantId,
    run: &RunId,
    next_fence: OwnerFence,
    next_epoch: i64,
) -> Result<Vec<EffectRecord>, StoreError> {
    let claimed_rows = sqlx::query(
        "SELECT effect_id, idempotency_key, action_sha256, result_digest
         FROM effects WHERE tenant_id = ?1 AND run_id = ?2 AND state = 'claimed'
         ORDER BY effect_id ASC",
    )
    .bind(tenant.as_str())
    .bind(run.as_str())
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;

    let mut unknown = Vec::with_capacity(claimed_rows.len());
    for r in claimed_rows {
        let effect_id_raw: String = r.get("effect_id");
        let next_state = transition_effect(EffectState::Claimed, EffectEvent::RecoverCrash)?;
        sqlx::query("UPDATE effects SET state = ?1, owner_epoch = ?2 WHERE effect_id = ?3")
            .bind(next_state.as_str())
            .bind(next_epoch)
            .bind(&effect_id_raw)
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
        let effect_id = EffectId::try_new(effect_id_raw)
            .map_err(|e| StoreError::Backend(format!("corrupt effect_id in sqlite: {e}")))?;
        unknown.push(EffectRecord {
            tenant_id: tenant.clone(),
            effect_id,
            run_id: run.clone(),
            idempotency_key: r.get("idempotency_key"),
            fence: next_fence,
            state: next_state,
            action_sha256: r.get("action_sha256"),
            result_digest: r.get("result_digest"),
        });
    }
    Ok(unknown)
}

#[tracing::instrument(
    name = "allen_sqlite.run_migrations",
    skip_all,
    fields(migration_count = SQLITE_MIGRATIONS.len())
)]
async fn run_migrations(conn: &mut SqliteConnection) -> Result<(), StoreError> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            applied_at_ms INTEGER NOT NULL
        )",
    )
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;

    for m in SQLITE_MIGRATIONS {
        let expected_sha = sha256_hex(m.sql);
        let existing: Option<(String, String)> =
            sqlx::query_as("SELECT name, sha256 FROM schema_migrations WHERE version = ?1")
                .bind(m.version)
                .fetch_optional(&mut *conn)
                .await
                .map_err(db_err)?;

        if let Some((name, sha)) = existing {
            if name != m.name || sha != expected_sha {
                return Err(StoreError::SchemaDrift(format!(
                    "migration {} checksum/name drift: expected ({}, {}), found ({}, {})",
                    m.version, m.name, expected_sha, name, sha
                )));
            }
            continue;
        }

        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;

        let apply_res = async {
            sqlx::Executor::execute(&mut *conn, m.sql)
                .await
                .map_err(db_err)?;
            sqlx::query(
                "INSERT INTO schema_migrations(version, name, sha256, applied_at_ms) VALUES(?1, ?2, ?3, ?4)",
            )
            .bind(m.version)
            .bind(m.name)
            .bind(&expected_sha)
            .bind(now_ms())
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
            Ok::<(), StoreError>(())
        }
        .await;

        match apply_res {
            Ok(()) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(db_err)?;
            }
            Err(err) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(err);
            }
        }
    }
    Ok(())
}

struct SqliteActor {
    conn: SqliteConnection,
}

async fn child_snapshot(
    conn: &mut SqliteConnection,
    tenant: &TenantId,
    parent: &SessionId,
    run: &RunId,
) -> Result<ChildJobSnapshot, StoreError> {
    let row=sqlx::query("SELECT r.tenant_id,r.session_id,r.pool_name,r.status,r.summary_code,s.tenant_id AS session_tenant,s.parent_session_id,s.revision,s.active_leaf FROM runs r JOIN sessions s ON s.session_id=r.session_id WHERE r.run_id=?1").bind(run.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?.ok_or_else(||StoreError::NotFound("child job not found".into()))?;
    let row_tenant: String = row.try_get("tenant_id").map_err(db_err)?;
    let session_tenant: String = row.try_get("session_tenant").map_err(db_err)?;
    let parent_id: Option<String> = row.try_get("parent_session_id").map_err(db_err)?;
    if row_tenant != tenant.as_str()
        || session_tenant != tenant.as_str()
        || parent_id.as_deref() != Some(parent.as_str())
    {
        return Err(StoreError::TenantMismatch);
    }
    let sess: String = row.try_get("session_id").map_err(db_err)?;
    let pool: Option<String> = row.try_get("pool_name").map_err(db_err)?;
    let descriptor=sqlx::query("SELECT entry_id,payload_json FROM session_entries WHERE tenant_id=?1 AND session_id=?2 AND run_id=?3 AND parent_entry_id IS NULL AND json_extract(payload_json,'$.custom_type')=?4").bind(tenant.as_str()).bind(&sess).bind(run.as_str()).bind(allen_store::children::CHILD_JOB_ENTRY).fetch_optional(&mut *conn).await.map_err(db_err)?.ok_or_else(||StoreError::NotFound("child descriptor not found".into()))?;
    let entry: String = descriptor.try_get("entry_id").map_err(db_err)?;
    let encoded: String = descriptor.try_get("payload_json").map_err(db_err)?;
    let payload = serde_json::from_str(&encoded).map_err(|e| StoreError::Backend(e.to_string()))?;
    let spec = ChildJobSpec::from_payload(&payload)?;
    if &spec.tenant_id != tenant
        || &spec.parent_session_id != parent
        || &spec.run_id != run
        || spec.child_session_id.as_str() != sess
        || spec.descriptor_entry_id.as_str() != entry
        || pool.as_deref() != Some(spec.pool_name()?.as_str())
    {
        return Err(StoreError::Backend("child binding mismatch".into()));
    }
    let raw_status: String = row.try_get("status").map_err(db_err)?;
    let status = raw_status
        .parse::<RunStatus>()
        .map_err(|e| StoreError::Backend(e.to_string()))?;
    let rev: i64 = row.try_get("revision").map_err(db_err)?;
    let leaf: Option<String> = row.try_get("active_leaf").map_err(db_err)?;
    Ok(ChildJobSnapshot {
        spec,
        status,
        summary_code: row.try_get("summary_code").map_err(db_err)?,
        revision: SessionRevision::from_u64(
            u64::try_from(rev).map_err(|e| StoreError::Backend(e.to_string()))?,
        ),
        active_leaf: leaf
            .map(EntryId::try_new)
            .transpose()
            .map_err(|e| StoreError::Backend(e.to_string()))?,
    })
}

async fn reject_managed_child(
    conn: &mut SqliteConnection,
    session: &str,
) -> Result<(), StoreError> {
    let exists:Option<i64>=sqlx::query_scalar("SELECT 1 FROM session_entries WHERE session_id=?1 AND parent_entry_id IS NULL AND json_extract(payload_json,'$.custom_type')=?2 LIMIT 1").bind(session).bind(allen_store::children::CHILD_JOB_ENTRY).fetch_optional(&mut *conn).await.map_err(db_err)?;
    if exists.is_some() {
        return Err(StoreError::Backend(
            "native queued child must be claimed by its queue".into(),
        ));
    }
    Ok(())
}

async fn append_child_event(
    conn: &mut SqliteConnection,
    snap: &ChildJobSnapshot,
) -> Result<(), StoreError> {
    sqlx::query("INSERT INTO child_result_events(tenant_id,parent_session_id,child_session_id,run_id,status,summary_code,revision,active_leaf) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)").bind(snap.spec.tenant_id.as_str()).bind(snap.spec.parent_session_id.as_str()).bind(snap.spec.child_session_id.as_str()).bind(snap.spec.run_id.as_str()).bind(snap.status.as_str()).bind(&snap.summary_code).bind(i64::try_from(snap.revision.as_u64()).map_err(|e|StoreError::Backend(e.to_string()))?).bind(snap.active_leaf.as_ref().map(EntryId::as_str)).execute(&mut *conn).await.map_err(db_err)?;
    Ok(())
}

fn child_event_row(row: &sqlx::sqlite::SqliteRow) -> Result<ChildResultEvent, StoreError> {
    let sequence: i64 = row.try_get("sequence").map_err(db_err)?;
    let revision: i64 = row.try_get("revision").map_err(db_err)?;
    let run: String = row.try_get("run_id").map_err(db_err)?;
    let session: String = row.try_get("child_session_id").map_err(db_err)?;
    let status: String = row.try_get("status").map_err(db_err)?;
    let leaf: Option<String> = row.try_get("active_leaf").map_err(db_err)?;
    Ok(ChildResultEvent {
        sequence: u64::try_from(sequence).map_err(|e| StoreError::Backend(e.to_string()))?,
        run_id: RunId::try_new(run).map_err(|e| StoreError::Backend(e.to_string()))?,
        child_session_id: SessionId::try_new(session)
            .map_err(|e| StoreError::Backend(e.to_string()))?,
        status: status
            .parse::<RunStatus>()
            .map_err(|e| StoreError::Backend(e.to_string()))?,
        summary_code: row.try_get("summary_code").map_err(db_err)?,
        revision: SessionRevision::from_u64(
            u64::try_from(revision).map_err(|e| StoreError::Backend(e.to_string()))?,
        ),
        active_leaf: leaf
            .map(EntryId::try_new)
            .transpose()
            .map_err(|e| StoreError::Backend(e.to_string()))?,
        acknowledged: row.try_get::<i64, _>("acknowledged").map_err(db_err)? != 0,
        wake_reserved: row.try_get::<i64, _>("wake_reserved").map_err(db_err)? != 0,
        wake_abandoned: row.try_get::<i64, _>("wake_abandoned").map_err(db_err)? != 0,
    })
}

async fn scoped_parent_sql(
    conn: &mut SqliteConnection,
    tenant: &TenantId,
    parent: &SessionId,
) -> Result<(), StoreError> {
    let owner: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM sessions WHERE session_id=?1")
            .bind(parent.as_str())
            .fetch_optional(&mut *conn)
            .await
            .map_err(db_err)?;
    match owner {
        None => Err(StoreError::NotFound("parent session not found".into())),
        Some(o) if o != tenant.as_str() => Err(StoreError::TenantMismatch),
        Some(_) => Ok(()),
    }
}

impl SqliteActor {
    async fn handle(&mut self, req: ActorReq) {
        match req {
            ActorReq::EnqueueChild { spec, reply } => {
                let _ = reply.send(self.enqueue_child(spec).await);
            }
            ActorReq::ChildJob {
                tenant,
                parent,
                run,
                reply,
            } => {
                let _ = reply.send(child_snapshot(&mut self.conn, &tenant, &parent, &run).await);
            }
            ActorReq::ListChildren {
                tenant,
                parent,
                after,
                limit,
                reply,
            } => {
                let _ = reply.send(self.list_children(tenant, parent, after, limit).await);
            }
            ActorReq::ChildEvents {
                tenant,
                parent,
                after,
                limit,
                reply,
            } => {
                let _ = reply.send(self.child_events(tenant, parent, after, limit).await);
            }
            ActorReq::ChildTerminalEvent {
                tenant,
                parent,
                run,
                reply,
            } => {
                let _ = reply.send(self.child_terminal_event(tenant, parent, run).await);
            }
            ActorReq::AbandonChildWake {
                tenant,
                parent,
                sequence,
                run,
                command,
                reply,
            } => {
                let _ = reply.send(
                    self.abandon_child_wake(tenant, parent, sequence, run, command)
                        .await,
                );
            }
            ActorReq::ReserveChildWake {
                tenant,
                parent,
                sequence,
                run,
                reply,
            } => {
                let _ = reply.send(self.reserve_child_wake(tenant, parent, sequence, run).await);
            }
            ActorReq::AckChildEvent {
                tenant,
                parent,
                sequence,
                run,
                reserved_wake,
                reply,
            } => {
                let _ = reply.send(
                    self.ack_child_event(tenant, parent, sequence, run, reserved_wake)
                        .await,
                );
            }
            ActorReq::CancelQueuedChild {
                tenant,
                parent,
                run,
                reply,
            } => {
                let _ = reply.send(self.cancel_queued_child(tenant, parent, run).await);
            }
            ActorReq::EnqueueRun {
                tenant_id,
                session_id,
                run_id,
                pool_name,
                reply,
            } => {
                let _ = reply.send(
                    self.enqueue_run(&tenant_id, &session_id, &run_id, &pool_name)
                        .await,
                );
            }
            ActorReq::AcquireSessionLease {
                tenant_id,
                session_id,
                owner_id,
                ttl,
                reply,
            } => {
                let _ = reply.send(
                    self.acquire_session_lease(&tenant_id, &session_id, &owner_id, ttl)
                        .await,
                );
            }
            ActorReq::ClaimQueuedRun {
                owner_id,
                pool_name,
                ttl,
                reply,
            } => {
                let _ = reply.send(self.claim_queued_run(&owner_id, &pool_name, ttl).await);
            }
            ActorReq::ReclaimExpiredRun {
                owner_id,
                pool_name,
                ttl,
                reply,
            } => {
                let _ = reply.send(self.reclaim_expired_run(&owner_id, &pool_name, ttl).await);
            }
            ActorReq::RenewLease { lease, ttl, reply } => {
                let _ = reply.send(self.renew_lease(&lease, ttl).await);
            }
            ActorReq::FinishRun {
                lease,
                status,
                summary_code,
                reply,
            } => {
                let _ = reply.send(
                    self.finish_run(&lease, status, summary_code.as_deref())
                        .await,
                );
            }
            ActorReq::RecoverExpiredRun {
                tenant_id,
                run_id,
                new_owner_id,
                ttl,
                reply,
            } => {
                let _ = reply.send(
                    self.recover_expired_run(&tenant_id, &run_id, &new_owner_id, ttl)
                        .await,
                );
            }
            ActorReq::ForceRecoverRun {
                tenant_id,
                run_id,
                new_owner_id,
                ttl,
                reply,
            } => {
                let _ = reply.send(
                    self.force_recover_run(&tenant_id, &run_id, &new_owner_id, ttl)
                        .await,
                );
            }
            ActorReq::LookupReceipt {
                tenant_id,
                session_id,
                command_id,
                reply,
            } => {
                let _ = reply.send(
                    self.lookup_receipt(&tenant_id, &session_id, &command_id)
                        .await,
                );
            }
            ActorReq::CommitStep {
                lease,
                commit,
                reply,
            } => {
                let _ = reply.send(self.commit_step(&lease, *commit).await);
            }
            ActorReq::ListUnknownEffects {
                tenant_id,
                run_id,
                reply,
            } => {
                let _ = reply.send(self.list_unknown_effects(&tenant_id, &run_id).await);
            }
            ActorReq::ListClaimedEffects {
                tenant_id,
                run_id,
                reply,
            } => {
                let _ = reply.send(self.list_claimed_effects(&tenant_id, &run_id).await);
            }
            ActorReq::CreateSession {
                tenant_id,
                session_id,
                parent_session_id,
                reply,
            } => {
                let _ = reply.send(
                    self.create_session(&tenant_id, &session_id, parent_session_id.as_ref())
                        .await,
                );
            }
            ActorReq::LoadBranch {
                tenant_id,
                session_id,
                leaf,
                reply,
            } => {
                let _ = reply.send(
                    self.load_branch(&tenant_id, &session_id, leaf.as_ref())
                        .await,
                );
            }
            ActorReq::SumSpendSince {
                tenant_id,
                since_ms,
                billing_class,
                reply,
            } => {
                let _ = reply.send(
                    self.sum_spend_since(&tenant_id, since_ms, billing_class)
                        .await,
                );
            }
            ActorReq::SumRunSpend {
                tenant_id,
                run_id,
                reply,
            } => {
                let _ = reply.send(self.sum_run_spend(&tenant_id, &run_id).await);
            }
        }
    }

    async fn with_immediate_tx<T, F>(&mut self, f: F) -> Result<T, StoreError>
    where
        F: for<'c> FnOnce(&'c mut SqliteConnection) -> BoxFuture<'c, Result<T, StoreError>>,
    {
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut self.conn)
            .await
            .map_err(db_err)?;
        match f(&mut self.conn).await {
            Ok(val) => {
                sqlx::query("COMMIT")
                    .execute(&mut self.conn)
                    .await
                    .map_err(db_err)?;
                Ok(val)
            }
            Err(err) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut self.conn).await;
                Err(err)
            }
        }
    }

    async fn enqueue_child(&mut self, spec: ChildJobSpec) -> Result<ChildJobSnapshot, StoreError> {
        spec.validate()?;
        let pool = spec.pool_name()?;
        let encoded = serde_json::to_string(&spec.payload()?)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        self.with_immediate_tx(move|conn|Box::pin(async move{
            let parent_tenant:Option<String>=sqlx::query_scalar("SELECT tenant_id FROM sessions WHERE session_id=?1").bind(spec.parent_session_id.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?;
            match parent_tenant{None=>return Err(StoreError::NotFound("parent session not found".into())),Some(t) if t!=spec.tenant_id.as_str()=>return Err(StoreError::TenantMismatch),Some(_)=>{}}
            let prior:Option<String>=sqlx::query_scalar("SELECT run_id FROM runs WHERE run_id=?1").bind(spec.run_id.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?;
            if prior.is_some(){
                let snap=child_snapshot(conn,&spec.tenant_id,&spec.parent_session_id,&spec.run_id).await?;
                if snap.spec!=spec{return Err(StoreError::DuplicateIdempotencyKey("conflicting child dispatch".into()));}
                return Ok(snap);
            }
            let other:Option<i64>=sqlx::query_scalar("SELECT 1 FROM sessions WHERE session_id=?1 UNION ALL SELECT 1 FROM session_entries WHERE entry_id=?2 LIMIT 1").bind(spec.child_session_id.as_str()).bind(spec.descriptor_entry_id.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?;
            if other.is_some(){return Err(StoreError::DuplicateIdempotencyKey("child session or descriptor ID already exists".into()));}
            let occupied:i64=sqlx::query_scalar("SELECT count(*) FROM runs r JOIN sessions s ON s.session_id=r.session_id JOIN session_entries e ON e.session_id=s.session_id AND e.run_id=r.run_id AND e.parent_entry_id IS NULL WHERE r.tenant_id=?1 AND s.tenant_id=?1 AND s.parent_session_id=?2 AND r.status IN ('queued','running','waiting_approval') AND json_extract(e.payload_json,'$.custom_type')=?3").bind(spec.tenant_id.as_str()).bind(spec.parent_session_id.as_str()).bind(allen_store::children::CHILD_JOB_ENTRY).fetch_one(&mut *conn).await.map_err(db_err)?;
            if occupied>=i64::from(spec.max_outstanding){return Err(StoreError::Backend("child queue backpressure limit reached".into()));}
            let now=now_ms();
            sqlx::query("INSERT INTO sessions(tenant_id,session_id,parent_session_id,revision,branch_epoch,activity_epoch,active_leaf,created_at_ms) VALUES(?1,?2,?3,1,0,0,?4,?5)").bind(spec.tenant_id.as_str()).bind(spec.child_session_id.as_str()).bind(spec.parent_session_id.as_str()).bind(spec.descriptor_entry_id.as_str()).bind(now).execute(&mut *conn).await.map_err(db_err)?;
            sqlx::query("INSERT INTO runs(tenant_id,run_id,session_id,pool_name,status,owner_id,owner_epoch,expires_at_ms,summary_code,created_at_ms) VALUES(?1,?2,?3,?4,'queued',NULL,0,0,NULL,?5)").bind(spec.tenant_id.as_str()).bind(spec.run_id.as_str()).bind(spec.child_session_id.as_str()).bind(pool.as_str()).bind(now).execute(&mut *conn).await.map_err(db_err)?;
            sqlx::query("INSERT INTO session_entries(tenant_id,session_id,entry_id,parent_entry_id,run_id,created_at_ms,payload_json) VALUES(?1,?2,?3,NULL,?4,?5,?6)").bind(spec.tenant_id.as_str()).bind(spec.child_session_id.as_str()).bind(spec.descriptor_entry_id.as_str()).bind(spec.run_id.as_str()).bind(now).bind(encoded).execute(&mut *conn).await.map_err(db_err)?;
            child_snapshot(conn,&spec.tenant_id,&spec.parent_session_id,&spec.run_id).await
        })).await
    }

    async fn list_children(
        &mut self,
        tenant: TenantId,
        parent: SessionId,
        after: Option<RunId>,
        limit: u32,
    ) -> Result<Vec<ChildJobSnapshot>, StoreError> {
        if !(1..=100).contains(&limit) {
            return Err(StoreError::Backend("invalid child page limit".into()));
        }
        self.with_immediate_tx(move|conn|Box::pin(async move{
            let owner:Option<String>=sqlx::query_scalar("SELECT tenant_id FROM sessions WHERE session_id=?1").bind(parent.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?;
            match owner{None=>return Err(StoreError::NotFound("parent session not found".into())),Some(o) if o!=tenant.as_str()=>return Err(StoreError::TenantMismatch),Some(_)=>{}}
            let ids:Vec<String>=sqlx::query_scalar("SELECT DISTINCT r.run_id FROM runs r JOIN sessions s ON s.session_id=r.session_id JOIN session_entries e ON e.session_id=s.session_id AND e.run_id=r.run_id AND e.parent_entry_id IS NULL WHERE r.tenant_id=?1 AND s.tenant_id=?1 AND s.parent_session_id=?2 AND e.tenant_id=?1 AND json_extract(e.payload_json,'$.custom_type')=?3 AND (?4 IS NULL OR r.run_id>?4) ORDER BY r.run_id LIMIT ?5").bind(tenant.as_str()).bind(parent.as_str()).bind(allen_store::children::CHILD_JOB_ENTRY).bind(after.as_ref().map(RunId::as_str)).bind(i64::from(limit)).fetch_all(&mut *conn).await.map_err(db_err)?;
            let mut result=Vec::with_capacity(ids.len());
            for id in ids{let run=RunId::try_new(id).map_err(|e|StoreError::Backend(e.to_string()))?;result.push(child_snapshot(conn,&tenant,&parent,&run).await?);}
            Ok(result)
        })).await
    }

    async fn child_events(
        &mut self,
        tenant: TenantId,
        parent: SessionId,
        after: Option<u64>,
        limit: u32,
    ) -> Result<Vec<ChildResultEvent>, StoreError> {
        if !(1..=100).contains(&limit) {
            return Err(StoreError::Backend("invalid event page limit".into()));
        }
        self.with_immediate_tx(move|conn|Box::pin(async move{
            scoped_parent_sql(conn,&tenant,&parent).await?;
            let cursor=i64::try_from(after.unwrap_or(0)).map_err(|e|StoreError::Backend(e.to_string()))?;
            let rows=sqlx::query("SELECT * FROM child_result_events WHERE tenant_id=?1 AND parent_session_id=?2 AND acknowledged=0 AND sequence>?3 ORDER BY sequence LIMIT ?4").bind(tenant.as_str()).bind(parent.as_str()).bind(cursor).bind(i64::from(limit)).fetch_all(&mut *conn).await.map_err(db_err)?;
            rows.iter().map(child_event_row).collect()
        })).await
    }

    async fn child_terminal_event(
        &mut self,
        tenant: TenantId,
        parent: SessionId,
        run: RunId,
    ) -> Result<ChildResultEvent, StoreError> {
        self.with_immediate_tx(move|conn|Box::pin(async move{
            scoped_parent_sql(conn,&tenant,&parent).await?;
            let row=sqlx::query("SELECT * FROM child_result_events WHERE tenant_id=?1 AND parent_session_id=?2 AND run_id=?3").bind(tenant.as_str()).bind(parent.as_str()).bind(run.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?.ok_or_else(||StoreError::NotFound("terminal child event not found".into()))?;
            child_event_row(&row)
        })).await
    }
    async fn abandon_child_wake(
        &mut self,
        tenant: TenantId,
        parent: SessionId,
        sequence: u64,
        run: RunId,
        command: CommandId,
    ) -> Result<ChildResultEvent, StoreError> {
        if allen_store::children::child_wake_command_id(&tenant, &parent, sequence, &run)?
            != command
        {
            return Err(StoreError::Backend("wrong wake command identity".into()));
        }
        self.with_immediate_tx(move|conn|Box::pin(async move{
            scoped_parent_sql(conn,&tenant,&parent).await?;
            let seq=i64::try_from(sequence).map_err(|e|StoreError::Backend(e.to_string()))?;
            let row=sqlx::query("SELECT * FROM child_result_events WHERE tenant_id=?1 AND parent_session_id=?2 AND sequence=?3 AND run_id=?4").bind(tenant.as_str()).bind(parent.as_str()).bind(seq).bind(run.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?.ok_or_else(||StoreError::NotFound("scoped child event not found".into()))?;
            let mut event=child_event_row(&row)?;
            if event.wake_abandoned{return Ok(event);}
            if !event.wake_reserved||event.acknowledged{return Err(StoreError::Backend("wake not reserved".into()));}
            let active:Option<i64>=sqlx::query_scalar("SELECT 1 FROM runs WHERE tenant_id=?1 AND session_id=?2 AND status IN ('running','waiting_approval','queued') LIMIT 1").bind(tenant.as_str()).bind(parent.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?;
            let receipt:Option<i64>=sqlx::query_scalar("SELECT 1 FROM command_receipts WHERE tenant_id=?1 AND session_id=?2 AND command_id=?3").bind(tenant.as_str()).bind(parent.as_str()).bind(command.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?;
            let peer:Option<i64>=sqlx::query_scalar("SELECT 1 FROM session_entries WHERE tenant_id=?1 AND session_id=?2 AND json_extract(payload_json,'$.origin.kind')='session' AND json_extract(payload_json,'$.origin.session_id')=?3 AND json_extract(payload_json,'$.origin.label')=?4 LIMIT 1").bind(tenant.as_str()).bind(parent.as_str()).bind(event.child_session_id.as_str()).bind(format!("queued-child-event:{sequence}")).fetch_optional(&mut *conn).await.map_err(db_err)?;
            if active.is_some()||receipt.is_some()||peer.is_some(){return Err(StoreError::Backend("parent active or delivery evidence exists; reconcile".into()));}
            sqlx::query("UPDATE child_result_events SET acknowledged=1,wake_abandoned=1 WHERE sequence=?1").bind(seq).execute(&mut *conn).await.map_err(db_err)?;
            event.acknowledged=true;event.wake_abandoned=true;Ok(event)
        })).await
    }
    async fn reserve_child_wake(
        &mut self,
        tenant: TenantId,
        parent: SessionId,
        sequence: u64,
        run: RunId,
    ) -> Result<ChildResultEvent, StoreError> {
        self.with_immediate_tx(move|conn|Box::pin(async move{
            scoped_parent_sql(conn,&tenant,&parent).await?;
            let pending:Option<i64>=sqlx::query_scalar("SELECT 1 FROM child_result_events WHERE tenant_id=?1 AND parent_session_id=?2 AND wake_reserved=1 AND acknowledged=0 LIMIT 1").bind(tenant.as_str()).bind(parent.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?;
            if pending.is_some(){return Err(StoreError::Backend("parent has a pending wake; reconcile its receipt".into()));}
            let seq=i64::try_from(sequence).map_err(|e|StoreError::Backend(e.to_string()))?;
            let row=sqlx::query("SELECT * FROM child_result_events WHERE tenant_id=?1 AND parent_session_id=?2 AND sequence=?3 AND run_id=?4").bind(tenant.as_str()).bind(parent.as_str()).bind(seq).bind(run.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?.ok_or_else(||StoreError::NotFound("scoped child event not found".into()))?;
            let mut event=child_event_row(&row)?;
            if event.acknowledged||event.wake_reserved{return Err(StoreError::Backend("event already consumed or wake reserved".into()));}
            sqlx::query("UPDATE child_result_events SET wake_reserved=1 WHERE sequence=?1").bind(seq).execute(&mut *conn).await.map_err(db_err)?;
            event.wake_reserved=true;Ok(event)
        })).await
    }

    async fn ack_child_event(
        &mut self,
        tenant: TenantId,
        parent: SessionId,
        sequence: u64,
        run: RunId,
        reserved_wake: bool,
    ) -> Result<ChildResultEvent, StoreError> {
        self.with_immediate_tx(move|conn|Box::pin(async move{
            scoped_parent_sql(conn,&tenant,&parent).await?;
            let seq=i64::try_from(sequence).map_err(|e|StoreError::Backend(e.to_string()))?;
            let row=sqlx::query("SELECT * FROM child_result_events WHERE tenant_id=?1 AND parent_session_id=?2 AND sequence=?3 AND run_id=?4").bind(tenant.as_str()).bind(parent.as_str()).bind(seq).bind(run.as_str()).fetch_optional(&mut *conn).await.map_err(db_err)?.ok_or_else(||StoreError::NotFound("scoped child event not found".into()))?;
            let mut event=child_event_row(&row)?;
            if event.wake_reserved!=reserved_wake||event.wake_abandoned{return Err(StoreError::Backend("child event reservation mode changed".into()));}
            if !event.acknowledged{sqlx::query("UPDATE child_result_events SET acknowledged=1 WHERE sequence=?1").bind(seq).execute(&mut *conn).await.map_err(db_err)?;event.acknowledged=true;}
            Ok(event)
        })).await
    }

    async fn cancel_queued_child(
        &mut self,
        tenant: TenantId,
        parent: SessionId,
        run: RunId,
    ) -> Result<ChildJobSnapshot, StoreError> {
        self.with_immediate_tx(move|conn|Box::pin(async move{
            let mut snap=child_snapshot(conn,&tenant,&parent,&run).await?;
            if snap.status==RunStatus::Cancelled{return Ok(snap);}
            if snap.status!=RunStatus::Queued{return Err(StoreError::Backend("child is not queued; use active runtime cancellation".into()));}
            let changed=sqlx::query("UPDATE runs SET status='cancelled',summary_code='cancelled-before-claim' WHERE tenant_id=?1 AND run_id=?2 AND status='queued'").bind(tenant.as_str()).bind(run.as_str()).execute(&mut *conn).await.map_err(db_err)?.rows_affected();
            if changed!=1{return Err(StoreError::Backend("child cancellation lost queue claim race".into()));}
            snap.status=RunStatus::Cancelled;snap.summary_code=Some("cancelled-before-claim".into());append_child_event(conn,&snap).await?;Ok(snap)
        })).await
    }

    #[tracing::instrument(
        name = "allen_sqlite.create_session",
        skip_all,
        fields(tenant = tenant_id.as_str(), session = session_id.as_str())
    )]
    async fn create_session(
        &mut self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        parent_session_id: Option<&SessionId>,
    ) -> Result<StepCommitResult, StoreError> {
        let tenant = tenant_id.as_str().to_owned();
        let sess = session_id.as_str().to_owned();
        let parent = parent_session_id.map(|p| p.as_str().to_owned());
        self.with_immediate_tx(move |conn| {
            Box::pin(async move {
                let exists: Option<String> =
                    sqlx::query_scalar("SELECT tenant_id FROM sessions WHERE session_id = ?1")
                        .bind(&sess)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(db_err)?;
                if exists.is_some() {
                    return Err(StoreError::DuplicateIdempotencyKey(format!(
                        "session {sess} already exists"
                    )));
                }
                sqlx::query(
                    "INSERT INTO sessions(tenant_id, session_id, parent_session_id, revision, branch_epoch, activity_epoch, active_leaf, created_at_ms)
                     VALUES(?1, ?2, ?3, 0, 0, 0, NULL, ?4)",
                )
                .bind(&tenant)
                .bind(&sess)
                .bind(&parent)
                .bind(now_ms())
                .execute(&mut *conn)
                .await
                .map_err(db_err)?;
                Ok(StepCommitResult {
                    new_revision: SessionRevision::INITIAL,
                    epochs: ScopeEpochs::default(),
                })
            })
        })
        .await
    }

    #[tracing::instrument(
        name = "allen_sqlite.enqueue_run",
        skip_all,
        fields(tenant = tenant_id.as_str(), session = session_id.as_str(), run = run_id.as_str())
    )]
    async fn enqueue_run(
        &mut self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        run_id: &RunId,
        pool_name: &PoolName,
    ) -> Result<(), StoreError> {
        let tenant = tenant_id.as_str().to_owned();
        let sess = session_id.as_str().to_owned();
        let run = run_id.as_str().to_owned();
        if pool_name.as_str().starts_with("allen:child:") {
            return Err(StoreError::Backend("reserved child queue pool".into()));
        }
        let pool = pool_name.as_str().to_owned();
        self.with_immediate_tx(move |conn| {
            Box::pin(async move {
                let row_tenant: Option<String> =
                    sqlx::query_scalar("SELECT tenant_id FROM sessions WHERE session_id = ?1")
                        .bind(&sess)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(db_err)?;
                match row_tenant {
                    None => return Err(StoreError::NotFound(format!("session {sess} not found"))),
                    Some(t) if t != tenant => return Err(StoreError::TenantMismatch),
                    Some(_) => {}
                }
                reject_managed_child(conn,&sess).await?;
                let dup: Option<String> =
                    sqlx::query_scalar("SELECT run_id FROM runs WHERE run_id = ?1")
                        .bind(&run)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(db_err)?;
                if dup.is_some() {
                    return Err(StoreError::DuplicateIdempotencyKey(format!(
                        "run {run} already exists"
                    )));
                }
                sqlx::query(
                    "INSERT INTO runs(tenant_id, run_id, session_id, pool_name, status, owner_id, owner_epoch, expires_at_ms, summary_code, created_at_ms)
                     VALUES(?1, ?2, ?3, ?4, 'queued', NULL, 0, 0, NULL, ?5)",
                )
                .bind(&tenant)
                .bind(&run)
                .bind(&sess)
                .bind(&pool)
                .bind(now_ms())
                .execute(&mut *conn)
                .await
                .map_err(db_err)?;
                Ok(())
            })
        })
        .await
    }

    #[tracing::instrument(
        name = "allen_sqlite.acquire_lease",
        skip_all,
        fields(tenant = tenant_id.as_str(), session = session_id.as_str())
    )]
    async fn acquire_session_lease(
        &mut self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        owner_id: &OwnerId,
        ttl: Duration,
    ) -> Result<LeaseToken, StoreError> {
        let tenant = tenant_id.clone();
        let sess = session_id.clone();
        let owner = owner_id.clone();
        self.with_immediate_tx(move |conn| {
            Box::pin(async move {
                let row_tenant: Option<String> =
                    sqlx::query_scalar("SELECT tenant_id FROM sessions WHERE session_id = ?1")
                        .bind(sess.as_str())
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(db_err)?;
                match row_tenant {
                    None => return Err(StoreError::NotFound(format!("session {sess} not found"))),
                    Some(t) if t != tenant.as_str() => return Err(StoreError::TenantMismatch),
                    Some(_) => {}
                }
                reject_managed_child(conn,sess.as_str()).await?;

                let now = now_ms();
                let expires = expires_at_from(now, ttl);
                let existing: Option<(String, Option<String>, i64, i64)> = sqlx::query_as(
                    "SELECT run_id, owner_id, owner_epoch, expires_at_ms FROM runs
                     WHERE tenant_id = ?1 AND session_id = ?2 AND status = 'running' LIMIT 1",
                )
                .bind(tenant.as_str())
                .bind(sess.as_str())
                .fetch_optional(&mut *conn)
                .await
                .map_err(db_err)?;

                let (run_id, next_fence) = if let Some((rid, cur_owner, epoch, cur_exp)) = existing
                {
                    if cur_exp > now && cur_owner.as_deref() != Some(owner.as_str()) {
                        return Err(StoreError::LeaseHeldByOther {
                            expires_at_ms: cur_exp,
                        });
                    }
                    let (next_fence, next_epoch) = advance_owner_fence(epoch)?;
                    let updated = sqlx::query(
                        "UPDATE runs SET owner_id = ?1, owner_epoch = ?2, expires_at_ms = ?3
                         WHERE run_id = ?4 AND status = 'running' AND owner_epoch = ?5",
                    )
                    .bind(owner.as_str())
                    .bind(next_epoch)
                    .bind(expires)
                    .bind(&rid)
                    .bind(epoch)
                    .execute(&mut *conn)
                    .await
                    .map_err(db_err)?;
                    if updated.rows_affected() != 1 {
                        return Err(StoreError::Backend(format!(
                            "concurrent lease update on run {rid}"
                        )));
                    }
                    let typed_rid = RunId::try_new(rid)
                        .map_err(|e| StoreError::Backend(format!("corrupt run_id in sqlite: {e}")))?;
                    let _ = transition_claimed_effects_tx(
                        conn,
                        &tenant,
                        &typed_rid,
                        next_fence,
                        next_epoch,
                    )
                    .await?;
                    (typed_rid, next_fence)
                } else {
                    let mut raw = [0u8; 16];
                    let rid_str = if getrandom::fill(&mut raw).is_ok() {
                        let mut hex = String::with_capacity(32);
                        for b in raw {
                            use std::fmt::Write as _;
                            let _ = write!(&mut hex, "{b:02x}");
                        }
                        format!("run:sqlite:{hex}")
                    } else {
                        let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
                        format!("run:sqlite:{now}:{seq}")
                    };
                    let rid = RunId::try_new(rid_str)
                        .map_err(|e| StoreError::Backend(format!("generated invalid run id: {e}")))?;
                    sqlx::query(
                        "INSERT INTO runs(tenant_id, run_id, session_id, pool_name, status, owner_id, owner_epoch, expires_at_ms, summary_code, created_at_ms)
                         VALUES(?1, ?2, ?3, NULL, 'running', ?4, 1, ?5, NULL, ?6)",
                    )
                    .bind(tenant.as_str())
                    .bind(rid.as_str())
                    .bind(sess.as_str())
                    .bind(owner.as_str())
                    .bind(expires)
                    .bind(now)
                    .execute(&mut *conn)
                    .await
                    .map_err(db_err)?;
                    (rid, OwnerFence::INITIAL)
                };

                Ok(LeaseToken::from_backend(
                    tenant,
                    sess,
                    run_id,
                    owner,
                    next_fence,
                    expires,
                ))
            })
        })
        .await
    }

    async fn claim_queued_run(
        &mut self,
        owner_id: &OwnerId,
        pool_name: &PoolName,
        ttl: Duration,
    ) -> Result<Option<LeaseToken>, StoreError> {
        let owner = owner_id.clone();
        let pool = pool_name.clone();
        self.with_immediate_tx(move |conn| {
            Box::pin(async move {
                let row: Option<(String, String, String, i64)> = sqlx::query_as(
                    "SELECT tenant_id, session_id, run_id, owner_epoch FROM runs
                     WHERE pool_name = ?1 AND status = 'queued'
                     ORDER BY created_at_ms ASC, run_id ASC LIMIT 1",
                )
                .bind(pool.as_str())
                .fetch_optional(&mut *conn)
                .await
                .map_err(db_err)?;
                let Some((tenant_raw, sess_raw, run_raw, epoch)) = row else {
                    return Ok(None);
                };
                let (next_fence, next_epoch) = advance_owner_fence(epoch)?;
                let expires = expires_at_from(now_ms(), ttl);
                sqlx::query(
                    "UPDATE runs SET status = 'running', owner_id = ?1, owner_epoch = ?2, expires_at_ms = ?3
                     WHERE run_id = ?4",
                )
                .bind(owner.as_str())
                .bind(next_epoch)
                .bind(expires)
                .bind(&run_raw)
                .execute(&mut *conn)
                .await
                .map_err(db_err)?;

                let tenant_id = TenantId::try_new(tenant_raw).map_err(|e| {
                    StoreError::Backend(format!("corrupt tenant_id in sqlite: {e}"))
                })?;
                let session_id = SessionId::try_new(sess_raw).map_err(|e| {
                    StoreError::Backend(format!("corrupt session_id in sqlite: {e}"))
                })?;
                let run_id = RunId::try_new(run_raw)
                    .map_err(|e| StoreError::Backend(format!("corrupt run_id in sqlite: {e}")))?;
                Ok(Some(LeaseToken::from_backend(
                    tenant_id,
                    session_id,
                    run_id,
                    owner,
                    next_fence,
                    expires,
                )))
            })
        })
        .await
    }

    async fn reclaim_expired_run(
        &mut self,
        owner_id: &OwnerId,
        pool_name: &PoolName,
        ttl: Duration,
    ) -> Result<Option<LeaseToken>, StoreError> {
        let owner = owner_id.clone();
        let pool = pool_name.clone();
        self.with_immediate_tx(move |conn| {
            Box::pin(async move {
                let now = now_ms();
                let row: Option<(String, String, String, i64)> = sqlx::query_as(
                    "SELECT tenant_id, session_id, run_id, owner_epoch FROM runs
                     WHERE pool_name = ?1 AND status = 'running' AND expires_at_ms <= ?2
                     ORDER BY expires_at_ms ASC, run_id ASC LIMIT 1",
                )
                .bind(pool.as_str())
                .bind(now)
                .fetch_optional(&mut *conn)
                .await
                .map_err(db_err)?;
                let Some((tenant_raw, sess_raw, run_raw, epoch)) = row else {
                    return Ok(None);
                };
                let (next_fence, next_epoch) = advance_owner_fence(epoch)?;
                let expires = expires_at_from(now, ttl);
                let updated = sqlx::query(
                    "UPDATE runs SET owner_id = ?1, owner_epoch = ?2, expires_at_ms = ?3
                     WHERE run_id = ?4 AND status = 'running' AND owner_epoch = ?5",
                )
                .bind(owner.as_str())
                .bind(next_epoch)
                .bind(expires)
                .bind(&run_raw)
                .bind(epoch)
                .execute(&mut *conn)
                .await
                .map_err(db_err)?;
                if updated.rows_affected() != 1 {
                    return Err(StoreError::Backend(format!(
                        "concurrent lease update on run {run_raw}"
                    )));
                }

                let tenant_id = TenantId::try_new(tenant_raw).map_err(|e| {
                    StoreError::Backend(format!("corrupt tenant_id in sqlite: {e}"))
                })?;
                let session_id = SessionId::try_new(sess_raw).map_err(|e| {
                    StoreError::Backend(format!("corrupt session_id in sqlite: {e}"))
                })?;
                let run_id = RunId::try_new(run_raw)
                    .map_err(|e| StoreError::Backend(format!("corrupt run_id in sqlite: {e}")))?;

                let _ = transition_claimed_effects_tx(
                    conn, &tenant_id, &run_id, next_fence, next_epoch,
                )
                .await?;

                Ok(Some(LeaseToken::from_backend(
                    tenant_id, session_id, run_id, owner, next_fence, expires,
                )))
            })
        })
        .await
    }

    #[tracing::instrument(
        name = "allen_sqlite.renew_lease",
        skip_all,
        fields(run = lease.run_id().as_str())
    )]
    async fn renew_lease(
        &mut self,
        lease: &LeaseToken,
        ttl: Duration,
    ) -> Result<LeaseToken, StoreError> {
        let lease_clone = lease.clone();
        self.with_immediate_tx(move |conn| {
            Box::pin(async move {
                let row: Option<(String, String, String, i64)> = sqlx::query_as(
                    "SELECT tenant_id, session_id, status, owner_epoch FROM runs WHERE run_id = ?1",
                )
                .bind(lease_clone.run_id().as_str())
                .fetch_optional(&mut *conn)
                .await
                .map_err(db_err)?;
                let Some((tenant, session, status, actual_epoch)) = row else {
                    return Err(StoreError::NotFound(format!(
                        "run {} not found",
                        lease_clone.run_id()
                    )));
                };
                if tenant != lease_clone.tenant_id().as_str()
                    || session != lease_clone.session_id().as_str()
                {
                    return Err(StoreError::TenantMismatch);
                }
                verify_running_run_fence(
                    lease_clone.run_id(),
                    &status,
                    actual_epoch,
                    lease_clone.fence(),
                )?;
                let expires = expires_at_from(now_ms(), ttl);
                let updated = sqlx::query(
                    "UPDATE runs SET expires_at_ms = ?1
                     WHERE run_id = ?2 AND status = 'running' AND owner_epoch = ?3",
                )
                .bind(expires)
                .bind(lease_clone.run_id().as_str())
                .bind(actual_epoch)
                .execute(&mut *conn)
                .await
                .map_err(db_err)?;
                if updated.rows_affected() != 1 {
                    return Err(StoreError::Backend(format!(
                        "lease renew lost race on run {}",
                        lease_clone.run_id()
                    )));
                }
                Ok(LeaseToken::from_backend(
                    lease_clone.tenant_id().clone(),
                    lease_clone.session_id().clone(),
                    lease_clone.run_id().clone(),
                    lease_clone.owner_id().clone(),
                    lease_clone.fence(),
                    expires,
                ))
            })
        })
        .await
    }

    async fn finish_run(
        &mut self,
        lease: &LeaseToken,
        status: TerminalRunStatus,
        summary_code: Option<&str>,
    ) -> Result<(), StoreError> {
        let lease_clone = lease.clone();
        let summary = summary_code.map(str::to_owned);
        self.with_immediate_tx(move |conn| {
            Box::pin(async move {
                let row: Option<(String, String, String, i64)> = sqlx::query_as(
                    "SELECT tenant_id, session_id, status, owner_epoch FROM runs WHERE run_id = ?1",
                )
                .bind(lease_clone.run_id().as_str())
                .fetch_optional(&mut *conn)
                .await
                .map_err(db_err)?;
                let Some((tenant, session, cur_status, actual_epoch)) = row else {
                    return Err(StoreError::NotFound(format!(
                        "run {} not found",
                        lease_clone.run_id()
                    )));
                };
                if tenant != lease_clone.tenant_id().as_str()
                    || session != lease_clone.session_id().as_str()
                {
                    return Err(StoreError::TenantMismatch);
                }
                verify_running_run_fence(
                    lease_clone.run_id(),
                    &cur_status,
                    actual_epoch,
                    lease_clone.fence(),
                )?;
                let (_, next_epoch) = advance_owner_fence(actual_epoch)?;
                let updated = sqlx::query(
                    "UPDATE runs SET status = ?1, summary_code = ?2, expires_at_ms = 0, owner_epoch = ?3
                     WHERE run_id = ?4 AND status = 'running' AND owner_epoch = ?5",
                )
                .bind(status.as_str())
                .bind(&summary)
                .bind(next_epoch)
                .bind(lease_clone.run_id().as_str())
                .bind(actual_epoch)
                .execute(&mut *conn)
                .await
                .map_err(db_err)?;
                if updated.rows_affected() != 1 {
                    return Err(StoreError::Backend(format!(
                        "finish_run lost race on run {}",
                        lease_clone.run_id()
                    )));
                }
                let parent:Option<String>=sqlx::query_scalar("SELECT s.parent_session_id FROM sessions s JOIN session_entries e ON e.session_id=s.session_id WHERE s.session_id=?1 AND e.run_id=?2 AND e.parent_entry_id IS NULL AND json_extract(e.payload_json,'$.custom_type')=?3").bind(lease_clone.session_id().as_str()).bind(lease_clone.run_id().as_str()).bind(allen_store::children::CHILD_JOB_ENTRY).fetch_optional(&mut *conn).await.map_err(db_err)?;
                if let Some(parent)=parent{
                    let parent=SessionId::try_new(parent).map_err(|e|StoreError::Backend(e.to_string()))?;
                    let snapshot=child_snapshot(conn,lease_clone.tenant_id(),&parent,lease_clone.run_id()).await?;
                    append_child_event(conn,&snapshot).await?;
                }
                Ok(())
            })
        })
        .await
    }

    async fn recover_expired_run(
        &mut self,
        tenant_id: &TenantId,
        run_id: &RunId,
        new_owner_id: &OwnerId,
        ttl: Duration,
    ) -> Result<(LeaseToken, Vec<EffectRecord>), StoreError> {
        let tenant = tenant_id.clone();
        let run = run_id.clone();
        let owner = new_owner_id.clone();
        self.with_immediate_tx(move |conn| {
            Box::pin(async move {
                let row: Option<(String, String, String, i64, i64)> = sqlx::query_as(
                    "SELECT tenant_id, session_id, status, owner_epoch, expires_at_ms
                     FROM runs WHERE run_id = ?1",
                )
                .bind(run.as_str())
                .fetch_optional(&mut *conn)
                .await
                .map_err(db_err)?;
                let Some((row_tenant, sess_raw, cur_status, cur_epoch, cur_exp)) = row else {
                    return Err(StoreError::NotFound(format!("run {run} not found")));
                };
                if row_tenant != tenant.as_str() {
                    return Err(StoreError::TenantMismatch);
                }
                if cur_status != "running" {
                    return Err(StoreError::Backend(format!(
                        "cannot recover run {run} in status {cur_status}"
                    )));
                }
                let now = now_ms();
                if cur_exp > now {
                    return Err(StoreError::LeaseHeldByOther {
                        expires_at_ms: cur_exp,
                    });
                }
                let (next_fence, next_epoch) = advance_owner_fence(cur_epoch)?;
                let expires = expires_at_from(now, ttl);
                let updated = sqlx::query(
                    "UPDATE runs SET status = 'running', owner_id = ?1, owner_epoch = ?2, expires_at_ms = ?3
                     WHERE run_id = ?4 AND status = 'running' AND owner_epoch = ?5",
                )
                .bind(owner.as_str())
                .bind(next_epoch)
                .bind(expires)
                .bind(run.as_str())
                .bind(cur_epoch)
                .execute(&mut *conn)
                .await
                .map_err(db_err)?;
                if updated.rows_affected() != 1 {
                    return Err(StoreError::Backend(format!(
                        "recover_expired_run lost race on run {run}"
                    )));
                }

                let unknown =
                    transition_claimed_effects_tx(conn, &tenant, &run, next_fence, next_epoch)
                        .await?;

                let session_id = SessionId::try_new(sess_raw).map_err(|e| {
                    StoreError::Backend(format!("corrupt session_id in sqlite: {e}"))
                })?;
                Ok((
                    LeaseToken::from_backend(tenant, session_id, run, owner, next_fence, expires),
                    unknown,
                ))
            })
        })
        .await
    }

    async fn force_recover_run(
        &mut self,
        tenant_id: &TenantId,
        run_id: &RunId,
        new_owner_id: &OwnerId,
        ttl: Duration,
    ) -> Result<LeaseToken, StoreError> {
        let tenant = tenant_id.clone();
        let run = run_id.clone();
        let owner = new_owner_id.clone();
        self.with_immediate_tx(move |conn| {
            Box::pin(async move {
                let row: Option<(String, String, String, i64)> = sqlx::query_as(
                    "SELECT tenant_id, session_id, status, owner_epoch FROM runs WHERE run_id = ?1",
                )
                .bind(run.as_str())
                .fetch_optional(&mut *conn)
                .await
                .map_err(db_err)?;
                let Some((row_tenant, sess_raw, cur_status, cur_epoch)) = row else {
                    return Err(StoreError::NotFound(format!("run {run} not found")));
                };
                if row_tenant != tenant.as_str() {
                    return Err(StoreError::TenantMismatch);
                }
                if !matches!(cur_status.as_str(), "running" | "waiting_approval") {
                    return Err(StoreError::Backend(format!(
                        "cannot force-recover run {run} in status {cur_status}"
                    )));
                }
                let (next_fence, next_epoch) = advance_owner_fence(cur_epoch)?;
                let expires = expires_at_from(now_ms(), ttl);
                let updated = sqlx::query(
                    "UPDATE runs SET status = 'running', owner_id = ?1, owner_epoch = ?2, expires_at_ms = ?3
                     WHERE run_id = ?4 AND owner_epoch = ?5",
                )
                .bind(owner.as_str())
                .bind(next_epoch)
                .bind(expires)
                .bind(run.as_str())
                .bind(cur_epoch)
                .execute(&mut *conn)
                .await
                .map_err(db_err)?;
                if updated.rows_affected() != 1 {
                    return Err(StoreError::Backend(format!(
                        "force_recover_run lost race on run {run}"
                    )));
                }

                let _ = transition_claimed_effects_tx(conn, &tenant, &run, next_fence, next_epoch)
                    .await?;

                let session_id = SessionId::try_new(sess_raw).map_err(|e| {
                    StoreError::Backend(format!("corrupt session_id in sqlite: {e}"))
                })?;
                Ok(LeaseToken::from_backend(
                    tenant, session_id, run, owner, next_fence, expires,
                ))
            })
        })
        .await
    }

    async fn lookup_receipt(
        &mut self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        command_id: &CommandId,
    ) -> Result<Option<CommandReceipt>, StoreError> {
        let row_tenant: Option<String> =
            sqlx::query_scalar("SELECT tenant_id FROM sessions WHERE session_id = ?1")
                .bind(session_id.as_str())
                .fetch_optional(&mut self.conn)
                .await
                .map_err(db_err)?;
        if let Some(t) = row_tenant
            && t != tenant_id.as_str()
        {
            return Err(StoreError::TenantMismatch);
        }

        let row = sqlx::query(
            "SELECT settlement, resulting_revision, branch_epoch, activity_epoch, payload_json
             FROM command_receipts
             WHERE tenant_id = ?1 AND session_id = ?2 AND command_id = ?3",
        )
        .bind(tenant_id.as_str())
        .bind(session_id.as_str())
        .bind(command_id.as_str())
        .fetch_optional(&mut self.conn)
        .await
        .map_err(db_err)?;

        let Some(r) = row else {
            return Ok(None);
        };
        let settlement_str: String = r.get("settlement");
        let settlement: CommandSettlement = serde_json::from_str(&format!("\"{settlement_str}\""))
            .map_err(|e| StoreError::Backend(format!("bad settlement: {e}")))?;
        let payload_str: String = r.get("payload_json");
        let payload_json = serde_json::from_str(&payload_str)
            .map_err(|e| StoreError::Backend(format!("bad receipt json: {e}")))?;
        let rev = parse_u64_col(r.get::<i64, _>("resulting_revision"), "resulting_revision")?;
        let branch_epoch = parse_u64_col(r.get::<i64, _>("branch_epoch"), "branch_epoch")?;
        let activity_epoch = parse_u64_col(r.get::<i64, _>("activity_epoch"), "activity_epoch")?;
        Ok(Some(CommandReceipt {
            tenant_id: tenant_id.clone(),
            session_id: session_id.clone(),
            command_id: command_id.clone(),
            settlement,
            resulting_revision: SessionRevision::from_u64(rev),
            epochs: ScopeEpochs::new(branch_epoch, activity_epoch),
            payload_json,
        }))
    }

    #[tracing::instrument(
        name = "allen_sqlite.commit_step",
        skip_all,
        fields(session = lease.session_id().as_str(), run = lease.run_id().as_str())
    )]
    async fn commit_step(
        &mut self,
        lease: &LeaseToken,
        commit: StepCommit,
    ) -> Result<StepCommitResult, StoreError> {
        let lease_clone = lease.clone();
        self.with_immediate_tx(move |conn| {
            Box::pin(async move {
                // 1. Verify run lease, status, & owner_epoch
                let run_row: Option<(String, String, String, i64)> = sqlx::query_as(
                    "SELECT tenant_id, session_id, status, owner_epoch FROM runs WHERE run_id = ?1",
                )
                .bind(lease_clone.run_id().as_str())
                .fetch_optional(&mut *conn)
                .await
                .map_err(db_err)?;
                let Some((r_tenant, r_sess, r_status, r_epoch)) = run_row else {
                    return Err(StoreError::NotFound(format!(
                        "run {} not found",
                        lease_clone.run_id()
                    )));
                };
                if r_tenant != lease_clone.tenant_id().as_str()
                    || r_sess != lease_clone.session_id().as_str()
                {
                    return Err(StoreError::TenantMismatch);
                }
                verify_running_run_fence(
                    lease_clone.run_id(),
                    &r_status,
                    r_epoch,
                    lease_clone.fence(),
                )?;

                // 2. Verify session revision CAS
                let sess_row: Option<(String, i64, i64, i64, Option<String>)> = sqlx::query_as(
                    "SELECT tenant_id, revision, branch_epoch, activity_epoch, active_leaf
                     FROM sessions WHERE session_id = ?1",
                )
                .bind(lease_clone.session_id().as_str())
                .fetch_optional(&mut *conn)
                .await
                .map_err(db_err)?;
                let Some((s_tenant, s_rev, s_branch, s_act, cur_leaf)) = sess_row else {
                    return Err(StoreError::NotFound(format!(
                        "session {} not found",
                        lease_clone.session_id()
                    )));
                };
                if s_tenant != lease_clone.tenant_id().as_str() {
                    return Err(StoreError::TenantMismatch);
                }
                let cur_revision = SessionRevision::from_u64(parse_u64_col(s_rev, "revision")?);
                if cur_revision != commit.expected_revision {
                    return Err(StoreError::RevisionConflict {
                        expected: commit.expected_revision,
                        actual: cur_revision,
                    });
                }
                let cur_epochs = ScopeEpochs::new(
                    parse_u64_col(s_branch, "branch_epoch")?,
                    parse_u64_col(s_act, "activity_epoch")?,
                );

                // 3. Insert entries
                let mut last_entry_id = None;
                for entry in &commit.entries {
                    if &entry.tenant_id != lease_clone.tenant_id()
                        || &entry.session_id != lease_clone.session_id()
                    {
                        return Err(StoreError::TenantMismatch);
                    }
                    let payload_json = serde_json::to_string(&entry.payload)
                        .map_err(|e| StoreError::Backend(e.to_string()))?;
                    sqlx::query(
                        "INSERT INTO session_entries(tenant_id, session_id, entry_id, parent_entry_id, run_id, created_at_ms, payload_json)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    )
                    .bind(entry.tenant_id.as_str())
                    .bind(entry.session_id.as_str())
                    .bind(entry.entry_id.as_str())
                    .bind(entry.parent_entry_id.as_ref().map(EntryId::as_str))
                    .bind(entry.run_id.as_ref().map(RunId::as_str))
                    .bind(entry.created_at_ms)
                    .bind(&payload_json)
                    .execute(&mut *conn)
                    .await
                    .map_err(db_err)?;
                    last_entry_id = Some(entry.entry_id.as_str().to_owned());
                }

                // 4. Prepare effects & apply transitions
                let lease_fence_i64 = to_sql_i64(lease_clone.fence().as_u64(), "owner_epoch")?;
                for eff in &commit.prepare_effects {
                    let dup: Option<String> = sqlx::query_scalar(
                        "SELECT effect_id FROM effects WHERE tenant_id = ?1 AND idempotency_key = ?2",
                    )
                    .bind(lease_clone.tenant_id().as_str())
                    .bind(&eff.idempotency_key)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(db_err)?;
                    if dup.is_some() {
                        return Err(StoreError::DuplicateIdempotencyKey(
                            eff.idempotency_key.clone(),
                        ));
                    }
                    sqlx::query(
                        "INSERT INTO effects(tenant_id, effect_id, run_id, idempotency_key, owner_epoch, state, action_sha256, result_digest)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
                    )
                    .bind(lease_clone.tenant_id().as_str())
                    .bind(eff.effect_id.as_str())
                    .bind(lease_clone.run_id().as_str())
                    .bind(&eff.idempotency_key)
                    .bind(lease_fence_i64)
                    .bind(EffectState::Prepared.as_str())
                    .bind(&eff.action_sha256)
                    .execute(&mut *conn)
                    .await
                    .map_err(db_err)?;
                }

                for tr in &commit.effect_transitions {
                    let row: Option<(String, String, String)> = sqlx::query_as(
                        "SELECT tenant_id, run_id, state FROM effects WHERE effect_id = ?1",
                    )
                    .bind(tr.effect_id.as_str())
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(db_err)?;
                    let Some((e_tenant, e_run, state_str)) = row else {
                        return Err(StoreError::NotFound(format!(
                            "effect {} not found",
                            tr.effect_id
                        )));
                    };
                    if e_tenant != lease_clone.tenant_id().as_str()
                        || e_run != lease_clone.run_id().as_str()
                    {
                        return Err(StoreError::TenantMismatch);
                    }
                    let cur_state = EffectState::parse(&state_str).ok_or_else(|| {
                        StoreError::Backend(format!("corrupt effect state: {state_str}"))
                    })?;
                    let next_state = transition_effect(cur_state, tr.event)?;
                    sqlx::query(
                        "UPDATE effects SET state = ?1, owner_epoch = ?2, result_digest = COALESCE(?3, result_digest)
                         WHERE effect_id = ?4",
                    )
                    .bind(next_state.as_str())
                    .bind(lease_fence_i64)
                    .bind(&tr.result_digest)
                    .bind(tr.effect_id.as_str())
                    .execute(&mut *conn)
                    .await
                    .map_err(db_err)?;
                }

                // 5. Spend ledger rows (tenant/session/run derived from lease)
                for sp in &commit.spend {
                    let billing_str = match sp.billing_class {
                        BillingClass::Billable => "billable",
                        BillingClass::InternalNonBillable => "internal_non_billable",
                    };
                    let cat_json = serde_json::to_string(&sp.category)
                        .map_err(|e| StoreError::Backend(e.to_string()))?;
                    let basis_json = serde_json::to_string(&sp.basis)
                        .map_err(|e| StoreError::Backend(e.to_string()))?;
                    let cost_i64 = to_sql_i64(sp.cost.as_micros(), "cost_micro_usd")?;
                    sqlx::query(
                        "INSERT INTO spend_ledger(tenant_id, session_id, run_id, billing_class, category_json, cost_micro_usd, cost_basis, recorded_at_ms)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    )
                    .bind(lease_clone.tenant_id().as_str())
                    .bind(lease_clone.session_id().as_str())
                    .bind(lease_clone.run_id().as_str())
                    .bind(billing_str)
                    .bind(&cat_json)
                    .bind(cost_i64)
                    .bind(basis_json.trim_matches('"'))
                    .bind(sp.recorded_at_ms)
                    .execute(&mut *conn)
                    .await
                    .map_err(db_err)?;
                }

                // 6. Advance session revision, epochs, and active_leaf
                let new_revision = cur_revision
                    .next()
                    .ok_or_else(|| StoreError::Backend("session revision overflow".into()))?;
                let mut new_epochs = cur_epochs;
                if commit.bump_branch_epoch {
                    new_epochs = new_epochs.bump_branch();
                }
                if commit.bump_activity_epoch {
                    new_epochs = new_epochs.bump_activity();
                }
                let new_rev = to_sql_i64(new_revision.as_u64(), "revision")?;
                let new_branch = to_sql_i64(new_epochs.branch_epoch(), "branch_epoch")?;
                let new_act = to_sql_i64(new_epochs.activity_epoch(), "activity_epoch")?;
                let final_leaf = if let Some(ref leaf) = commit.new_leaf {
                    let exists: Option<String> = sqlx::query_scalar(
                        "SELECT entry_id FROM session_entries WHERE session_id = ?1 AND entry_id = ?2",
                    )
                    .bind(lease_clone.session_id().as_str())
                    .bind(leaf.as_str())
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(db_err)?;
                    if exists.is_none() {
                        return Err(StoreError::NotFound(format!("leaf entry {leaf} not found")));
                    }
                    Some(leaf.as_str().to_owned())
                } else {
                    last_entry_id.or(cur_leaf)
                };

                sqlx::query(
                    "UPDATE sessions SET revision = ?1, branch_epoch = ?2, activity_epoch = ?3, active_leaf = ?4
                     WHERE session_id = ?5 AND revision = ?6",
                )
                .bind(new_rev)
                .bind(new_branch)
                .bind(new_act)
                .bind(&final_leaf)
                .bind(lease_clone.session_id().as_str())
                .bind(s_rev)
                .execute(&mut *conn)
                .await
                .map_err(db_err)?;

                // 7. Command receipt (reject duplicates; derive tenant/session/revision/epochs)
                if let Some(ref receipt) = commit.receipt {
                    let dup: Option<String> = sqlx::query_scalar(
                        "SELECT command_id FROM command_receipts
                         WHERE tenant_id = ?1 AND session_id = ?2 AND command_id = ?3",
                    )
                    .bind(lease_clone.tenant_id().as_str())
                    .bind(lease_clone.session_id().as_str())
                    .bind(receipt.command_id.as_str())
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(db_err)?;
                    if dup.is_some() {
                        return Err(StoreError::DuplicateIdempotencyKey(format!(
                            "command {} already committed",
                            receipt.command_id
                        )));
                    }
                    let settlement_str = match receipt.settlement {
                        CommandSettlement::Admitted => "admitted",
                        CommandSettlement::Completed => "completed",
                        CommandSettlement::Rejected => "rejected",
                    };
                    let payload_str = serde_json::to_string(&receipt.payload_json)
                        .map_err(|e| StoreError::Backend(e.to_string()))?;
                    sqlx::query(
                        "INSERT INTO command_receipts(tenant_id, session_id, command_id, settlement, resulting_revision, branch_epoch, activity_epoch, payload_json)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    )
                    .bind(lease_clone.tenant_id().as_str())
                    .bind(lease_clone.session_id().as_str())
                    .bind(receipt.command_id.as_str())
                    .bind(settlement_str)
                    .bind(new_rev)
                    .bind(new_branch)
                    .bind(new_act)
                    .bind(&payload_str)
                    .execute(&mut *conn)
                    .await
                    .map_err(db_err)?;
                }

                Ok(StepCommitResult {
                    new_revision,
                    epochs: new_epochs,
                })
            })
        })
        .await
    }

    async fn list_unknown_effects(
        &mut self,
        tenant_id: &TenantId,
        run_id: &RunId,
    ) -> Result<Vec<EffectRecord>, StoreError> {
        let row_tenant: Option<String> =
            sqlx::query_scalar("SELECT tenant_id FROM runs WHERE run_id = ?1")
                .bind(run_id.as_str())
                .fetch_optional(&mut self.conn)
                .await
                .map_err(db_err)?;
        if let Some(t) = row_tenant
            && t != tenant_id.as_str()
        {
            return Err(StoreError::TenantMismatch);
        }

        let rows = sqlx::query(
            "SELECT effect_id, idempotency_key, owner_epoch, action_sha256, result_digest
             FROM effects WHERE tenant_id = ?1 AND run_id = ?2 AND state = 'unknown'",
        )
        .bind(tenant_id.as_str())
        .bind(run_id.as_str())
        .fetch_all(&mut self.conn)
        .await
        .map_err(db_err)?;

        rows.into_iter()
            .map(|r| {
                let effect_id =
                    EffectId::try_new(r.get::<String, _>("effect_id")).map_err(|e| {
                        StoreError::Backend(format!("corrupt effect_id in sqlite: {e}"))
                    })?;
                let fence = parse_owner_fence(r.get::<i64, _>("owner_epoch"))?;
                Ok(EffectRecord {
                    tenant_id: tenant_id.clone(),
                    effect_id,
                    run_id: run_id.clone(),
                    idempotency_key: r.get("idempotency_key"),
                    fence,
                    state: EffectState::Unknown,
                    action_sha256: r.get("action_sha256"),
                    result_digest: r.get("result_digest"),
                })
            })
            .collect()
    }

    async fn list_claimed_effects(
        &mut self,
        tenant_id: &TenantId,
        run_id: &RunId,
    ) -> Result<Vec<EffectRecord>, StoreError> {
        let row_tenant: Option<String> =
            sqlx::query_scalar("SELECT tenant_id FROM runs WHERE run_id = ?1")
                .bind(run_id.as_str())
                .fetch_optional(&mut self.conn)
                .await
                .map_err(db_err)?;
        if let Some(t) = row_tenant
            && t != tenant_id.as_str()
        {
            return Err(StoreError::TenantMismatch);
        }

        let rows = sqlx::query(
            "SELECT effect_id, idempotency_key, owner_epoch, action_sha256, result_digest
             FROM effects WHERE tenant_id = ?1 AND run_id = ?2 AND state = 'claimed'",
        )
        .bind(tenant_id.as_str())
        .bind(run_id.as_str())
        .fetch_all(&mut self.conn)
        .await
        .map_err(db_err)?;

        rows.into_iter()
            .map(|r| {
                let effect_id =
                    EffectId::try_new(r.get::<String, _>("effect_id")).map_err(|e| {
                        StoreError::Backend(format!("corrupt effect_id in sqlite: {e}"))
                    })?;
                let fence = parse_owner_fence(r.get::<i64, _>("owner_epoch"))?;
                Ok(EffectRecord {
                    tenant_id: tenant_id.clone(),
                    effect_id,
                    run_id: run_id.clone(),
                    idempotency_key: r.get("idempotency_key"),
                    fence,
                    state: EffectState::Claimed,
                    action_sha256: r.get("action_sha256"),
                    result_digest: r.get("result_digest"),
                })
            })
            .collect()
    }

    #[tracing::instrument(
        name = "allen_sqlite.load_branch",
        skip_all,
        fields(tenant = tenant_id.as_str(), session = session_id.as_str())
    )]
    async fn load_branch(
        &mut self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        leaf: Option<&EntryId>,
    ) -> Result<LoadedBranch, StoreError> {
        let sess_row: Option<(String, i64, i64, i64, Option<String>)> = sqlx::query_as(
            "SELECT tenant_id, revision, branch_epoch, activity_epoch, active_leaf
             FROM sessions WHERE session_id = ?1",
        )
        .bind(session_id.as_str())
        .fetch_optional(&mut self.conn)
        .await
        .map_err(db_err)?;
        let Some((s_tenant, rev, b_ep, a_ep, active_leaf)) = sess_row else {
            return Err(StoreError::NotFound(format!(
                "session {session_id} not found"
            )));
        };
        if s_tenant != tenant_id.as_str() {
            return Err(StoreError::TenantMismatch);
        }

        let target_leaf = leaf.map(|l| l.as_str().to_owned()).or(active_leaf);
        let rows = sqlx::query(
            "SELECT entry_id, parent_entry_id, run_id, created_at_ms, payload_json
             FROM session_entries WHERE tenant_id = ?1 AND session_id = ?2",
        )
        .bind(tenant_id.as_str())
        .bind(session_id.as_str())
        .fetch_all(&mut self.conn)
        .await
        .map_err(db_err)?;

        struct RawEntryRow {
            entry_id: String,
            parent_entry_id: Option<String>,
            run_id: Option<String>,
            created_at_ms: i64,
            payload_json: String,
        }

        let mut map: HashMap<String, RawEntryRow> = HashMap::with_capacity(rows.len());
        for r in rows {
            let entry_id: String = r.get("entry_id");
            map.insert(
                entry_id.clone(),
                RawEntryRow {
                    entry_id,
                    parent_entry_id: r.get("parent_entry_id"),
                    run_id: r.get("run_id"),
                    created_at_ms: r.get("created_at_ms"),
                    payload_json: r.get("payload_json"),
                },
            );
        }

        let mut chain = Vec::new();
        let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut cursor = target_leaf;
        while let Some(id) = cursor {
            if !visited.insert(id.clone()) {
                return Err(StoreError::Backend("cycle detected in session tree".into()));
            }
            let raw = map
                .remove(&id)
                .ok_or_else(|| StoreError::NotFound(format!("entry {id} not found")))?;
            let payload: SessionEntryPayload = serde_json::from_str(&raw.payload_json)
                .map_err(|e| StoreError::Backend(format!("corrupt entry payload: {e}")))?;
            let entry_id = EntryId::try_new(raw.entry_id)
                .map_err(|e| StoreError::Backend(format!("corrupt entry_id in sqlite: {e}")))?;
            let parent_entry_id = raw
                .parent_entry_id
                .as_ref()
                .map(|p| EntryId::try_new(p.clone()))
                .transpose()
                .map_err(|e| {
                    StoreError::Backend(format!("corrupt parent_entry_id in sqlite: {e}"))
                })?;
            let run_id = raw
                .run_id
                .map(RunId::try_new)
                .transpose()
                .map_err(|e| StoreError::Backend(format!("corrupt run_id in sqlite: {e}")))?;
            cursor = raw.parent_entry_id;
            chain.push(SessionEntry {
                tenant_id: tenant_id.clone(),
                session_id: session_id.clone(),
                entry_id,
                parent_entry_id,
                run_id,
                created_at_ms: raw.created_at_ms,
                payload,
            });
        }
        chain.reverse();

        Ok(LoadedBranch {
            revision: SessionRevision::from_u64(parse_u64_col(rev, "revision")?),
            epochs: ScopeEpochs::new(
                parse_u64_col(b_ep, "branch_epoch")?,
                parse_u64_col(a_ep, "activity_epoch")?,
            ),
            entries: chain,
        })
    }

    #[tracing::instrument(
        name = "allen_sqlite.sum_spend_since",
        skip_all,
        fields(tenant = tenant_id.as_str())
    )]
    async fn sum_spend_since(
        &mut self,
        tenant_id: &TenantId,
        since_ms: i64,
        billing_class: Option<BillingClass>,
    ) -> Result<MicroUsd, StoreError> {
        let sum: i64 = if let Some(bc) = billing_class {
            let bc_str = match bc {
                BillingClass::Billable => "billable",
                BillingClass::InternalNonBillable => "internal_non_billable",
            };
            sqlx::query_scalar(
                "SELECT COALESCE(SUM(cost_micro_usd), 0) FROM spend_ledger
                 WHERE tenant_id = ?1 AND recorded_at_ms >= ?2 AND billing_class = ?3",
            )
            .bind(tenant_id.as_str())
            .bind(since_ms)
            .bind(bc_str)
            .fetch_one(&mut self.conn)
            .await
            .map_err(db_err)?
        } else {
            sqlx::query_scalar(
                "SELECT COALESCE(SUM(cost_micro_usd), 0) FROM spend_ledger
                 WHERE tenant_id = ?1 AND recorded_at_ms >= ?2",
            )
            .bind(tenant_id.as_str())
            .bind(since_ms)
            .fetch_one(&mut self.conn)
            .await
            .map_err(db_err)?
        };
        let micros = parse_u64_col(sum, "cost_micro_usd")?;
        Ok(MicroUsd::from_micros_clamped(micros))
    }

    #[tracing::instrument(
        name = "allen_sqlite.sum_run_spend",
        skip_all,
        fields(tenant = tenant_id.as_str(), run = run_id.as_str())
    )]
    async fn sum_run_spend(
        &mut self,
        tenant_id: &TenantId,
        run_id: &RunId,
    ) -> Result<MicroUsd, StoreError> {
        let sum: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(cost_micro_usd), 0) FROM spend_ledger
             WHERE tenant_id = ?1 AND run_id = ?2",
        )
        .bind(tenant_id.as_str())
        .bind(run_id.as_str())
        .fetch_one(&mut self.conn)
        .await
        .map_err(db_err)?;
        let micros = parse_u64_col(sum, "cost_micro_usd")?;
        Ok(MicroUsd::from_micros_clamped(micros))
    }
}

impl ChildJobStore for SqliteAgentStore {
    fn enqueue_child<'a>(
        &'a self,
        spec: &'a ChildJobSpec,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::EnqueueChild {
                spec: spec.clone(),
                reply,
            })
            .await
        })
    }
    fn child_job<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::ChildJob {
                tenant: tenant.clone(),
                parent: parent.clone(),
                run: run.clone(),
                reply,
            })
            .await
        })
    }
    fn list_child_jobs<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        after: Option<&'a RunId>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<ChildJobSnapshot>, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::ListChildren {
                tenant: tenant.clone(),
                parent: parent.clone(),
                after: after.cloned(),
                limit,
                reply,
            })
            .await
        })
    }
    fn child_result_events<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        after: Option<u64>,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<ChildResultEvent>, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::ChildEvents {
                tenant: tenant.clone(),
                parent: parent.clone(),
                after,
                limit,
                reply,
            })
            .await
        })
    }
    fn child_terminal_event<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::ChildTerminalEvent {
                tenant: tenant.clone(),
                parent: parent.clone(),
                run: run.clone(),
                reply,
            })
            .await
        })
    }
    fn abandon_child_wake<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
        command: &'a CommandId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::AbandonChildWake {
                tenant: tenant.clone(),
                parent: parent.clone(),
                sequence,
                run: run.clone(),
                command: command.clone(),
                reply,
            })
            .await
        })
    }
    fn reserve_child_wake<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::ReserveChildWake {
                tenant: tenant.clone(),
                parent: parent.clone(),
                sequence,
                run: run.clone(),
                reply,
            })
            .await
        })
    }
    fn acknowledge_child_event<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        sequence: u64,
        run: &'a RunId,
        reserved_wake: bool,
    ) -> BoxFuture<'a, Result<ChildResultEvent, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::AckChildEvent {
                tenant: tenant.clone(),
                parent: parent.clone(),
                sequence,
                run: run.clone(),
                reserved_wake,
                reply,
            })
            .await
        })
    }
    fn cancel_queued_child<'a>(
        &'a self,
        tenant: &'a TenantId,
        parent: &'a SessionId,
        run: &'a RunId,
    ) -> BoxFuture<'a, Result<ChildJobSnapshot, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::CancelQueuedChild {
                tenant: tenant.clone(),
                parent: parent.clone(),
                run: run.clone(),
                reply,
            })
            .await
        })
    }
}

impl LeaseStore for SqliteAgentStore {
    fn enqueue_run<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        session_id: &'a SessionId,
        run_id: &'a RunId,
        pool_name: &'a PoolName,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::EnqueueRun {
                tenant_id: tenant_id.clone(),
                session_id: session_id.clone(),
                run_id: run_id.clone(),
                pool_name: pool_name.clone(),
                reply,
            })
            .await
        })
    }

    fn acquire_session_lease<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        session_id: &'a SessionId,
        owner_id: &'a OwnerId,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<LeaseToken, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::AcquireSessionLease {
                tenant_id: tenant_id.clone(),
                session_id: session_id.clone(),
                owner_id: owner_id.clone(),
                ttl,
                reply,
            })
            .await
        })
    }

    fn claim_queued_run<'a>(
        &'a self,
        owner_id: &'a OwnerId,
        pool_name: &'a PoolName,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<Option<LeaseToken>, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::ClaimQueuedRun {
                owner_id: owner_id.clone(),
                pool_name: pool_name.clone(),
                ttl,
                reply,
            })
            .await
        })
    }

    fn reclaim_expired_run<'a>(
        &'a self,
        owner_id: &'a OwnerId,
        pool_name: &'a PoolName,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<Option<LeaseToken>, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::ReclaimExpiredRun {
                owner_id: owner_id.clone(),
                pool_name: pool_name.clone(),
                ttl,
                reply,
            })
            .await
        })
    }

    fn renew_lease<'a>(
        &'a self,
        lease: &'a LeaseToken,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<LeaseToken, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::RenewLease {
                lease: lease.clone(),
                ttl,
                reply,
            })
            .await
        })
    }

    fn finish_run<'a>(
        &'a self,
        lease: &'a LeaseToken,
        status: TerminalRunStatus,
        summary_code: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::FinishRun {
                lease: lease.clone(),
                status,
                summary_code: summary_code.map(str::to_owned),
                reply,
            })
            .await
        })
    }

    fn recover_expired_run<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        run_id: &'a RunId,
        new_owner_id: &'a OwnerId,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(LeaseToken, Vec<EffectRecord>), StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::RecoverExpiredRun {
                tenant_id: tenant_id.clone(),
                run_id: run_id.clone(),
                new_owner_id: new_owner_id.clone(),
                ttl,
                reply,
            })
            .await
        })
    }

    fn force_recover_run<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        run_id: &'a RunId,
        new_owner_id: &'a OwnerId,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<LeaseToken, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::ForceRecoverRun {
                tenant_id: tenant_id.clone(),
                run_id: run_id.clone(),
                new_owner_id: new_owner_id.clone(),
                ttl,
                reply,
            })
            .await
        })
    }
}

impl CommandStore for SqliteAgentStore {
    fn lookup_receipt<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        session_id: &'a SessionId,
        command_id: &'a CommandId,
    ) -> BoxFuture<'a, Result<Option<CommandReceipt>, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::LookupReceipt {
                tenant_id: tenant_id.clone(),
                session_id: session_id.clone(),
                command_id: command_id.clone(),
                reply,
            })
            .await
        })
    }

    fn commit_step<'a>(
        &'a self,
        lease: &'a LeaseToken,
        commit: StepCommit,
    ) -> BoxFuture<'a, Result<StepCommitResult, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::CommitStep {
                lease: lease.clone(),
                commit: Box::new(commit),
                reply,
            })
            .await
        })
    }

    fn list_unknown_effects<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        run_id: &'a RunId,
    ) -> BoxFuture<'a, Result<Vec<EffectRecord>, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::ListUnknownEffects {
                tenant_id: tenant_id.clone(),
                run_id: run_id.clone(),
                reply,
            })
            .await
        })
    }

    fn list_claimed_effects<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        run_id: &'a RunId,
    ) -> BoxFuture<'a, Result<Vec<EffectRecord>, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::ListClaimedEffects {
                tenant_id: tenant_id.clone(),
                run_id: run_id.clone(),
                reply,
            })
            .await
        })
    }
}

impl SessionStore for SqliteAgentStore {
    fn create_session<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        session_id: &'a SessionId,
        parent_session_id: Option<&'a SessionId>,
    ) -> BoxFuture<'a, Result<StepCommitResult, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::CreateSession {
                tenant_id: tenant_id.clone(),
                session_id: session_id.clone(),
                parent_session_id: parent_session_id.cloned(),
                reply,
            })
            .await
        })
    }

    fn load_branch<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        session_id: &'a SessionId,
        leaf: Option<&'a EntryId>,
    ) -> BoxFuture<'a, Result<LoadedBranch, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::LoadBranch {
                tenant_id: tenant_id.clone(),
                session_id: session_id.clone(),
                leaf: leaf.cloned(),
                reply,
            })
            .await
        })
    }
}

impl SpendStore for SqliteAgentStore {
    fn sum_spend_since<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        since_ms: i64,
        billing_class: Option<BillingClass>,
    ) -> BoxFuture<'a, Result<MicroUsd, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::SumSpendSince {
                tenant_id: tenant_id.clone(),
                since_ms,
                billing_class,
                reply,
            })
            .await
        })
    }

    fn sum_run_spend<'a>(
        &'a self,
        tenant_id: &'a TenantId,
        run_id: &'a RunId,
    ) -> BoxFuture<'a, Result<MicroUsd, StoreError>> {
        Box::pin(async move {
            self.call(|reply| ActorReq::SumRunSpend {
                tenant_id: tenant_id.clone(),
                run_id: run_id.clone(),
                reply,
            })
            .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_store_config_validates_path_and_builder_options() {
        assert!(SqliteStoreConfig::try_new("").is_err());

        let cfg = SqliteStoreConfig::try_new("/tmp/test-allen.sqlite").unwrap();
        assert_eq!(cfg.path(), Path::new("/tmp/test-allen.sqlite"));
        assert_eq!(cfg.journal_mode(), JournalMode::Wal);

        let cfg = cfg.with_journal_mode(JournalMode::Delete);
        assert_eq!(cfg.journal_mode(), JournalMode::Delete);
    }

    #[tokio::test]
    async fn sqlite_store_passes_full_conformance_and_detects_schema_drift() {
        let dir = std::env::temp_dir().join(format!("allen-store-sqlite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("runtime.sqlite");

        let cfg = SqliteStoreConfig::try_new(&db_path).expect("valid sqlite config");
        let store = SqliteAgentStore::connect_and_migrate(cfg)
            .await
            .expect("connect sqlite");
        let dbg = format!("{store:?}");
        assert!(dbg.contains("SqliteAgentStore"));
        assert!(dbg.contains("Wal"));

        allen_store::conformance::run_all(&store).await;
        allen_store::conformance::run_concurrency(store.clone()).await;
        drop(store);

        // Tamper with stored migration checksum -> startup must refuse with SchemaDrift
        let mut raw = SqliteConnectOptions::new()
            .filename(&db_path)
            .connect()
            .await
            .unwrap();
        sqlx::query("UPDATE schema_migrations SET sha256 = 'tampered' WHERE version = 1")
            .execute(&mut raw)
            .await
            .unwrap();
        drop(raw);

        let err = SqliteAgentStore::connect_and_migrate(
            SqliteStoreConfig::try_new(&db_path).expect("valid sqlite config"),
        )
        .await
        .expect_err("must reject drifted schema");
        assert!(matches!(err, StoreError::SchemaDrift(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sqlite_load_branch_ignores_corrupt_abandoned_branch_and_preserves_timestamp_ties() {
        use allen_types::session::ContentBlock;

        let dir = std::env::temp_dir().join(format!(
            "allen-sqlite-branch-isolation-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("runtime.sqlite");
        let store =
            SqliteAgentStore::connect_and_migrate(SqliteStoreConfig::try_new(&db_path).unwrap())
                .await
                .unwrap();

        let tenant = TenantId::try_new("org:branch").unwrap();
        let session = SessionId::try_new("sess:branch").unwrap();
        let owner = OwnerId::try_new("worker-1").unwrap();
        store.create_session(&tenant, &session, None).await.unwrap();
        let lease = store
            .acquire_session_lease(&tenant, &session, &owner, Duration::from_secs(30))
            .await
            .unwrap();

        let e1 = EntryId::try_new("e1").unwrap();
        let e2_abandoned = EntryId::try_new("e2-abandoned").unwrap();
        let e2_active = EntryId::try_new("e2-active").unwrap();
        let e3_active = EntryId::try_new("e3-active").unwrap();

        let make_entry = |id: &EntryId, parent: Option<&EntryId>, text: &str| SessionEntry {
            tenant_id: tenant.clone(),
            session_id: session.clone(),
            entry_id: id.clone(),
            parent_entry_id: parent.cloned(),
            run_id: Some(lease.run_id().clone()),
            created_at_ms: 1_700_000_000_000, // Deliberate same-millisecond tie
            payload: SessionEntryPayload::UserMessage {
                blocks: vec![ContentBlock::text(text)],
                origin: None,
                delivery: None,
            },
        };

        // Commit root -> abandoned branch, then switch leaf back to e1 and commit active branch.
        let mut s1 = StepCommit::empty(SessionRevision::INITIAL);
        s1.entries.push(make_entry(&e1, None, "root"));
        s1.entries
            .push(make_entry(&e2_abandoned, Some(&e1), "abandoned"));
        let r1 = store.commit_step(&lease, s1).await.unwrap();

        let mut s2 = StepCommit::empty(r1.new_revision);
        s2.entries
            .push(make_entry(&e2_active, Some(&e1), "active-1"));
        s2.entries
            .push(make_entry(&e3_active, Some(&e2_active), "active-2"));
        s2.new_leaf = Some(e3_active.clone());
        let _ = store.commit_step(&lease, s2).await.unwrap();

        // Corrupt ONLY the abandoned branch entry directly in SQLite.
        let mut raw = SqliteConnectOptions::new()
            .filename(&db_path)
            .connect()
            .await
            .unwrap();
        sqlx::query("UPDATE session_entries SET payload_json = '{not-json' WHERE entry_id = ?1")
            .bind(e2_abandoned.as_str())
            .execute(&mut raw)
            .await
            .unwrap();
        drop(raw);

        // Active branch loads cleanly in exact parent-chain order despite same-ms timestamps and
        // corrupt abandoned sibling.
        let loaded = store.load_branch(&tenant, &session, None).await.unwrap();
        let ids: Vec<&str> = loaded.entries.iter().map(|e| e.entry_id.as_str()).collect();
        assert_eq!(ids, vec!["e1", "e2-active", "e3-active"]);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
