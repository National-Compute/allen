-- Append-only Allen Runtime SQLite migration 0001.

CREATE TABLE IF NOT EXISTS sessions (
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL PRIMARY KEY,
    parent_session_id TEXT,
    revision INTEGER NOT NULL DEFAULT 0,
    branch_epoch INTEGER NOT NULL DEFAULT 0,
    activity_epoch INTEGER NOT NULL DEFAULT 0,
    active_leaf TEXT,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_tenant ON sessions(tenant_id, session_id);

CREATE TABLE IF NOT EXISTS runs (
    tenant_id TEXT NOT NULL,
    run_id TEXT NOT NULL PRIMARY KEY,
    session_id TEXT NOT NULL,
    pool_name TEXT,
    status TEXT NOT NULL,
    owner_id TEXT,
    owner_epoch INTEGER NOT NULL DEFAULT 0,
    expires_at_ms INTEGER NOT NULL DEFAULT 0,
    summary_code TEXT,
    created_at_ms INTEGER NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);
CREATE INDEX IF NOT EXISTS idx_runs_queue ON runs(pool_name, status, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_runs_session ON runs(tenant_id, session_id, status);

CREATE TABLE IF NOT EXISTS session_entries (
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    entry_id TEXT NOT NULL PRIMARY KEY,
    parent_entry_id TEXT,
    run_id TEXT,
    created_at_ms INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);
CREATE INDEX IF NOT EXISTS idx_entries_session ON session_entries(tenant_id, session_id, entry_id);

CREATE TABLE IF NOT EXISTS effects (
    tenant_id TEXT NOT NULL,
    effect_id TEXT NOT NULL PRIMARY KEY,
    run_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    owner_epoch INTEGER NOT NULL,
    state TEXT NOT NULL,
    action_sha256 TEXT NOT NULL,
    result_digest TEXT,
    UNIQUE (tenant_id, idempotency_key),
    FOREIGN KEY (run_id) REFERENCES runs(run_id)
);
CREATE INDEX IF NOT EXISTS idx_effects_run_state ON effects(tenant_id, run_id, state);

CREATE TABLE IF NOT EXISTS command_receipts (
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    command_id TEXT NOT NULL,
    settlement TEXT NOT NULL,
    resulting_revision INTEGER NOT NULL,
    branch_epoch INTEGER NOT NULL,
    activity_epoch INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (tenant_id, session_id, command_id),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE TABLE IF NOT EXISTS spend_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    billing_class TEXT NOT NULL,
    category_json TEXT NOT NULL,
    cost_micro_usd INTEGER NOT NULL,
    cost_basis TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_spend_tenant_time ON spend_ledger(tenant_id, recorded_at_ms, billing_class);
CREATE INDEX IF NOT EXISTS idx_spend_run ON spend_ledger(tenant_id, run_id);
