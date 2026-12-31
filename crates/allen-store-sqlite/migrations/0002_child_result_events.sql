-- Terminal result outbox. Existing native runs own queue status and fencing.
CREATE TABLE IF NOT EXISTS child_result_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    parent_session_id TEXT NOT NULL,
    child_session_id TEXT NOT NULL,
    run_id TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    summary_code TEXT,
    revision INTEGER NOT NULL,
    active_leaf TEXT,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    wake_reserved INTEGER NOT NULL DEFAULT 0,
    wake_abandoned INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (run_id) REFERENCES runs(run_id),
    FOREIGN KEY (child_session_id) REFERENCES sessions(session_id)
);
CREATE INDEX IF NOT EXISTS idx_child_events_parent
    ON child_result_events(tenant_id, parent_session_id, acknowledged, sequence);
