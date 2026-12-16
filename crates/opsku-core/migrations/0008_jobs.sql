CREATE TABLE jobs (
    id TEXT PRIMARY KEY NOT NULL,
    request_id TEXT NULL REFERENCES action_requests(id) ON DELETE RESTRICT,
    operation_id TEXT NULL REFERENCES operations(id) ON DELETE RESTRICT,
    approval_id TEXT NULL REFERENCES approvals(id) ON DELETE RESTRICT,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    actor TEXT NOT NULL,
    method TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    payload_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    exclusive_deploy INTEGER NOT NULL DEFAULT 1 CHECK(exclusive_deploy IN (0, 1)),
    retryable_pre_exec INTEGER NOT NULL DEFAULT 0 CHECK(retryable_pre_exec IN (0, 1)),
    status TEXT NOT NULL CHECK(status IN (
        'awaiting_approval',
        'queued',
        'claimed',
        'running',
        'reconciling',
        'needs_review',
        'succeeded',
        'failed',
        'rolled_back',
        'cancelled'
    )),
    step TEXT NULL,
    attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 3 CHECK(max_attempts >= 1),
    lease_owner TEXT NULL,
    lease_expires_at INTEGER NULL,
    deadline_at INTEGER NULL,
    next_retry_at INTEGER NULL,
    started_at INTEGER NULL,
    last_seq INTEGER NOT NULL DEFAULT 0 CHECK(last_seq >= 0),
    has_gaps INTEGER NOT NULL DEFAULT 0 CHECK(has_gaps IN (0, 1)),
    truncated_before_seq INTEGER NULL,
    error_code TEXT NULL,
    error_message TEXT NULL,
    result_json TEXT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    finished_at INTEGER NULL
);

CREATE UNIQUE INDEX idx_jobs_one_active_per_node
    ON jobs(node_id)
    WHERE exclusive_deploy = 1
      AND status IN ('claimed', 'running', 'reconciling', 'needs_review');

CREATE INDEX idx_jobs_queue
    ON jobs(status, next_retry_at, created_at);

CREATE INDEX idx_jobs_node_status
    ON jobs(node_id, status, created_at);

CREATE TABLE job_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE RESTRICT,
    attempt INTEGER NOT NULL CHECK(attempt > 0),
    seq INTEGER NOT NULL CHECK(seq > 0),
    step TEXT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('progress', 'result', 'system')),
    summary TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(job_id, seq)
);

CREATE INDEX idx_job_events_cursor
    ON job_events(job_id, seq);
