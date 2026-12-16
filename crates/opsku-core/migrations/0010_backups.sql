ALTER TABLE backup_schedules ADD COLUMN database_id TEXT NULL REFERENCES managed_databases(id) ON DELETE SET NULL;
ALTER TABLE backup_schedules ADD COLUMN params_enc TEXT NULL;
ALTER TABLE backup_schedules ADD COLUMN backfill_status TEXT NOT NULL DEFAULT 'pending' CHECK(backfill_status IN ('pending', 'done', 'quarantined'));
ALTER TABLE backup_schedules ADD COLUMN quarantine_reason TEXT NULL;
ALTER TABLE backup_schedules ADD COLUMN next_due_unix INTEGER NULL;

CREATE TABLE IF NOT EXISTS managed_databases (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    engine TEXT NOT NULL CHECK(engine IN ('postgres', 'mysql', 'redis')),
    version TEXT NOT NULL,
    env TEXT NOT NULL CHECK(env IN ('dev', 'staging', 'prod')),
    container_name TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '127.0.0.1' CHECK(host = '127.0.0.1'),
    port INTEGER NOT NULL CHECK(port BETWEEN 1024 AND 65535),
    data_dir TEXT NOT NULL,
    database_name TEXT NULL,
    username TEXT NULL,
    credentials_enc TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'provisioning' CHECK(status IN ('provisioning', 'running', 'stopped', 'failed', 'restore_blocked', 'quarantined')),
    schedule_id TEXT NULL REFERENCES backup_schedules(id) ON DELETE SET NULL,
    blocked_reason TEXT NULL,
    last_restore_at INTEGER NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(node_id, port),
    UNIQUE(node_id, container_name)
);

CREATE INDEX IF NOT EXISTS idx_managed_databases_node
    ON managed_databases(node_id, name);

CREATE TABLE IF NOT EXISTS backup_runs (
    id TEXT PRIMARY KEY,
    schedule_id TEXT NULL REFERENCES backup_schedules(id) ON DELETE SET NULL,
    database_id TEXT NULL REFERENCES managed_databases(id) ON DELETE SET NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    due_at INTEGER NOT NULL,
    trigger_type TEXT NOT NULL CHECK(trigger_type IN ('scheduled', 'manual', 'pre_restore')),
    job_id TEXT NULL REFERENCES jobs(id) ON DELETE SET NULL,
    request_id TEXT NULL REFERENCES action_requests(id) ON DELETE SET NULL,
    status TEXT NOT NULL CHECK(status IN ('awaiting_approval', 'queued', 'running', 'succeeded', 'failed', 'cancelled')),
    error_message TEXT NULL,
    created_at INTEGER NOT NULL,
    finished_at INTEGER NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_backup_runs_sched_due
    ON backup_runs(schedule_id, due_at)
    WHERE schedule_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_backup_runs_db_created
    ON backup_runs(database_id, created_at DESC);

CREATE TABLE IF NOT EXISTS backup_artifacts (
    id TEXT PRIMARY KEY,
    run_id TEXT NULL REFERENCES backup_runs(id) ON DELETE SET NULL,
    database_id TEXT NULL REFERENCES managed_databases(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    target TEXT NOT NULL,
    engine TEXT NOT NULL CHECK(engine IN ('directory', 'postgres', 'mysql', 'redis')),
    engine_version TEXT NOT NULL DEFAULT '',
    local_path TEXT NOT NULL,
    s3_bucket TEXT NULL,
    s3_key TEXT NULL,
    s3_version_id TEXT NULL,
    s3_etag TEXT NULL,
    bytes INTEGER NOT NULL CHECK(bytes > 0),
    sha256 TEXT NOT NULL,
    gzip_verified INTEGER NOT NULL DEFAULT 0 CHECK(gzip_verified IN (0, 1)),
    engine_verified INTEGER NOT NULL DEFAULT 0 CHECK(engine_verified IN (0, 1)),
    quarantined INTEGER NOT NULL DEFAULT 0 CHECK(quarantined IN (0, 1)),
    quarantine_reason TEXT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_backup_artifacts_db_created
    ON backup_artifacts(database_id, created_at DESC);

CREATE TABLE IF NOT EXISTS backup_restores (
    id TEXT PRIMARY KEY,
    database_id TEXT NOT NULL REFERENCES managed_databases(id) ON DELETE CASCADE,
    artifact_id TEXT NOT NULL REFERENCES backup_artifacts(id) ON DELETE RESTRICT,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    job_id TEXT NULL REFERENCES jobs(id) ON DELETE SET NULL,
    request_id TEXT NULL REFERENCES action_requests(id) ON DELETE SET NULL,
    pre_snapshot_artifact_id TEXT NULL REFERENCES backup_artifacts(id) ON DELETE SET NULL,
    status TEXT NOT NULL CHECK(status IN ('awaiting_approval', 'queued', 'running', 'succeeded', 'failed', 'needs_review', 'cancelled')),
    sentinel_verified INTEGER NOT NULL DEFAULT 0 CHECK(sentinel_verified IN (0, 1)),
    error_message TEXT NULL,
    actor TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    finished_at INTEGER NULL
);

CREATE INDEX IF NOT EXISTS idx_backup_restores_db_created
    ON backup_restores(database_id, created_at DESC);
