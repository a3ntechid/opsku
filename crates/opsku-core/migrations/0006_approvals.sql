-- Monotonic revision per node so change-and-change-back (ABA) invalidates stale approvals.
-- Only config/identity fields bump revision; routine metrics/heartbeat ticks do not.
CREATE TABLE node_revisions (
    node_id TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision > 0),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

INSERT INTO node_revisions (node_id, revision, updated_at)
SELECT id, 1, unixepoch() FROM nodes;

CREATE TRIGGER node_revisions_on_insert AFTER INSERT ON nodes
BEGIN
    INSERT OR IGNORE INTO node_revisions (node_id, revision, updated_at)
    VALUES (NEW.id, 1, unixepoch());
END;

CREATE TRIGGER node_revisions_on_update AFTER UPDATE OF name, env, public_key_ed25519, capabilities_json, detected_modules_json, agent_version ON nodes
WHEN OLD.name IS NOT NEW.name
    OR OLD.env IS NOT NEW.env
    OR OLD.public_key_ed25519 IS NOT NEW.public_key_ed25519
    OR OLD.capabilities_json IS NOT NEW.capabilities_json
    OR OLD.detected_modules_json IS NOT NEW.detected_modules_json
    OR OLD.agent_version IS NOT NEW.agent_version
BEGIN
    UPDATE node_revisions
    SET revision = revision + 1, updated_at = unixepoch()
    WHERE node_id = NEW.id;
END;

CREATE TABLE action_requests (
    id TEXT PRIMARY KEY NOT NULL,
    requester_actor TEXT NOT NULL,
    requester_user_id TEXT NULL REFERENCES users(id) ON DELETE RESTRICT,
    node_id TEXT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    action_scope TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    params_json TEXT NOT NULL,
    target_revision INTEGER NOT NULL CHECK(target_revision > 0),
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'awaiting_approval'
        CHECK(status IN ('awaiting_approval', 'approved', 'rejected', 'expired', 'executed')),
    rejected_by_actor TEXT NULL,
    rejected_by_user_id TEXT NULL REFERENCES users(id) ON DELETE RESTRICT,
    rejected_reason TEXT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_action_requests_status_expiry ON action_requests(status, expires_at);
CREATE INDEX idx_action_requests_node ON action_requests(node_id, created_at);

-- issued_by_user_id is NOT NULL FK users(id): machine actors can never issue human approvals.
CREATE TABLE approvals (
    id TEXT PRIMARY KEY NOT NULL,
    request_id TEXT NOT NULL UNIQUE REFERENCES action_requests(id) ON DELETE RESTRICT,
    issued_by_actor TEXT NOT NULL,
    issued_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    node_id TEXT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    action_scope TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    target_revision INTEGER NOT NULL CHECK(target_revision > 0),
    typed_name TEXT NOT NULL,
    reason TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER NULL,
    consumed_operation_id TEXT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_approvals_request ON approvals(request_id);
CREATE INDEX idx_approvals_expiry ON approvals(expires_at, consumed_at);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_ops_created ON operations(created_at);
