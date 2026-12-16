CREATE TABLE IF NOT EXISTS alert_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('offline', 'high_cpu', 'high_mem', 'high_disk', 'failed_deploy', 'failed_backup')),
    node_id TEXT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    threshold REAL NULL,
    channel TEXT NOT NULL CHECK(channel IN ('telegram', 'webhook')),
    destination_enc TEXT NOT NULL,
    destination_hint TEXT NOT NULL,
    cooldown_secs INTEGER NOT NULL DEFAULT 300 CHECK(cooldown_secs BETWEEN 60 AND 86400),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_state (
    rule_id TEXT NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    last_incident_key TEXT NULL,
    last_triggered_at INTEGER NOT NULL,
    cooldown_until INTEGER NOT NULL,
    PRIMARY KEY (rule_id, node_id)
);

CREATE TABLE IF NOT EXISTS alert_events (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    node_id TEXT NULL REFERENCES nodes(id) ON DELETE SET NULL,
    kind TEXT NOT NULL,
    channel TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    delivery_status TEXT NOT NULL CHECK(delivery_status IN ('pending', 'sending', 'sent', 'failed')),
    lease_owner TEXT NULL,
    lease_expires_at INTEGER NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NULL,
    sent_at INTEGER NULL,
    last_error TEXT NULL,
    is_test INTEGER NOT NULL DEFAULT 0 CHECK(is_test IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_events_dedup
    ON alert_events(rule_id, COALESCE(node_id, ''), dedup_key);

CREATE INDEX IF NOT EXISTS idx_alert_events_outbox
    ON alert_events(delivery_status, next_retry_at, lease_expires_at);
