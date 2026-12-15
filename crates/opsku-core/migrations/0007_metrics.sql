CREATE TABLE IF NOT EXISTS node_metrics_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    cpu_pct REAL NOT NULL,
    mem_used_mb INTEGER NOT NULL,
    mem_total_mb INTEGER NOT NULL,
    disk_mount TEXT NULL,
    disk_used_gb REAL NULL,
    disk_total_gb REAL NULL,
    net_rx_bps INTEGER NULL,
    net_tx_bps INTEGER NULL,
    recorded_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_metrics_node_time
    ON node_metrics_history(node_id, recorded_at);

ALTER TABLE nodes ADD COLUMN features_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE nodes ADD COLUMN metrics_interval_secs INTEGER NULL;
ALTER TABLE nodes ADD COLUMN revoked_at INTEGER NULL;
