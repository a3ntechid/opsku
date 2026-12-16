CREATE TABLE IF NOT EXISTS edge_domains (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    stack_id TEXT NOT NULL REFERENCES stacks(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL UNIQUE,
    target_port INTEGER NOT NULL CHECK(target_port BETWEEN 1 AND 65535),
    provider TEXT NOT NULL CHECK(provider IN ('caddy', 'cloudflare_local', 'cloudflare_remote')),
    tunnel_id TEXT NULL,
    cf_account_id TEXT NULL,
    cf_api_token_enc TEXT NULL,
    cf_api_base TEXT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    desired_state TEXT NOT NULL CHECK(desired_state IN ('pending', 'active', 'deleting')),
    observed_state TEXT NOT NULL CHECK(observed_state IN ('unapplied', 'active', 'syncing', 'error', 'deleting', 'deleted', 'unsupported')),
    last_synced_at INTEGER NULL,
    last_error TEXT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_edge_domains_node
    ON edge_domains(node_id, hostname);

CREATE TABLE IF NOT EXISTS firewall_rules (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    rule_name TEXT NOT NULL UNIQUE,
    iface TEXT NOT NULL,
    dest_ip TEXT NOT NULL,
    port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
    protocol TEXT NOT NULL DEFAULT 'tcp' CHECK(protocol = 'tcp'),
    source_ips_json TEXT NOT NULL,
    ttl_secs INTEGER NOT NULL CHECK(ttl_secs BETWEEN 60 AND 86400),
    expires_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('awaiting_approval', 'pending', 'active', 'revoke_pending', 'revoked', 'expired', 'error')),
    request_id TEXT NULL REFERENCES action_requests(id) ON DELETE SET NULL,
    approval_id TEXT NULL REFERENCES approvals(id) ON DELETE SET NULL,
    created_by TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NULL,
    last_error TEXT NULL,
    last_observed_at INTEGER NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    revoked_at INTEGER NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_fw_rules_port_lock
    ON firewall_rules(node_id, port)
    WHERE state IN ('awaiting_approval', 'pending', 'active', 'revoke_pending', 'error');

CREATE INDEX IF NOT EXISTS idx_fw_rules_state_exp
    ON firewall_rules(state, expires_at);
