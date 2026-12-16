CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    archived_at INTEGER NULL
);

CREATE TABLE IF NOT EXISTS environments (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK(name IN ('dev', 'staging', 'prod')),
    created_at INTEGER NOT NULL,
    UNIQUE(project_id, name)
);

CREATE INDEX IF NOT EXISTS idx_environments_project
    ON environments(project_id, name);

CREATE TABLE IF NOT EXISTS stacks (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    env TEXT NOT NULL CHECK(env IN ('dev', 'staging', 'prod')),
    source_type TEXT NOT NULL CHECK(source_type IN ('compose_inline', 'git_repo', 'ghcr_image')),
    approved_workspace TEXT NULL,
    compose_path TEXT NULL,
    compose_inline_enc TEXT NULL,
    git_repo_id INTEGER NULL,
    git_repo_url TEXT NULL,
    git_branch TEXT NULL,
    image_ref TEXT NULL,
    ghcr_owner_id INTEGER NULL,
    ghcr_owner TEXT NULL,
    ghcr_package TEXT NULL,
    ghcr_tag TEXT NULL,
    git_token_enc TEXT NULL,
    registry_auth_enc TEXT NULL,
    env_vars_enc TEXT NULL,
    env_version INTEGER NOT NULL DEFAULT 1,
    webhook_secret_enc TEXT NOT NULL,
    webhook_key_version INTEGER NOT NULL DEFAULT 1,
    auto_deploy INTEGER NOT NULL DEFAULT 0 CHECK(auto_deploy IN (0, 1)),
    healthcheck_url TEXT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    last_good_revision_id TEXT NULL,
    last_good_commit_sha TEXT NULL,
    last_good_digest TEXT NULL,
    status TEXT NOT NULL DEFAULT 'idle',
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    archived_at INTEGER NULL,
    UNIQUE(node_id, name)
);

CREATE INDEX IF NOT EXISTS idx_stacks_project_env
    ON stacks(project_id, environment_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_stacks_node
    ON stacks(node_id, name);

CREATE TABLE IF NOT EXISTS deployment_revisions (
    id TEXT PRIMARY KEY,
    stack_id TEXT NOT NULL REFERENCES stacks(id) ON DELETE CASCADE,
    revision_no INTEGER NOT NULL,
    source_type TEXT NOT NULL CHECK(source_type IN ('compose_inline', 'git_repo', 'ghcr_image')),
    commit_sha TEXT NULL,
    image_digest TEXT NULL,
    manifest_hash TEXT NOT NULL,
    compose_snapshot_enc TEXT NULL,
    env_version INTEGER NOT NULL,
    source_timestamp INTEGER NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(stack_id, revision_no)
);

CREATE INDEX IF NOT EXISTS idx_deployment_revisions_stack
    ON deployment_revisions(stack_id, revision_no DESC);

CREATE TABLE IF NOT EXISTS deployments (
    id TEXT PRIMARY KEY,
    stack_id TEXT NOT NULL REFERENCES stacks(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    revision_id TEXT NOT NULL REFERENCES deployment_revisions(id) ON DELETE CASCADE,
    job_id TEXT NULL REFERENCES jobs(id) ON DELETE SET NULL,
    request_id TEXT NULL REFERENCES action_requests(id) ON DELETE SET NULL,
    trigger_type TEXT NOT NULL CHECK(trigger_type IN ('manual', 'webhook_github', 'webhook_ghcr', 'rollback')),
    actor TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('awaiting_approval', 'queued', 'running', 'succeeded', 'failed', 'rolled_back', 'cancelled')),
    created_at INTEGER NOT NULL,
    finished_at INTEGER NULL
);

CREATE INDEX IF NOT EXISTS idx_deployments_stack_created
    ON deployments(stack_id, created_at DESC);

CREATE TABLE IF NOT EXISTS webhook_receipts (
    id TEXT PRIMARY KEY,
    stack_id TEXT NOT NULL REFERENCES stacks(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK(provider IN ('github', 'ghcr')),
    delivery_id TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    event_name TEXT NOT NULL,
    ref_name TEXT NULL,
    source_repo_id TEXT NULL,
    commit_sha TEXT NULL,
    image_digest TEXT NULL,
    deployment_id TEXT NULL REFERENCES deployments(id) ON DELETE SET NULL,
    request_id TEXT NULL REFERENCES action_requests(id) ON DELETE SET NULL,
    job_id TEXT NULL REFERENCES jobs(id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(stack_id, provider, delivery_id),
    UNIQUE(stack_id, provider, payload_hash)
);

CREATE INDEX IF NOT EXISTS idx_webhook_receipts_stack_created
    ON webhook_receipts(stack_id, created_at DESC);
