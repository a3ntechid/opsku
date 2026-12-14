CREATE TABLE bootstrap_state (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    initialized INTEGER NOT NULL DEFAULT 0 CHECK(initialized IN (0, 1)),
    setup_hash TEXT UNIQUE,
    expires_at INTEGER,
    CHECK((setup_hash IS NULL) = (expires_at IS NULL)),
    CHECK(initialized = 0 OR setup_hash IS NULL)
);
INSERT INTO bootstrap_state(id) VALUES (1);

-- Identity timestamps are UTC epoch seconds. Existing audit_logs use RFC 3339.
CREATE TABLE users (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE CHECK(email = lower(trim(email))),
    email_verified INTEGER NOT NULL DEFAULT 0 CHECK(email_verified IN (0, 1)),
    password_hash TEXT,
    issuer TEXT,
    subject TEXT,
    totp_secret_enc TEXT,
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
    role TEXT NOT NULL DEFAULT 'viewer' CHECK(role IN ('viewer', 'operator', 'admin')),
    allow_shell INTEGER NOT NULL DEFAULT 0 CHECK(allow_shell IN (0, 1)),
    credential_revision INTEGER NOT NULL DEFAULT 1 CHECK(credential_revision > 0),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CHECK((issuer IS NULL) = (subject IS NULL)),
    UNIQUE(issuer, subject)
);

CREATE TRIGGER keep_admin_on_delete AFTER DELETE ON users
WHEN OLD.active = 1 AND OLD.role = 'admin'
    AND NOT EXISTS (SELECT 1 FROM users WHERE active = 1 AND role = 'admin')
BEGIN
    SELECT RAISE(ABORT, 'last active admin');
END;
CREATE TRIGGER keep_admin_on_update AFTER UPDATE OF active, role ON users
WHEN OLD.active = 1 AND OLD.role = 'admin'
    AND NOT EXISTS (SELECT 1 FROM users WHERE active = 1 AND role = 'admin')
BEGIN
    SELECT RAISE(ABORT, 'last active admin');
END;

CREATE TABLE user_sessions (
    id TEXT PRIMARY KEY NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    credential_revision INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    reauthenticated_at INTEGER,
    revoked_at INTEGER
);
CREATE INDEX sessions_by_user ON user_sessions(user_id);
CREATE INDEX sessions_by_expiry ON user_sessions(expires_at);

CREATE TRIGGER invalidate_credentials AFTER UPDATE ON users
WHEN OLD.active IS NOT NEW.active OR OLD.role IS NOT NEW.role
    OR OLD.allow_shell IS NOT NEW.allow_shell OR OLD.password_hash IS NOT NEW.password_hash
    OR OLD.email IS NOT NEW.email OR OLD.email_verified IS NOT NEW.email_verified
    OR OLD.issuer IS NOT NEW.issuer OR OLD.subject IS NOT NEW.subject
    OR OLD.totp_secret_enc IS NOT NEW.totp_secret_enc
BEGIN
    UPDATE users SET credential_revision = OLD.credential_revision + 1 WHERE id = NEW.id;
    UPDATE user_sessions SET revoked_at = unixepoch() WHERE user_id = NEW.id AND revoked_at IS NULL;
END;

-- One row per failure per bucket. Keep a rolling window, including across cooldowns.
CREATE TABLE auth_limits (
    bucket TEXT NOT NULL,
    failed_at INTEGER NOT NULL,
    blocked_until INTEGER NOT NULL
);
CREATE INDEX limits_by_bucket ON auth_limits(bucket, failed_at, blocked_until);
CREATE INDEX limits_by_time ON auth_limits(failed_at);
