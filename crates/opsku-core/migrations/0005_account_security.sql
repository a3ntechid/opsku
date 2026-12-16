CREATE TABLE totp_pending (
    user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    secret_enc TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE totp_state (
    user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    last_step INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE totp_recovery_codes (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    lookup_hash TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    used_at INTEGER,
    created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX recovery_codes_lookup ON totp_recovery_codes(user_id, lookup_hash);
CREATE INDEX recovery_codes_by_user ON totp_recovery_codes(user_id, used_at);

CREATE TABLE auth_challenges (
    id TEXT PRIMARY KEY NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    credential_revision INTEGER NOT NULL,
    purpose TEXT NOT NULL CHECK(purpose IN ('login_totp', 'reauth_totp', 'sso_totp')),
    replace_session_hash TEXT,
    reauth_session_hash TEXT,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
);
CREATE INDEX challenges_by_user ON auth_challenges(user_id);
CREATE INDEX challenges_by_expiry ON auth_challenges(expires_at);

CREATE TABLE sso_states (
    id TEXT PRIMARY KEY NOT NULL,
    state_hash TEXT NOT NULL UNIQUE,
    browser_hash TEXT NOT NULL,
    code_verifier_enc TEXT NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('login', 'link')),
    link_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
    link_session_hash TEXT,
    link_credential_revision INTEGER,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    CHECK((mode = 'link') = (link_user_id IS NOT NULL)),
    CHECK((mode = 'link') = (link_session_hash IS NOT NULL)),
    CHECK((mode = 'link') = (link_credential_revision IS NOT NULL))
);
CREATE INDEX sso_states_by_expiry ON sso_states(expires_at);

CREATE TABLE user_invites (
    id TEXT PRIMARY KEY NOT NULL,
    email TEXT NOT NULL CHECK(email = lower(trim(email))),
    role TEXT NOT NULL DEFAULT 'viewer' CHECK(role IN ('viewer', 'operator', 'admin')),
    allow_shell INTEGER NOT NULL DEFAULT 0 CHECK(allow_shell IN (0, 1)),
    token_hash TEXT NOT NULL UNIQUE,
    created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    consumed_by_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
    revoked_at INTEGER
);
CREATE UNIQUE INDEX invites_active_email ON user_invites(email)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;
CREATE INDEX invites_by_expiry ON user_invites(expires_at);

CREATE TABLE api_keys (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    credential_revision INTEGER NOT NULL,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    max_role TEXT NOT NULL CHECK(max_role IN ('viewer', 'operator', 'admin')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_used_at INTEGER,
    revoked_at INTEGER
);
CREATE INDEX api_keys_by_user ON api_keys(user_id);
CREATE INDEX api_keys_by_expiry ON api_keys(expires_at);

CREATE TRIGGER invalidate_account_credentials AFTER UPDATE ON users
WHEN OLD.active IS NOT NEW.active OR OLD.role IS NOT NEW.role
    OR OLD.allow_shell IS NOT NEW.allow_shell OR OLD.password_hash IS NOT NEW.password_hash
    OR OLD.email IS NOT NEW.email OR OLD.email_verified IS NOT NEW.email_verified
    OR OLD.issuer IS NOT NEW.issuer OR OLD.subject IS NOT NEW.subject
    OR OLD.totp_secret_enc IS NOT NEW.totp_secret_enc
BEGIN
    UPDATE api_keys SET revoked_at = unixepoch() WHERE user_id = NEW.id AND revoked_at IS NULL;
    UPDATE auth_challenges SET consumed_at = unixepoch() WHERE user_id = NEW.id AND consumed_at IS NULL;
END;
