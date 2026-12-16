use crate::{
    AppState,
    auth::{
        Audited, AuthContext, AuthError, AuthKind, Session, audit, hash_password,
        is_allowed_api_scope_for_role, live_session, normalize_email, password_work,
        require_step_up, resolve, security_headers, single_header, validate_password,
        write_token_hash,
    },
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use chrono::Utc;
use opsku_protocol::{generate_nonce_b64, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::SqliteConnection;
use uuid::Uuid;

const DEFAULT_API_KEY_TTL_SECS: i64 = 30 * 86400;
const MIN_API_KEY_TTL_SECS: i64 = 60;
const MAX_API_KEY_TTL_SECS: i64 = 365 * 86400;
const DEFAULT_INVITE_TTL_SECS: i64 = 86400;
const MIN_INVITE_TTL_SECS: i64 = 60;
const MAX_INVITE_TTL_SECS: i64 = 7 * 86400;

pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/users", get(list_users).post(create_user))
        .route("/users/invites", post(create_invite))
        .route("/users/{id}", patch(update_user).delete(disable_user))
        .route("/api-keys", get(list_api_keys).post(create_api_key))
        .route("/api-keys/{id}", delete(revoke_api_key))
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            account_headers,
        ))
        .with_state(state)
}

async fn account_headers(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    if res.status().is_client_error() && res.extensions().get::<Audited>().is_none() {
        let recorded = match state.db.acquire().await {
            Ok(mut conn) => audit(&mut conn, "anonymous", "accounts.denied").await,
            Err(_) => Err(AuthError::Unavailable),
        };
        if let Err(err) = recorded {
            res = err.into_response();
        }
    }
    security_headers(&mut res);
    res
}

fn check_origin(state: &AppState, headers: &HeaderMap) -> Result<(), AuthError> {
    if single_header(headers, "origin") != Some(state.public_origin.as_str()) {
        return Err(AuthError::Forbidden);
    }
    Ok(())
}

async fn require_human_session(
    state: &AppState,
    headers: &HeaderMap,
    method: Method,
) -> Result<(AuthContext, Option<String>), AuthError> {
    let ctx = resolve(state, headers).await?;
    if ctx.kind != AuthKind::Session {
        return Err(AuthError::Forbidden);
    }
    let session_hash = if method != Method::GET {
        check_origin(state, headers)?;
        Some(write_token_hash(headers)?)
    } else {
        None
    };
    Ok((ctx, session_hash))
}

async fn require_admin_session(
    state: &AppState,
    headers: &HeaderMap,
    method: Method,
    need_step_up: bool,
) -> Result<(AuthContext, Option<String>), AuthError> {
    let (ctx, session_hash) = require_human_session(state, headers, method).await?;
    if ctx.role != "admin" {
        return Err(AuthError::Forbidden);
    }
    if need_step_up {
        let hash = session_hash.ok_or(AuthError::Forbidden)?;
        let mut conn = state.db.acquire().await?;
        let session = live_session(&mut conn, &hash).await?;
        require_step_up(&session, Utc::now().timestamp())?;
        return Ok((ctx, Some(hash)));
    }
    Ok((ctx, session_hash))
}

async fn recheck_admin_in_tx(
    tx: &mut SqliteConnection,
    session_hash: &str,
    now: i64,
) -> Result<Session, AuthError> {
    let session = live_session(tx, session_hash).await?;
    if session.user.role != "admin" {
        return Err(AuthError::Forbidden);
    }
    require_step_up(&session, now)?;
    Ok(session)
}

fn is_valid_role(role: &str) -> bool {
    matches!(role, "viewer" | "operator" | "admin")
}

#[derive(sqlx::FromRow, Serialize)]
struct UserSummary {
    id: String,
    name: String,
    email: String,
    email_verified: bool,
    role: String,
    active: bool,
    allow_shell: bool,
    sso_linked: bool,
    totp_enabled: bool,
    created_at: i64,
}

async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    let (_ctx, _) = require_admin_session(&state, &headers, Method::GET, false).await?;
    let users = sqlx::query_as::<_, UserSummary>(
        "SELECT id, name, email, email_verified, role, active, allow_shell,
            issuer IS NOT NULL AS sso_linked,
            totp_secret_enc IS NOT NULL AS totp_enabled,
            created_at
        FROM users ORDER BY created_at ASC, id ASC",
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!({ "users": users })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateUserInput {
    name: String,
    email: String,
    password: String,
    role: Option<String>,
    allow_shell: Option<bool>,
    email_verified: Option<bool>,
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateUserInput>,
) -> Result<(StatusCode, Json<Value>), AuthError> {
    let (_ctx, session_hash) = require_admin_session(&state, &headers, Method::POST, true).await?;
    let session_hash = session_hash.ok_or(AuthError::Forbidden)?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        return Err(AuthError::Invalid);
    }
    let email = normalize_email(&input.email)?;
    validate_password(&input.password)?;
    let role = input.role.unwrap_or_else(|| "viewer".to_string());
    if !is_valid_role(&role) {
        return Err(AuthError::Invalid);
    }
    let allow_shell = input.allow_shell.unwrap_or(false);
    let email_verified = input.email_verified.unwrap_or(false);
    let pw = input.password;
    let pw_hash = password_work(move || hash_password(&pw)).await?;
    let id = Uuid::new_v4().to_string();

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let actor_session = recheck_admin_in_tx(&mut tx, &session_hash, Utc::now().timestamp()).await?;
    sqlx::query(
        "INSERT INTO users(id, name, email, email_verified, password_hash, role, allow_shell)
        VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(name)
    .bind(&email)
    .bind(email_verified)
    .bind(pw_hash)
    .bind(&role)
    .bind(allow_shell)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("user:{}", actor_session.user.id),
        "users.create",
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "name": name,
            "email": email,
            "email_verified": email_verified,
            "role": role,
            "allow_shell": allow_shell,
            "active": true
        })),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateUserInput {
    name: Option<String>,
    role: Option<String>,
    active: Option<bool>,
    allow_shell: Option<bool>,
    email_verified: Option<bool>,
}

async fn update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<UpdateUserInput>,
) -> Result<Json<Value>, AuthError> {
    let (_ctx, session_hash) = require_admin_session(&state, &headers, Method::PATCH, true).await?;
    let session_hash = session_hash.ok_or(AuthError::Forbidden)?;
    if let Some(ref name) = input.name {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
            return Err(AuthError::Invalid);
        }
    }
    if let Some(ref role) = input.role
        && !is_valid_role(role)
    {
        return Err(AuthError::Invalid);
    }

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let actor_session = recheck_admin_in_tx(&mut tx, &session_hash, Utc::now().timestamp()).await?;
    let current = sqlx::query_as::<_, UserSummary>(
        "SELECT id, name, email, email_verified, role, active, allow_shell,
            issuer IS NOT NULL AS sso_linked,
            totp_secret_enc IS NOT NULL AS totp_enabled,
            created_at
        FROM users WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::NotFound)?;

    let new_name = input
        .name
        .as_deref()
        .map(str::trim)
        .unwrap_or(&current.name)
        .to_string();
    let new_role = input.role.unwrap_or(current.role);
    let new_active = input.active.unwrap_or(current.active);
    let new_shell = input.allow_shell.unwrap_or(current.allow_shell);
    let new_verified = input.email_verified.unwrap_or(current.email_verified);

    // Triggers keep_admin_on_update, invalidate_credentials, invalidate_account_credentials.
    sqlx::query(
        "UPDATE users SET name = ?, role = ?, active = ?, allow_shell = ?, email_verified = ? WHERE id = ?",
    )
    .bind(&new_name)
    .bind(&new_role)
    .bind(new_active)
    .bind(new_shell)
    .bind(new_verified)
    .bind(&id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("user:{}", actor_session.user.id),
        "users.update",
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({
        "id": id,
        "name": new_name,
        "role": new_role,
        "active": new_active,
        "allow_shell": new_shell,
        "email_verified": new_verified
    })))
}

async fn disable_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, AuthError> {
    let (_ctx, session_hash) =
        require_admin_session(&state, &headers, Method::DELETE, true).await?;
    let session_hash = session_hash.ok_or(AuthError::Forbidden)?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let actor_session = recheck_admin_in_tx(&mut tx, &session_hash, Utc::now().timestamp()).await?;
    let res = sqlx::query("UPDATE users SET active = 0 WHERE id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    if res.rows_affected() != 1 {
        return Err(AuthError::NotFound);
    }
    audit(
        &mut tx,
        &format!("user:{}", actor_session.user.id),
        "users.disable",
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInviteInput {
    email: String,
    role: Option<String>,
    allow_shell: Option<bool>,
    ttl_secs: Option<i64>,
}

async fn create_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateInviteInput>,
) -> Result<(StatusCode, Json<Value>), AuthError> {
    let (_ctx, session_hash) = require_admin_session(&state, &headers, Method::POST, true).await?;
    let session_hash = session_hash.ok_or(AuthError::Forbidden)?;
    let email = normalize_email(&input.email)?;
    let role = input.role.unwrap_or_else(|| "viewer".to_string());
    if !is_valid_role(&role) {
        return Err(AuthError::Invalid);
    }
    let allow_shell = input.allow_shell.unwrap_or(false);
    let ttl = input
        .ttl_secs
        .unwrap_or(DEFAULT_INVITE_TTL_SECS)
        .clamp(MIN_INVITE_TTL_SECS, MAX_INVITE_TTL_SECS);
    let now = Utc::now().timestamp();
    let expires_at = now + ttl;
    let invite_id = Uuid::new_v4().to_string();
    let invite_token = generate_nonce_b64();

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let actor_session = recheck_admin_in_tx(&mut tx, &session_hash, now).await?;
    let creator_id = actor_session.user.id;
    // Retire expired unconsumed invites for the same email so admins can re-invite cleanly.
    sqlx::query(
        "UPDATE user_invites SET revoked_at = unixepoch()
        WHERE email = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at <= unixepoch()",
    )
    .bind(&email)
    .execute(&mut *tx)
    .await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = ?)")
        .bind(&email)
        .fetch_one(&mut *tx)
        .await?;
    if exists {
        return Err(AuthError::Conflict);
    }
    sqlx::query(
        "INSERT INTO user_invites(id, email, role, allow_shell, token_hash, created_by_user_id, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&invite_id)
    .bind(&email)
    .bind(&role)
    .bind(allow_shell)
    .bind(sha256_hex(invite_token.as_bytes()))
    .bind(&creator_id)
    .bind(now)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    audit(&mut tx, &format!("user:{creator_id}"), "users.invite").await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": invite_id,
            "email": email,
            "role": role,
            "allow_shell": allow_shell,
            "expires_at": expires_at,
            "invite_token": invite_token
        })),
    ))
}

#[derive(sqlx::FromRow, Serialize)]
struct ApiKeySummary {
    id: String,
    name: String,
    prefix: String,
    scopes_json: String,
    max_role: String,
    created_at: i64,
    expires_at: i64,
    last_used_at: Option<i64>,
    revoked_at: Option<i64>,
}

async fn list_api_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    let (ctx, _) = require_human_session(&state, &headers, Method::GET).await?;
    let user_id = ctx.user_id.ok_or(AuthError::Forbidden)?;
    let rows = sqlx::query_as::<_, ApiKeySummary>(
        "SELECT id, name, prefix, scopes_json, max_role, created_at, expires_at, last_used_at, revoked_at
        FROM api_keys WHERE user_id = ? ORDER BY created_at DESC",
    )
    .bind(&user_id)
    .fetch_all(&state.db)
    .await?;
    let api_keys: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let scopes: Vec<String> = serde_json::from_str(&r.scopes_json).unwrap_or_default();
            json!({
                "id": r.id,
                "name": r.name,
                "prefix": r.prefix,
                "scopes": scopes,
                "max_role": r.max_role,
                "created_at": r.created_at,
                "expires_at": r.expires_at,
                "last_used_at": r.last_used_at,
                "revoked_at": r.revoked_at
            })
        })
        .collect();
    Ok(Json(json!({ "api_keys": api_keys })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateApiKeyInput {
    name: String,
    scopes: Vec<String>,
    expires_in_secs: Option<i64>,
}

async fn create_api_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateApiKeyInput>,
) -> Result<(StatusCode, Json<Value>), AuthError> {
    let (ctx, session_hash) = require_human_session(&state, &headers, Method::POST).await?;
    let session_hash = session_hash.ok_or(AuthError::Unauthorized)?;
    let user_id = ctx.user_id.ok_or(AuthError::Forbidden)?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return Err(AuthError::Invalid);
    }
    if input.scopes.is_empty() || input.scopes.len() > 32 {
        return Err(AuthError::Invalid);
    }
    let mut scopes = Vec::with_capacity(input.scopes.len());
    for raw in input.scopes {
        let s = raw.trim().to_ascii_lowercase();
        if !is_allowed_api_scope_for_role(&s, &ctx.role) {
            return Err(AuthError::Forbidden);
        }
        if !scopes.contains(&s) {
            scopes.push(s);
        }
    }
    let ttl = input
        .expires_in_secs
        .unwrap_or(DEFAULT_API_KEY_TTL_SECS)
        .clamp(MIN_API_KEY_TTL_SECS, MAX_API_KEY_TTL_SECS);
    let now = Utc::now().timestamp();
    let expires_at = now + ttl;
    let id = Uuid::new_v4().to_string();
    let raw_key = format!("opsku_usr_{}", generate_nonce_b64());
    let prefix: String = raw_key.chars().take(16).collect();
    let scopes_json = serde_json::to_string(&scopes).map_err(|_| AuthError::Unavailable)?;

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let session = live_session(&mut tx, &session_hash).await?;
    if !scopes
        .iter()
        .all(|s| is_allowed_api_scope_for_role(s, &session.user.role))
    {
        return Err(AuthError::Forbidden);
    }
    let inserted = sqlx::query(
        "INSERT INTO api_keys(id, user_id, credential_revision, name, prefix, key_hash, scopes_json, max_role, created_at, expires_at)
        SELECT ?, id, credential_revision, ?, ?, ?, ?, role, ?, ?
        FROM users WHERE id = ? AND active = 1 AND credential_revision = ?",
    )
    .bind(&id)
    .bind(name)
    .bind(&prefix)
    .bind(sha256_hex(raw_key.as_bytes()))
    .bind(&scopes_json)
    .bind(now)
    .bind(expires_at)
    .bind(&user_id)
    .bind(session.user.credential_revision)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() != 1 {
        return Err(AuthError::Unauthorized);
    }
    audit(
        &mut tx,
        &format!("user:{}", session.user.id),
        "api_keys.create",
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "name": name,
            "prefix": prefix,
            "scopes": scopes,
            "max_role": session.user.role,
            "expires_at": expires_at,
            "key": raw_key
        })),
    ))
}

async fn revoke_api_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, AuthError> {
    let (_ctx, session_hash) = require_human_session(&state, &headers, Method::DELETE).await?;
    let session_hash = session_hash.ok_or(AuthError::Unauthorized)?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let session = live_session(&mut tx, &session_hash).await?;
    let res = sqlx::query(
        "UPDATE api_keys SET revoked_at = unixepoch() WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(&id)
    .bind(&session.user.id)
    .execute(&mut *tx)
    .await?;
    if res.rows_affected() != 1 {
        return Err(AuthError::NotFound);
    }
    audit(
        &mut tx,
        &format!("user:{}", session.user.id),
        "api_keys.revoke",
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
