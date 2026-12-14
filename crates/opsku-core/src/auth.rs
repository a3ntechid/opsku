use crate::{AppState, check_admin_auth, crypto};
use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng as ArgonOsRng},
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use hmac::{Hmac, Mac};
use opsku_protocol::{generate_nonce_b64, sha256_hex};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::Sha1;
use sqlx::{Sqlite, SqliteConnection, SqlitePool, Transaction};
use std::net::{IpAddr, SocketAddr};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use uuid::Uuid;

pub(crate) const STEP_UP_MAX_AGE_SECS: i64 = 300;
const CHALLENGE_TTL_SECS: i64 = 300;
const TOTP_PENDING_TTL_SECS: i64 = 600;
const RECOVERY_CODE_COUNT: usize = 10;
const TOTP_PERIOD_SECS: i64 = 30;
const MAX_CHALLENGE_ATTEMPTS: i64 = 5;

#[derive(Debug, PartialEq, Eq)]
pub enum AuthKind {
    System,
    Session,
    ApiKey,
}

#[derive(Debug)]
pub struct AuthContext {
    pub actor: String,
    pub user_id: Option<String>,
    pub role: String,
    pub kind: AuthKind,
    pub scopes: Vec<String>,
    pub credential_revision: i64,
}

#[derive(Debug)]
pub enum AuthError {
    Invalid,
    UnsupportedMedia,
    Unauthorized,
    Forbidden,
    Initialized,
    Conflict,
    NotFound,
    Limited(i64),
    Unavailable,
}

impl From<sqlx::Error> for AuthError {
    fn from(err: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db_err) = &err {
            let msg = db_err.message();
            if db_err.is_unique_violation() || msg.contains("last active admin") {
                return Self::Conflict;
            }
        }
        Self::Unavailable
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::Invalid => (StatusCode::BAD_REQUEST, "invalid request"),
            Self::UnsupportedMedia => (StatusCode::UNSUPPORTED_MEDIA_TYPE, "expected JSON"),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Self::Initialized => (StatusCode::CONFLICT, "already initialized"),
            Self::Conflict => (StatusCode::CONFLICT, "conflict"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found"),
            Self::Limited(seconds) => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(header::RETRY_AFTER, seconds.to_string())],
                    Json(json!({"error":"rate limited"})),
                )
                    .into_response();
            }
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication unavailable",
            ),
        };
        (status, Json(json!({"error":error}))).into_response()
    }
}

pub(crate) fn routes(state: AppState) -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/bootstrap", post(bootstrap))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/me", get(me))
        .route("/reauth", post(reauth))
        .route("/totp/setup", post(totp_setup))
        .route("/totp/enable", post(totp_enable))
        .route("/totp/verify", post(totp_verify))
        .route("/totp/disable", post(totp_disable))
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::from_fn_with_state(state.clone(), boundary))
        .with_state(state)
}

pub(crate) fn single_header<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let mut values = headers.get_all(key).into_iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(crate) fn cookie_named<'a>(
    headers: &'a HeaderMap,
    target: &str,
) -> Result<Option<&'a str>, AuthError> {
    let mut token = None;
    for raw in headers.get_all(header::COOKIE) {
        for item in raw
            .to_str()
            .map_err(|_| AuthError::Unauthorized)?
            .split(';')
        {
            if let Some((name, value)) = item.trim().split_once('=')
                && name.trim() == target
                && (value.is_empty() || token.replace(value).is_some())
            {
                return Err(AuthError::Unauthorized);
            }
        }
    }
    Ok(token)
}

pub(crate) fn session_token(headers: &HeaderMap) -> Result<Option<&str>, AuthError> {
    cookie_named(headers, "opsku_session")
}

pub(crate) fn challenge_token(headers: &HeaderMap) -> Result<Option<&str>, AuthError> {
    cookie_named(headers, "opsku_challenge")
}

pub(crate) fn csrf(token: &str) -> String {
    sha256_hex(format!("opsku:csrf:v1:{token}").as_bytes())
}

pub(crate) fn client_ip(state: &AppState, req: &Request) -> Result<IpAddr, AuthError> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .ok_or(AuthError::Forbidden)?
        .0
        .ip()
        .to_canonical();
    let mut ip = peer;
    if state
        .trusted_proxy_cidrs
        .iter()
        .any(|net| net.contains(&peer))
        && let Some(forwarded) = single_header(req.headers(), "cf-connecting-ip")
            .and_then(|s| s.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
        && !forwarded.is_unspecified()
        && !forwarded.is_multicast()
    {
        ip = forwarded;
    }
    Ok(ip)
}

fn validate_request(state: &AppState, req: &mut Request) -> Result<(), AuthError> {
    let headers = req.headers();
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(AuthError::Unauthorized);
    }
    if req.method() != Method::POST {
        return Ok(());
    }
    if single_header(headers, "origin") != Some(state.public_origin.as_str()) {
        return Err(AuthError::Forbidden);
    }
    if headers.get_all(header::CONTENT_TYPE).iter().count() > 1 {
        return Err(AuthError::UnsupportedMedia);
    }
    let ip = client_ip(state, req)?;
    req.extensions_mut().insert(ip);
    Ok(())
}

#[derive(Clone)]
pub(crate) struct Audited;

async fn boundary(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let mut res = match validate_request(&state, &mut req) {
        Ok(()) => next.run(req).await,
        Err(e) => e.into_response(),
    };
    if res.status().is_client_error() && res.extensions().get::<Audited>().is_none() {
        let recorded = match state.db.acquire().await {
            Ok(mut conn) => audit(&mut conn, "anonymous", "auth.denied").await,
            Err(_) => Err(AuthError::Unavailable),
        };
        if let Err(err) = recorded {
            res = err.into_response();
        }
    }
    security_headers(&mut res);
    res
}

pub(crate) fn security_headers(res: &mut Response) {
    let headers = res.headers_mut();
    headers.insert(header::CACHE_CONTROL, "private, no-store".parse().unwrap());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
}

pub(crate) async fn audit(
    conn: &mut SqliteConnection,
    actor: &str,
    action: &str,
) -> Result<(), AuthError> {
    sqlx::query("INSERT INTO audit_logs (id, actor, action, created_at) VALUES (?, ?, ?, ?)")
        .bind(Uuid::new_v4().to_string())
        .bind(actor)
        .bind(action)
        .bind(Utc::now().to_rfc3339())
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn issue_setup_code(db: &SqlitePool) -> Result<String, AuthError> {
    let code = generate_nonce_b64();
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let result = sqlx::query(
        "UPDATE bootstrap_state SET setup_hash=?, expires_at=unixepoch()+600 WHERE id=1 AND initialized=0",
    )
    .bind(sha256_hex(code.as_bytes()))
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AuthError::Initialized);
    }
    audit(&mut tx, "system", "auth.setup_code").await?;
    tx.commit().await?;
    Ok(code)
}

async fn initialized(conn: &mut SqliteConnection) -> Result<bool, AuthError> {
    Ok(
        sqlx::query_scalar("SELECT initialized FROM bootstrap_state WHERE id=1")
            .fetch_one(conn)
            .await?,
    )
}

async fn status(State(state): State<AppState>) -> Result<Json<Value>, AuthError> {
    let mut conn = state.db.acquire().await?;
    Ok(Json(
        json!({"initialized":initialized(&mut conn).await?,"sso_enabled":state.sso.is_some()}),
    ))
}

struct Limits([String; 2]);

impl Limits {
    fn new(purpose: &str, ip: IpAddr, account: &str) -> Self {
        Self(
            [
                format!("{purpose}:ip:{ip}"),
                format!("{purpose}:account:{account}"),
            ]
            .map(|s| sha256_hex(s.as_bytes())),
        )
    }

    async fn check(&self, conn: &mut SqliteConnection) -> Result<(), AuthError> {
        let wait: i64 = sqlx::query_scalar(
            "SELECT coalesce(max(blocked_until),0)-unixepoch() FROM auth_limits
            WHERE bucket IN (?,?) AND failed_at>unixepoch()-900",
        )
        .bind(&self.0[0])
        .bind(&self.0[1])
        .fetch_one(conn)
        .await?;
        if wait > 0 {
            return Err(AuthError::Limited(wait));
        }
        Ok(())
    }

    async fn write<'a>(&self, db: &'a SqlitePool) -> Result<Transaction<'a, Sqlite>, AuthError> {
        let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
        // Verification ran outside the write lock. Recheck competing attempts before committing.
        self.check(&mut tx).await?;
        sqlx::query("DELETE FROM auth_limits WHERE failed_at<=unixepoch()-900")
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    async fn record_failure(
        &self,
        tx: &mut SqliteConnection,
        action: &str,
    ) -> Result<(), AuthError> {
        for key in &self.0 {
            sqlx::query("INSERT INTO auth_limits(bucket,failed_at,blocked_until)
                SELECT ?1, unixepoch(), unixepoch() + CASE WHEN count(*) >= 14 THEN 900 WHEN count(*) >= 4 THEN 60 ELSE 0 END
                FROM auth_limits WHERE bucket=?1 AND failed_at>unixepoch()-900")
                .bind(key).execute(&mut *tx).await?;
        }
        audit(tx, "anonymous", action).await?;
        Ok(())
    }

    async fn failed(
        &self,
        mut tx: Transaction<'_, Sqlite>,
        action: &str,
    ) -> Result<Response, AuthError> {
        self.record_failure(&mut tx, action).await?;
        tx.commit().await?;
        Ok((Extension(Audited), AuthError::Unauthorized).into_response())
    }
}

pub(crate) async fn password_work<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, AuthError> + Send + 'static,
) -> Result<T, AuthError> {
    static SLOTS: Semaphore = Semaphore::const_new(4);
    let permit = SLOTS.acquire().await.map_err(|_| AuthError::Unavailable)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|_| AuthError::Unavailable)?
}

pub(crate) fn hash_password(password: &str) -> Result<String, AuthError> {
    Argon2::default()
        .hash_password(password.as_bytes(), &SaltString::generate(&mut ArgonOsRng))
        .map(|hash| hash.to_string())
        .map_err(|_| AuthError::Unavailable)
}

fn verify_password(password: &str, stored: Option<&str>) -> Result<bool, AuthError> {
    if let Some(hash) = stored.and_then(|s| PasswordHash::new(s).ok())
        && hash.algorithm.as_str() == "argon2id"
        && let Ok(params) = argon2::Params::try_from(&hash)
        && params.m_cost() == argon2::Params::DEFAULT_M_COST
        && params.t_cost() == argon2::Params::DEFAULT_T_COST
        && params.p_cost() == argon2::Params::DEFAULT_P_COST
    {
        return Ok(Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok());
    }
    // Unknown, disabled and non-local accounts still pay for one full Argon2id operation.
    hash_password(password)?;
    Ok(false)
}

pub(crate) fn normalize_email(raw: &str) -> Result<String, AuthError> {
    let email = raw.trim().to_ascii_lowercase();
    let (local, domain) = email.split_once('@').ok_or(AuthError::Invalid)?;
    if email.len() > 254
        || local.is_empty()
        || local.len() > 64
        || !email.bytes().all(|b| b.is_ascii_graphic())
        || domain.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(AuthError::Invalid);
    }
    Ok(email)
}

pub(crate) fn validate_password(password: &str) -> Result<(), AuthError> {
    if password.len() > 512 || !(12..=128).contains(&password.chars().count()) {
        return Err(AuthError::Invalid);
    }
    Ok(())
}

// --- RFC 4648 Base32 & RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30s) ---

const BASE32_ALPHA: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHA[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHA[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

fn totp_at_step(secret: &[u8], step: i64) -> Result<String, AuthError> {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).map_err(|_| AuthError::Unavailable)?;
    mac.update(&(step as u64).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let code = ((u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]))
        % 1_000_000;
    Ok(format!("{code:06}"))
}

fn verify_totp_step(
    secret: &[u8],
    code: &str,
    now_unix: i64,
    last_used_step: Option<i64>,
) -> Result<Option<i64>, AuthError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let current = now_unix / TOTP_PERIOD_SECS;
    let mut matched = None;
    for offset in [-1i64, 0, 1] {
        let candidate_step = current + offset;
        let expected = totp_at_step(secret, candidate_step)?;
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            matched = Some(candidate_step);
        }
    }
    Ok(matched.filter(|step| last_used_step.is_none_or(|last| *step > last)))
}

fn generate_recovery_codes() -> Vec<String> {
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let mut raw = [0u8; 10];
        OsRng.fill_bytes(&mut raw);
        let enc = base32_encode(&raw);
        // 16 base32 chars -> XXXX-XXXX-XXXX-XXXX (80 bits entropy)
        codes.push(format!(
            "{}-{}-{}-{}",
            &enc[0..4],
            &enc[4..8],
            &enc[8..12],
            &enc[12..16]
        ));
    }
    codes
}

fn normalize_recovery_code(raw: &str) -> Option<String> {
    let norm: String = raw
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '\t'))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if norm.len() == 16 && norm.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Some(norm)
    } else {
        None
    }
}

fn encode_otpauth_label(email: &str) -> String {
    let mut out = String::with_capacity(email.len());
    for b in email.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    setup_code: String,
    name: String,
    email: String,
    password: String,
}

async fn bootstrap(
    State(state): State<AppState>,
    Extension(ip): Extension<IpAddr>,
    Json(input): Json<Bootstrap>,
) -> Result<Response, AuthError> {
    let mut conn = state.db.acquire().await?;
    if initialized(&mut conn).await? {
        return Err(AuthError::Initialized);
    }
    let name = input.name.trim();
    let email = normalize_email(&input.email)?;
    if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        return Err(AuthError::Invalid);
    }
    validate_password(&input.password)?;
    let limits = Limits::new("setup", ip, &email);
    limits.check(&mut conn).await?;
    let code = sha256_hex(input.setup_code.as_bytes());
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM bootstrap_state
        WHERE id=1 AND setup_hash=? AND expires_at>unixepoch())",
    )
    .bind(&code)
    .fetch_one(&mut *conn)
    .await?;
    drop(conn);
    let hash = if valid {
        Some(password_work(move || hash_password(&input.password)).await?)
    } else {
        None
    };
    let mut tx = limits.write(&state.db).await?;
    if initialized(&mut tx).await? {
        return Err(AuthError::Initialized);
    }
    let Some(hash) = hash else {
        return limits.failed(tx, "auth.bootstrap.denied").await;
    };
    let claim = sqlx::query(
        "UPDATE bootstrap_state SET initialized=1, setup_hash=NULL, expires_at=NULL
        WHERE id=1 AND initialized=0 AND setup_hash=? AND expires_at>unixepoch()",
    )
    .bind(&code)
    .execute(&mut *tx)
    .await?;
    if claim.rows_affected() != 1 {
        return limits.failed(tx, "auth.bootstrap.denied").await;
    }
    let id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users(id,name,email,password_hash,role) VALUES (?,?,?,?,'admin')")
        .bind(&id)
        .bind(name)
        .bind(email)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    audit(&mut tx, &format!("user:{id}"), "auth.bootstrap").await?;
    tx.commit().await?;
    Ok(StatusCode::CREATED.into_response())
}

#[derive(sqlx::FromRow, Serialize)]
pub(crate) struct User {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) email: String,
    pub(crate) role: String,
    pub(crate) allow_shell: bool,
    #[serde(skip)]
    pub(crate) credential_revision: i64,
}

#[derive(sqlx::FromRow)]
pub(crate) struct Session {
    #[sqlx(flatten)]
    pub(crate) user: User,
    pub(crate) expires_at: i64,
    pub(crate) reauthenticated_at: Option<i64>,
}

pub(crate) async fn live_session(
    conn: &mut SqliteConnection,
    hash: &str,
) -> Result<Session, AuthError> {
    sqlx::query_as("SELECT u.id,u.name,u.email,u.role,u.allow_shell,u.credential_revision,s.expires_at,s.reauthenticated_at
        FROM user_sessions s JOIN users u ON u.id=s.user_id
        WHERE s.token_hash=? AND s.revoked_at IS NULL AND u.active=1 AND s.credential_revision=u.credential_revision
        AND s.expires_at>unixepoch() AND s.last_seen_at>unixepoch()-1800")
        .bind(hash).fetch_optional(conn).await?.ok_or(AuthError::Unauthorized)
}

async fn touch_session(db: &SqlitePool, token: &str) -> Result<Session, AuthError> {
    let hash = sha256_hex(token.as_bytes());
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let session = live_session(&mut tx, &hash).await?;
    sqlx::query("UPDATE user_sessions SET last_seen_at=unixepoch() WHERE token_hash=?")
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(session)
}

pub(crate) fn require_step_up(session: &Session, now: i64) -> Result<(), AuthError> {
    let ok = session
        .reauthenticated_at
        .is_some_and(|t| now - t <= STEP_UP_MAX_AGE_SECS && t <= now + 5);
    if ok {
        Ok(())
    } else {
        Err(AuthError::Forbidden)
    }
}

pub(crate) fn role_rank(role: &str) -> u8 {
    match role {
        "admin" => 3,
        "operator" => 2,
        "viewer" => 1,
        _ => 0,
    }
}

pub(crate) fn min_role(a: &str, b: &str) -> &'static str {
    match role_rank(a).min(role_rank(b)) {
        3 => "admin",
        2 => "operator",
        _ => "viewer",
    }
}

pub(crate) const ALLOWED_API_READ_SCOPES: &[&str] =
    &["read", "nodes:read", "compose:lint", "backups:read"];
pub(crate) const ALLOWED_API_WRITE_SCOPES: &[&str] = &["write", "nodes:write", "backups:write"];

pub(crate) fn is_allowed_api_scope_for_role(scope: &str, role: &str) -> bool {
    if ALLOWED_API_READ_SCOPES.contains(&scope) {
        return true;
    }
    if ALLOWED_API_WRITE_SCOPES.contains(&scope) {
        return matches!(role, "operator" | "admin");
    }
    false
}

#[derive(sqlx::FromRow)]
struct ApiKeyRow {
    id: String,
    user_id: String,
    scopes_json: String,
    max_role: String,
    user_role: String,
    credential_revision: i64,
}

async fn resolve_api_key(db: &SqlitePool, raw_key: &str) -> Result<AuthContext, AuthError> {
    let key_hash = sha256_hex(raw_key.as_bytes());
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query_as::<_, ApiKeyRow>(
        "SELECT k.id, k.user_id, k.scopes_json, k.max_role, u.role AS user_role, u.credential_revision
        FROM api_keys k JOIN users u ON u.id = k.user_id
        WHERE k.key_hash = ? AND k.revoked_at IS NULL AND k.expires_at > unixepoch()
        AND u.active = 1 AND k.credential_revision = u.credential_revision",
    )
    .bind(&key_hash)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::Unauthorized)?;
    sqlx::query("UPDATE api_keys SET last_used_at = unixepoch() WHERE id = ?")
        .bind(&row.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let effective_role = min_role(&row.max_role, &row.user_role).to_string();
    let issued: Vec<String> = serde_json::from_str(&row.scopes_json).unwrap_or_default();
    let scopes = issued
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_allowed_api_scope_for_role(s, &effective_role))
        .collect();

    Ok(AuthContext {
        actor: format!("api_key:{}", row.id),
        user_id: Some(row.user_id),
        role: effective_role,
        kind: AuthKind::ApiKey,
        scopes,
        credential_revision: row.credential_revision,
    })
}

pub async fn resolve(state: &AppState, headers: &HeaderMap) -> Result<AuthContext, AuthError> {
    if headers.contains_key(header::AUTHORIZATION) {
        if !matches!(session_token(headers), Ok(None)) {
            return Err(AuthError::Unauthorized);
        }
        let val = single_header(headers, "authorization").ok_or(AuthError::Unauthorized)?;
        let bearer = val.strip_prefix("Bearer ").ok_or(AuthError::Unauthorized)?;
        if bearer.starts_with("opsku_usr_") {
            return resolve_api_key(&state.db, bearer).await;
        }
        if !check_admin_auth(headers, &state.admin_token) {
            return Err(AuthError::Unauthorized);
        }
        return Ok(AuthContext {
            actor: "system".into(),
            user_id: None,
            role: "system".into(),
            kind: AuthKind::System,
            scopes: vec![],
            credential_revision: 0,
        });
    }
    let token = session_token(headers)?.ok_or(AuthError::Unauthorized)?;
    let user = touch_session(&state.db, token).await?.user;
    Ok(AuthContext {
        actor: format!("user:{}", user.id),
        user_id: Some(user.id),
        role: user.role,
        kind: AuthKind::Session,
        scopes: vec![],
        credential_revision: user.credential_revision,
    })
}

async fn me(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AuthError> {
    let token = session_token(&headers)?.ok_or(AuthError::Unauthorized)?;
    let session = touch_session(&state.db, token).await?;
    let (totp_enabled, sso_linked): (bool, bool) = sqlx::query_as(
        "SELECT totp_secret_enc IS NOT NULL, issuer IS NOT NULL FROM users WHERE id = ?",
    )
    .bind(&session.user.id)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(json!({
        "user": session.user,
        "csrf": csrf(token),
        "reauthenticated_at": session.reauthenticated_at,
        "totp_enabled": totp_enabled,
        "sso_linked": sso_linked
    })))
}

pub(crate) fn session_cookie(state: &AppState, value: &str) -> String {
    let secure = if state.public_origin.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let clear = if value.is_empty() { "; Max-Age=0" } else { "" };
    format!("opsku_session={value}; Path=/opsku{secure}; HttpOnly; SameSite=Lax{clear}")
}

pub(crate) fn challenge_cookie(state: &AppState, value: &str) -> String {
    let secure = if state.public_origin.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let age = if value.is_empty() {
        "Max-Age=0"
    } else {
        "Max-Age=300"
    };
    format!(
        "opsku_challenge={value}; Path=/opsku/api/v1/auth{secure}; HttpOnly; SameSite=Lax; {age}"
    )
}

pub(crate) fn write_token_hash(headers: &HeaderMap) -> Result<String, AuthError> {
    let token = session_token(headers)?.ok_or(AuthError::Unauthorized)?;
    let supplied = single_header(headers, "x-opsku-csrf").ok_or(AuthError::Forbidden)?;
    if !bool::from(csrf(token).as_bytes().ct_eq(supplied.as_bytes())) {
        return Err(AuthError::Forbidden);
    }
    Ok(sha256_hex(token.as_bytes()))
}

pub(crate) async fn revoke(conn: &mut SqliteConnection, hash: &str) -> Result<(), AuthError> {
    let result = sqlx::query(
        "UPDATE user_sessions SET revoked_at=unixepoch() WHERE token_hash=? AND revoked_at IS NULL",
    )
    .bind(hash)
    .execute(conn)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AuthError::Unauthorized);
    }
    Ok(())
}

pub(crate) async fn check_sso_start_rate_limit(
    db: &SqlitePool,
    ip: IpAddr,
    now: i64,
) -> Result<(), AuthError> {
    const WINDOW_SECS: i64 = 60;
    const MAX_STARTS_PER_WINDOW: i64 = 20;
    let bucket = sha256_hex(format!("sso_start:ip:{ip}").as_bytes());
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query("DELETE FROM auth_limits WHERE bucket = ? AND failed_at <= ?")
        .bind(&bucket)
        .bind(now - WINDOW_SECS)
        .execute(&mut *tx)
        .await?;
    let (count, oldest): (i64, Option<i64>) = sqlx::query_as(
        "SELECT count(*), min(failed_at) FROM auth_limits WHERE bucket = ? AND failed_at > ?",
    )
    .bind(&bucket)
    .bind(now - WINDOW_SECS)
    .fetch_one(&mut *tx)
    .await?;
    if count >= MAX_STARTS_PER_WINDOW {
        let wait = oldest
            .map(|o| (o + WINDOW_SECS - now).max(1))
            .unwrap_or(WINDOW_SECS);
        return Err(AuthError::Limited(wait));
    }
    sqlx::query("INSERT INTO auth_limits(bucket, failed_at, blocked_until) VALUES (?, ?, 0)")
        .bind(&bucket)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn issue_session(
    tx: &mut SqliteConnection,
    user_id: &str,
    credential_revision: i64,
    expires_at: i64,
    reauthenticated_at: Option<i64>,
) -> Result<String, AuthError> {
    let token = generate_nonce_b64();
    let now = Utc::now().timestamp();
    let result = sqlx::query(
        "INSERT INTO user_sessions(
            id,token_hash,user_id,credential_revision,created_at,last_seen_at,expires_at,reauthenticated_at)
        SELECT ?,?,id,credential_revision,?,?,?,? FROM users
        WHERE id=? AND active=1 AND credential_revision=?",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(sha256_hex(token.as_bytes()))
    .bind(now)
    .bind(now)
    .bind(expires_at)
    .bind(reauthenticated_at)
    .bind(user_id)
    .bind(credential_revision)
    .execute(tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AuthError::Unauthorized);
    }
    Ok(token)
}

pub(crate) async fn issue_totp_challenge(
    tx: &mut SqliteConnection,
    user_id: &str,
    credential_revision: i64,
    purpose: &str,
    replace_session_hash: Option<&str>,
    reauth_session_hash: Option<&str>,
) -> Result<String, AuthError> {
    let raw = generate_nonce_b64();
    let now = Utc::now().timestamp();
    sqlx::query(
        "INSERT INTO auth_challenges(
            id, token_hash, user_id, credential_revision, purpose,
            replace_session_hash, reauth_session_hash, attempts, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(sha256_hex(raw.as_bytes()))
    .bind(user_id)
    .bind(credential_revision)
    .bind(purpose)
    .bind(replace_session_hash)
    .bind(reauth_session_hash)
    .bind(now)
    .bind(now + CHALLENGE_TTL_SECS)
    .execute(tx)
    .await?;
    Ok(raw)
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, AuthError> {
    let hash = write_token_hash(&headers)?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let session = live_session(&mut tx, &hash).await?;
    revoke(&mut tx, &hash).await?;
    audit(&mut tx, &format!("user:{}", session.user.id), "auth.logout").await?;
    tx.commit().await?;
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, session_cookie(&state, ""))],
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    email: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reauth {
    password: String,
}

enum SessionMode {
    Login { replace: Option<String> },
    Reauth(String),
}

async fn login(
    State(state): State<AppState>,
    Extension(ip): Extension<IpAddr>,
    headers: HeaderMap,
    Json(input): Json<Login>,
) -> Result<Response, AuthError> {
    let mut replace = None;
    if let Some(token) = session_token(&headers)? {
        let mut conn = state.db.acquire().await?;
        match live_session(&mut conn, &sha256_hex(token.as_bytes())).await {
            Ok(_) => replace = Some(write_token_hash(&headers)?),
            Err(AuthError::Unauthorized) => (), // Stale HttpOnly cookie; allow a fresh login.
            Err(err) => return Err(err),
        }
    }
    let email = normalize_email(&input.email)?;
    authenticate(
        &state,
        ip,
        &email,
        input.password,
        SessionMode::Login { replace },
    )
    .await
}

async fn reauth(
    State(state): State<AppState>,
    Extension(ip): Extension<IpAddr>,
    headers: HeaderMap,
    Json(input): Json<Reauth>,
) -> Result<Response, AuthError> {
    let hash = write_token_hash(&headers)?;
    let session = {
        let mut conn = state.db.acquire().await?;
        live_session(&mut conn, &hash).await?
    };
    authenticate(
        &state,
        ip,
        &session.user.email,
        input.password,
        SessionMode::Reauth(hash),
    )
    .await
}

#[derive(sqlx::FromRow)]
struct Credential {
    id: String,
    credential_revision: i64,
    password_hash: String,
    totp_enabled: bool,
}

async fn authenticate(
    state: &AppState,
    ip: IpAddr,
    email: &str,
    password: String,
    mode: SessionMode,
) -> Result<Response, AuthError> {
    if password.len() > 512 {
        return Err(AuthError::Invalid);
    }
    let action = match mode {
        SessionMode::Login { .. } => "auth.login",
        SessionMode::Reauth(_) => "auth.reauth",
    };
    let limits = Limits::new(action, ip, email);
    let credential = {
        let mut conn = state.db.acquire().await?;
        limits.check(&mut conn).await?;
        sqlx::query_as::<_, Credential>(
            "SELECT id, credential_revision, password_hash, totp_secret_enc IS NOT NULL AS totp_enabled
            FROM users WHERE email=? AND active=1 AND password_hash IS NOT NULL",
        )
        .bind(email)
        .fetch_optional(&mut *conn)
        .await?
    };
    let verified = password_work(move || {
        let valid = verify_password(
            &password,
            credential.as_ref().map(|c| c.password_hash.as_str()),
        )?;
        Ok(credential.filter(|_| valid))
    })
    .await?;
    let mut tx = limits.write(&state.db).await?;
    let Some(user) = verified else {
        return limits.failed(tx, &format!("{action}.denied")).await;
    };

    if user.totp_enabled {
        let (purpose, replace_hash, reauth_hash) = match mode {
            SessionMode::Login { replace } => ("login_totp", replace, None),
            SessionMode::Reauth(hash) => {
                let old = live_session(&mut tx, &hash).await?;
                if old.user.id != user.id
                    || old.user.credential_revision != user.credential_revision
                {
                    return Err(AuthError::Unauthorized);
                }
                ("reauth_totp", None, Some(hash))
            }
        };
        let raw_challenge = issue_totp_challenge(
            &mut tx,
            &user.id,
            user.credential_revision,
            purpose,
            replace_hash.as_deref(),
            reauth_hash.as_deref(),
        )
        .await?;
        // Recheck password/totp state did not race.
        let still_ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND active=1 AND credential_revision=? AND password_hash=? AND totp_secret_enc IS NOT NULL)",
        )
        .bind(&user.id)
        .bind(user.credential_revision)
        .bind(&user.password_hash)
        .fetch_one(&mut *tx)
        .await?;
        if !still_ok {
            return Err(AuthError::Unauthorized);
        }
        audit(
            &mut tx,
            &format!("user:{}", user.id),
            &format!("{action}.totp_required"),
        )
        .await?;
        tx.commit().await?;
        return Ok((
            [(header::SET_COOKIE, challenge_cookie(state, &raw_challenge))],
            Json(json!({"totp_required": true, "purpose": purpose})),
        )
            .into_response());
    }

    let now = Utc::now().timestamp();
    let (expires, reauthenticated_at) = match mode {
        SessionMode::Login { replace } => {
            if let Some(hash) = replace {
                revoke(&mut tx, &hash).await?;
            }
            (now + 43200, None)
        }
        SessionMode::Reauth(hash) => {
            let old = live_session(&mut tx, &hash).await?;
            if old.user.id != user.id || old.user.credential_revision != user.credential_revision {
                return Err(AuthError::Unauthorized);
            }
            revoke(&mut tx, &hash).await?;
            (old.expires_at, Some(now))
        }
    };
    let token = generate_nonce_b64();
    let result = sqlx::query(
        "INSERT INTO user_sessions(
            id,token_hash,user_id,credential_revision,created_at,last_seen_at,expires_at,reauthenticated_at)
        SELECT ?,?,id,credential_revision,?,?,?,? FROM users
        WHERE id=? AND active=1 AND credential_revision=? AND password_hash=? AND totp_secret_enc IS NULL",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(sha256_hex(token.as_bytes()))
    .bind(now)
    .bind(now)
    .bind(expires)
    .bind(reauthenticated_at)
    .bind(&user.id)
    .bind(user.credential_revision)
    .bind(user.password_hash)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AuthError::Unauthorized);
    }
    audit(&mut tx, &format!("user:{}", user.id), action).await?;
    tx.commit().await?;
    Ok((
        [(header::SET_COOKIE, session_cookie(state, &token))],
        Json(json!({"ok":true})),
    )
        .into_response())
}

// --- TOTP endpoints ---

async fn totp_setup(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    let key = state.crypto.as_deref().ok_or(AuthError::Unavailable)?;
    let hash = write_token_hash(&headers)?;
    let now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let session = live_session(&mut tx, &hash).await?;
    require_step_up(&session, now)?;

    let already_enabled: bool =
        sqlx::query_scalar("SELECT totp_secret_enc IS NOT NULL FROM users WHERE id = ?")
            .bind(&session.user.id)
            .fetch_one(&mut *tx)
            .await?;
    if already_enabled {
        return Err(AuthError::Conflict);
    }

    let mut secret_bytes = [0u8; 20];
    OsRng.fill_bytes(&mut secret_bytes);
    let secret_enc = crypto::seal(
        key,
        "totp_pending",
        &session.user.id,
        "secret_enc",
        &secret_bytes,
    )
    .map_err(|_| AuthError::Unavailable)?;

    sqlx::query(
        "INSERT INTO totp_pending(user_id, secret_enc, created_at, expires_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            secret_enc = excluded.secret_enc,
            created_at = excluded.created_at,
            expires_at = excluded.expires_at",
    )
    .bind(&session.user.id)
    .bind(&secret_enc)
    .bind(now)
    .bind(now + TOTP_PENDING_TTL_SECS)
    .execute(&mut *tx)
    .await?;

    audit(
        &mut tx,
        &format!("user:{}", session.user.id),
        "auth.totp.setup",
    )
    .await?;
    tx.commit().await?;

    let secret_b32 = base32_encode(&secret_bytes);
    let label = encode_otpauth_label(&session.user.email);
    let otpauth_uri = format!(
        "otpauth://totp/OpsKu:{label}?secret={secret_b32}&issuer=OpsKu&algorithm=SHA1&digits=6&period=30"
    );
    Ok(Json(json!({
        "secret": secret_b32,
        "otpauth_uri": otpauth_uri
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TotpCodeInput {
    code: String,
}

async fn totp_enable(
    State(state): State<AppState>,
    Extension(ip): Extension<IpAddr>,
    headers: HeaderMap,
    Json(input): Json<TotpCodeInput>,
) -> Result<Response, AuthError> {
    let key = state.crypto.as_deref().ok_or(AuthError::Unavailable)?;
    let hash = write_token_hash(&headers)?;
    let now = Utc::now().timestamp();

    let (session, pending_enc) = {
        let mut conn = state.db.acquire().await?;
        let session = live_session(&mut conn, &hash).await?;
        require_step_up(&session, now)?;
        let limits = Limits::new("totp_enable", ip, &session.user.id);
        limits.check(&mut conn).await?;
        let pending_enc: String = sqlx::query_scalar(
            "SELECT secret_enc FROM totp_pending WHERE user_id = ? AND expires_at > unixepoch()",
        )
        .bind(&session.user.id)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(AuthError::Unauthorized)?;
        (session, pending_enc)
    };

    let limits = Limits::new("totp_enable", ip, &session.user.id);
    let secret_bytes = crypto::open(
        key,
        "totp_pending",
        &session.user.id,
        "secret_enc",
        &pending_enc,
    )
    .map_err(|_| AuthError::Unavailable)?;
    let matched_step = verify_totp_step(&secret_bytes, input.code.trim(), now, None)?;
    let Some(matched_step) = matched_step else {
        let tx = limits.write(&state.db).await?;
        return limits.failed(tx, "auth.totp.enable.denied").await;
    };

    let active_enc = crypto::seal(
        key,
        "users",
        &session.user.id,
        "totp_secret_enc",
        &secret_bytes,
    )
    .map_err(|_| AuthError::Unavailable)?;

    let recovery_codes = generate_recovery_codes();
    let plain_for_hash = recovery_codes.clone();
    let mut lookup_hashes = Vec::with_capacity(recovery_codes.len());
    for c in &recovery_codes {
        let norm = normalize_recovery_code(c).ok_or(AuthError::Unavailable)?;
        lookup_hashes.push(
            crypto::lookup_mac(
                key,
                "totp_recovery_codes",
                &session.user.id,
                norm.as_bytes(),
            )
            .map_err(|_| AuthError::Unavailable)?,
        );
    }
    let hashed_codes = password_work(move || {
        let mut out = Vec::with_capacity(plain_for_hash.len());
        for c in &plain_for_hash {
            let norm = normalize_recovery_code(c).ok_or(AuthError::Unavailable)?;
            out.push(hash_password(&norm)?);
        }
        Ok(out)
    })
    .await?;

    let mut tx = limits.write(&state.db).await?;
    let current = live_session(&mut tx, &hash).await?;
    require_step_up(&current, now)?;
    if current.user.credential_revision != session.user.credential_revision {
        return Err(AuthError::Unauthorized);
    }

    let pending_deleted = sqlx::query(
        "DELETE FROM totp_pending WHERE user_id = ? AND secret_enc = ? AND expires_at > unixepoch()",
    )
    .bind(&current.user.id)
    .bind(&pending_enc)
    .execute(&mut *tx)
    .await?;
    if pending_deleted.rows_affected() != 1 {
        return Err(AuthError::Unauthorized);
    }

    // Triggers invalidate_credentials & invalidate_account_credentials: bumps revision & revokes old sessions/keys.
    let updated = sqlx::query(
        "UPDATE users SET totp_secret_enc = ? WHERE id = ? AND active = 1 AND credential_revision = ? AND totp_secret_enc IS NULL",
    )
    .bind(&active_enc)
    .bind(&current.user.id)
    .bind(current.user.credential_revision)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(AuthError::Conflict);
    }

    sqlx::query("DELETE FROM totp_recovery_codes WHERE user_id = ?")
        .bind(&current.user.id)
        .execute(&mut *tx)
        .await?;
    for (lookup_hash, code_hash) in lookup_hashes.into_iter().zip(hashed_codes) {
        sqlx::query(
            "INSERT INTO totp_recovery_codes(id, user_id, lookup_hash, code_hash, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&current.user.id)
        .bind(lookup_hash)
        .bind(code_hash)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "INSERT INTO totp_state(user_id, last_step, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET last_step = excluded.last_step, updated_at = excluded.updated_at",
    )
    .bind(&current.user.id)
    .bind(matched_step)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let new_rev: i64 = sqlx::query_scalar("SELECT credential_revision FROM users WHERE id = ?")
        .bind(&current.user.id)
        .fetch_one(&mut *tx)
        .await?;
    let new_token = issue_session(
        &mut tx,
        &current.user.id,
        new_rev,
        current.expires_at,
        current.reauthenticated_at,
    )
    .await?;
    audit(
        &mut tx,
        &format!("user:{}", current.user.id),
        "auth.totp.enable",
    )
    .await?;
    tx.commit().await?;

    Ok((
        [(header::SET_COOKIE, session_cookie(&state, &new_token))],
        Json(json!({"ok": true, "recovery_codes": recovery_codes})),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FactorInput {
    code: Option<String>,
    recovery_code: Option<String>,
}

enum MatchedFactor {
    TotpStep(i64),
    RecoveryCode(String),
}

async fn check_factor(
    db: &SqlitePool,
    key: &crypto::CryptoKey,
    user_id: &str,
    totp_secret_enc: &str,
    input_code: Option<&str>,
    input_recovery: Option<&str>,
    now: i64,
) -> Result<Option<MatchedFactor>, AuthError> {
    match (input_code, input_recovery) {
        (Some(code), None) => {
            let last_step: Option<i64> =
                sqlx::query_scalar("SELECT last_step FROM totp_state WHERE user_id = ?")
                    .bind(user_id)
                    .fetch_optional(db)
                    .await?;
            let secret = crypto::open(key, "users", user_id, "totp_secret_enc", totp_secret_enc)
                .map_err(|_| AuthError::Unavailable)?;
            Ok(
                verify_totp_step(&secret, code.trim(), now, last_step)?
                    .map(MatchedFactor::TotpStep),
            )
        }
        (None, Some(raw_rc)) => {
            let Some(norm) = normalize_recovery_code(raw_rc) else {
                return Ok(None);
            };
            let candidates =
                crypto::lookup_mac_candidates(key, "totp_recovery_codes", user_id, norm.as_bytes())
                    .map_err(|_| AuthError::Unavailable)?;
            let mut row: Option<(String, String)> = None;
            for lh in &candidates {
                if let Some(found) = sqlx::query_as(
                    "SELECT id, code_hash FROM totp_recovery_codes
                    WHERE user_id = ? AND lookup_hash = ? AND used_at IS NULL",
                )
                .bind(user_id)
                .bind(lh)
                .fetch_optional(db)
                .await?
                {
                    row = Some(found);
                    break;
                }
            }
            let Some((id, hash)) = row else {
                return Ok(None);
            };
            let matched = password_work(move || {
                let valid = PasswordHash::new(&hash).ok().is_some_and(|parsed| {
                    Argon2::default()
                        .verify_password(norm.as_bytes(), &parsed)
                        .is_ok()
                });
                Ok(valid.then_some(id))
            })
            .await?;
            Ok(matched.map(MatchedFactor::RecoveryCode))
        }
        _ => Err(AuthError::Invalid),
    }
}

#[derive(sqlx::FromRow)]
struct ChallengeRow {
    id: String,
    user_id: String,
    credential_revision: i64,
    purpose: String,
    replace_session_hash: Option<String>,
    reauth_session_hash: Option<String>,
    attempts: i64,
}

async fn totp_verify(
    State(state): State<AppState>,
    Extension(ip): Extension<IpAddr>,
    headers: HeaderMap,
    Json(input): Json<FactorInput>,
) -> Result<Response, AuthError> {
    let key = state.crypto.as_deref().ok_or(AuthError::Unavailable)?;
    let raw_challenge = challenge_token(&headers)?.ok_or(AuthError::Unauthorized)?;
    let ch_hash = sha256_hex(raw_challenge.as_bytes());
    let now = Utc::now().timestamp();

    let (challenge, totp_secret_enc) = {
        let mut conn = state.db.acquire().await?;
        let ch = sqlx::query_as::<_, ChallengeRow>(
            "SELECT id, user_id, credential_revision, purpose, replace_session_hash, reauth_session_hash, attempts
            FROM auth_challenges
            WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > unixepoch() AND attempts < ?",
        )
        .bind(&ch_hash)
        .bind(MAX_CHALLENGE_ATTEMPTS)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(AuthError::Unauthorized)?;

        if ch.purpose == "reauth_totp" {
            let expected_hash = ch
                .reauth_session_hash
                .as_deref()
                .ok_or(AuthError::Unauthorized)?;
            let presented_token = session_token(&headers)?.ok_or(AuthError::Unauthorized)?;
            let presented_hash = sha256_hex(presented_token.as_bytes());
            if !bool::from(presented_hash.as_bytes().ct_eq(expected_hash.as_bytes())) {
                return Err(AuthError::Unauthorized);
            }
        }

        let limits = Limits::new("totp_verify", ip, &ch.user_id);
        limits.check(&mut conn).await?;

        let secret_enc: String = sqlx::query_scalar(
            "SELECT totp_secret_enc FROM users
            WHERE id = ? AND active = 1 AND credential_revision = ? AND totp_secret_enc IS NOT NULL",
        )
        .bind(&ch.user_id)
        .bind(ch.credential_revision)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(AuthError::Unauthorized)?;
        (ch, secret_enc)
    };

    let matched = check_factor(
        &state.db,
        key,
        &challenge.user_id,
        &totp_secret_enc,
        input.code.as_deref(),
        input.recovery_code.as_deref(),
        now,
    )
    .await?;

    let limits = Limits::new("totp_verify", ip, &challenge.user_id);
    let mut tx = limits.write(&state.db).await?;

    let Some(factor) = matched else {
        let next_attempts = challenge.attempts + 1;
        let burned = next_attempts >= MAX_CHALLENGE_ATTEMPTS;
        sqlx::query(
            "UPDATE auth_challenges
            SET attempts = attempts + 1,
                consumed_at = CASE WHEN attempts + 1 >= ? THEN unixepoch() ELSE consumed_at END
            WHERE id = ? AND consumed_at IS NULL AND expires_at > unixepoch()",
        )
        .bind(MAX_CHALLENGE_ATTEMPTS)
        .bind(&challenge.id)
        .execute(&mut *tx)
        .await?;
        limits.record_failure(&mut tx, "auth.totp.denied").await?;
        tx.commit().await?;
        let mut resp = (Extension(Audited), AuthError::Unauthorized).into_response();
        if burned {
            resp.headers_mut().insert(
                header::SET_COOKIE,
                challenge_cookie(&state, "").parse().unwrap(),
            );
        }
        return Ok(resp);
    };

    // Atomically burn challenge.
    let burned = sqlx::query(
        "UPDATE auth_challenges SET consumed_at = unixepoch()
        WHERE id = ? AND consumed_at IS NULL AND expires_at > unixepoch() AND attempts < ?",
    )
    .bind(&challenge.id)
    .bind(MAX_CHALLENGE_ATTEMPTS)
    .execute(&mut *tx)
    .await?;
    if burned.rows_affected() != 1 {
        return Err(AuthError::Unauthorized);
    }

    // Atomically consume TOTP time-step (monotonic) or recovery code (single-use).
    match factor {
        MatchedFactor::TotpStep(step) => {
            let step_ok = sqlx::query(
                "INSERT INTO totp_state(user_id, last_step, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    last_step = excluded.last_step,
                    updated_at = excluded.updated_at
                WHERE excluded.last_step > totp_state.last_step",
            )
            .bind(&challenge.user_id)
            .bind(step)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            if step_ok.rows_affected() != 1 {
                return Err(AuthError::Unauthorized);
            }
        }
        MatchedFactor::RecoveryCode(rc_id) => {
            let used = sqlx::query(
                "UPDATE totp_recovery_codes SET used_at = unixepoch()
                WHERE id = ? AND user_id = ? AND used_at IS NULL",
            )
            .bind(&rc_id)
            .bind(&challenge.user_id)
            .execute(&mut *tx)
            .await?;
            if used.rows_affected() != 1 {
                return Err(AuthError::Unauthorized);
            }
        }
    }

    let (expires_at, reauthenticated_at, action) = match challenge.purpose.as_str() {
        "login_totp" | "sso_totp" => {
            if let Some(old_hash) = challenge.replace_session_hash.as_deref() {
                revoke(&mut tx, old_hash).await?;
            }
            let act = if challenge.purpose == "sso_totp" {
                "auth.sso.login"
            } else {
                "auth.login"
            };
            (now + 43200, None, act)
        }
        "reauth_totp" => {
            let old_hash = challenge
                .reauth_session_hash
                .as_deref()
                .ok_or(AuthError::Unauthorized)?;
            let old = live_session(&mut tx, old_hash).await?;
            if old.user.id != challenge.user_id
                || old.user.credential_revision != challenge.credential_revision
            {
                return Err(AuthError::Unauthorized);
            }
            revoke(&mut tx, old_hash).await?;
            (old.expires_at, Some(now), "auth.reauth")
        }
        _ => return Err(AuthError::Unauthorized),
    };

    let new_token = issue_session(
        &mut tx,
        &challenge.user_id,
        challenge.credential_revision,
        expires_at,
        reauthenticated_at,
    )
    .await?;
    audit(
        &mut tx,
        &format!("user:{}", challenge.user_id),
        "auth.totp.verify",
    )
    .await?;
    audit(&mut tx, &format!("user:{}", challenge.user_id), action).await?;
    tx.commit().await?;

    let mut resp = Json(json!({"ok": true})).into_response();
    resp.headers_mut().append(
        header::SET_COOKIE,
        session_cookie(&state, &new_token).parse().unwrap(),
    );
    resp.headers_mut().append(
        header::SET_COOKIE,
        challenge_cookie(&state, "").parse().unwrap(),
    );
    Ok(resp)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisableTotpInput {
    password: Option<String>,
    code: Option<String>,
    recovery_code: Option<String>,
}

async fn totp_disable(
    State(state): State<AppState>,
    Extension(ip): Extension<IpAddr>,
    headers: HeaderMap,
    Json(input): Json<DisableTotpInput>,
) -> Result<Response, AuthError> {
    let key = state.crypto.as_deref().ok_or(AuthError::Unavailable)?;
    let hash = write_token_hash(&headers)?;
    let now = Utc::now().timestamp();

    let (session, pw_hash, totp_secret_enc) = {
        let mut conn = state.db.acquire().await?;
        let session = live_session(&mut conn, &hash).await?;
        require_step_up(&session, now)?;
        let limits = Limits::new("totp_disable", ip, &session.user.id);
        limits.check(&mut conn).await?;
        let (pw_hash, totp_enc): (Option<String>, Option<String>) =
            sqlx::query_as("SELECT password_hash, totp_secret_enc FROM users WHERE id = ?")
                .bind(&session.user.id)
                .fetch_one(&mut *conn)
                .await?;
        let totp_enc = totp_enc.ok_or(AuthError::Conflict)?;
        (session, pw_hash, totp_enc)
    };

    let limits = Limits::new("totp_disable", ip, &session.user.id);

    // Require current password if user has a local password.
    if let Some(stored_pw) = pw_hash {
        let Some(supplied_pw) = input.password else {
            return Err(AuthError::Invalid);
        };
        if supplied_pw.len() > 512 {
            return Err(AuthError::Invalid);
        }
        let pw_ok = password_work(move || verify_password(&supplied_pw, Some(&stored_pw))).await?;
        if !pw_ok {
            let tx = limits.write(&state.db).await?;
            return limits.failed(tx, "auth.totp.disable.denied").await;
        }
    }

    let matched = check_factor(
        &state.db,
        key,
        &session.user.id,
        &totp_secret_enc,
        input.code.as_deref(),
        input.recovery_code.as_deref(),
        now,
    )
    .await?;

    let mut tx = limits.write(&state.db).await?;
    let Some(factor) = matched else {
        return limits.failed(tx, "auth.totp.disable.denied").await;
    };

    let current = live_session(&mut tx, &hash).await?;
    require_step_up(&current, now)?;
    if current.user.credential_revision != session.user.credential_revision {
        return Err(AuthError::Unauthorized);
    }

    match factor {
        MatchedFactor::TotpStep(step) => {
            let ok = sqlx::query(
                "INSERT INTO totp_state(user_id, last_step, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET last_step = excluded.last_step, updated_at = excluded.updated_at
                WHERE excluded.last_step > totp_state.last_step",
            )
            .bind(&current.user.id)
            .bind(step)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            if ok.rows_affected() != 1 {
                return Err(AuthError::Unauthorized);
            }
        }
        MatchedFactor::RecoveryCode(rc_id) => {
            let ok = sqlx::query(
                "UPDATE totp_recovery_codes SET used_at = unixepoch()
                WHERE id = ? AND user_id = ? AND used_at IS NULL",
            )
            .bind(&rc_id)
            .bind(&current.user.id)
            .execute(&mut *tx)
            .await?;
            if ok.rows_affected() != 1 {
                return Err(AuthError::Unauthorized);
            }
        }
    }

    let updated = sqlx::query(
        "UPDATE users SET totp_secret_enc = NULL WHERE id = ? AND active = 1 AND credential_revision = ? AND totp_secret_enc IS NOT NULL",
    )
    .bind(&current.user.id)
    .bind(current.user.credential_revision)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(AuthError::Conflict);
    }

    sqlx::query("DELETE FROM totp_recovery_codes WHERE user_id = ?")
        .bind(&current.user.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM totp_pending WHERE user_id = ?")
        .bind(&current.user.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM totp_state WHERE user_id = ?")
        .bind(&current.user.id)
        .execute(&mut *tx)
        .await?;

    let new_rev: i64 = sqlx::query_scalar("SELECT credential_revision FROM users WHERE id = ?")
        .bind(&current.user.id)
        .fetch_one(&mut *tx)
        .await?;
    let new_token = issue_session(
        &mut tx,
        &current.user.id,
        new_rev,
        current.expires_at,
        current.reauthenticated_at,
    )
    .await?;
    audit(
        &mut tx,
        &format!("user:{}", current.user.id),
        "auth.totp.disable",
    )
    .await?;
    tx.commit().await?;

    Ok((
        [(header::SET_COOKIE, session_cookie(&state, &new_token))],
        Json(json!({"ok": true})),
    )
        .into_response())
}
