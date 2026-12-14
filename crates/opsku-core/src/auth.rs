use crate::{AppState, check_admin_auth};
use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng},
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
use opsku_protocol::{generate_nonce_b64, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Sqlite, SqliteConnection, SqlitePool, Transaction};
use std::net::{IpAddr, SocketAddr};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq)]
pub enum AuthKind {
    System,
    Session,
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
    Limited(i64),
    Unavailable,
}

impl From<sqlx::Error> for AuthError {
    fn from(_: sqlx::Error) -> Self {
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
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::from_fn_with_state(state.clone(), boundary))
        .with_state(state)
}

pub(crate) fn single_header<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let mut values = headers.get_all(key).into_iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(crate) fn session_token(headers: &HeaderMap) -> Result<Option<&str>, AuthError> {
    let mut token = None;
    for raw in headers.get_all(header::COOKIE) {
        for item in raw
            .to_str()
            .map_err(|_| AuthError::Unauthorized)?
            .split(';')
        {
            if let Some((name, value)) = item.trim().split_once('=')
                && name.trim() == "opsku_session"
                && (value.is_empty() || token.replace(value).is_some())
            {
                return Err(AuthError::Unauthorized);
            }
        }
    }
    Ok(token)
}

fn csrf(token: &str) -> String {
    sha256_hex(format!("opsku:csrf:v1:{token}").as_bytes())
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
        && let Some(forwarded) = single_header(headers, "cf-connecting-ip")
            .and_then(|s| s.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
        && !forwarded.is_unspecified()
        && !forwarded.is_multicast()
    {
        ip = forwarded;
    }
    req.extensions_mut().insert(ip);
    Ok(())
}

#[derive(Clone)]
struct Audited;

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
    let headers = res.headers_mut();
    headers.insert(header::CACHE_CONTROL, "private, no-store".parse().unwrap());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    res
}

async fn audit(conn: &mut SqliteConnection, actor: &str, action: &str) -> Result<(), AuthError> {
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
    let result = sqlx::query("UPDATE bootstrap_state SET setup_hash=?, expires_at=unixepoch()+600 WHERE id=1 AND initialized=0")
        .bind(sha256_hex(code.as_bytes())).execute(&mut *tx).await?;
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
        json!({"initialized":initialized(&mut conn).await?,"sso_enabled":false}),
    ))
}

struct Limits([String; 2]);

impl Limits {
    fn new(purpose: &str, ip: IpAddr, email: &str) -> Self {
        Self(
            [
                format!("{purpose}:ip:{ip}"),
                format!("{purpose}:account:{email}"),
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

    async fn failed(
        &self,
        mut tx: Transaction<'_, Sqlite>,
        action: &str,
    ) -> Result<Response, AuthError> {
        for key in &self.0 {
            sqlx::query("INSERT INTO auth_limits(bucket,failed_at,blocked_until)
                SELECT ?1, unixepoch(), unixepoch() + CASE WHEN count(*) >= 14 THEN 900 WHEN count(*) >= 4 THEN 60 ELSE 0 END
                FROM auth_limits WHERE bucket=?1 AND failed_at>unixepoch()-900")
                .bind(key).execute(&mut *tx).await?;
        }
        audit(&mut tx, "anonymous", action).await?;
        tx.commit().await?;
        Ok((Extension(Audited), AuthError::Unauthorized).into_response())
    }
}

async fn password_work<T: Send + 'static>(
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

fn hash_password(password: &str) -> Result<String, AuthError> {
    Argon2::default()
        .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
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

fn normalize_email(raw: &str) -> Result<String, AuthError> {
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
    if name.is_empty()
        || name.len() > 256
        || name.chars().any(char::is_control)
        || input.password.len() > 512
        || !(12..=128).contains(&input.password.chars().count())
    {
        return Err(AuthError::Invalid);
    }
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
struct User {
    id: String,
    name: String,
    email: String,
    role: String,
    allow_shell: bool,
    #[serde(skip)]
    credential_revision: i64,
}

#[derive(sqlx::FromRow)]
struct Session {
    #[sqlx(flatten)]
    user: User,
    expires_at: i64,
    reauthenticated_at: Option<i64>,
}

async fn live_session(conn: &mut SqliteConnection, hash: &str) -> Result<Session, AuthError> {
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

pub async fn resolve(state: &AppState, headers: &HeaderMap) -> Result<AuthContext, AuthError> {
    if headers.contains_key(header::AUTHORIZATION) {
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
    Ok(Json(
        json!({"user":session.user,"csrf":csrf(token),"reauthenticated_at":session.reauthenticated_at}),
    ))
}

fn cookie(state: &AppState, value: &str) -> String {
    let secure = if state.public_origin.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let clear = if value.is_empty() { "; Max-Age=0" } else { "" };
    format!("opsku_session={value}; Path=/opsku{secure}; HttpOnly; SameSite=Lax{clear}")
}

fn write_token_hash(headers: &HeaderMap) -> Result<String, AuthError> {
    let token = session_token(headers)?.ok_or(AuthError::Unauthorized)?;
    let supplied = single_header(headers, "x-opsku-csrf").ok_or(AuthError::Forbidden)?;
    if !bool::from(csrf(token).as_bytes().ct_eq(supplied.as_bytes())) {
        return Err(AuthError::Forbidden);
    }
    Ok(sha256_hex(token.as_bytes()))
}

async fn revoke(conn: &mut SqliteConnection, hash: &str) -> Result<(), AuthError> {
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

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, AuthError> {
    let hash = write_token_hash(&headers)?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let session = live_session(&mut tx, &hash).await?;
    revoke(&mut tx, &hash).await?;
    audit(&mut tx, &format!("user:{}", session.user.id), "auth.logout").await?;
    tx.commit().await?;
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, cookie(&state, ""))],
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
            "SELECT id, credential_revision, password_hash FROM users
            WHERE email=? AND active=1 AND password_hash IS NOT NULL AND totp_secret_enc IS NULL",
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
    let result = sqlx::query("INSERT INTO user_sessions(
            id,token_hash,user_id,credential_revision,created_at,last_seen_at,expires_at,reauthenticated_at)
        SELECT ?,?,id,credential_revision,?,?,?,? FROM users
        WHERE id=? AND active=1 AND credential_revision=? AND password_hash=? AND totp_secret_enc IS NULL")
        .bind(Uuid::new_v4().to_string()).bind(sha256_hex(token.as_bytes())).bind(now).bind(now).bind(expires)
        .bind(reauthenticated_at).bind(&user.id).bind(user.credential_revision).bind(user.password_hash)
        .execute(&mut *tx).await?;
    if result.rows_affected() != 1 {
        return Err(AuthError::Unauthorized);
    }
    audit(&mut tx, &format!("user:{}", user.id), action).await?;
    tx.commit().await?;
    Ok((
        [(header::SET_COOKIE, cookie(state, &token))],
        Json(json!({"ok":true})),
    )
        .into_response())
}
