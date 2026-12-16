pub mod accounts;
pub mod approvals;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod deployments;
pub mod fleet;
pub mod jobs;
pub mod policy;
pub mod projects;
pub mod sso;
pub mod web;
pub mod webhooks;

use axum::{
    Json, Router,
    extract::{
        OriginalUri, Path as AxumPath, Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{any, get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use ed25519_dalek::VerifyingKey;
use futures_util::{SinkExt, StreamExt};
use opsku_protocol::{
    AgentHello, AuthChallenge, AuthProve, EnrollRequest, EnrollResponse, Envelope, ErrorCode,
    FrameKind, JobProgressEvent, JobResultEvent, LogsSubscribe, LogsUnsubscribe, MAX_FRAME_BYTES,
    MetricsTick, RpcRequest, RpcResponse, TermClose, TermOpen, generate_nonce_b64,
    is_valid_safe_name, lint_compose_yaml, sha256_hex, verify_challenge,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use subtle::ConstantTimeEq;
use tokio::sync::{RwLock, mpsc, oneshot, watch};
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub admin_token: String,
    pub hub: Arc<AgentHub>,
    pub job_hub: Arc<jobs::JobHub>,
    pub instance_id: String,
    public_origin: String,
    trusted_proxy_cidrs: Vec<ipnet::IpNet>,
    crypto: Option<Arc<crypto::CryptoKey>>,
    sso: Option<Arc<config::SsoConfig>>,
}

impl AppState {
    pub fn new(db: SqlitePool, admin_token: String) -> Self {
        Self {
            db,
            admin_token,
            hub: Arc::new(AgentHub::default()),
            job_hub: Arc::new(jobs::JobHub::default()),
            instance_id: Uuid::new_v4().to_string(),
            public_origin: config::DEFAULT_ORIGIN.into(),
            trusted_proxy_cidrs: Vec::new(),
            crypto: None,
            sso: None,
        }
    }

    pub fn with_browser_config(mut self, origin: String, proxies: Vec<ipnet::IpNet>) -> Self {
        self.public_origin = origin;
        self.trusted_proxy_cidrs = proxies;
        self
    }

    pub fn with_security_config(
        mut self,
        signing_key: &str,
        sso: Option<config::SsoConfig>,
    ) -> Result<Self, crypto::CryptoError> {
        self.crypto = Some(Arc::new(crypto::CryptoKey::from_secret("v1", signing_key)?));
        self.sso = sso.map(Arc::new);
        Ok(self)
    }

    pub(crate) fn public_origin(&self) -> &str {
        &self.public_origin
    }

    pub(crate) fn crypto_key(&self) -> Result<&crypto::CryptoKey, approvals::PolicyError> {
        self.crypto.as_deref().ok_or_else(|| {
            approvals::PolicyError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "CRYPTO_UNCONFIGURED",
                "encryption key is not configured on Core",
            )
        })
    }
}

struct AgentConn {
    conn_gen: u64,
    tx: mpsc::Sender<Envelope>,
    close_tx: watch::Sender<bool>,
}

struct StreamEntry {
    node_id: Option<Uuid>,
    tx: mpsc::Sender<Envelope>,
    close_tx: watch::Sender<bool>,
}

#[derive(Default)]
pub struct AgentHub {
    next_gen: AtomicU64,
    agents: RwLock<HashMap<Uuid, AgentConn>>,
    pending: RwLock<HashMap<Uuid, oneshot::Sender<RpcResponse>>>,
    streams: RwLock<HashMap<Uuid, StreamEntry>>,
}

impl AgentHub {
    pub async fn register(&self, node_id: Uuid, tx: mpsc::Sender<Envelope>) -> u64 {
        let (conn_gen, _rx) = self.register_socket(node_id, tx).await;
        conn_gen
    }

    pub async fn register_socket(
        &self,
        node_id: Uuid,
        tx: mpsc::Sender<Envelope>,
    ) -> (u64, watch::Receiver<bool>) {
        let conn_gen = self.next_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let (close_tx, close_rx) = watch::channel(false);
        let prev = self.agents.write().await.insert(
            node_id,
            AgentConn {
                conn_gen,
                tx,
                close_tx,
            },
        );
        if let Some(old) = prev {
            let _ = old.close_tx.send(true);
        }
        (conn_gen, close_rx)
    }

    pub async fn unregister(&self, node_id: Uuid) {
        if let Some(old) = self.agents.write().await.remove(&node_id) {
            let _ = old.close_tx.send(true);
        }
    }

    pub async fn unregister_if_current(&self, node_id: Uuid, conn_gen: u64) -> bool {
        let mut guard = self.agents.write().await;
        if guard.get(&node_id).is_some_and(|c| c.conn_gen == conn_gen) {
            if let Some(old) = guard.remove(&node_id) {
                let _ = old.close_tx.send(true);
            }
            true
        } else {
            false
        }
    }

    pub async fn is_current_gen(&self, node_id: Uuid, conn_gen: u64) -> bool {
        self.agents
            .read()
            .await
            .get(&node_id)
            .is_some_and(|c| c.conn_gen == conn_gen)
    }

    pub async fn is_connected(&self, node_id: Uuid) -> bool {
        self.agents.read().await.contains_key(&node_id)
    }

    pub async fn disconnect_node(&self, node_id: Uuid) {
        if let Some(old) = self.agents.write().await.remove(&node_id) {
            let _ = old.close_tx.send(true);
        }
        let mut streams = self.streams.write().await;
        let to_close: Vec<Uuid> = streams
            .iter()
            .filter_map(|(ch_id, entry)| {
                if entry.node_id == Some(node_id) {
                    Some(*ch_id)
                } else {
                    None
                }
            })
            .collect();
        for ch_id in to_close {
            if let Some(entry) = streams.remove(&ch_id) {
                let _ = entry.close_tx.send(true);
            }
        }
    }

    pub async fn resolve_rpc(&self, req_id: Uuid, resp: RpcResponse) {
        if let Some(tx) = self.pending.write().await.remove(&req_id) {
            let _ = tx.send(resp);
        }
    }

    pub async fn send_to_agent(&self, node_id: Uuid, env: Envelope) -> Result<(), &'static str> {
        let sender = self
            .agents
            .read()
            .await
            .get(&node_id)
            .map(|c| c.tx.clone())
            .ok_or("agent offline")?;
        sender.send(env).await.map_err(|_| "agent channel closed")
    }

    pub async fn register_stream(&self, channel_id: Uuid, tx: mpsc::Sender<Envelope>) {
        let (close_tx, _) = watch::channel(false);
        self.streams.write().await.insert(
            channel_id,
            StreamEntry {
                node_id: None,
                tx,
                close_tx,
            },
        );
    }

    pub async fn register_node_stream(
        &self,
        node_id: Uuid,
        channel_id: Uuid,
        tx: mpsc::Sender<Envelope>,
    ) -> watch::Receiver<bool> {
        let (close_tx, close_rx) = watch::channel(false);
        self.streams.write().await.insert(
            channel_id,
            StreamEntry {
                node_id: Some(node_id),
                tx,
                close_tx,
            },
        );
        close_rx
    }

    pub async fn unregister_stream(&self, channel_id: Uuid) {
        if let Some(entry) = self.streams.write().await.remove(&channel_id) {
            let _ = entry.close_tx.send(true);
        }
    }

    pub async fn forward_stream_from_agent(&self, env: Envelope) {
        if let Some(ch_str) = env.payload.get("channel_id").and_then(|v| v.as_str())
            && let Ok(ch_id) = Uuid::parse_str(ch_str)
            && let Some(tx) = self.streams.read().await.get(&ch_id).map(|e| e.tx.clone())
        {
            let _ = tx.send(env).await;
        }
    }

    pub async fn call_rpc(
        &self,
        node_id: Uuid,
        method: &str,
        req: RpcRequest,
    ) -> Result<RpcResponse, (StatusCode, RpcResponse)> {
        let sender = self
            .agents
            .read()
            .await
            .get(&node_id)
            .map(|c| c.tx.clone())
            .ok_or_else(|| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    RpcResponse::failure(
                        ErrorCode::ModuleUnavailable,
                        "agent is currently offline",
                        true,
                    ),
                )
            })?;

        let timeout_ms = req.timeout_ms.clamp(1_000, 60_000);
        let env = Envelope::new(
            FrameKind::Req,
            method,
            serde_json::to_value(&req).expect("serialize rpc req"),
        );
        let req_id = env.id;
        let (tx, rx) = oneshot::channel();
        self.pending.write().await.insert(req_id, tx);

        if sender.send(env).await.is_err() {
            self.pending.write().await.remove(&req_id);
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                RpcResponse::failure(ErrorCode::ModuleUnavailable, "agent channel closed", true),
            ));
        }

        match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err((
                StatusCode::BAD_GATEWAY,
                RpcResponse::failure(
                    ErrorCode::InternalError,
                    "agent disconnected mid-call",
                    true,
                ),
            )),
            Err(_) => {
                self.pending.write().await.remove(&req_id);
                Err((
                    StatusCode::GATEWAY_TIMEOUT,
                    RpcResponse::failure(
                        ErrorCode::ExecutionTimeout,
                        format!("rpc timed out after {timeout_ms}ms"),
                        true,
                    ),
                ))
            }
        }
    }
}

pub async fn init_db(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let options = database_url
        .parse::<SqliteConnectOptions>()?
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(std::time::Duration::from_secs(5))
        .foreign_keys(true)
        // REPLACE must not bypass the last-admin DELETE trigger.
        .pragma("recursive_triggers", "ON");
    const CHECK_CONNECTION: &str = "SELECT
        (file = '' OR (SELECT journal_mode FROM pragma_journal_mode) = 'wal')
        AND (SELECT timeout FROM pragma_busy_timeout) = 5000
        AND (SELECT foreign_keys FROM pragma_foreign_keys) = 1
        AND (SELECT recursive_triggers FROM pragma_recursive_triggers) = 1
        FROM pragma_database_list WHERE name = 'main'";
    let pool = SqlitePoolOptions::new()
        .after_connect(|conn, _| {
            Box::pin(async move {
                let valid: bool = sqlx::query_scalar(CHECK_CONNECTION).fetch_one(conn).await?;
                if !valid {
                    return Err(sqlx::Error::Protocol(
                        "unsafe SQLite connection settings".into(),
                    ));
                }
                Ok(())
            })
        })
        .connect_with(options)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    if sqlx::query("PRAGMA foreign_key_check")
        .fetch_optional(&pool)
        .await?
        .is_some()
    {
        return Err(sqlx::Error::Protocol(
            "SQLite foreign key check failed".into(),
        ));
    }
    Ok(pool)
}

fn core_api_routes(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(prometheus_metrics))
        .route("/api/v1/health", get(health))
        .route("/api/v1/agent/enroll", post(enroll_agent))
        .route("/api/v1/agent/ws", get(agent_ws))
        .route("/api/v1/nodes", get(list_nodes).post(create_node))
        .route(
            "/api/v1/nodes/{id}",
            axum::routing::delete(fleet::revoke_node),
        )
        .route("/api/v1/nodes/{id}/metrics", get(fleet::get_node_metrics))
        .route("/api/v1/nodes/{id}/rpc", post(dispatch_node_rpc))
        .route("/api/v1/nodes/{id}/terminal", get(node_terminal_ws))
        .route("/api/v1/nodes/{id}/logs/ws", get(node_logs_ws))
        .route("/api/v1/compose/lint", post(lint_compose_endpoint))
        .route(
            "/api/v1/backups/schedules",
            get(list_backup_schedules).post(create_backup_schedule),
        )
        .with_state(state)
}

async fn api_not_found() -> Response {
    let mut res = (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    res
}

fn v1_core_routes(state: &AppState) -> Router {
    approvals::routes(state.clone())
        .merge(jobs::routes(state.clone()))
        .merge(projects::routes(state.clone()))
        .merge(webhooks::routes(state.clone()))
        .merge(deployments::routes(state.clone()))
}

pub fn build_router_with_config(state: AppState, cfg: &config::CoreConfig) -> Router {
    let trimmed = cfg.base_path.trim().trim_matches('/');
    let mut router = Router::new()
        .route("/", get(index_ui))
        .merge(core_api_routes(state.clone()))
        .nest("/api/v1", v1_core_routes(&state))
        .nest("/opsku/api/v1/auth/busyra", sso::routes(state.clone()))
        .nest("/opsku/api/v1/auth", auth::routes(state.clone()))
        .nest(
            "/opsku/api/v1",
            accounts::routes(state.clone()).merge(v1_core_routes(&state)),
        )
        .nest("/opsku", core_api_routes(state.clone()))
        .route("/api", any(api_not_found))
        .route("/api/{*rest}", any(api_not_found))
        .route("/opsku/api", any(api_not_found))
        .route("/opsku/api/{*rest}", any(api_not_found));

    if !trimmed.is_empty() && trimmed != "opsku" {
        let prefix = format!("/{trimmed}");
        let slash_prefix = format!("{prefix}/");
        router = router
            .nest(&prefix, core_api_routes(state.clone()))
            .route(&prefix, get(index_ui))
            .route(&slash_prefix, get(index_ui))
            .route(&format!("{prefix}/api"), any(api_not_found))
            .route(&format!("{prefix}/api/{{*rest}}"), any(api_not_found));
    }

    router.merge(web::routes(cfg).with_state(state))
}

pub fn build_router(state: AppState) -> Router {
    build_router_with_base(state, "")
}

pub fn build_router_with_base(state: AppState, base_path: &str) -> Router {
    let trimmed = base_path.trim().trim_matches('/');
    let mut router = Router::new()
        .route("/", get(index_ui))
        .merge(core_api_routes(state.clone()))
        .nest("/api/v1", v1_core_routes(&state))
        .nest("/opsku/api/v1/auth/busyra", sso::routes(state.clone()))
        .nest("/opsku/api/v1/auth", auth::routes(state.clone()))
        .nest(
            "/opsku/api/v1",
            accounts::routes(state.clone()).merge(v1_core_routes(&state)),
        )
        .nest("/opsku", core_api_routes(state.clone()))
        .route("/opsku", get(index_ui))
        .route("/opsku/", get(index_ui))
        .route("/api", any(api_not_found))
        .route("/api/{*rest}", any(api_not_found))
        .route("/opsku/api", any(api_not_found))
        .route("/opsku/api/{*rest}", any(api_not_found));

    if !trimmed.is_empty() && trimmed != "opsku" {
        let prefix = format!("/{trimmed}");
        let slash_prefix = format!("{prefix}/");
        router = router
            .nest(&prefix, core_api_routes(state))
            .route(&prefix, get(index_ui))
            .route(&slash_prefix, get(index_ui))
            .route(&format!("{prefix}/api"), any(api_not_found))
            .route(&format!("{prefix}/api/{{*rest}}"), any(api_not_found));
    }
    router
}

fn check_admin_auth(headers: &HeaderMap, expected: &str) -> bool {
    if !matches!(auth::session_token(headers), Ok(None)) || expected.is_empty() {
        return false;
    }
    let Some(val) = auth::single_header(headers, "authorization") else {
        return false;
    };
    let Some(token) = val.strip_prefix("Bearer ") else {
        return false;
    };
    token.as_bytes().ct_eq(expected.as_bytes()).into()
}

fn auth_error_response(err: auth::AuthError) -> Response {
    let mut res = err.into_response();
    auth::security_headers(&mut res);
    res
}

fn json_with_sec_headers(status: StatusCode, body: serde_json::Value) -> Response {
    let mut res = (status, Json(body)).into_response();
    auth::security_headers(&mut res);
    res
}

async fn index_ui() -> Html<&'static str> {
    Html(include_str!("ui.html"))
}

fn prom_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "")
}

async fn prometheus_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !check_admin_auth(&headers, &state.admin_token) {
        return (
            StatusCode::UNAUTHORIZED,
            [("content-type", "text/plain; charset=utf-8")],
            "unauthorized\n".to_string(),
        );
    }

    let mut out = String::new();
    out.push_str("# HELP opsku_nodes_total Registered nodes by status\n");
    out.push_str("# TYPE opsku_nodes_total gauge\n");

    let node_rows =
        sqlx::query("SELECT name, env, status, last_metrics_json FROM nodes ORDER BY name ASC")
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();

    let mut by_status: HashMap<String, usize> = HashMap::new();
    let mut node_gauges = String::new();
    for r in &node_rows {
        let status: String = r.get("status");
        *by_status.entry(status).or_default() += 1;
        let name = prom_escape(r.get("name"));
        let env = prom_escape(r.get("env"));
        if let Some(raw) = r.get::<Option<String>, _>("last_metrics_json")
            && let Ok(m) = serde_json::from_str::<MetricsTick>(&raw)
        {
            node_gauges.push_str(&format!(
                "opsku_node_cpu_percent{{node=\"{name}\",env=\"{env}\"}} {:.2}\n",
                m.cpu_pct
            ));
            node_gauges.push_str(&format!(
                "opsku_node_memory_used_mb{{node=\"{name}\",env=\"{env}\"}} {}\n",
                m.mem_used_mb
            ));
            node_gauges.push_str(&format!(
                "opsku_node_memory_total_mb{{node=\"{name}\",env=\"{env}\"}} {}\n",
                m.mem_total_mb
            ));
            node_gauges.push_str(&format!(
                "opsku_node_uptime_seconds{{node=\"{name}\",env=\"{env}\"}} {}\n",
                m.uptime_sec
            ));
        }
    }
    for (st, count) in by_status {
        out.push_str(&format!(
            "opsku_nodes_total{{status=\"{}\"}} {count}\n",
            prom_escape(&st)
        ));
    }
    if !node_gauges.is_empty() {
        out.push_str("# TYPE opsku_node_cpu_percent gauge\n");
        out.push_str("# TYPE opsku_node_memory_used_mb gauge\n");
        out.push_str("# TYPE opsku_node_memory_total_mb gauge\n");
        out.push_str("# TYPE opsku_node_uptime_seconds gauge\n");
        out.push_str(&node_gauges);
    }

    let op_rows = sqlx::query("SELECT status, COUNT(*) AS cnt FROM operations GROUP BY status")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    out.push_str("# TYPE opsku_operations_total counter\n");
    for r in op_rows {
        let st: String = r.get("status");
        let cnt: i64 = r.get("cnt");
        out.push_str(&format!(
            "opsku_operations_total{{status=\"{}\"}} {cnt}\n",
            prom_escape(&st)
        ));
    }

    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        out,
    )
}

async fn health() -> impl IntoResponse {
    Json(json!({ "ok": true, "service": "opsku-core" }))
}

#[derive(Debug, Deserialize)]
struct CreateNodeRequest {
    name: String,
    #[serde(default = "default_env")]
    env: String,
}

fn default_env() -> String {
    "dev".to_string()
}

#[derive(Debug, Serialize)]
struct CreateNodeResponse {
    node_id: Uuid,
    enrollment_token: String,
    expires_at: String,
}

async fn create_node(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Json(req): Json<CreateNodeRequest>,
) -> Response {
    let (ctx, _) = match approvals::resolve_for_request(
        &state,
        &headers,
        orig_uri.path(),
        &Method::POST,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return auth_error_response(e),
    };
    if let Err(e) = policy::authorize(
        &ctx,
        &policy::Target {
            kind: policy::TargetKind::Fleet,
            id: None,
            node_id: None,
            env: Some(req.env.clone()),
            revision: 0,
        },
        &policy::Action::CreateNode,
    ) {
        return auth_error_response(e);
    }
    if req.name.trim().is_empty() || !matches!(req.env.as_str(), "dev" | "staging" | "prod") {
        return json_with_sec_headers(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid name or env (dev|staging|prod)" }),
        );
    }

    let node_id = Uuid::new_v4();
    let now = Utc::now();
    let expires_at = (now + Duration::minutes(10)).to_rfc3339();
    let raw_token = format!(
        "opsku_enr_{}",
        generate_nonce_b64().replace(['+', '/', '='], "")
    );
    let token_hash = sha256_hex(raw_token.as_bytes());

    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(t) => t,
        Err(_) => {
            return json_with_sec_headers(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "db transaction failed" }),
            );
        }
    };

    if sqlx::query("INSERT INTO nodes (id, name, env, created_at) VALUES (?, ?, ?, ?)")
        .bind(node_id.to_string())
        .bind(req.name.trim())
        .bind(&req.env)
        .bind(now.to_rfc3339())
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return json_with_sec_headers(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "failed to create node" }),
        );
    }

    if sqlx::query(
        "INSERT INTO enrollment_tokens (id, node_id, token_hash, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(node_id.to_string())
    .bind(&token_hash)
    .bind(&expires_at)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return json_with_sec_headers(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "failed to issue token" }),
        );
    }

    if approvals::audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id.to_string()),
        "node.create",
        json!({ "name": req.name.trim(), "env": req.env }),
    )
    .await
    .is_err()
        || tx.commit().await.is_err()
    {
        return json_with_sec_headers(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "commit failed" }),
        );
    }

    json_with_sec_headers(
        StatusCode::CREATED,
        serde_json::to_value(CreateNodeResponse {
            node_id,
            enrollment_token: raw_token,
            expires_at,
        })
        .expect("serialize"),
    )
}

async fn list_nodes(
    State(state): State<AppState>,
    headers: HeaderMap,
    OriginalUri(orig_uri): OriginalUri,
) -> Response {
    let ctx = match auth::resolve(&state, &headers).await {
        Ok(ctx) => ctx,
        Err(auth::AuthError::Unavailable) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [
                    (header::CACHE_CONTROL, "private, no-store"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    (header::X_FRAME_OPTIONS, "DENY"),
                ],
                Json(json!({ "error": "authentication unavailable" })),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::UNAUTHORIZED,
                [
                    (header::CACHE_CONTROL, "private, no-store"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    (header::X_FRAME_OPTIONS, "DENY"),
                ],
                Json(json!({ "error": "unauthorized" })),
            )
                .into_response();
        }
    };
    if let Err(e) = approvals::check_session_prefix(&ctx, orig_uri.path()) {
        return auth_error_response(e);
    }
    if let Err(e) = policy::authorize(
        &ctx,
        &policy::Target {
            kind: policy::TargetKind::Fleet,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &policy::Action::ReadNodes,
    ) {
        return auth_error_response(e);
    }

    let rows = match sqlx::query(
        "SELECT id, name, env, capabilities_json, detected_modules_json, features_json, metrics_interval_secs, revoked_at, agent_version, status, last_seen_at, last_metrics_json FROM nodes ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [
                    (header::CACHE_CONTROL, "private, no-store"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    (header::X_FRAME_OPTIONS, "DENY"),
                ],
                Json(json!({ "error": "db query failed" })),
            )
                .into_response();
        }
    };

    let now_unix = Utc::now().timestamp();
    let mut items: Vec<serde_json::Value> = Vec::with_capacity(rows.len());
    for r in rows {
        let id_str: String = r.get("id");
        let caps: serde_json::Value =
            serde_json::from_str(r.get("capabilities_json")).unwrap_or(json!([]));
        let mods: serde_json::Value =
            serde_json::from_str(r.get("detected_modules_json")).unwrap_or(json!([]));
        let features: serde_json::Value =
            serde_json::from_str(r.get("features_json")).unwrap_or(json!([]));
        let metrics: Option<serde_json::Value> = r
            .get::<Option<String>, _>("last_metrics_json")
            .and_then(|s| serde_json::from_str(&s).ok());
        let last_seen_at: Option<String> = r.get("last_seen_at");
        let interval_secs: Option<i64> = r.get("metrics_interval_secs");
        let revoked_at: Option<i64> = r.get("revoked_at");
        let connected = match Uuid::parse_str(&id_str) {
            Ok(u) => state.hub.is_connected(u).await,
            Err(_) => false,
        };
        let metrics_stale = fleet::compute_metrics_stale(
            now_unix,
            fleet::parse_rfc3339_unix(last_seen_at.as_deref()),
            interval_secs,
            connected,
        );
        items.push(json!({
            "id": id_str,
            "name": r.get::<String, _>("name"),
            "env": r.get::<String, _>("env"),
            "capabilities": caps,
            "detected_modules": mods,
            "features": features,
            "metrics_interval_secs": interval_secs,
            "metrics_stale": metrics_stale,
            "connected": connected,
            "revoked_at": revoked_at,
            "agent_version": r.get::<Option<String>, _>("agent_version"),
            "status": r.get::<String, _>("status"),
            "last_seen_at": last_seen_at,
            "last_metrics": metrics,
        }));
    }

    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "private, no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
        ],
        Json(json!({ "nodes": items })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DispatchRpcBody {
    method: String,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
    #[serde(default)]
    params: serde_json::Value,
}

fn default_timeout_ms() -> u64 {
    15_000
}

async fn dispatch_node_rpc(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<Uuid>,
    Json(raw): Json<serde_json::Value>,
) -> Response {
    let (ctx, _) = match approvals::resolve_for_request(
        &state,
        &headers,
        orig_uri.path(),
        &Method::POST,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return auth_error_response(e),
    };
    if raw.get("actor").is_some() {
        return json_with_sec_headers(
            StatusCode::BAD_REQUEST,
            json!({
                "error": {
                    "code": "FORBIDDEN_ACTOR_FIELD",
                    "message": "caller-supplied actor field is forbidden",
                    "retryable": false
                }
            }),
        );
    }
    let body: DispatchRpcBody = match serde_json::from_value(raw) {
        Ok(b) => b,
        Err(_) => {
            return json_with_sec_headers(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": {
                        "code": "INVALID_REQUEST",
                        "message": "invalid rpc payload",
                        "retryable": false
                    }
                }),
            );
        }
    };

    let node_id_str = node_id.to_string();
    let idempotency_key = body
        .idempotency_key
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let op_id = Uuid::new_v4().to_string();
    let now_rfc = Utc::now().to_rfc3339();
    let now_unix = Utc::now().timestamp();
    let clean_approval = body
        .approval_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(t) => t,
        Err(_) => return auth_error_response(auth::AuthError::Unavailable),
    };

    let (node_name, target) = match approvals::load_node_target(&mut tx, node_id).await {
        Ok(v) => v,
        Err(e) => return auth_error_response(e),
    };
    let is_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM nodes WHERE id = ?")
            .bind(&node_id_str)
            .fetch_optional(&mut *tx)
            .await
            .ok()
            .flatten()
            .unwrap_or(false);
    if is_revoked {
        return json_with_sec_headers(
            StatusCode::CONFLICT,
            json!({
                "error": {
                    "code": "NODE_REVOKED",
                    "message": "node has been revoked",
                    "retryable": false
                }
            }),
        );
    }

    let action = policy::Action::DispatchRpc {
        method: body.method.clone(),
        params: body.params.clone(),
        dry_run: body.dry_run,
    };
    let decision = match policy::authorize(&ctx, &target, &action) {
        Ok(d) => d,
        Err(e) => {
            if approvals::audit_event(
                &mut tx,
                &ctx.actor,
                Some(&node_id_str),
                "rpc.denied",
                json!({ "method": body.method, "dry_run": body.dry_run }),
            )
            .await
            .is_err()
                || tx.commit().await.is_err()
            {
                return auth_error_response(auth::AuthError::Unavailable);
            }
            return auth_error_response(e);
        }
    };

    if decision == policy::Decision::RequireProdApproval {
        let Some(ref apr_id) = clean_approval else {
            if approvals::audit_event(
                &mut tx,
                &ctx.actor,
                Some(&node_id_str),
                "rpc.approval_required",
                json!({ "method": body.method }),
            )
            .await
            .is_err()
                || tx.commit().await.is_err()
            {
                return auth_error_response(auth::AuthError::Unavailable);
            }
            return json_with_sec_headers(
                StatusCode::PRECONDITION_REQUIRED,
                serde_json::to_value(RpcResponse::failure(
                    ErrorCode::ApprovalRequired,
                    "production mutation requires an approved single-use approval_id",
                    false,
                ))
                .expect("serialize"),
            );
        };
        let action_scope = policy::action_scope_for_rpc(&body.method, &body.params);
        let resource_id = policy::resource_id_for_rpc(&body.method, &body.params, &node_name);
        let expected_hash = policy::params_hash(&body.params);
        if let Err(err) = approvals::consume_approval_in_tx(
            &mut tx,
            &approvals::ApprovalBinding {
                approval_id: apr_id,
                node_id: &node_id_str,
                action_scope: &action_scope,
                resource_id: &resource_id,
                params_hash: &expected_hash,
                target_revision: target.revision,
                operation_id: &op_id,
            },
            now_unix,
        )
        .await
        {
            // Roll back partial approval consumption before auditing the denial on a fresh connection.
            let _ = tx.rollback().await;
            if approvals::audit_denial(
                &state,
                &ctx.actor,
                Some(&node_id_str),
                "approval.consume_denied",
                json!({
                    "approval_id": apr_id,
                    "method": body.method,
                    "code": err.code,
                }),
            )
            .await
            .is_err()
            {
                return auth_error_response(auth::AuthError::Unavailable);
            }
            let mut res = err.into_response();
            auth::security_headers(&mut res);
            return res;
        }
    }

    if sqlx::query(
        "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?)",
    )
    .bind(&op_id)
    .bind(&node_id_str)
    .bind(&ctx.actor)
    .bind(&body.method)
    .bind(&idempotency_key)
    .bind(if body.dry_run { 1i64 } else { 0i64 })
    .bind(&clean_approval)
    .bind(&now_rfc)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return json_with_sec_headers(
            StatusCode::CONFLICT,
            json!({
                "error": {
                    "code": "IDEMPOTENCY_CONFLICT",
                    "message": "duplicate idempotency_key or operation insert failed",
                    "retryable": false
                }
            }),
        );
    }

    if tx.commit().await.is_err() {
        return auth_error_response(auth::AuthError::Unavailable);
    }

    let rpc_req = RpcRequest {
        idempotency_key: idempotency_key.clone(),
        actor: ctx.actor.clone(),
        timeout_ms: body.timeout_ms,
        dry_run: body.dry_run,
        approval_id: clean_approval,
        params: body.params.clone(),
    };

    let (status, resp) = match state.hub.call_rpc(node_id, &body.method, rpc_req).await {
        Ok(r) => (StatusCode::OK, r),
        Err((code, r)) => (code, r),
    };

    let op_status = if resp.ok { "succeeded" } else { "failed" };
    let finished = Utc::now().to_rfc3339();
    let result_json = serde_json::to_string(&resp).unwrap_or_default();

    let mut fin_tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(t) => t,
        Err(_) => return auth_error_response(auth::AuthError::Unavailable),
    };
    if sqlx::query(
        "UPDATE operations SET status = ?, result_json = ?, finished_at = ? WHERE id = ?",
    )
    .bind(op_status)
    .bind(&result_json)
    .bind(&finished)
    .bind(&op_id)
    .execute(&mut *fin_tx)
    .await
    .is_err()
        || approvals::audit_event(
            &mut fin_tx,
            &ctx.actor,
            Some(&node_id_str),
            &format!("rpc.{}", body.method),
            json!({
                "op_id": op_id,
                "idempotency_key": idempotency_key,
                "dry_run": body.dry_run,
                "ok": resp.ok,
            }),
        )
        .await
        .is_err()
        || fin_tx.commit().await.is_err()
    {
        return auth_error_response(auth::AuthError::Unavailable);
    }

    json_with_sec_headers(status, serde_json::to_value(resp).expect("serialize"))
}

#[derive(Debug, Deserialize)]
struct TermWsQuery {
    token: Option<String>,
    approval_id: Option<String>,
}

async fn node_terminal_ws(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    AxumPath(node_id): AxumPath<Uuid>,
    headers: HeaderMap,
    Query(q): Query<TermWsQuery>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    // Reject query-string auth tokens unconditionally.
    if q.token.is_some() {
        return auth_error_response(auth::AuthError::Unauthorized);
    }
    let ctx = match auth::resolve(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return auth_error_response(e),
    };
    if let Err(e) = approvals::check_session_prefix(&ctx, orig_uri.path()) {
        return auth_error_response(e);
    }
    if ctx.kind != auth::AuthKind::Session {
        return auth_error_response(auth::AuthError::Forbidden);
    }
    if auth::single_header(&headers, "origin") != Some(state.public_origin.as_str()) {
        return auth_error_response(auth::AuthError::Forbidden);
    }
    let raw_token = match auth::session_token(&headers) {
        Ok(Some(t)) => t,
        _ => return auth_error_response(auth::AuthError::Unauthorized),
    };
    let session_hash = sha256_hex(raw_token.as_bytes());
    let user_id = match ctx.user_id.as_deref() {
        Some(u) => u.to_string(),
        None => return auth_error_response(auth::AuthError::Forbidden),
    };

    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(t) => t,
        Err(_) => return auth_error_response(auth::AuthError::Unavailable),
    };
    let allow_shell: bool =
        match sqlx::query_scalar("SELECT allow_shell = 1 FROM users WHERE id = ? AND active = 1")
            .bind(&user_id)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(Some(v)) => v,
            Ok(None) => return auth_error_response(auth::AuthError::Unauthorized),
            Err(_) => return auth_error_response(auth::AuthError::Unavailable),
        };
    if !allow_shell {
        return auth_error_response(auth::AuthError::Forbidden);
    }
    let (node_name, target) = match approvals::load_node_target(&mut tx, node_id).await {
        Ok(v) => v,
        Err(e) => return auth_error_response(e),
    };
    let term_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM nodes WHERE id = ?")
            .bind(node_id.to_string())
            .fetch_optional(&mut *tx)
            .await
            .ok()
            .flatten()
            .unwrap_or(false);
    if term_revoked {
        return auth_error_response(auth::AuthError::Conflict);
    }
    let decision = match policy::authorize(&ctx, &target, &policy::Action::OpenTerminal) {
        Ok(d) => d,
        Err(e) => return auth_error_response(e),
    };
    let clean_apr_id = q
        .approval_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if decision == policy::Decision::RequireProdApproval && clean_apr_id.is_none() {
        return json_with_sec_headers(
            StatusCode::PRECONDITION_REQUIRED,
            json!({
                "error": {
                    "code": "APPROVAL_REQUIRED",
                    "message": "production terminal requires approved approval_id",
                    "retryable": false
                }
            }),
        );
    }
    // Validate WS upgrade BEFORE consuming approval grant or recording terminal.open.
    let Ok(ws) = ws else {
        let _ = tx.rollback().await;
        return StatusCode::UPGRADE_REQUIRED.into_response();
    };

    if decision == policy::Decision::RequireProdApproval {
        let apr_id = clean_apr_id.expect("checked above");
        let op_id = Uuid::new_v4().to_string();
        let node_id_str = node_id.to_string();
        let empty_hash = policy::params_hash(&json!({}));
        let now_unix = Utc::now().timestamp();
        if let Err(err) = approvals::consume_approval_in_tx(
            &mut tx,
            &approvals::ApprovalBinding {
                approval_id: apr_id,
                node_id: &node_id_str,
                action_scope: "node.terminal",
                resource_id: &node_name,
                params_hash: &empty_hash,
                target_revision: target.revision,
                operation_id: &op_id,
            },
            now_unix,
        )
        .await
        {
            let _ = tx.rollback().await;
            if approvals::audit_denial(
                &state,
                &ctx.actor,
                Some(&node_id_str),
                "approval.consume_denied",
                json!({
                    "approval_id": apr_id,
                    "method": "node.terminal",
                    "code": err.code,
                }),
            )
            .await
            .is_err()
            {
                return auth_error_response(auth::AuthError::Unavailable);
            }
            let mut res = err.into_response();
            auth::security_headers(&mut res);
            return res;
        }
        if sqlx::query(
            "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at) VALUES (?, ?, ?, 'node.terminal', ?, 0, ?, 'running', ?)",
        )
        .bind(&op_id)
        .bind(&node_id_str)
        .bind(&ctx.actor)
        .bind(format!("term-{op_id}"))
        .bind(apr_id)
        .bind(Utc::now().to_rfc3339())
        .execute(&mut *tx)
        .await
        .is_err()
        {
            return auth_error_response(auth::AuthError::Unavailable);
        }
    }
    if approvals::audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id.to_string()),
        "terminal.open",
        json!({ "env": target.env }),
    )
    .await
    .is_err()
        || tx.commit().await.is_err()
    {
        return auth_error_response(auth::AuthError::Unavailable);
    }
    let expected_role = ctx.role.clone();
    ws.max_message_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| {
            handle_terminal_bridge(socket, state, node_id, session_hash, expected_role)
        })
}

async fn handle_terminal_bridge(
    socket: WebSocket,
    state: AppState,
    node_id: Uuid,
    session_hash: String,
    expected_role: String,
) {
    let channel_id = Uuid::new_v4();
    let (mut client_tx, mut client_rx) = socket.split();
    let (agent_to_client_tx, mut agent_to_client_rx) = mpsc::channel::<Envelope>(128);
    let mut close_rx = state
        .hub
        .register_node_stream(node_id, channel_id, agent_to_client_tx)
        .await;

    let open_env = Envelope::new(
        FrameKind::Stream,
        "term.open",
        serde_json::to_value(TermOpen {
            channel_id,
            cols: 80,
            rows: 24,
        })
        .expect("serialize term.open"),
    );
    if state.hub.send_to_agent(node_id, open_env).await.is_err() {
        let _ = client_tx
            .send(Message::Text(
                serde_json::to_string(&Envelope::new(
                    FrameKind::Stream,
                    "term.close",
                    serde_json::to_value(TermClose {
                        channel_id,
                        reason: Some("agent offline".into()),
                    })
                    .unwrap_or_default(),
                ))
                .unwrap_or_default()
                .into(),
            ))
            .await;
        state.hub.unregister_stream(channel_id).await;
        return;
    }

    let writer = tokio::spawn(async move {
        while let Some(env) = agent_to_client_rx.recv().await {
            let txt = serde_json::to_string(&env).unwrap_or_default();
            if client_tx.send(Message::Text(txt.into())).await.is_err() {
                break;
            }
            if env.msg_type == "term.close" {
                break;
            }
        }
    });

    let mut recheck = tokio::time::interval(std::time::Duration::from_secs(30));
    recheck.tick().await;
    loop {
        tokio::select! {
            _ = close_rx.changed() => {
                break;
            }
            _ = recheck.tick() => {
                let Ok(mut conn) = state.db.acquire().await else { break };
                let ok = matches!(
                    auth::live_session(&mut conn, &session_hash).await,
                    Ok(s) if s.user.allow_shell && s.user.role == expected_role
                );
                if !ok {
                    break;
                }
            }
            next_msg = client_rx.next() => {
                let Some(Ok(msg)) = next_msg else { break };
                let Message::Text(txt) = msg else { continue };
                let Ok(mut env) = serde_json::from_str::<Envelope>(&txt) else {
                    continue;
                };
                if env.kind != FrameKind::Stream {
                    continue;
                }
                // Always stamp server-assigned channel_id so client cannot hijack another stream.
                if let Some(obj) = env.payload.as_object_mut() {
                    obj.insert("channel_id".into(), json!(channel_id));
                }
                if state.hub.send_to_agent(node_id, env).await.is_err() {
                    break;
                }
            }
        }
    }

    let _ = state
        .hub
        .send_to_agent(
            node_id,
            Envelope::new(
                FrameKind::Stream,
                "term.close",
                serde_json::to_value(TermClose {
                    channel_id,
                    reason: Some("client disconnected".into()),
                })
                .unwrap_or_default(),
            ),
        )
        .await;
    writer.abort();
    state.hub.unregister_stream(channel_id).await;
}

#[derive(Debug, Deserialize)]
struct LintComposeBody {
    yaml: String,
}

async fn lint_compose_endpoint(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<LintComposeBody>,
) -> Response {
    let (ctx, _) = match approvals::resolve_for_request(
        &state,
        &headers,
        orig_uri.path(),
        &Method::POST,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return auth_error_response(e),
    };
    if let Err(e) = policy::authorize(
        &ctx,
        &policy::Target {
            kind: policy::TargetKind::Fleet,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &policy::Action::ComposeLint,
    ) {
        return auth_error_response(e);
    }
    let report = lint_compose_yaml(&body.yaml);
    json_with_sec_headers(
        StatusCode::OK,
        serde_json::to_value(report).unwrap_or_default(),
    )
}

#[derive(Debug, Deserialize)]
struct LogsWsQuery {
    token: Option<String>,
    source: String,
    target: String,
    #[serde(default = "default_ws_tail")]
    tail: u32,
}

fn default_ws_tail() -> u32 {
    100
}

async fn node_logs_ws(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    AxumPath(node_id): AxumPath<Uuid>,
    headers: HeaderMap,
    Query(q): Query<LogsWsQuery>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    // Reject query-string auth tokens unconditionally.
    if q.token.is_some() {
        return auth_error_response(auth::AuthError::Unauthorized);
    }
    let ctx = match auth::resolve(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return auth_error_response(e),
    };
    if let Err(e) = approvals::check_session_prefix(&ctx, orig_uri.path()) {
        return auth_error_response(e);
    }
    if ctx.kind == auth::AuthKind::Session
        && auth::single_header(&headers, "origin") != Some(state.public_origin.as_str())
    {
        return auth_error_response(auth::AuthError::Forbidden);
    }
    if !matches!(q.source.as_str(), "docker" | "systemd") || !is_valid_safe_name(&q.target) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let target = {
        let Ok(mut conn) = state.db.acquire().await else {
            return auth_error_response(auth::AuthError::Unavailable);
        };
        let t = match approvals::load_node_target(&mut conn, node_id).await {
            Ok((_, t)) => t,
            Err(e) => return auth_error_response(e),
        };
        let is_revoked: bool =
            sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM nodes WHERE id = ?")
                .bind(node_id.to_string())
                .fetch_optional(&mut *conn)
                .await
                .ok()
                .flatten()
                .unwrap_or(false);
        if is_revoked {
            return auth_error_response(auth::AuthError::Conflict);
        }
        t
    };
    if let Err(e) = policy::authorize(&ctx, &target, &policy::Action::ReadLogs) {
        return auth_error_response(e);
    }
    let session_guard = if ctx.kind == auth::AuthKind::Session {
        let Ok(Some(raw_tok)) = auth::session_token(&headers) else {
            return auth_error_response(auth::AuthError::Unauthorized);
        };
        Some((sha256_hex(raw_tok.as_bytes()), ctx.role.clone()))
    } else {
        None
    };
    let Ok(ws) = ws else {
        return StatusCode::UPGRADE_REQUIRED.into_response();
    };
    ws.max_message_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| {
            handle_logs_bridge_with_interval(
                socket,
                state,
                node_id,
                q.source,
                q.target,
                q.tail,
                session_guard,
                std::time::Duration::from_secs(30),
            )
        })
}

#[allow(clippy::too_many_arguments)]
async fn handle_logs_bridge_with_interval(
    socket: WebSocket,
    state: AppState,
    node_id: Uuid,
    source: String,
    target: String,
    tail: u32,
    session_guard: Option<(String, String)>,
    recheck_every: std::time::Duration,
) {
    let channel_id = Uuid::new_v4();
    let (mut client_tx, mut client_rx) = socket.split();
    let (agent_to_client_tx, mut agent_to_client_rx) = mpsc::channel::<Envelope>(128);
    let mut close_rx = state
        .hub
        .register_node_stream(node_id, channel_id, agent_to_client_tx)
        .await;

    let sub_env = Envelope::new(
        FrameKind::Stream,
        "logs.subscribe",
        serde_json::to_value(LogsSubscribe {
            channel_id,
            source,
            target,
            tail,
        })
        .unwrap_or_default(),
    );
    if state.hub.send_to_agent(node_id, sub_env).await.is_err() {
        state.hub.unregister_stream(channel_id).await;
        return;
    }

    let writer = tokio::spawn(async move {
        while let Some(env) = agent_to_client_rx.recv().await {
            let txt = serde_json::to_string(&env).unwrap_or_default();
            if client_tx.send(Message::Text(txt.into())).await.is_err() {
                break;
            }
        }
    });

    let mut recheck = tokio::time::interval(recheck_every);
    recheck.tick().await;
    loop {
        tokio::select! {
            _ = close_rx.changed() => {
                break;
            }
            _ = recheck.tick(), if session_guard.is_some() => {
                let (sess_hash, expected_role) = session_guard.as_ref().expect("guard");
                let Ok(mut conn) = state.db.acquire().await else { break };
                let ok = matches!(
                    auth::live_session(&mut conn, sess_hash).await,
                    Ok(s) if auth::role_rank(&s.user.role) >= 2 && s.user.role == *expected_role
                );
                if !ok {
                    break;
                }
            }
            next_msg = client_rx.next() => {
                match next_msg {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    let _ = state
        .hub
        .send_to_agent(
            node_id,
            Envelope::new(
                FrameKind::Stream,
                "logs.unsubscribe",
                serde_json::to_value(LogsUnsubscribe { channel_id }).unwrap_or_default(),
            ),
        )
        .await;
    writer.abort();
    state.hub.unregister_stream(channel_id).await;
}

#[derive(Debug, Deserialize)]
struct CreateBackupScheduleBody {
    node_id: Uuid,
    name: String,
    interval_secs: i64,
    params: serde_json::Value,
    #[serde(default)]
    approval_id: Option<String>,
}

async fn create_backup_schedule(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<CreateBackupScheduleBody>,
) -> Response {
    let (ctx, _) = match approvals::resolve_for_request(
        &state,
        &headers,
        orig_uri.path(),
        &Method::POST,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return auth_error_response(e),
    };
    if body.name.trim().is_empty() || body.interval_secs < 300 {
        return json_with_sec_headers(
            StatusCode::BAD_REQUEST,
            json!({ "error": "name required and interval_secs must be >= 300" }),
        );
    }
    let id = Uuid::new_v4().to_string();
    let op_id = Uuid::new_v4().to_string();
    let now = Utc::now();
    let now_unix = now.timestamp();
    let next_run = (now + Duration::seconds(body.interval_secs)).to_rfc3339();
    let node_id_str = body.node_id.to_string();

    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(t) => t,
        Err(_) => return auth_error_response(auth::AuthError::Unavailable),
    };
    let (node_name, target) = match approvals::load_node_target(&mut tx, body.node_id).await {
        Ok(v) => v,
        Err(e) => return auth_error_response(e),
    };
    let decision = match policy::authorize(&ctx, &target, &policy::Action::CreateBackupSchedule) {
        Ok(d) => d,
        Err(e) => return auth_error_response(e),
    };
    let clean_approval = body
        .approval_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if decision == policy::Decision::RequireProdApproval {
        let Some(ref apr_id) = clean_approval else {
            return json_with_sec_headers(
                StatusCode::PRECONDITION_REQUIRED,
                json!({
                    "error": {
                        "code": "APPROVAL_REQUIRED",
                        "message": "production backup schedule requires approval_id",
                        "retryable": false
                    }
                }),
            );
        };
        let resource_id = policy::resource_id_for_rpc("backup.run", &body.params, &node_name);
        let schedule_payload =
            policy::backup_schedule_hash_payload(&body.name, body.interval_secs, &body.params);
        let expected_hash = policy::params_hash(&schedule_payload);
        if let Err(err) = approvals::consume_approval_in_tx(
            &mut tx,
            &approvals::ApprovalBinding {
                approval_id: apr_id,
                node_id: &node_id_str,
                action_scope: "backup.schedule",
                resource_id: &resource_id,
                params_hash: &expected_hash,
                target_revision: target.revision,
                operation_id: &op_id,
            },
            now_unix,
        )
        .await
        {
            let _ = tx.rollback().await;
            if approvals::audit_denial(
                &state,
                &ctx.actor,
                Some(&node_id_str),
                "approval.consume_denied",
                json!({
                    "approval_id": apr_id,
                    "method": "backup.schedule",
                    "code": err.code,
                }),
            )
            .await
            .is_err()
            {
                return auth_error_response(auth::AuthError::Unavailable);
            }
            let mut res = err.into_response();
            auth::security_headers(&mut res);
            return res;
        }
    }

    if sqlx::query(
        "INSERT INTO backup_schedules (id, node_id, name, interval_secs, params_json, enabled, next_run_at, created_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
    )
    .bind(&id)
    .bind(&node_id_str)
    .bind(body.name.trim())
    .bind(body.interval_secs)
    .bind(body.params.to_string())
    .bind(&next_run)
    .bind(now.to_rfc3339())
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return json_with_sec_headers(
            StatusCode::BAD_REQUEST,
            json!({ "error": "failed creating backup schedule (verify node_id)" }),
        );
    }
    if sqlx::query(
        "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at, finished_at) VALUES (?, ?, ?, 'backup.schedule', ?, 0, ?, 'succeeded', ?, ?)",
    )
    .bind(&op_id)
    .bind(&node_id_str)
    .bind(&ctx.actor)
    .bind(format!("sched-create-{id}"))
    .bind(&clean_approval)
    .bind(now.to_rfc3339())
    .bind(now.to_rfc3339())
    .execute(&mut *tx)
    .await
    .is_err()
        || approvals::audit_event(
            &mut tx,
            &ctx.actor,
            Some(&node_id_str),
            "backup.schedule.create",
            json!({ "schedule_id": id, "name": body.name.trim() }),
        )
        .await
        .is_err()
        || tx.commit().await.is_err()
    {
        return auth_error_response(auth::AuthError::Unavailable);
    }
    json_with_sec_headers(
        StatusCode::CREATED,
        json!({ "id": id, "next_run_at": next_run }),
    )
}

async fn list_backup_schedules(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let (ctx, _) =
        match approvals::resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await
        {
            Ok(v) => v,
            Err(e) => return auth_error_response(e),
        };
    if let Err(e) = policy::authorize(
        &ctx,
        &policy::Target {
            kind: policy::TargetKind::BackupSchedule,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &policy::Action::ReadBackups,
    ) {
        return auth_error_response(e);
    }
    let rows = sqlx::query(
        "SELECT id, node_id, name, interval_secs, params_json, enabled, last_run_at, last_status, next_run_at FROM backup_schedules ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "node_id": r.get::<String, _>("node_id"),
                "name": r.get::<String, _>("name"),
                "interval_secs": r.get::<i64, _>("interval_secs"),
                "params": serde_json::from_str::<serde_json::Value>(r.get("params_json"))
                    .map(|v| approvals::sanitize_json_summary(&v))
                    .unwrap_or(json!({})),
                "enabled": r.get::<i64, _>("enabled") == 1,
                "last_run_at": r.get::<Option<String>, _>("last_run_at"),
                "last_status": r.get::<Option<String>, _>("last_status"),
                "next_run_at": r.get::<String, _>("next_run_at"),
            })
        })
        .collect();
    json_with_sec_headers(StatusCode::OK, json!({ "schedules": items }))
}

pub fn spawn_backup_scheduler(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            tick.tick().await;
            let now_str = Utc::now().to_rfc3339();
            let due = sqlx::query(
                "SELECT id, node_id, interval_secs, params_json FROM backup_schedules WHERE enabled = 1 AND next_run_at <= ?",
            )
            .bind(&now_str)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();

            for r in due {
                let id: String = r.get("id");
                let node_str: String = r.get("node_id");
                let interval_secs: i64 = r.get("interval_secs");
                let params: serde_json::Value =
                    serde_json::from_str(r.get("params_json")).unwrap_or(json!({}));
                let Ok(node_id) = Uuid::parse_str(&node_str) else {
                    continue;
                };
                let req = RpcRequest {
                    idempotency_key: format!("sched-{id}-{}", Utc::now().timestamp()),
                    actor: "scheduler".into(),
                    timeout_ms: 55_000,
                    dry_run: false,
                    approval_id: None,
                    params,
                };
                let status = match state.hub.call_rpc(node_id, "backup.run", req).await {
                    Ok(resp) if resp.ok => "succeeded",
                    _ => "failed",
                };
                let next_run =
                    (Utc::now() + Duration::seconds(interval_secs.max(300))).to_rfc3339();
                let _ = sqlx::query(
                    "UPDATE backup_schedules SET last_run_at = ?, last_status = ?, next_run_at = ? WHERE id = ?",
                )
                .bind(Utc::now().to_rfc3339())
                .bind(status)
                .bind(&next_run)
                .bind(&id)
                .execute(&state.db)
                .await;
            }
        }
    });
}

async fn enroll_agent(
    State(state): State<AppState>,
    Json(req): Json<EnrollRequest>,
) -> impl IntoResponse {
    let pk_bytes = match B64.decode(&req.public_key_b64) {
        Ok(b) if b.len() == 32 => b,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid ed25519 public key" })),
            );
        }
    };
    let pk_arr: [u8; 32] = match pk_bytes.try_into() {
        Ok(a) => a,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid ed25519 public key" })),
            );
        }
    };
    if VerifyingKey::from_bytes(&pk_arr).is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid ed25519 public key" })),
        );
    }

    let token_hash = sha256_hex(req.enrollment_token.as_bytes());
    let now_str = Utc::now().to_rfc3339();

    let mut tx = match state.db.begin().await {
        Ok(t) => t,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db transaction failed" })),
            );
        }
    };

    let row = match sqlx::query(
        "SELECT id, node_id, expires_at, used_at FROM enrollment_tokens WHERE token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid enrollment token" })),
            );
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db lookup failed" })),
            );
        }
    };

    let used_at: Option<String> = row.get("used_at");
    let expires_at: String = row.get("expires_at");
    if used_at.is_some() || expires_at < now_str {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "enrollment token expired or already used" })),
        );
    }

    let token_id: String = row.get("id");
    let node_id_str: String = row.get("node_id");
    let node_id = match Uuid::parse_str(&node_id_str) {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "corrupt node_id" })),
            );
        }
    };

    if sqlx::query("UPDATE enrollment_tokens SET used_at = ? WHERE id = ?")
        .bind(&now_str)
        .bind(&token_id)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to consume token" })),
        );
    }

    let enrolled_rows = sqlx::query(
        "UPDATE nodes SET public_key_ed25519 = ?, agent_version = ?, status = 'enrolled', last_seen_at = ? WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(&req.public_key_b64)
    .bind(&req.agent_version)
    .bind(&now_str)
    .bind(&node_id_str)
    .execute(&mut *tx)
    .await;
    if !matches!(enrolled_rows, Ok(r) if r.rows_affected() == 1) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to update node" })),
        );
    }

    let _ = sqlx::query(
        "INSERT INTO audit_logs (id, actor, node_id, action, metadata_json, created_at) VALUES (?, 'agent', ?, 'agent.enrolled', ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&node_id_str)
    .bind(json!({ "hostname": req.hostname, "os": req.os, "arch": req.arch }).to_string())
    .bind(&now_str)
    .execute(&mut *tx)
    .await;

    if tx.commit().await.is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "commit failed" })),
        );
    }

    (
        StatusCode::OK,
        Json(serde_json::to_value(EnrollResponse { node_id }).expect("serialize")),
    )
}

async fn agent_ws(ws: WebSocketUpgrade, State(state): State<AppState>) -> impl IntoResponse {
    ws.max_message_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| handle_agent_socket(socket, state))
}

async fn handle_agent_socket(socket: WebSocket, state: AppState) {
    let (mut ws_tx, mut ws_rx) = socket.split();

    let nonce_b64 = generate_nonce_b64();
    let server_time_unix = Utc::now().timestamp();
    let challenge_env = Envelope::new(
        FrameKind::Req,
        "auth.challenge",
        serde_json::to_value(AuthChallenge {
            nonce_b64: nonce_b64.clone(),
            server_time_unix,
        })
        .expect("serialize challenge"),
    );

    if ws_tx
        .send(Message::Text(
            serde_json::to_string(&challenge_env)
                .expect("serialize")
                .into(),
        ))
        .await
        .is_err()
    {
        return;
    }

    let prove_msg = match ws_rx.next().await {
        Some(Ok(Message::Text(txt))) => txt,
        _ => return,
    };

    let prove_env = match serde_json::from_str::<Envelope>(&prove_msg) {
        Ok(e) if e.msg_type == "auth.prove" => e,
        _ => return,
    };
    let prove: AuthProve = match serde_json::from_value(prove_env.payload) {
        Ok(p) => p,
        Err(_) => return,
    };

    let node_id_str = prove.node_id.to_string();
    let pk_b64: String = match sqlx::query_scalar(
        "SELECT public_key_ed25519 FROM nodes WHERE id = ? AND public_key_ed25519 IS NOT NULL AND revoked_at IS NULL",
    )
    .bind(&node_id_str)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(pk)) => pk,
        _ => return,
    };

    if verify_challenge(
        &pk_b64,
        &nonce_b64,
        prove.node_id,
        server_time_unix,
        Utc::now().timestamp(),
        &prove.signature_b64,
    )
    .is_err()
    {
        return;
    }

    // Atomic guard against concurrent revoke during challenge verification.
    let marked = sqlx::query(
        "UPDATE nodes SET status = 'online', last_seen_at = ? WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(Utc::now().to_rfc3339())
    .bind(&node_id_str)
    .execute(&state.db)
    .await;
    if !matches!(marked, Ok(r) if r.rows_affected() == 1) {
        return;
    }

    let ok_env = Envelope::new(FrameKind::Res, "auth.ok", json!({ "ok": true }));
    if ws_tx
        .send(Message::Text(
            serde_json::to_string(&ok_env).expect("serialize").into(),
        ))
        .await
        .is_err()
    {
        return;
    }

    let (out_tx, mut out_rx) = mpsc::channel::<Envelope>(64);
    let (conn_gen, mut close_rx) = state.hub.register_socket(prove.node_id, out_tx).await;
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Message>(16);

    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(env) = out_rx.recv() => {
                    let txt = serde_json::to_string(&env).expect("serialize outbound");
                    if ws_tx.send(Message::Text(txt.into())).await.is_err() {
                        break;
                    }
                }
                Some(ctrl) = ctrl_rx.recv() => {
                    let is_close = matches!(ctrl, Message::Close(_));
                    if ws_tx.send(ctrl).await.is_err() || is_close {
                        break;
                    }
                }
                else => break,
            }
        }
    });

    // WS ping/pong independent of agent metrics_interval_secs (§4.3).
    let mut ping_interval = tokio::time::interval(std::time::Duration::from_secs(20));
    ping_interval.tick().await;
    let mut last_pong = tokio::time::Instant::now();

    loop {
        tokio::select! {
            _ = close_rx.changed() => {
                let _ = ctrl_tx.send(Message::Close(None)).await;
                break;
            }
            _ = ping_interval.tick() => {
                if last_pong.elapsed() > std::time::Duration::from_secs(75) {
                    let _ = ctrl_tx.send(Message::Close(None)).await;
                    break;
                }
                if ctrl_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            next = ws_rx.next() => {
                let Some(Ok(msg)) = next else { break };
                match msg {
                    Message::Pong(_) => {
                        last_pong = tokio::time::Instant::now();
                    }
                    Message::Ping(payload) => {
                        last_pong = tokio::time::Instant::now();
                        let _ = ctrl_tx.send(Message::Pong(payload)).await;
                    }
                    Message::Close(_) => break,
                    Message::Text(txt) => {
                        let Ok(env) = serde_json::from_str::<Envelope>(&txt) else {
                            continue;
                        };
                        if !state.hub.is_current_gen(prove.node_id, conn_gen).await {
                            break;
                        }
                        let now_dt = Utc::now();
                        let now = now_dt.to_rfc3339();
                        let now_unix = now_dt.timestamp();
                        match env.kind {
                            FrameKind::Event => match env.msg_type.as_str() {
                                "agent.hello" => {
                                    if let Ok(hello) = serde_json::from_value::<AgentHello>(env.payload) {
                                        let interval_i64 = hello
                                            .metrics_interval_secs
                                            .and_then(|v| i64::try_from(v).ok())
                                            .filter(|v| *v > 0);
                                        let _ = sqlx::query(
                                            "UPDATE nodes SET agent_version = ?, capabilities_json = ?, detected_modules_json = ?, features_json = ?, metrics_interval_secs = ?, status = 'online', last_seen_at = ? WHERE id = ? AND revoked_at IS NULL",
                                        )
                                        .bind(&hello.agent_version)
                                        .bind(serde_json::to_string(&hello.capabilities).unwrap_or_default())
                                        .bind(serde_json::to_string(&hello.detected_modules).unwrap_or_default())
                                        .bind(serde_json::to_string(&hello.features).unwrap_or_default())
                                        .bind(interval_i64)
                                        .bind(&now)
                                        .bind(&node_id_str)
                                        .execute(&state.db)
                                        .await;
                                        let st_clone = state.clone();
                                        tokio::spawn(async move {
                                            jobs::reconcile_and_dispatch_at(&st_clone, now_unix).await;
                                        });
                                    }
                                }
                                "job.progress" => {
                                    if let Ok(ev) = serde_json::from_value::<JobProgressEvent>(env.payload) {
                                        jobs::handle_job_progress(&state, prove.node_id, ev, now_unix).await;
                                    }
                                }
                                "job.result" => {
                                    if let Ok(ev) = serde_json::from_value::<JobResultEvent>(env.payload) {
                                        jobs::handle_job_result(&state, prove.node_id, ev, now_unix).await;
                                    }
                                }
                                "metrics.tick" => {
                                    if let Ok(tick) = serde_json::from_value::<MetricsTick>(env.payload) {
                                        let upd = sqlx::query(
                                            "UPDATE nodes SET last_metrics_json = ?, status = 'online', last_seen_at = ? WHERE id = ? AND revoked_at IS NULL",
                                        )
                                        .bind(serde_json::to_string(&tick).unwrap_or_default())
                                        .bind(&now)
                                        .bind(&node_id_str)
                                        .execute(&state.db)
                                        .await;
                                        if matches!(upd, Ok(r) if r.rows_affected() == 1) {
                                            let _ = fleet::record_metrics_sample(
                                                &state.db,
                                                &node_id_str,
                                                &tick,
                                                now_unix,
                                            )
                                            .await;
                                        }
                                    }
                                }
                                _ => {}
                            },
                            FrameKind::Res => {
                                if let Ok(resp) = serde_json::from_value::<RpcResponse>(env.payload) {
                                    state.hub.resolve_rpc(env.id, resp).await;
                                }
                            }
                            FrameKind::Stream => {
                                state.hub.forward_stream_from_agent(env).await;
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    drop(ctrl_tx);
    let _ = tokio::time::timeout(std::time::Duration::from_millis(250), writer).await;
    if state
        .hub
        .unregister_if_current(prove.node_id, conn_gen)
        .await
    {
        let now_dt = Utc::now();
        let _ = sqlx::query(
            "UPDATE nodes SET status = 'offline', last_seen_at = ? WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(now_dt.to_rfc3339())
        .bind(&node_id_str)
        .execute(&state.db)
        .await;
        let _ = jobs::on_agent_disconnected(&state.db, prove.node_id, now_dt.timestamp()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use ed25519_dalek::SigningKey;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn single_use_enrollment_binds_ed25519_key_and_rejects_reuse() {
        let db = init_db("sqlite::memory:").await.expect("init db");
        let app = build_router(AppState::new(db, "adm_9xP2mV7qR4tN8wK1zB6cF3yH".into()));

        // Create node via admin endpoint
        let create_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/nodes")
                    .header("authorization", "Bearer adm_9xP2mV7qR4tN8wK1zB6cF3yH")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"vps-1","env":"prod"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED);
        let created: serde_json::Value =
            serde_json::from_slice(&create_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let node_id = Uuid::parse_str(created["node_id"].as_str().unwrap()).unwrap();
        let raw_token = created["enrollment_token"].as_str().unwrap().to_string();

        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
        let body = serde_json::to_string(&EnrollRequest {
            enrollment_token: raw_token,
            public_key_b64: pk_b64,
            hostname: "vps-1".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            agent_version: "0.1.0".into(),
        })
        .unwrap();

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/enroll")
                    .header("content-type", "application/json")
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let parsed: EnrollResponse =
            serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(parsed.node_id, node_id);

        // Reuse rejected
        let res2 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/enroll")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res2.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn logs_bridge_closes_and_unsubscribes_on_revoke_or_demotion() {
        use tokio_tungstenite::connect_async;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let db = init_db("sqlite::memory:").await.expect("init db");
        let state = AppState::new(db.clone(), "adm_9xP2mV7qR4tN8wK1zB6cF3yH".into())
            .with_browser_config("http://127.0.0.1".into(), Vec::new());

        let node_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO nodes (id, name, env, created_at) VALUES (?, 'dev-log', 'dev', ?)",
        )
        .bind(node_id.to_string())
        .bind(Utc::now().to_rfc3339())
        .execute(&db)
        .await
        .unwrap();

        let (agent_tx, mut agent_rx) = mpsc::channel::<Envelope>(16);
        state.hub.register(node_id, agent_tx).await;

        let user_id = Uuid::new_v4().to_string();
        let raw_sess = generate_nonce_b64();
        let sess_hash = sha256_hex(raw_sess.as_bytes());
        let now_u = Utc::now().timestamp();
        sqlx::query("INSERT INTO users (id, name, email, role, active) VALUES (?, 'Op', 'op@example.com', 'operator', 1)")
            .bind(&user_id)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO user_sessions (id, token_hash, user_id, credential_revision, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, 1, ?, ?, ?)")
            .bind(Uuid::new_v4().to_string())
            .bind(&sess_hash)
            .bind(&user_id)
            .bind(now_u)
            .bind(now_u)
            .bind(now_u + 3600)
            .execute(&db)
            .await
            .unwrap();

        let st = state.clone();
        let guard_hash = sess_hash.clone();
        let router = Router::new().route(
            "/logs",
            get(move |ws: WebSocketUpgrade| {
                let s = st.clone();
                let h = guard_hash.clone();
                async move {
                    ws.on_upgrade(move |socket| {
                        handle_logs_bridge_with_interval(
                            socket,
                            s,
                            node_id,
                            "docker".into(),
                            "web".into(),
                            10,
                            Some((h, "operator".into())),
                            std::time::Duration::from_millis(50),
                        )
                    })
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let req = format!("ws://{addr}/logs").into_client_request().unwrap();
        let (_ws, _) = connect_async(req).await.expect("connect");

        let sub = tokio::time::timeout(std::time::Duration::from_secs(2), agent_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sub.msg_type, "logs.subscribe");

        // Demote operator -> viewer (triggers credential_revision bump & session revoke)
        sqlx::query("UPDATE users SET role = 'viewer' WHERE id = ?")
            .bind(&user_id)
            .execute(&db)
            .await
            .unwrap();

        let unsub = tokio::time::timeout(std::time::Duration::from_secs(2), agent_rx.recv())
            .await
            .expect("expected logs.unsubscribe after demotion")
            .unwrap();
        assert_eq!(unsub.msg_type, "logs.unsubscribe");

        srv.abort();
    }
}
