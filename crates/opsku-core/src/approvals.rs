use crate::{
    AppState,
    auth::{
        self, AuthContext, AuthError, AuthKind, Session, live_session, require_step_up,
        security_headers, single_header, write_token_hash,
    },
    policy::{
        Action, Decision, Target, TargetKind, action_scope_for_rpc, authorize,
        backup_schedule_hash_payload, params_hash, resource_id_for_rpc,
    },
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, OriginalUri, Path, Query, Request, State},
    http::{HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::{Row, SqliteConnection};
use uuid::Uuid;

const ACTION_REQUEST_TTL_SECS: i64 = 86_400; // 24h
const APPROVAL_TTL_SECS: i64 = 300; // 5m
const DEFAULT_PAGE_LIMIT: i64 = 50;
const MAX_PAGE_LIMIT: i64 = 200;

#[derive(Debug)]
pub struct PolicyError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retryable: bool,
}

impl PolicyError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retryable: false,
        }
    }
}

impl From<AuthError> for PolicyError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::Invalid => Self::new(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                "invalid request",
            ),
            AuthError::UnsupportedMedia => Self::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "UNSUPPORTED_MEDIA",
                "expected JSON",
            ),
            AuthError::Unauthorized => {
                Self::new(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "unauthorized")
            }
            AuthError::Forbidden => Self::new(StatusCode::FORBIDDEN, "FORBIDDEN", "forbidden"),
            AuthError::Initialized => Self::new(
                StatusCode::CONFLICT,
                "ALREADY_INITIALIZED",
                "already initialized",
            ),
            AuthError::Conflict => Self::new(StatusCode::CONFLICT, "CONFLICT", "conflict"),
            AuthError::NotFound => Self::new(StatusCode::NOT_FOUND, "NOT_FOUND", "not found"),
            AuthError::Limited(_) => Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                "rate limited",
            ),
            AuthError::Unavailable => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "UNAVAILABLE",
                "service unavailable",
            ),
        }
    }
}

impl From<sqlx::Error> for PolicyError {
    fn from(err: sqlx::Error) -> Self {
        AuthError::from(err).into()
    }
}

impl IntoResponse for PolicyError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "error": {
                    "code": self.code,
                    "message": self.message,
                    "retryable": self.retryable
                }
            })),
        )
            .into_response()
    }
}

pub(crate) fn routes(state: AppState) -> Router {
    Router::new()
        .route(
            "/action-requests",
            get(list_action_requests).post(create_action_request),
        )
        .route("/action-requests/{id}/reject", post(reject_action_request))
        .route("/approvals", post(create_approval))
        .route("/audit-logs", get(list_audit_logs))
        .route("/operations", get(list_operations))
        .layer(DefaultBodyLimit::max(65_536))
        .layer(middleware::from_fn(apply_security_headers))
        .with_state(state)
}

pub(crate) async fn apply_security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    security_headers(&mut res);
    res
}

pub(crate) fn check_session_prefix(ctx: &AuthContext, orig_path: &str) -> Result<(), AuthError> {
    if ctx.kind == AuthKind::Session && !orig_path.starts_with("/opsku/") {
        return Err(AuthError::Unauthorized);
    }
    Ok(())
}

pub(crate) fn enforce_session_write_guards(
    state: &AppState,
    ctx: &AuthContext,
    headers: &HeaderMap,
) -> Result<Option<String>, AuthError> {
    if ctx.kind != AuthKind::Session {
        return Ok(None);
    }
    if single_header(headers, "origin") != Some(state.public_origin.as_str()) {
        return Err(AuthError::Forbidden);
    }
    Ok(Some(write_token_hash(headers)?))
}

pub(crate) async fn resolve_for_request(
    state: &AppState,
    headers: &HeaderMap,
    orig_path: &str,
    method: &Method,
) -> Result<(AuthContext, Option<String>), AuthError> {
    let ctx = auth::resolve(state, headers).await?;
    check_session_prefix(&ctx, orig_path)?;
    let session_hash = if matches!(
        *method,
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    ) {
        enforce_session_write_guards(state, &ctx, headers)?
    } else {
        None
    };
    Ok((ctx, session_hash))
}

pub(crate) async fn audit_event(
    conn: &mut SqliteConnection,
    actor: &str,
    node_id: Option<&str>,
    action: &str,
    metadata: Value,
) -> Result<(), AuthError> {
    sqlx::query(
        "INSERT INTO audit_logs (id, actor, node_id, action, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(actor)
    .bind(node_id)
    .bind(action)
    .bind(sanitize_json_summary(&metadata).to_string())
    .bind(Utc::now().to_rfc3339())
    .execute(conn)
    .await?;
    Ok(())
}

pub(crate) async fn audit_denial(
    state: &AppState,
    actor: &str,
    node_id: Option<&str>,
    action: &str,
    metadata: Value,
) -> Result<(), AuthError> {
    let mut conn = state.db.acquire().await?;
    audit_event(&mut conn, actor, node_id, action, metadata).await
}

fn is_sensitive_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    k.contains("password")
        || k.contains("secret")
        || k.contains("token")
        || k.contains("api_key")
        || k.contains("apikey")
        || k.contains("hash")
        || k.contains("seed")
        || k.contains("credential")
        || k.contains("authorization")
        || k.contains("cookie")
        || k == "env_vars"
        || k == "private_key"
}

pub(crate) fn sanitize_json_summary(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) {
                    out.insert(k.clone(), Value::String("[REDACTED]".into()));
                } else {
                    out.insert(k.clone(), sanitize_json_summary(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sanitize_json_summary).collect()),
        other => other.clone(),
    }
}

pub(crate) async fn load_node_target(
    conn: &mut SqliteConnection,
    node_id: Uuid,
) -> Result<(String, Target), AuthError> {
    let node_id_str = node_id.to_string();
    let row = sqlx::query(
        "SELECT n.name, n.env, COALESCE(r.revision, 1) AS revision
         FROM nodes n
         LEFT JOIN node_revisions r ON r.node_id = n.id
         WHERE n.id = ?",
    )
    .bind(&node_id_str)
    .fetch_optional(conn)
    .await?
    .ok_or(AuthError::NotFound)?;
    let name: String = row.get("name");
    let env: String = row.get("env");
    let revision: i64 = row.get("revision");
    Ok((
        name,
        Target {
            kind: TargetKind::Node,
            id: Some(node_id_str.clone()),
            node_id: Some(node_id_str),
            env: Some(env),
            revision,
        },
    ))
}

#[derive(sqlx::FromRow)]
struct ApprovalRow {
    request_id: String,
    issued_by_user_id: String,
    node_id: Option<String>,
    action_scope: String,
    resource_id: String,
    params_hash: String,
    target_revision: i64,
    expires_at: i64,
    consumed_at: Option<i64>,
}

pub(crate) struct ApprovalBinding<'a> {
    pub(crate) approval_id: &'a str,
    pub(crate) node_id: &'a str,
    pub(crate) action_scope: &'a str,
    pub(crate) resource_id: &'a str,
    pub(crate) params_hash: &'a str,
    pub(crate) target_revision: i64,
    pub(crate) operation_id: &'a str,
}

/// Atomically verifies and consumes a single-use approval inside an active `BEGIN IMMEDIATE` transaction.
pub(crate) async fn consume_approval_in_tx(
    tx: &mut SqliteConnection,
    binding: &ApprovalBinding<'_>,
    now: i64,
) -> Result<(), PolicyError> {
    let ApprovalBinding {
        approval_id,
        node_id,
        action_scope,
        resource_id,
        params_hash: expected_params_hash,
        target_revision: current_revision,
        operation_id,
    } = *binding;
    let row = sqlx::query_as::<_, ApprovalRow>(
        "SELECT request_id, issued_by_user_id, node_id, action_scope, resource_id,
                params_hash, target_revision, expires_at, consumed_at
         FROM approvals WHERE id = ?",
    )
    .bind(approval_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        PolicyError::new(
            StatusCode::CONFLICT,
            "APPROVAL_INVALID",
            "approval grant not found or invalid",
        )
    })?;

    if row.consumed_at.is_some() {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "APPROVAL_CONSUMED",
            "approval grant already consumed",
        ));
    }
    if row.expires_at <= now {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "APPROVAL_EXPIRED",
            "approval grant expired",
        ));
    }
    if row.node_id.as_deref() != Some(node_id)
        || row.action_scope != action_scope
        || row.resource_id != resource_id
        || row.params_hash != expected_params_hash
    {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "APPROVAL_MISMATCH",
            "approval grant does not match target or parameters",
        ));
    }
    if row.target_revision != current_revision {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "STALE_REVISION",
            "target revision changed since approval was issued",
        ));
    }

    // Recheck approver is still an active human admin.
    let approver_ok: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id = ? AND active = 1 AND role = 'admin')",
    )
    .bind(&row.issued_by_user_id)
    .fetch_one(&mut *tx)
    .await?;
    if !approver_ok {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "APPROVER_INVALID",
            "approving admin is no longer active or authorized",
        ));
    }

    let consumed = sqlx::query(
        "UPDATE approvals
         SET consumed_at = ?, consumed_operation_id = ?
         WHERE id = ? AND consumed_at IS NULL AND expires_at > ?
           AND node_id = ? AND action_scope = ? AND resource_id = ?
           AND params_hash = ? AND target_revision = ?",
    )
    .bind(now)
    .bind(operation_id)
    .bind(approval_id)
    .bind(now)
    .bind(node_id)
    .bind(action_scope)
    .bind(resource_id)
    .bind(expected_params_hash)
    .bind(current_revision)
    .execute(&mut *tx)
    .await?;
    if consumed.rows_affected() != 1 {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "APPROVAL_CONSUMED",
            "approval grant could not be consumed",
        ));
    }

    let marked = sqlx::query(
        "UPDATE action_requests SET status = 'executed'
         WHERE id = ? AND status = 'approved'",
    )
    .bind(&row.request_id)
    .execute(&mut *tx)
    .await?;
    if marked.rows_affected() != 1 {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "REQUEST_STATE_INVALID",
            "action request is no longer in approved state",
        ));
    }

    Ok(())
}

fn validate_reason(raw: &str) -> Result<String, PolicyError> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 || trimmed.len() > 500 || trimmed.chars().any(char::is_control) {
        return Err(PolicyError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_REASON",
            "reason must be 3-500 characters",
        ));
    }
    Ok(trimmed.to_string())
}

async fn recheck_step_up_admin(
    tx: &mut SqliteConnection,
    session_hash: &str,
    now: i64,
) -> Result<Session, PolicyError> {
    let session = live_session(tx, session_hash).await?;
    if session.user.role != "admin" {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "admin session required",
        ));
    }
    require_step_up(&session, now).map_err(|_| {
        PolicyError::new(
            StatusCode::FORBIDDEN,
            "STEP_UP_REQUIRED",
            "recent reauthentication required (within 5 minutes)",
        )
    })?;
    Ok(session)
}

#[derive(Deserialize)]
struct ListRequestsQuery {
    status: Option<String>,
    limit: Option<i64>,
    before: Option<i64>,
}

async fn list_action_requests(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Query(q): Query<ListRequestsQuery>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::Approval,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadOperations,
    )?;

    let limit = q
        .limit
        .unwrap_or(DEFAULT_PAGE_LIMIT)
        .clamp(1, MAX_PAGE_LIMIT);
    let now = Utc::now().timestamp();
    let mut conn = state.db.acquire().await?;

    let rows = sqlx::query(
        "SELECT r.id, r.requester_actor, r.requester_user_id, r.node_id,
                n.name AS node_name, n.env AS node_env,
                r.action_scope, r.resource_id, r.params_hash, r.params_json,
                r.target_revision, r.reason,
                CASE WHEN r.status = 'awaiting_approval' AND r.expires_at <= ? THEN 'expired' ELSE r.status END AS status,
                r.rejected_by_actor, r.rejected_reason, r.expires_at, r.created_at,
                a.id AS approval_id, a.issued_by_actor, a.expires_at AS approval_expires_at,
                a.consumed_at AS approval_consumed_at, a.reason AS approval_reason
         FROM action_requests r
         LEFT JOIN nodes n ON n.id = r.node_id
         LEFT JOIN approvals a ON a.request_id = r.id
         WHERE (? IS NULL OR (CASE WHEN r.status = 'awaiting_approval' AND r.expires_at <= ? THEN 'expired' ELSE r.status END) = ?)
           AND (? IS NULL OR r.created_at < ?)
         ORDER BY r.created_at DESC, r.id DESC
         LIMIT ?",
    )
    .bind(now)
    .bind(q.status.as_deref())
    .bind(now)
    .bind(q.status.as_deref())
    .bind(q.before)
    .bind(q.before)
    .bind(limit)
    .fetch_all(&mut *conn)
    .await?;

    let mut next_before: Option<i64> = None;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let created_at: i64 = r.get("created_at");
            next_before = Some(created_at);
            let params_raw: String = r.get("params_json");
            let params_summary = serde_json::from_str::<Value>(&params_raw)
                .map(|v| sanitize_json_summary(&v))
                .unwrap_or_else(|_| json!({}));
            let requester_user_id: Option<String> = r.get("requester_user_id");
            let can_see_approval_id = (ctx.kind == AuthKind::Session && ctx.role == "admin")
                || (ctx.user_id.is_some()
                    && requester_user_id.as_deref() == ctx.user_id.as_deref());
            let approval_id = if can_see_approval_id {
                r.get::<Option<String>, _>("approval_id")
            } else {
                None
            };
            json!({
                "id": r.get::<String, _>("id"),
                "requester_actor": r.get::<String, _>("requester_actor"),
                "requester_user_id": requester_user_id,
                "node_id": r.get::<Option<String>, _>("node_id"),
                "node_name": r.get::<Option<String>, _>("node_name"),
                "node_env": r.get::<Option<String>, _>("node_env"),
                "action_scope": r.get::<String, _>("action_scope"),
                "resource_id": r.get::<String, _>("resource_id"),
                "params_hash": r.get::<String, _>("params_hash"),
                "params": params_summary,
                "target_revision": r.get::<i64, _>("target_revision"),
                "reason": r.get::<String, _>("reason"),
                "status": r.get::<String, _>("status"),
                "rejected_by_actor": r.get::<Option<String>, _>("rejected_by_actor"),
                "rejected_reason": r.get::<Option<String>, _>("rejected_reason"),
                "expires_at": r.get::<i64, _>("expires_at"),
                "created_at": created_at,
                "approval_id": approval_id,
                "issued_by_actor": r.get::<Option<String>, _>("issued_by_actor"),
                "approval_expires_at": r.get::<Option<i64>, _>("approval_expires_at"),
                "approval_consumed_at": r.get::<Option<i64>, _>("approval_consumed_at"),
                "approval_reason": r.get::<Option<String>, _>("approval_reason"),
            })
        })
        .collect();

    Ok(Json(json!({
        "action_requests": items,
        "next_before": next_before
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateActionRequestInput {
    node_id: Uuid,
    method: String,
    #[serde(default)]
    params: Value,
    reason: String,
}

async fn create_action_request(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Json(raw): Json<Value>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    if raw.get("actor").is_some() {
        return Err(PolicyError::new(
            StatusCode::BAD_REQUEST,
            "FORBIDDEN_ACTOR_FIELD",
            "caller-supplied actor field is forbidden",
        ));
    }
    let input: CreateActionRequestInput = serde_json::from_value(raw).map_err(|_| {
        PolicyError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "invalid action request payload",
        )
    })?;
    let reason = validate_reason(&input.reason)?;

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let (node_name, target) = load_node_target(&mut tx, input.node_id).await?;
    let node_id_str = input.node_id.to_string();

    let (action, action_scope, resource_id, norm_params) = match input.method.as_str() {
        "node.terminal" => (
            Action::OpenTerminal,
            "node.terminal".to_string(),
            node_name.clone(),
            json!({}),
        ),
        "node.revoke" => (
            Action::RevokeNode,
            "node.revoke".to_string(),
            node_name.clone(),
            json!({}),
        ),
        "backup.schedule" => {
            let Some(name) = input
                .params
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
            else {
                return Err(PolicyError::new(
                    StatusCode::BAD_REQUEST,
                    "INVALID_SCHEDULE",
                    "backup.schedule request requires valid params.name",
                ));
            };
            let Some(interval_secs) = input
                .params
                .get("interval_secs")
                .and_then(Value::as_i64)
                .filter(|v| *v >= 300)
            else {
                return Err(PolicyError::new(
                    StatusCode::BAD_REQUEST,
                    "INVALID_SCHEDULE",
                    "backup.schedule request requires params.interval_secs >= 300",
                ));
            };
            let inner = input.params.get("params").cloned().ok_or_else(|| {
                PolicyError::new(
                    StatusCode::BAD_REQUEST,
                    "INVALID_SCHEDULE",
                    "backup.schedule request requires params.params object",
                )
            })?;
            if !inner.is_object() {
                return Err(PolicyError::new(
                    StatusCode::BAD_REQUEST,
                    "INVALID_SCHEDULE",
                    "backup.schedule params.params must be an object",
                ));
            }
            (
                Action::CreateBackupSchedule,
                "backup.schedule".to_string(),
                resource_id_for_rpc("backup.run", &inner, &node_name),
                backup_schedule_hash_payload(name, interval_secs, &inner),
            )
        }
        other => (
            Action::DispatchRpc {
                method: other.to_string(),
                params: input.params.clone(),
                dry_run: false,
            },
            action_scope_for_rpc(other, &input.params),
            resource_id_for_rpc(other, &input.params, &node_name),
            input.params.clone(),
        ),
    };

    let decision = authorize(&ctx, &target, &action)?;
    if decision != Decision::RequireProdApproval {
        return Err(PolicyError::new(
            StatusCode::BAD_REQUEST,
            "APPROVAL_NOT_REQUIRED",
            "only production actions requiring approval can be requested",
        ));
    }

    let now = Utc::now().timestamp();
    let expires_at = now + ACTION_REQUEST_TTL_SECS;
    let request_id = Uuid::new_v4().to_string();
    let hash = params_hash(&norm_params);
    let sanitized_params = sanitize_json_summary(&norm_params).to_string();

    sqlx::query(
        "INSERT INTO action_requests (
            id, requester_actor, requester_user_id, node_id, action_scope,
            resource_id, params_hash, params_json, target_revision, reason,
            status, expires_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'awaiting_approval', ?, ?)",
    )
    .bind(&request_id)
    .bind(&ctx.actor)
    .bind(&ctx.user_id)
    .bind(&node_id_str)
    .bind(&action_scope)
    .bind(&resource_id)
    .bind(&hash)
    .bind(&sanitized_params)
    .bind(target.revision)
    .bind(&reason)
    .bind(expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id_str),
        "action_request.create",
        json!({
            "request_id": request_id,
            "action_scope": action_scope,
            "resource_id": resource_id,
            "target_revision": target.revision,
            "params_hash": hash,
        }),
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "request_id": request_id,
            "status": "awaiting_approval",
            "node_id": node_id_str,
            "action_scope": action_scope,
            "resource_id": resource_id,
            "params_hash": hash,
            "target_revision": target.revision,
            "expires_at": expires_at,
        })),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RejectInput {
    reason: String,
}

async fn reject_action_request(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<RejectInput>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, session_hash) =
        resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::Approval,
            id: Some(id.clone()),
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ManageApprovals,
    )?;
    let session_hash = session_hash.ok_or(AuthError::Forbidden)?;
    let reason = validate_reason(&input.reason)?;
    let now = Utc::now().timestamp();

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let admin = recheck_step_up_admin(&mut tx, &session_hash, now).await?;
    let admin_actor = format!("user:{}", admin.user.id);

    let exists: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT status, node_id FROM action_requests WHERE id = ?")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((_status, node_id)) = exists else {
        return Err(PolicyError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "action request not found",
        ));
    };

    let updated = sqlx::query(
        "UPDATE action_requests
         SET status = 'rejected', rejected_by_actor = ?, rejected_by_user_id = ?, rejected_reason = ?
         WHERE id = ? AND status = 'awaiting_approval' AND expires_at > ?",
    )
    .bind(&admin_actor)
    .bind(&admin.user.id)
    .bind(&reason)
    .bind(&id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "REQUEST_ALREADY_RESOLVED",
            "action request is already resolved or expired",
        ));
    }

    let linked_jobs: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM jobs WHERE request_id = ? AND status = 'awaiting_approval'",
    )
    .bind(&id)
    .fetch_all(&mut *tx)
    .await?;
    for jid in &linked_jobs {
        sqlx::query(
            "UPDATE jobs SET status = 'cancelled', finished_at = ?, updated_at = ?
             WHERE id = ? AND status = 'awaiting_approval'",
        )
        .bind(now)
        .bind(now)
        .bind(jid)
        .execute(&mut *tx)
        .await?;
        crate::deployments::sync_from_job_tx(&mut tx, jid, "cancelled", None, now).await?;
        crate::backups::sync_from_job_tx(&mut tx, jid, "cancelled", None, now).await?;
    }
    sqlx::query(
        "UPDATE firewall_rules
         SET state = 'revoked', last_error = 'approval rejected', updated_at = ?
         WHERE request_id = ? AND state = 'awaiting_approval'",
    )
    .bind(now)
    .bind(&id)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &admin_actor,
        node_id.as_deref(),
        "action_request.reject",
        json!({ "request_id": id, "reason": reason }),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "id": id, "status": "rejected" })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateApprovalInput {
    request_id: String,
    typed_name: String,
    reason: String,
}

#[derive(sqlx::FromRow)]
struct ActionRequestRow {
    id: String,
    requester_actor: String,
    requester_user_id: Option<String>,
    node_id: Option<String>,
    action_scope: String,
    resource_id: String,
    params_hash: String,
    target_revision: i64,
    status: String,
    expires_at: i64,
}

async fn create_approval(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Json(input): Json<CreateApprovalInput>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, session_hash) =
        resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    if let Err(err) = authorize(
        &ctx,
        &Target {
            kind: TargetKind::Approval,
            id: Some(input.request_id.clone()),
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ManageApprovals,
    ) {
        audit_denial(
            &state,
            &ctx.actor,
            None,
            "approval.denied",
            json!({ "request_id": input.request_id, "reason": "not_human_admin" }),
        )
        .await?;
        return Err(err.into());
    }

    let session_hash = session_hash.ok_or(AuthError::Forbidden)?;
    let reason = validate_reason(&input.reason)?;
    let typed_name = input.typed_name.trim().to_string();
    let now = Utc::now().timestamp();

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let admin = recheck_step_up_admin(&mut tx, &session_hash, now).await?;
    let admin_actor = format!("user:{}", admin.user.id);

    let req_row = sqlx::query_as::<_, ActionRequestRow>(
        "SELECT id, requester_actor, requester_user_id, node_id, action_scope,
                resource_id, params_hash, target_revision, status, expires_at
         FROM action_requests WHERE id = ?",
    )
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        PolicyError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "action request not found",
        )
    })?;

    if req_row.status != "awaiting_approval" {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "REQUEST_ALREADY_RESOLVED",
            "action request is not awaiting approval",
        ));
    }
    if req_row.expires_at <= now {
        sqlx::query("UPDATE action_requests SET status = 'expired' WHERE id = ? AND status = 'awaiting_approval'")
            .bind(&req_row.id)
            .execute(&mut *tx)
            .await?;
        audit_event(
            &mut tx,
            &admin_actor,
            req_row.node_id.as_deref(),
            "approval.expired",
            json!({ "request_id": req_row.id }),
        )
        .await?;
        tx.commit().await?;
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "REQUEST_EXPIRED",
            "action request expired",
        ));
    }

    // Never allow self-approval.
    if req_row.requester_user_id.as_deref() == Some(admin.user.id.as_str())
        || req_row.requester_actor == admin_actor
    {
        audit_event(
            &mut tx,
            &admin_actor,
            req_row.node_id.as_deref(),
            "approval.self_denied",
            json!({ "request_id": req_row.id }),
        )
        .await?;
        tx.commit().await?;
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "SELF_APPROVAL_FORBIDDEN",
            "requester cannot approve their own production request",
        ));
    }

    // Verify exact typed resource name.
    if typed_name != req_row.resource_id {
        return Err(PolicyError::new(
            StatusCode::BAD_REQUEST,
            "TYPED_NAME_MISMATCH",
            "typed confirmation name does not match target resource",
        ));
    }

    // Recheck monotonic target revision against current DB state (ABA defense).
    if let Some(ref node_id_str) = req_row.node_id {
        let current_rev: i64 = sqlx::query_scalar(
            "SELECT COALESCE(revision, 1) FROM node_revisions WHERE node_id = ?",
        )
        .bind(node_id_str)
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or(0);
        if current_rev != req_row.target_revision {
            audit_event(
                &mut tx,
                &admin_actor,
                Some(node_id_str),
                "approval.stale_revision",
                json!({
                    "request_id": req_row.id,
                    "expected_revision": req_row.target_revision,
                    "current_revision": current_rev,
                }),
            )
            .await?;
            tx.commit().await?;
            return Err(PolicyError::new(
                StatusCode::CONFLICT,
                "STALE_REVISION",
                "target configuration changed after proposal creation",
            ));
        }
    }

    let claimed = sqlx::query(
        "UPDATE action_requests SET status = 'approved'
         WHERE id = ? AND status = 'awaiting_approval' AND expires_at > ?",
    )
    .bind(&req_row.id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if claimed.rows_affected() != 1 {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "REQUEST_ALREADY_RESOLVED",
            "action request was concurrently updated",
        ));
    }

    let approval_id = Uuid::new_v4().to_string();
    let expires_at = now + APPROVAL_TTL_SECS;

    sqlx::query(
        "INSERT INTO approvals (
            id, request_id, issued_by_actor, issued_by_user_id, node_id,
            action_scope, resource_id, params_hash, target_revision,
            typed_name, reason, expires_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&approval_id)
    .bind(&req_row.id)
    .bind(&admin_actor)
    .bind(&admin.user.id)
    .bind(&req_row.node_id)
    .bind(&req_row.action_scope)
    .bind(&req_row.resource_id)
    .bind(&req_row.params_hash)
    .bind(req_row.target_revision)
    .bind(&typed_name)
    .bind(&reason)
    .bind(expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let linked_job: Option<(String, Option<String>, String, String, String)> = sqlx::query_as(
        "SELECT id, operation_id, node_id, actor, idempotency_key
         FROM jobs WHERE request_id = ? AND status = 'awaiting_approval' LIMIT 1",
    )
    .bind(&req_row.id)
    .fetch_optional(&mut *tx)
    .await?;

    let mut queued_from_approval = false;
    let mut fw_from_approval = false;
    if let Some((jid, existing_op, j_node_id, j_actor, j_idem)) = linked_job {
        let op_id = existing_op.unwrap_or_else(|| Uuid::new_v4().to_string());
        let op_exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM operations WHERE id = ?")
            .bind(&op_id)
            .fetch_one(&mut *tx)
            .await?;
        if op_exists == 0 {
            sqlx::query(
                "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at)
                 VALUES (?, ?, ?, ?, ?, 0, ?, 'queued', ?)",
            )
            .bind(&op_id)
            .bind(&j_node_id)
            .bind(&j_actor)
            .bind(&req_row.action_scope)
            .bind(&j_idem)
            .bind(&approval_id)
            .bind(Utc::now().to_rfc3339())
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "UPDATE jobs SET approval_id = ?, operation_id = ?, status = 'queued', updated_at = ?
             WHERE id = ? AND status = 'awaiting_approval'",
        )
        .bind(&approval_id)
        .bind(&op_id)
        .bind(now)
        .bind(&jid)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE approvals SET consumed_at = ?, consumed_operation_id = ? WHERE id = ?")
            .bind(now)
            .bind(&op_id)
            .bind(&approval_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE deployments SET status = 'queued' WHERE request_id = ? AND status = 'awaiting_approval'",
        )
        .bind(&req_row.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE backup_runs SET status = 'queued' WHERE request_id = ? AND status = 'awaiting_approval'",
        )
        .bind(&req_row.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE backup_restores SET status = 'queued' WHERE request_id = ? AND status = 'awaiting_approval'",
        )
        .bind(&req_row.id)
        .execute(&mut *tx)
        .await?;
        queued_from_approval = true;
    }

    let linked_fw: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, node_id, created_by, rule_name
         FROM firewall_rules WHERE request_id = ? AND state = 'awaiting_approval' LIMIT 1",
    )
    .bind(&req_row.id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((fw_id, f_node_id, f_actor, f_rule_name)) = linked_fw {
        let op_id = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at)
             VALUES (?, ?, ?, 'fw.allow_temp', ?, 0, ?, 'queued', ?)",
        )
        .bind(&op_id)
        .bind(&f_node_id)
        .bind(&f_actor)
        .bind(format!("fw-apr-{fw_id}"))
        .bind(&approval_id)
        .bind(Utc::now().to_rfc3339())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE firewall_rules
             SET approval_id = ?, state = 'pending', updated_at = ?
             WHERE id = ? AND state = 'awaiting_approval'",
        )
        .bind(&approval_id)
        .bind(now)
        .bind(&fw_id)
        .execute(&mut *tx)
        .await?;
        let _ = sqlx::query(
            "UPDATE approvals SET consumed_at = ?, consumed_operation_id = ? WHERE id = ?",
        )
        .bind(now)
        .bind(&op_id)
        .bind(&approval_id)
        .execute(&mut *tx)
        .await;
        let _ = f_rule_name;
        fw_from_approval = true;
    }

    audit_event(
        &mut tx,
        &admin_actor,
        req_row.node_id.as_deref(),
        "approval.issue",
        json!({
            "approval_id": approval_id,
            "request_id": req_row.id,
            "action_scope": req_row.action_scope,
            "resource_id": req_row.resource_id,
            "target_revision": req_row.target_revision,
            "reason": reason,
        }),
    )
    .await?;
    tx.commit().await?;

    if queued_from_approval {
        let st = state.clone();
        tokio::spawn(async move {
            crate::jobs::reconcile_and_dispatch_at(&st, Utc::now().timestamp()).await;
        });
    }
    if fw_from_approval {
        let st = state.clone();
        tokio::spawn(async move {
            let _ = crate::edge::reconcile_firewall_once(&st).await;
        });
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "approval_id": approval_id,
            "request_id": req_row.id,
            "status": "approved",
            "action_scope": req_row.action_scope,
            "resource_id": req_row.resource_id,
            "params_hash": req_row.params_hash,
            "target_revision": req_row.target_revision,
            "expires_at": expires_at,
        })),
    ))
}

#[derive(Deserialize)]
struct ListAuditQuery {
    limit: Option<i64>,
    action: Option<String>,
    node_id: Option<String>,
    before: Option<String>,
}

async fn list_audit_logs(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Query(q): Query<ListAuditQuery>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::Audit,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadAudit,
    )?;

    let limit = q
        .limit
        .unwrap_or(DEFAULT_PAGE_LIMIT)
        .clamp(1, MAX_PAGE_LIMIT);
    let rows = sqlx::query(
        "SELECT id, actor, node_id, action, metadata_json, created_at
         FROM audit_logs
         WHERE (? IS NULL OR action = ?)
           AND (? IS NULL OR node_id = ?)
           AND (? IS NULL OR created_at < ?)
         ORDER BY created_at DESC, id DESC
         LIMIT ?",
    )
    .bind(q.action.as_deref().filter(|s| !s.is_empty()))
    .bind(q.action.as_deref().filter(|s| !s.is_empty()))
    .bind(q.node_id.as_deref().filter(|s| !s.is_empty()))
    .bind(q.node_id.as_deref().filter(|s| !s.is_empty()))
    .bind(q.before.as_deref().filter(|s| !s.is_empty()))
    .bind(q.before.as_deref().filter(|s| !s.is_empty()))
    .bind(limit)
    .fetch_all(&state.db)
    .await?;

    let mut next_before: Option<String> = None;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let created_at: String = r.get("created_at");
            next_before = Some(created_at.clone());
            let meta_raw: String = r.get("metadata_json");
            let metadata = serde_json::from_str::<Value>(&meta_raw)
                .map(|v| sanitize_json_summary(&v))
                .unwrap_or_else(|_| json!({}));
            json!({
                "id": r.get::<String, _>("id"),
                "actor": r.get::<String, _>("actor"),
                "node_id": r.get::<Option<String>, _>("node_id"),
                "action": r.get::<String, _>("action"),
                "metadata": metadata,
                "created_at": created_at,
            })
        })
        .collect();

    Ok(Json(json!({
        "audit_logs": items,
        "next_before": next_before
    })))
}

#[derive(Deserialize)]
struct ListOpsQuery {
    limit: Option<i64>,
    node_id: Option<String>,
    status: Option<String>,
    before: Option<String>,
}

async fn list_operations(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Query(q): Query<ListOpsQuery>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::Operations,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadOperations,
    )?;

    let limit = q
        .limit
        .unwrap_or(DEFAULT_PAGE_LIMIT)
        .clamp(1, MAX_PAGE_LIMIT);
    let rows = sqlx::query(
        "SELECT id, node_id, actor, method, idempotency_key, dry_run, approval_id,
                status, result_json, created_at, finished_at
         FROM operations
         WHERE (? IS NULL OR node_id = ?)
           AND (? IS NULL OR status = ?)
           AND (? IS NULL OR created_at < ?)
         ORDER BY created_at DESC, id DESC
         LIMIT ?",
    )
    .bind(q.node_id.as_deref().filter(|s| !s.is_empty()))
    .bind(q.node_id.as_deref().filter(|s| !s.is_empty()))
    .bind(q.status.as_deref().filter(|s| !s.is_empty()))
    .bind(q.status.as_deref().filter(|s| !s.is_empty()))
    .bind(q.before.as_deref().filter(|s| !s.is_empty()))
    .bind(q.before.as_deref().filter(|s| !s.is_empty()))
    .bind(limit)
    .fetch_all(&state.db)
    .await?;

    let mut next_before: Option<String> = None;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let created_at: String = r.get("created_at");
            next_before = Some(created_at.clone());
            let result_ok: Option<bool> = r
                .get::<Option<String>, _>("result_json")
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| v.get("ok").and_then(Value::as_bool));
            json!({
                "id": r.get::<String, _>("id"),
                "node_id": r.get::<String, _>("node_id"),
                "actor": r.get::<String, _>("actor"),
                "method": r.get::<String, _>("method"),
                "idempotency_key": r.get::<String, _>("idempotency_key"),
                "dry_run": r.get::<i64, _>("dry_run") == 1,
                "approval_id": r.get::<Option<String>, _>("approval_id"),
                "status": r.get::<String, _>("status"),
                "ok": result_ok,
                "created_at": created_at,
                "finished_at": r.get::<Option<String>, _>("finished_at"),
            })
        })
        .collect();

    Ok(Json(json!({
        "operations": items,
        "next_before": next_before
    })))
}
