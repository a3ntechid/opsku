use crate::{
    AppState, approvals,
    approvals::{
        PolicyError, audit_denial, audit_event, consume_approval_in_tx, load_node_target,
        resolve_for_request, sanitize_json_summary,
    },
    auth::{self, AuthContext, AuthError, AuthKind, live_session, require_step_up},
    crypto,
    jobs::{self, EnqueueJob, JobInitialStatus},
    policy::{Action, Decision, Target, TargetKind, authorize, params_hash},
};
use axum::{
    Json, Router,
    extract::{
        OriginalUri, Path, Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, Method, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use opsku_protocol::{
    MAX_FRAME_BYTES, RpcRequest, SafePullParams, StackDeployParams, StackRollbackSnapshot,
    lint_compose_yaml, redact_sensitive_text, sha256_hex,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};
use std::collections::BTreeMap;
use uuid::Uuid;

const APPROVAL_TTL_SECS: i64 = 3600;
const WS_MAX_REPLAY: i64 = 500;

pub fn routes(state: AppState) -> Router {
    let http_routes = Router::new()
        .route("/deployments", get(list_deployments))
        .route("/deployments/{id}", get(get_deployment))
        .route("/stacks/{id}/deploy", post(deploy_stack))
        .route("/stacks/{id}/action", post(action_stack))
        .route("/stacks/{id}/rollback", post(rollback_stack))
        .with_state(state.clone())
        .layer(middleware::from_fn(approvals::apply_security_headers));

    let ws_routes = Router::new()
        .route("/deployments/{id}/logs/ws", get(deployment_logs_ws))
        .with_state(state);

    http_routes.merge(ws_routes)
}

#[derive(Debug, Deserialize, Default)]
struct ListDeploymentsQuery {
    stack_id: Option<String>,
    node_id: Option<String>,
    status: Option<String>,
    limit: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
struct DeployStackReq {
    #[serde(default)]
    revision_id: Option<String>,
    #[serde(default)]
    revision_no: Option<i64>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    min_age_hours: Option<u64>,
    #[serde(default)]
    require_trivy_scan: Option<bool>,
    #[serde(default)]
    fail_on_severity: Option<String>,
    #[serde(default = "default_hc_timeout")]
    healthcheck_timeout_secs: u64,
}

#[derive(Debug, Deserialize)]
struct ActionStackReq {
    action: String,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    safe_pull: Option<SafePullParams>,
}

#[derive(Debug, Deserialize, Default)]
struct RollbackStackReq {
    #[serde(default)]
    revision_id: Option<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default = "default_hc_timeout")]
    healthcheck_timeout_secs: u64,
}

#[derive(Debug, Deserialize, Default)]
struct LogsWsQuery {
    #[serde(default)]
    after: i64,
    #[serde(default)]
    token: Option<String>,
}

fn default_hc_timeout() -> u64 {
    30
}

#[derive(sqlx::FromRow)]
struct StackRow {
    id: String,
    node_id: String,
    name: String,
    env: String,
    approved_workspace: Option<String>,
    compose_path: Option<String>,
    compose_inline_enc: Option<String>,
    git_repo_url: Option<String>,
    git_branch: Option<String>,
    image_ref: Option<String>,
    git_token_enc: Option<String>,
    registry_auth_enc: Option<String>,
    env_vars_enc: Option<String>,
    healthcheck_url: Option<String>,
    last_good_revision_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct RevisionRow {
    id: String,
    revision_no: i64,
    source_type: String,
    commit_sha: Option<String>,
    image_digest: Option<String>,
    compose_snapshot_enc: Option<String>,
    env_version: i64,
}

fn bad_req(code: &'static str, msg: impl Into<String>) -> PolicyError {
    PolicyError::new(StatusCode::BAD_REQUEST, code, msg)
}

fn resolve_idempotency_key(
    headers: &HeaderMap,
    body_key: Option<&str>,
    dry_run: bool,
) -> Result<String, PolicyError> {
    if dry_run {
        return Ok(format!("dry-{}", Uuid::new_v4()));
    }
    let header_key = auth::single_header(headers, "idempotency-key").map(str::to_string);
    let key = body_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            header_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            bad_req(
                "MISSING_IDEMPOTENCY_KEY",
                "idempotency_key or Idempotency-Key header is required",
            )
        })?;
    if key.len() > 128 {
        return Err(bad_req(
            "INVALID_IDEMPOTENCY_KEY",
            "idempotency_key must be <= 128 chars",
        ));
    }
    Ok(key.to_string())
}

fn decrypt_stack_field(
    key: &crypto::CryptoKey,
    stack_id: &str,
    field: &str,
    enc: &str,
) -> Result<Vec<u8>, PolicyError> {
    crypto::open(key, "stacks", stack_id, field, enc).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            format!("failed to decrypt stack {field}"),
        )
    })
}

fn decrypt_env_map(
    key: &crypto::CryptoKey,
    stack_id: &str,
    enc: Option<&str>,
) -> Result<BTreeMap<String, String>, PolicyError> {
    let Some(e) = enc else {
        return Ok(BTreeMap::new());
    };
    let raw = decrypt_stack_field(key, stack_id, "env_vars", e)?;
    serde_json::from_slice(&raw).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            "corrupted stack env_vars",
        )
    })
}

fn decrypt_compose_opt(
    key: &crypto::CryptoKey,
    stack_id: &str,
    enc: Option<&str>,
) -> Result<Option<String>, PolicyError> {
    let Some(e) = enc else {
        return Ok(None);
    };
    let raw = decrypt_stack_field(key, stack_id, "compose_inline", e)?;
    String::from_utf8(raw).map(Some).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            "non-utf8 encrypted compose_inline",
        )
    })
}

fn compose_project_name(stack_name: &str) -> String {
    let lower: String = stack_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if lower.is_empty() {
        "opsku-stack".into()
    } else {
        lower
    }
}

async fn check_session_step_up(
    tx: &mut SqliteConnection,
    ctx: &AuthContext,
    session_hash: Option<&str>,
    now: i64,
) -> Result<(), PolicyError> {
    if ctx.kind != AuthKind::Session {
        return Ok(());
    }
    let hash = session_hash.ok_or(AuthError::Unauthorized)?;
    let session = live_session(tx, hash).await?;
    require_step_up(&session, now).map_err(|_| {
        PolicyError::new(
            StatusCode::FORBIDDEN,
            "STEP_UP_REQUIRED",
            "recent reauthentication required (within 5 minutes)",
        )
    })
}

fn build_deploy_metadata_payload(
    stack: &StackRow,
    rev: &RevisionRow,
    action: &str,
    safe_pull: Option<&SafePullParams>,
    hc_timeout: u64,
) -> Value {
    json!({
        "stack_id": stack.id,
        "stack_name": stack.name,
        "env": stack.env,
        "revision_id": rev.id,
        "revision_no": rev.revision_no,
        "source_type": rev.source_type,
        "commit_sha": rev.commit_sha,
        "image_digest": rev.image_digest,
        "env_version": rev.env_version,
        "action": action,
        "safe_pull": safe_pull,
        "healthcheck_timeout_secs": hc_timeout.clamp(1, 120),
    })
}

async fn build_hydrated_deploy_params(
    conn: &mut SqliteConnection,
    key: &crypto::CryptoKey,
    stack: &StackRow,
    rev: &RevisionRow,
    action: &str,
    safe_pull: Option<SafePullParams>,
    hc_timeout: u64,
) -> Result<StackDeployParams, PolicyError> {
    let compose_yaml = match rev
        .compose_snapshot_enc
        .as_deref()
        .or(stack.compose_inline_enc.as_deref())
    {
        Some(enc) => decrypt_compose_opt(key, &stack.id, Some(enc))?,
        None => None,
    };
    let env_vars = decrypt_env_map(key, &stack.id, stack.env_vars_enc.as_deref())?;
    let git_token = stack
        .git_token_enc
        .as_deref()
        .map(|e| decrypt_stack_field(key, &stack.id, "git_token", e))
        .transpose()?
        .and_then(|b| String::from_utf8(b).ok());
    let registry_auth = stack
        .registry_auth_enc
        .as_deref()
        .map(|e| decrypt_stack_field(key, &stack.id, "registry_auth", e))
        .transpose()?
        .and_then(|b| String::from_utf8(b).ok());

    let rollback_snapshot = if action == "deploy" {
        if let Some(ref last_good_id) = stack.last_good_revision_id
            && last_good_id != &rev.id
        {
            let rb = sqlx::query_as::<_, RevisionRow>(
                "SELECT id, revision_no, source_type, commit_sha, image_digest, compose_snapshot_enc, env_version
                 FROM deployment_revisions WHERE id = ? AND stack_id = ?",
            )
            .bind(last_good_id)
            .bind(&stack.id)
            .fetch_optional(&mut *conn)
            .await?;
            match rb {
                Some(prev) => {
                    let prev_yaml =
                        decrypt_compose_opt(key, &stack.id, prev.compose_snapshot_enc.as_deref())?;
                    Some(StackRollbackSnapshot {
                        revision_id: prev.id,
                        revision_no: prev.revision_no,
                        source_type: prev.source_type,
                        commit_sha: prev.commit_sha,
                        image_digest: prev.image_digest,
                        compose_yaml: prev_yaml,
                        compose_path: stack.compose_path.clone(),
                        env_vars: env_vars.clone(),
                        image_ref: stack.image_ref.clone(),
                    })
                }
                None => None,
            }
        } else {
            None
        }
    } else {
        None
    };

    Ok(StackDeployParams {
        stack_id: stack.id.clone(),
        stack_name: stack.name.clone(),
        project: compose_project_name(&stack.name),
        revision_id: rev.id.clone(),
        revision_no: rev.revision_no,
        source_type: rev.source_type.clone(),
        approved_workspace: stack.approved_workspace.clone(),
        compose_path: stack.compose_path.clone(),
        compose_yaml,
        git_repo_url: stack.git_repo_url.clone(),
        git_branch: stack.git_branch.clone(),
        git_commit_sha: rev.commit_sha.clone(),
        git_token,
        image_ref: stack.image_ref.clone(),
        image_digest: rev.image_digest.clone(),
        registry_auth,
        env_vars,
        healthcheck_url: stack.healthcheck_url.clone(),
        healthcheck_timeout_secs: hc_timeout.clamp(1, 120),
        rollback_snapshot,
        safe_pull,
        action: Some(action.to_string()),
    })
}

/// Hydrates runtime execution parameters strictly in memory right before WS dispatch
/// so secrets (env_vars, git_token, registry_auth) never touch jobs.payload_json or SQLite logs.
pub(crate) async fn hydrate_stack_job_params(
    state: &AppState,
    stored_payload: &Value,
) -> Result<Value, PolicyError> {
    let key = state.crypto_key()?;
    let stack_id = stored_payload
        .get("stack_id")
        .and_then(Value::as_str)
        .ok_or_else(|| bad_req("MISSING_STACK_ID", "stack job payload missing stack_id"))?;
    let rev_id = stored_payload.get("revision_id").and_then(Value::as_str);
    let action = stored_payload
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("deploy");
    let hc_timeout = stored_payload
        .get("healthcheck_timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(30);
    let safe_pull = stored_payload
        .get("safe_pull")
        .and_then(|v| serde_json::from_value::<SafePullParams>(v.clone()).ok());

    let mut conn = state.db.acquire().await?;
    let stack = sqlx::query_as::<_, StackRow>(
        "SELECT id, node_id, name, env, approved_workspace, compose_path,
                compose_inline_enc, git_repo_url, git_branch, image_ref,
                git_token_enc, registry_auth_enc, env_vars_enc, healthcheck_url,
                last_good_revision_id
         FROM stacks WHERE id = ? AND archived_at IS NULL",
    )
    .bind(stack_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| PolicyError::new(StatusCode::NOT_FOUND, "STACK_NOT_FOUND", "stack not found"))?;

    let rev = if let Some(rid) = rev_id {
        sqlx::query_as::<_, RevisionRow>(
            "SELECT id, revision_no, source_type, commit_sha, image_digest, compose_snapshot_enc, env_version
             FROM deployment_revisions WHERE id = ? AND stack_id = ?",
        )
        .bind(rid)
        .bind(&stack.id)
        .fetch_optional(&mut *conn)
        .await?
    } else {
        sqlx::query_as::<_, RevisionRow>(
            "SELECT id, revision_no, source_type, commit_sha, image_digest, compose_snapshot_enc, env_version
             FROM deployment_revisions WHERE stack_id = ? ORDER BY revision_no DESC LIMIT 1",
        )
        .bind(&stack.id)
        .fetch_optional(&mut *conn)
        .await?
    }
    .ok_or_else(|| PolicyError::new(StatusCode::NOT_FOUND, "REVISION_NOT_FOUND", "revision not found"))?;

    let params =
        build_hydrated_deploy_params(&mut conn, key, &stack, &rev, action, safe_pull, hc_timeout)
            .await?;
    serde_json::to_value(params).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SERIALIZE_ERROR",
            "failed to serialize deploy params",
        )
    })
}

/// Atomically synchronizes linked deployment & stack state inside the job transaction.
pub(crate) async fn sync_from_job_tx(
    tx: &mut SqliteConnection,
    job_id: &str,
    job_status: &str,
    result_val: Option<&Value>,
    now_unix: i64,
) -> Result<(), sqlx::Error> {
    let dep = sqlx::query(
        "SELECT d.id, d.stack_id, d.revision_id, d.trigger_type, r.commit_sha, r.image_digest
         FROM deployments d
         JOIN deployment_revisions r ON r.id = d.revision_id
         WHERE d.job_id = ?",
    )
    .bind(job_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(dep_row) = dep else {
        return Ok(());
    };
    let dep_id: String = dep_row.get("id");
    let stack_id: String = dep_row.get("stack_id");
    let revision_id: String = dep_row.get("revision_id");
    let rev_commit: Option<String> = dep_row.get("commit_sha");
    let rev_digest: Option<String> = dep_row.get("image_digest");

    match job_status {
        "running" => {
            sqlx::query(
                "UPDATE deployments SET status = 'running' WHERE id = ? AND status IN ('queued', 'awaiting_approval')",
            )
            .bind(&dep_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query("UPDATE stacks SET status = 'deploying', updated_at = ? WHERE id = ?")
                .bind(now_unix)
                .bind(&stack_id)
                .execute(&mut *tx)
                .await?;
        }
        "succeeded" => {
            sqlx::query(
                "UPDATE deployments SET status = 'succeeded', finished_at = ? WHERE id = ?",
            )
            .bind(now_unix)
            .bind(&dep_id)
            .execute(&mut *tx)
            .await?;

            let data = result_val.and_then(|v| v.get("data"));
            let action = data
                .and_then(|d| d.get("action"))
                .and_then(Value::as_str)
                .unwrap_or("deploy");
            let resolved_commit = data
                .and_then(|d| d.get("resolved_commit_sha"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .or(rev_commit);
            let resolved_digest = data
                .and_then(|d| d.get("resolved_digest"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .or(rev_digest);

            if matches!(action, "stop" | "down") {
                sqlx::query("UPDATE stacks SET status = 'stopped', updated_at = ? WHERE id = ?")
                    .bind(now_unix)
                    .bind(&stack_id)
                    .execute(&mut *tx)
                    .await?;
            } else if action == "pull" {
                sqlx::query("UPDATE stacks SET updated_at = ? WHERE id = ?")
                    .bind(now_unix)
                    .bind(&stack_id)
                    .execute(&mut *tx)
                    .await?;
            } else {
                sqlx::query(
                    "UPDATE deployment_revisions
                     SET commit_sha = COALESCE(commit_sha, ?),
                         image_digest = COALESCE(image_digest, ?)
                     WHERE id = ?",
                )
                .bind(&resolved_commit)
                .bind(&resolved_digest)
                .bind(&revision_id)
                .execute(&mut *tx)
                .await?;

                sqlx::query(
                    "UPDATE stacks
                     SET status = 'running',
                         last_good_revision_id = ?,
                         last_good_commit_sha = COALESCE(?, last_good_commit_sha),
                         last_good_digest = COALESCE(?, last_good_digest),
                         updated_at = ?
                     WHERE id = ?",
                )
                .bind(&revision_id)
                .bind(&resolved_commit)
                .bind(&resolved_digest)
                .bind(now_unix)
                .bind(&stack_id)
                .execute(&mut *tx)
                .await?;
            }
        }
        "rolled_back" => {
            sqlx::query(
                "UPDATE deployments SET status = 'rolled_back', finished_at = ? WHERE id = ?",
            )
            .bind(now_unix)
            .bind(&dep_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query("UPDATE stacks SET status = 'rolled_back', updated_at = ? WHERE id = ?")
                .bind(now_unix)
                .bind(&stack_id)
                .execute(&mut *tx)
                .await?;
        }
        "failed" | "needs_review" => {
            sqlx::query("UPDATE deployments SET status = 'failed', finished_at = ? WHERE id = ?")
                .bind(now_unix)
                .bind(&dep_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("UPDATE stacks SET status = 'degraded', updated_at = ? WHERE id = ?")
                .bind(now_unix)
                .bind(&stack_id)
                .execute(&mut *tx)
                .await?;
        }
        "cancelled" => {
            sqlx::query(
                "UPDATE deployments SET status = 'cancelled', finished_at = ? WHERE id = ?",
            )
            .bind(now_unix)
            .bind(&dep_id)
            .execute(&mut *tx)
            .await?;
        }
        _ => {}
    }
    Ok(())
}

struct SubmitStackJobInput<'a> {
    stack_id: &'a str,
    requested_revision_id: Option<&'a str>,
    requested_revision_no: Option<i64>,
    trigger_type: &'a str,
    action: &'a str,
    method: &'a str,
    safe_pull: Option<SafePullParams>,
    hc_timeout: u64,
    dry_run: bool,
    approval_id: Option<String>,
    idempotency_key: String,
}

async fn submit_stack_job(
    state: &AppState,
    ctx: AuthContext,
    session_hash: Option<String>,
    input: SubmitStackJobInput<'_>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let key = state.crypto_key()?;
    let now = Utc::now().timestamp();

    let stack = {
        let mut conn = state.db.acquire().await?;
        sqlx::query_as::<_, StackRow>(
            "SELECT id, node_id, name, env, approved_workspace, compose_path,
                    compose_inline_enc, git_repo_url, git_branch, image_ref,
                    git_token_enc, registry_auth_enc, env_vars_enc, healthcheck_url,
                    last_good_revision_id
             FROM stacks WHERE id = ? AND archived_at IS NULL",
        )
        .bind(input.stack_id)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| {
            PolicyError::new(StatusCode::NOT_FOUND, "STACK_NOT_FOUND", "stack not found")
        })?
    };

    let node_uuid = Uuid::parse_str(&stack.node_id)
        .map_err(|_| bad_req("INVALID_NODE_ID", "stack has invalid node_id"))?;

    let target_rev = {
        let mut conn = state.db.acquire().await?;
        if input.trigger_type == "rollback" && input.requested_revision_id.is_none() {
            let Some(ref last_good_id) = stack.last_good_revision_id else {
                return Err(PolicyError::new(
                    StatusCode::CONFLICT,
                    "NO_LAST_GOOD_REVISION",
                    "stack has no verified previous revision to roll back to",
                ));
            };
            sqlx::query_as::<_, RevisionRow>(
                "SELECT id, revision_no, source_type, commit_sha, image_digest, compose_snapshot_enc, env_version
                 FROM deployment_revisions WHERE id = ? AND stack_id = ?",
            )
            .bind(last_good_id)
            .bind(&stack.id)
            .fetch_optional(&mut *conn)
            .await?
        } else if let Some(rid) = input.requested_revision_id {
            sqlx::query_as::<_, RevisionRow>(
                "SELECT id, revision_no, source_type, commit_sha, image_digest, compose_snapshot_enc, env_version
                 FROM deployment_revisions WHERE id = ? AND stack_id = ?",
            )
            .bind(rid)
            .bind(&stack.id)
            .fetch_optional(&mut *conn)
            .await?
        } else if let Some(rno) = input.requested_revision_no {
            sqlx::query_as::<_, RevisionRow>(
                "SELECT id, revision_no, source_type, commit_sha, image_digest, compose_snapshot_enc, env_version
                 FROM deployment_revisions WHERE revision_no = ? AND stack_id = ?",
            )
            .bind(rno)
            .bind(&stack.id)
            .fetch_optional(&mut *conn)
            .await?
        } else {
            sqlx::query_as::<_, RevisionRow>(
                "SELECT id, revision_no, source_type, commit_sha, image_digest, compose_snapshot_enc, env_version
                 FROM deployment_revisions WHERE stack_id = ? ORDER BY revision_no DESC LIMIT 1",
            )
            .bind(&stack.id)
            .fetch_optional(&mut *conn)
            .await?
        }
        .ok_or_else(|| {
            PolicyError::new(
                StatusCode::NOT_FOUND,
                "REVISION_NOT_FOUND",
                "target revision not found",
            )
        })?
    };

    let stored_payload = build_deploy_metadata_payload(
        &stack,
        &target_rev,
        input.action,
        input.safe_pull.as_ref(),
        input.hc_timeout,
    );

    let (_, node_target) = {
        let mut conn = state.db.acquire().await?;
        load_node_target(&mut conn, node_uuid).await?
    };

    let auth_action = if input.dry_run {
        Action::DryRunStack
    } else {
        Action::DispatchRpc {
            method: input.method.to_string(),
            params: stored_payload.clone(),
            dry_run: false,
        }
    };
    let decision = match authorize(&ctx, &node_target, &auth_action) {
        Ok(d) => d,
        Err(err) => {
            audit_denial(
                state,
                &ctx.actor,
                Some(&stack.node_id),
                "deployment.denied",
                json!({ "stack_id": stack.id, "method": input.method, "action": input.action }),
            )
            .await?;
            return Err(err.into());
        }
    };

    // Dry run: lint compose + preview via agent without creating jobs or mutating state.
    if input.dry_run {
        let (hydrated, compose_lint_report) = {
            let mut conn = state.db.acquire().await?;
            let h = build_hydrated_deploy_params(
                &mut conn,
                key,
                &stack,
                &target_rev,
                input.action,
                input.safe_pull,
                input.hc_timeout,
            )
            .await?;
            let lint = h.compose_yaml.as_deref().map(lint_compose_yaml);
            (h, lint)
        };
        let agent_preview = if state.hub.is_connected(node_uuid).await {
            let rpc = RpcRequest {
                idempotency_key: input.idempotency_key,
                actor: ctx.actor.clone(),
                timeout_ms: 15_000,
                dry_run: true,
                approval_id: None,
                params: serde_json::to_value(&hydrated).unwrap_or_default(),
            };
            match state.hub.call_rpc(node_uuid, input.method, rpc).await {
                Ok(resp) if resp.ok => resp.data,
                Ok(resp) => {
                    let msg = resp
                        .error
                        .as_ref()
                        .map(|e| redact_sensitive_text(&e.message))
                        .unwrap_or_else(|| "dry-run validation failed".into());
                    return Err(bad_req("DRY_RUN_REJECTED", msg));
                }
                Err((status, resp)) => {
                    let msg = resp
                        .error
                        .as_ref()
                        .map(|e| redact_sensitive_text(&e.message))
                        .unwrap_or_else(|| "agent unavailable for dry-run".into());
                    return Err(PolicyError::new(status, "AGENT_UNAVAILABLE", msg));
                }
            }
        } else {
            None
        };

        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        audit_event(
            &mut tx,
            &ctx.actor,
            Some(&stack.node_id),
            "deployment.dry_run",
            sanitize_json_summary(&json!({
                "stack_id": stack.id,
                "revision_id": target_rev.id,
                "revision_no": target_rev.revision_no,
                "action": input.action,
            })),
        )
        .await?;
        tx.commit().await?;

        return Ok((
            StatusCode::OK,
            Json(json!({
                "dry_run": true,
                "stack_id": stack.id,
                "revision_id": target_rev.id,
                "revision_no": target_rev.revision_no,
                "action": input.action,
                "compose_lint": compose_lint_report,
                "preview": agent_preview,
            })),
        ));
    }

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;

    if decision == Decision::RequireProdApproval {
        check_session_step_up(&mut tx, &ctx, session_hash.as_deref(), now).await?;
    }

    // Check existing idempotent deployment first.
    if let Some(existing) = sqlx::query(
        "SELECT d.id, d.job_id, d.request_id, d.status, j.payload_hash
         FROM jobs j
         JOIN deployments d ON d.job_id = j.id
         WHERE j.idempotency_key = ?",
    )
    .bind(&input.idempotency_key)
    .fetch_optional(&mut *tx)
    .await?
    {
        let existing_hash: String = existing.get("payload_hash");
        if existing_hash != params_hash(&stored_payload) {
            return Err(PolicyError::new(
                StatusCode::CONFLICT,
                "IDEMPOTENCY_CONFLICT",
                "idempotency_key already bound to a different deployment payload",
            ));
        }
        tx.commit().await?;
        return Ok((
            StatusCode::OK,
            Json(json!({
                "id": existing.get::<String, _>("id"),
                "deployment_id": existing.get::<String, _>("id"),
                "job_id": existing.get::<String, _>("job_id"),
                "request_id": existing.get::<Option<String>, _>("request_id"),
                "status": existing.get::<String, _>("status"),
                "deduplicated": true,
            })),
        ));
    }

    let op_id = Uuid::new_v4().to_string();
    let expected_hash = params_hash(&stored_payload);
    let clean_approval = input
        .approval_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (initial_status, dep_status, request_id, approval_for_job) = if decision
        == Decision::RequireProdApproval
    {
        if let Some(ref appr_id) = clean_approval {
            consume_approval_in_tx(
                &mut tx,
                &approvals::ApprovalBinding {
                    approval_id: appr_id,
                    node_id: &stack.node_id,
                    action_scope: input.method,
                    resource_id: &stack.id,
                    params_hash: &expected_hash,
                    target_revision: node_target.revision,
                    operation_id: &op_id,
                },
                now,
            )
            .await?;
            sqlx::query(
                "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at)
                 VALUES (?, ?, ?, ?, ?, 0, ?, 'queued', ?)",
            )
            .bind(&op_id)
            .bind(&stack.node_id)
            .bind(&ctx.actor)
            .bind(input.method)
            .bind(&input.idempotency_key)
            .bind(appr_id)
            .bind(Utc::now().to_rfc3339())
            .execute(&mut *tx)
            .await?;
            (
                JobInitialStatus::Queued,
                "queued",
                None,
                Some(appr_id.clone()),
            )
        } else {
            let req_id = Uuid::new_v4().to_string();
            let req_summary = sanitize_json_summary(&stored_payload).to_string();
            sqlx::query(
                "INSERT INTO action_requests (
                    id, requester_actor, requester_user_id, node_id, action_scope,
                    resource_id, params_hash, params_json, target_revision, reason,
                    status, expires_at, created_at
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'awaiting_approval', ?, ?)",
            )
            .bind(&req_id)
            .bind(&ctx.actor)
            .bind(&ctx.user_id)
            .bind(&stack.node_id)
            .bind(input.method)
            .bind(&stack.id)
            .bind(&expected_hash)
            .bind(&req_summary)
            .bind(node_target.revision)
            .bind(format!(
                "Production {} on stack {}",
                input.action, stack.name
            ))
            .bind(now + APPROVAL_TTL_SECS)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            (
                JobInitialStatus::AwaitingApproval,
                "awaiting_approval",
                Some(req_id),
                None,
            )
        }
    } else {
        sqlx::query(
            "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at)
             VALUES (?, ?, ?, ?, ?, 0, NULL, 'queued', ?)",
        )
        .bind(&op_id)
        .bind(&stack.node_id)
        .bind(&ctx.actor)
        .bind(input.method)
        .bind(&input.idempotency_key)
        .bind(Utc::now().to_rfc3339())
        .execute(&mut *tx)
        .await?;
        (JobInitialStatus::Queued, "queued", None, None)
    };

    let outcome = jobs::enqueue(
        &mut tx,
        EnqueueJob {
            node_id: &stack.node_id,
            actor: &ctx.actor,
            request_id: request_id.as_deref(),
            operation_id: if initial_status == JobInitialStatus::Queued {
                Some(&op_id)
            } else {
                None
            },
            approval_id: approval_for_job.as_deref(),
            method: input.method,
            target_type: "stack",
            target_id: &stack.id,
            payload: &stored_payload,
            idempotency_key: &input.idempotency_key,
            status: initial_status,
            exclusive_deploy: true,
            retryable_pre_exec: input.action == "deploy" && stack.env != "prod",
            max_attempts: if stack.env == "prod" { 1 } else { 2 },
        },
        now,
    )
    .await?;

    let deployment_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO deployments (
            id, stack_id, node_id, revision_id, job_id, request_id,
            trigger_type, actor, status, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&deployment_id)
    .bind(&stack.id)
    .bind(&stack.node_id)
    .bind(&target_rev.id)
    .bind(&outcome.job_id)
    .bind(request_id.as_deref())
    .bind(input.trigger_type)
    .bind(&ctx.actor)
    .bind(dep_status)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&stack.node_id),
        if dep_status == "awaiting_approval" {
            "deployment.proposal"
        } else {
            "deployment.enqueue"
        },
        sanitize_json_summary(&json!({
            "deployment_id": deployment_id,
            "stack_id": stack.id,
            "revision_id": target_rev.id,
            "revision_no": target_rev.revision_no,
            "job_id": outcome.job_id,
            "request_id": request_id,
            "action": input.action,
            "status": dep_status,
        })),
    )
    .await?;

    tx.commit().await?;

    if initial_status == JobInitialStatus::Queued {
        let st = state.clone();
        tokio::spawn(async move {
            jobs::reconcile_and_dispatch_at(&st, Utc::now().timestamp()).await;
        });
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "id": deployment_id,
            "deployment_id": deployment_id,
            "job_id": outcome.job_id,
            "request_id": request_id,
            "revision_id": target_rev.id,
            "revision_no": target_rev.revision_no,
            "status": dep_status,
            "deduplicated": outcome.deduplicated,
        })),
    ))
}

async fn deploy_stack(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(stack_id): Path<String>,
    Json(body): Json<DeployStackReq>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, session_hash) =
        resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let idem_key =
        resolve_idempotency_key(&headers, body.idempotency_key.as_deref(), body.dry_run)?;

    let (source_type, image_ref) = {
        let mut conn = state.db.acquire().await?;
        let r: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT source_type, image_ref FROM stacks WHERE id = ? AND archived_at IS NULL",
        )
        .bind(&stack_id)
        .fetch_optional(&mut *conn)
        .await?;
        r.ok_or_else(|| {
            PolicyError::new(StatusCode::NOT_FOUND, "STACK_NOT_FOUND", "stack not found")
        })?
    };

    let method = if source_type == "git_repo" {
        "git.deploy_compose"
    } else {
        "docker.compose_apply"
    };
    let safe_pull = if source_type == "ghcr_image"
        && (body.min_age_hours.is_some()
            || body.require_trivy_scan.is_some()
            || body.fail_on_severity.is_some())
    {
        Some(SafePullParams {
            image: image_ref.unwrap_or_default(),
            min_age_hours: body.min_age_hours.unwrap_or(24),
            require_trivy_scan: body.require_trivy_scan.unwrap_or(true),
            fail_on_severity: body
                .fail_on_severity
                .unwrap_or_else(|| "CRITICAL".to_string()),
        })
    } else {
        None
    };

    submit_stack_job(
        &state,
        ctx,
        session_hash,
        SubmitStackJobInput {
            stack_id: &stack_id,
            requested_revision_id: body.revision_id.as_deref(),
            requested_revision_no: body.revision_no,
            trigger_type: "manual",
            action: "deploy",
            method,
            safe_pull,
            hc_timeout: body.healthcheck_timeout_secs,
            dry_run: body.dry_run,
            approval_id: body.approval_id,
            idempotency_key: idem_key,
        },
    )
    .await
}

async fn action_stack(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(stack_id): Path<String>,
    Json(body): Json<ActionStackReq>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, session_hash) =
        resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let act = body.action.trim().to_ascii_lowercase();
    let method = match act.as_str() {
        "start" | "stop" | "restart" => "docker.compose_apply",
        "down" => "docker.compose_down",
        "pull" => "docker.safe_pull",
        _ => {
            return Err(bad_req(
                "INVALID_STACK_ACTION",
                "action must be start, stop, restart, down, or pull",
            ));
        }
    };
    let idem_key =
        resolve_idempotency_key(&headers, body.idempotency_key.as_deref(), body.dry_run)?;

    let safe_pull = if act == "pull" {
        let pull = match body.safe_pull {
            Some(p) => p,
            None => {
                let mut conn = state.db.acquire().await?;
                let img: Option<String> = sqlx::query_scalar(
                    "SELECT image_ref FROM stacks WHERE id = ? AND archived_at IS NULL",
                )
                .bind(&stack_id)
                .fetch_optional(&mut *conn)
                .await?
                .flatten();
                let Some(image) = img else {
                    return Err(bad_req(
                        "MISSING_IMAGE_REF",
                        "stack has no image_ref and no safe_pull.image was supplied",
                    ));
                };
                SafePullParams {
                    image,
                    min_age_hours: 24,
                    require_trivy_scan: true,
                    fail_on_severity: "CRITICAL".to_string(),
                }
            }
        };
        Some(pull)
    } else {
        body.safe_pull
    };

    submit_stack_job(
        &state,
        ctx,
        session_hash,
        SubmitStackJobInput {
            stack_id: &stack_id,
            requested_revision_id: None,
            requested_revision_no: None,
            trigger_type: "manual",
            action: &act,
            method,
            safe_pull,
            hc_timeout: 30,
            dry_run: body.dry_run,
            approval_id: body.approval_id,
            idempotency_key: idem_key,
        },
    )
    .await
}

async fn rollback_stack(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(stack_id): Path<String>,
    Json(body): Json<RollbackStackReq>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, session_hash) =
        resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let idem_key =
        resolve_idempotency_key(&headers, body.idempotency_key.as_deref(), body.dry_run)?;

    let source_type: Option<String> = {
        let mut conn = state.db.acquire().await?;
        sqlx::query_scalar("SELECT source_type FROM stacks WHERE id = ? AND archived_at IS NULL")
            .bind(&stack_id)
            .fetch_optional(&mut *conn)
            .await?
    };
    let source_type = source_type.ok_or_else(|| {
        PolicyError::new(StatusCode::NOT_FOUND, "STACK_NOT_FOUND", "stack not found")
    })?;
    let method = if source_type == "git_repo" {
        "git.deploy_compose"
    } else {
        "docker.compose_apply"
    };

    submit_stack_job(
        &state,
        ctx,
        session_hash,
        SubmitStackJobInput {
            stack_id: &stack_id,
            requested_revision_id: body.revision_id.as_deref(),
            requested_revision_no: None,
            trigger_type: "rollback",
            action: "rollback",
            method,
            safe_pull: None,
            hc_timeout: body.healthcheck_timeout_secs,
            dry_run: body.dry_run,
            approval_id: body.approval_id,
            idempotency_key: idem_key,
        },
    )
    .await
}

async fn list_deployments(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Query(q): Query<ListDeploymentsQuery>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::Operations,
            id: None,
            node_id: q.node_id.clone(),
            env: None,
            revision: 0,
        },
        &Action::ReadDeployments,
    )?;

    let limit = q.limit.unwrap_or(50).clamp(1, 100);
    let mut conn = state.db.acquire().await?;
    let rows = sqlx::query(
        "SELECT d.id, d.stack_id, s.name AS stack_name, s.env, d.node_id, n.name AS node_name,
                d.revision_id, r.revision_no, r.source_type, r.commit_sha, r.image_digest,
                d.job_id, d.request_id, d.trigger_type, d.actor, d.status, d.created_at, d.finished_at,
                j.step, j.last_seq, j.has_gaps, j.truncated_before_seq, j.error_code, j.error_message
         FROM deployments d
         JOIN stacks s ON s.id = d.stack_id
         JOIN nodes n ON n.id = d.node_id
         JOIN deployment_revisions r ON r.id = d.revision_id
         LEFT JOIN jobs j ON j.id = d.job_id
         WHERE (? IS NULL OR d.stack_id = ?)
           AND (? IS NULL OR d.node_id = ?)
           AND (? IS NULL OR d.status = ?)
         ORDER BY d.created_at DESC
         LIMIT ?",
    )
    .bind(q.stack_id.as_deref())
    .bind(q.stack_id.as_deref())
    .bind(q.node_id.as_deref())
    .bind(q.node_id.as_deref())
    .bind(q.status.as_deref())
    .bind(q.status.as_deref())
    .bind(limit)
    .fetch_all(&mut *conn)
    .await?;

    let list: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let err_msg: Option<String> = r.get("error_message");
            json!({
                "id": r.get::<String, _>("id"),
                "stack_id": r.get::<String, _>("stack_id"),
                "stack_name": r.get::<String, _>("stack_name"),
                "env": r.get::<String, _>("env"),
                "node_id": r.get::<String, _>("node_id"),
                "node_name": r.get::<String, _>("node_name"),
                "revision_id": r.get::<String, _>("revision_id"),
                "revision_no": r.get::<i64, _>("revision_no"),
                "source_type": r.get::<String, _>("source_type"),
                "commit_sha": r.get::<Option<String>, _>("commit_sha"),
                "image_digest": r.get::<Option<String>, _>("image_digest"),
                "job_id": r.get::<Option<String>, _>("job_id"),
                "request_id": r.get::<Option<String>, _>("request_id"),
                "trigger_type": r.get::<String, _>("trigger_type"),
                "actor": r.get::<String, _>("actor"),
                "status": r.get::<String, _>("status"),
                "step": r.get::<Option<String>, _>("step"),
                "last_seq": r.get::<Option<i64>, _>("last_seq").unwrap_or(0),
                "has_gaps": r.get::<Option<i64>, _>("has_gaps").unwrap_or(0) != 0,
                "truncated_before_seq": r.get::<Option<i64>, _>("truncated_before_seq"),
                "error_code": r.get::<Option<String>, _>("error_code"),
                "error_message": err_msg.map(|m| redact_sensitive_text(&m)),
                "created_at": r.get::<i64, _>("created_at"),
                "finished_at": r.get::<Option<i64>, _>("finished_at"),
            })
        })
        .collect();

    Ok(Json(json!({ "deployments": list })))
}

async fn get_deployment(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(dep_id): Path<String>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::Operations,
            id: Some(dep_id.clone()),
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadDeployments,
    )?;

    let mut conn = state.db.acquire().await?;
    let row = sqlx::query(
        "SELECT d.id, d.stack_id, s.name AS stack_name, s.env, d.node_id, n.name AS node_name,
                d.revision_id, r.revision_no, r.source_type, r.commit_sha, r.image_digest, r.manifest_hash,
                d.job_id, d.request_id, d.trigger_type, d.actor, d.status, d.created_at, d.finished_at,
                j.step, j.attempt, j.last_seq, j.has_gaps, j.truncated_before_seq, j.error_code, j.error_message, j.result_json
         FROM deployments d
         JOIN stacks s ON s.id = d.stack_id
         JOIN nodes n ON n.id = d.node_id
         JOIN deployment_revisions r ON r.id = d.revision_id
         LEFT JOIN jobs j ON j.id = d.job_id
         WHERE d.id = ?",
    )
    .bind(&dep_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| {
        PolicyError::new(
            StatusCode::NOT_FOUND,
            "DEPLOYMENT_NOT_FOUND",
            "deployment not found",
        )
    })?;
    drop(conn);

    let job_id: Option<String> = row.get("job_id");
    let events_page = if let Some(ref jid) = job_id {
        Some(jobs::read_events(&state.db, jid, 0, WS_MAX_REPLAY).await?)
    } else {
        None
    };

    let err_msg: Option<String> = row.get("error_message");
    let result_summary = row
        .get::<Option<String>, _>("result_json")
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .map(|v| sanitize_json_summary(&v));

    Ok(Json(json!({
        "id": row.get::<String, _>("id"),
        "stack_id": row.get::<String, _>("stack_id"),
        "stack_name": row.get::<String, _>("stack_name"),
        "env": row.get::<String, _>("env"),
        "node_id": row.get::<String, _>("node_id"),
        "node_name": row.get::<String, _>("node_name"),
        "revision_id": row.get::<String, _>("revision_id"),
        "revision_no": row.get::<i64, _>("revision_no"),
        "source_type": row.get::<String, _>("source_type"),
        "commit_sha": row.get::<Option<String>, _>("commit_sha"),
        "image_digest": row.get::<Option<String>, _>("image_digest"),
        "manifest_hash": row.get::<String, _>("manifest_hash"),
        "job_id": job_id,
        "request_id": row.get::<Option<String>, _>("request_id"),
        "trigger_type": row.get::<String, _>("trigger_type"),
        "actor": row.get::<String, _>("actor"),
        "status": row.get::<String, _>("status"),
        "step": row.get::<Option<String>, _>("step"),
        "attempt": row.get::<Option<i64>, _>("attempt").unwrap_or(0),
        "last_seq": row.get::<Option<i64>, _>("last_seq").unwrap_or(0),
        "has_gaps": row.get::<Option<i64>, _>("has_gaps").unwrap_or(0) != 0,
        "truncated_before_seq": row.get::<Option<i64>, _>("truncated_before_seq"),
        "error_code": row.get::<Option<String>, _>("error_code"),
        "error_message": err_msg.map(|m| redact_sensitive_text(&m)),
        "result": result_summary,
        "events": events_page.as_ref().map(|p| &p.events),
        "created_at": row.get::<i64, _>("created_at"),
        "finished_at": row.get::<Option<i64>, _>("finished_at"),
    })))
}

async fn deployment_logs_ws(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    Path(dep_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<LogsWsQuery>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    if q.token.is_some() {
        return crate::auth_error_response(AuthError::Unauthorized);
    }
    let ctx = match auth::resolve(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return crate::auth_error_response(e),
    };
    if let Err(e) = approvals::check_session_prefix(&ctx, orig_uri.path()) {
        return crate::auth_error_response(e);
    }
    if ctx.kind == AuthKind::Session
        && auth::single_header(&headers, "origin") != Some(state.public_origin())
    {
        return crate::auth_error_response(AuthError::Forbidden);
    }

    let dep_info = {
        let Ok(mut conn) = state.db.acquire().await else {
            return crate::auth_error_response(AuthError::Unavailable);
        };
        let row = sqlx::query("SELECT node_id, job_id FROM deployments WHERE id = ?")
            .bind(&dep_id)
            .fetch_optional(&mut *conn)
            .await;
        match row {
            Ok(Some(r)) => {
                let node_str: String = r.get("node_id");
                let job_id: Option<String> = r.get("job_id");
                let Ok(node_uuid) = Uuid::parse_str(&node_str) else {
                    return StatusCode::BAD_REQUEST.into_response();
                };
                match load_node_target(&mut conn, node_uuid).await {
                    Ok((_, t)) => (t, job_id),
                    Err(e) => return crate::auth_error_response(e),
                }
            }
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(_) => return crate::auth_error_response(AuthError::Unavailable),
        }
    };

    if let Err(e) = authorize(&ctx, &dep_info.0, &Action::ReadLogs) {
        return crate::auth_error_response(e);
    }

    let session_guard = if ctx.kind == AuthKind::Session {
        let Ok(Some(raw_tok)) = auth::session_token(&headers) else {
            return crate::auth_error_response(AuthError::Unauthorized);
        };
        Some((sha256_hex(raw_tok.as_bytes()), ctx.role.clone()))
    } else {
        None
    };

    let Ok(ws) = ws else {
        return StatusCode::UPGRADE_REQUIRED.into_response();
    };
    let after_seq = q.after.max(0);
    let job_id = dep_info.1;

    ws.max_message_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| {
            stream_deployment_logs(socket, state, dep_id, job_id, after_seq, session_guard)
        })
}

async fn stream_deployment_logs(
    socket: WebSocket,
    state: AppState,
    dep_id: String,
    job_id: Option<String>,
    after_seq: i64,
    session_guard: Option<(String, String)>,
) {
    let mut rx = state.job_hub.subscribe();
    let (mut ws_tx, mut ws_rx) = socket.split();

    let Some(jid) = job_id else {
        let _ = ws_tx
            .send(Message::Text(
                json!({
                    "type": "snapshot",
                    "deployment_id": dep_id,
                    "job_id": Value::Null,
                    "events": [],
                    "has_gaps": false,
                })
                .to_string()
                .into(),
            ))
            .await;
        return;
    };

    let mut sent_seq = after_seq;
    let mut is_terminal = false;
    if let Ok(page) = jobs::read_events(&state.db, &jid, after_seq, WS_MAX_REPLAY).await {
        for ev in &page.events {
            sent_seq = sent_seq.max(ev.seq);
        }
        let job_meta: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT status, step FROM jobs WHERE id = ?")
                .bind(&jid)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
        let (job_status, job_step) = job_meta.unwrap_or_else(|| ("unknown".to_string(), None));
        is_terminal = matches!(
            job_status.as_str(),
            "succeeded" | "failed" | "rolled_back" | "cancelled"
        );
        let snap = json!({
            "type": "snapshot",
            "deployment_id": dep_id,
            "job_id": jid,
            "status": job_status,
            "step": job_step,
            "last_seq": page.latest_seq,
            "has_gaps": !page.gaps.is_empty(),
            "truncated": page.truncated,
            "oldest_seq": page.oldest_seq,
            "events": page.events,
            "terminal": is_terminal,
        });
        if ws_tx
            .send(Message::Text(snap.to_string().into()))
            .await
            .is_err()
        {
            return;
        }
    }

    if is_terminal {
        return;
    }

    let mut recheck = tokio::time::interval(std::time::Duration::from_secs(30));
    recheck.tick().await;

    loop {
        tokio::select! {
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
            ev = rx.recv() => {
                match ev {
                    Ok(msg) if msg.job_id == jid && msg.seq > sent_seq => {
                        sent_seq = msg.seq;
                        let frame = json!({
                            "type": "event",
                            "deployment_id": dep_id,
                            "job_id": msg.job_id,
                            "seq": msg.seq,
                            "step": msg.step,
                            "status": msg.status,
                            "summary": redact_sensitive_text(&msg.summary),
                            "terminal": msg.terminal,
                        });
                        if ws_tx.send(Message::Text(frame.to_string().into())).await.is_err() {
                            break;
                        }
                        if msg.terminal {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if let Ok(page) = jobs::read_events(&state.db, &jid, sent_seq, WS_MAX_REPLAY).await {
                            for ev_v in &page.events {
                                sent_seq = sent_seq.max(ev_v.seq);
                            }
                            let catchup = json!({
                                "type": "catchup",
                                "deployment_id": dep_id,
                                "job_id": jid,
                                "has_gaps": !page.gaps.is_empty(),
                                "truncated": page.truncated,
                                "oldest_seq": page.oldest_seq,
                                "events": page.events,
                            });
                            if ws_tx.send(Message::Text(catchup.to_string().into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            }
            incoming = ws_rx.next() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}
