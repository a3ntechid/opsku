use crate::{
    AppState, approvals,
    approvals::{PolicyError, audit_denial, audit_event, load_node_target, sanitize_json_summary},
    auth::single_header,
    crypto,
    jobs::{self, EnqueueJob, JobInitialStatus},
    policy::params_hash,
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    middleware,
    routing::post,
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use opsku_protocol::sha256_hex;
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::Row;
use subtle::ConstantTimeEq;
use uuid::Uuid;

const MAX_WEBHOOK_BYTES: usize = 256 * 1024;
const APPROVAL_TTL_SECS: i64 = 3600;

pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/webhooks/deploy/{stack_id}", post(ingest_deploy_webhook))
        .layer(DefaultBodyLimit::max(MAX_WEBHOOK_BYTES))
        .with_state(state)
        .layer(middleware::from_fn(approvals::apply_security_headers))
}

#[derive(sqlx::FromRow)]
struct WebhookStackRow {
    id: String,
    node_id: String,
    name: String,
    env: String,
    source_type: String,
    git_repo_id: Option<i64>,
    git_repo_url: Option<String>,
    git_branch: Option<String>,
    image_ref: Option<String>,
    ghcr_owner_id: Option<i64>,
    ghcr_owner: Option<String>,
    ghcr_package: Option<String>,
    ghcr_tag: Option<String>,
    env_version: i64,
    webhook_secret_enc: String,
    auto_deploy: i64,
}

struct VerifiedDelivery {
    provider: &'static str,
    trigger_type: &'static str,
    actor: &'static str,
    method: &'static str,
    ref_name: String,
    source_repo_id: String,
    commit_sha: Option<String>,
    image_digest: Option<String>,
    source_timestamp: Option<i64>,
}

fn decode_sha256_sig(header: &str) -> Option<[u8; 32]> {
    let hex_part = header.trim().strip_prefix("sha256=")?;
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    let (chunks, _) = hex_part.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[idx] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

fn parse_rfc3339_ts(v: Option<&str>) -> Option<i64> {
    v.and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.timestamp())
}

fn verify_github_push(
    stack: &WebhookStackRow,
    event_name: &str,
    payload: &Value,
) -> Result<VerifiedDelivery, PolicyError> {
    if event_name != "push" {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "UNSUPPORTED_WEBHOOK_EVENT",
            format!("expected push event for git_repo stack, got {event_name}"),
        ));
    }
    if payload.get("deleted").and_then(Value::as_bool) == Some(true) {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "DELETED_REF_REJECTED",
            "deleted branch webhook events are rejected",
        ));
    }

    let expected_repo_id = stack.git_repo_id.filter(|&id| id > 0).ok_or_else(|| {
        PolicyError::new(
            StatusCode::FORBIDDEN,
            "REPO_NOT_PINNED",
            "stack git_repo_id must be configured before accepting webhooks",
        )
    })?;
    let actual_repo_id = payload
        .pointer("/repository/id")
        .and_then(Value::as_i64)
        .unwrap_or(-1);
    if actual_repo_id != expected_repo_id {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "REPO_MISMATCH",
            "webhook repository.id does not match pinned stack repository",
        ));
    }

    let expected_branch = stack
        .git_branch
        .as_deref()
        .filter(|b| !b.is_empty())
        .ok_or_else(|| {
            PolicyError::new(
                StatusCode::FORBIDDEN,
                "BRANCH_NOT_PINNED",
                "stack git_branch is not configured",
            )
        })?;
    let expected_ref = format!("refs/heads/{expected_branch}");
    let actual_ref = payload.get("ref").and_then(Value::as_str).unwrap_or("");
    if actual_ref != expected_ref {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "BRANCH_MISMATCH",
            "webhook ref does not match pinned branch",
        ));
    }

    let sha_raw = payload.get("after").and_then(Value::as_str).unwrap_or("");
    let valid_sha = sha_raw.len() == 40
        && sha_raw.bytes().all(|b| b.is_ascii_hexdigit())
        && !sha_raw.bytes().all(|b| b == b'0');
    if !valid_sha {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "INVALID_COMMIT_SHA",
            "webhook requires non-zero 40-char commit SHA",
        ));
    }
    let commit_sha = sha_raw.to_ascii_lowercase();
    let source_timestamp = parse_rfc3339_ts(
        payload
            .pointer("/head_commit/timestamp")
            .and_then(Value::as_str),
    )
    .or_else(|| {
        payload
            .pointer("/repository/pushed_at")
            .and_then(Value::as_i64)
    });

    Ok(VerifiedDelivery {
        provider: "github",
        trigger_type: "webhook_github",
        actor: "webhook:github",
        method: "git.deploy_compose",
        ref_name: actual_ref.to_string(),
        source_repo_id: expected_repo_id.to_string(),
        commit_sha: Some(commit_sha),
        image_digest: None,
        source_timestamp,
    })
}

fn verify_ghcr_package(
    stack: &WebhookStackRow,
    event_name: &str,
    payload: &Value,
) -> Result<VerifiedDelivery, PolicyError> {
    if event_name != "package" || payload.get("action").and_then(Value::as_str) != Some("published")
    {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "UNSUPPORTED_WEBHOOK_EVENT",
            "expected published package event for ghcr_image stack",
        ));
    }

    if stack.ghcr_owner_id.is_none() && stack.git_repo_id.is_none() {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "REPO_NOT_PINNED",
            "stack ghcr_owner_id or git_repo_id must be pinned for GHCR webhooks",
        ));
    }

    let mut source_repo_id = String::new();
    if let Some(expected_owner_id) = stack.ghcr_owner_id {
        let actual_owner_id = payload
            .pointer("/package/owner/id")
            .and_then(Value::as_i64)
            .unwrap_or(-1);
        if actual_owner_id != expected_owner_id {
            return Err(PolicyError::new(
                StatusCode::FORBIDDEN,
                "REPO_MISMATCH",
                "GHCR package owner ID does not match stack",
            ));
        }
        source_repo_id = expected_owner_id.to_string();
    }
    if let Some(expected_repo_id) = stack.git_repo_id {
        let actual_repo_id = payload
            .pointer("/repository/id")
            .and_then(Value::as_i64)
            .unwrap_or(-1);
        if actual_repo_id != expected_repo_id {
            return Err(PolicyError::new(
                StatusCode::FORBIDDEN,
                "REPO_MISMATCH",
                "GHCR repository ID does not match stack",
            ));
        }
        source_repo_id = expected_repo_id.to_string();
    }

    if let Some(expected_owner) = stack.ghcr_owner.as_deref() {
        let actual_owner = payload
            .pointer("/package/owner/login")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !actual_owner.is_empty() && !actual_owner.eq_ignore_ascii_case(expected_owner) {
            return Err(PolicyError::new(
                StatusCode::FORBIDDEN,
                "REPO_MISMATCH",
                "GHCR owner login mismatch",
            ));
        }
    }

    let expected_pkg = stack
        .ghcr_package
        .as_deref()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            PolicyError::new(
                StatusCode::FORBIDDEN,
                "PACKAGE_NOT_PINNED",
                "stack ghcr_package is not configured",
            )
        })?;
    let actual_pkg = payload
        .pointer("/package/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if actual_pkg != expected_pkg {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "PACKAGE_MISMATCH",
            "GHCR package name mismatch",
        ));
    }

    let expected_tag = stack
        .ghcr_tag
        .as_deref()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            PolicyError::new(
                StatusCode::FORBIDDEN,
                "TAG_NOT_PINNED",
                "stack ghcr_tag is not configured",
            )
        })?;
    let actual_tag = payload
        .pointer("/package/package_version/container_metadata/tag/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if actual_tag != expected_tag {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "TAG_MISMATCH",
            "GHCR container tag does not match pinned tag",
        ));
    }

    let digest_raw = payload
        .pointer("/package/package_version/container_metadata/manifest/digest")
        .and_then(Value::as_str)
        .or_else(|| {
            payload
                .pointer("/package/package_version/name")
                .and_then(Value::as_str)
        })
        .unwrap_or("");
    let digest_hex = digest_raw.strip_prefix("sha256:").unwrap_or("");
    if digest_hex.len() != 64 || !digest_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "INVALID_IMAGE_DIGEST",
            "GHCR webhook must supply immutable sha256 digest",
        ));
    }
    let digest = format!("sha256:{}", digest_hex.to_ascii_lowercase());
    let source_timestamp = parse_rfc3339_ts(
        payload
            .pointer("/package/package_version/updated_at")
            .and_then(Value::as_str)
            .or_else(|| {
                payload
                    .pointer("/package/package_version/created_at")
                    .and_then(Value::as_str)
            }),
    );

    Ok(VerifiedDelivery {
        provider: "ghcr",
        trigger_type: "webhook_ghcr",
        actor: "webhook:ghcr",
        method: "docker.compose_apply",
        ref_name: format!("{expected_pkg}:{expected_tag}"),
        source_repo_id,
        commit_sha: None,
        image_digest: Some(digest),
        source_timestamp,
    })
}

async fn existing_receipt_response(
    tx: &mut sqlx::SqliteConnection,
    stack_id: &str,
    provider: &str,
    delivery_id: &str,
    payload_hash: &str,
) -> Result<Option<Json<Value>>, PolicyError> {
    let by_delivery = sqlx::query(
        "SELECT r.payload_hash, r.deployment_id, r.request_id, r.job_id,
                COALESCE(d.status, 'queued') AS status,
                d.revision_id
         FROM webhook_receipts r
         LEFT JOIN deployments d ON d.id = r.deployment_id
         WHERE r.stack_id = ? AND r.provider = ? AND r.delivery_id = ?",
    )
    .bind(stack_id)
    .bind(provider)
    .bind(delivery_id)
    .fetch_optional(&mut *tx)
    .await?;

    if let Some(row) = by_delivery {
        let recorded_hash: String = row.get("payload_hash");
        if recorded_hash != payload_hash {
            return Err(PolicyError::new(
                StatusCode::CONFLICT,
                "DELIVERY_ID_CONFLICT",
                "delivery_id already recorded with a different payload",
            ));
        }
        return Ok(Some(Json(json!({
            "id": row.get::<Option<String>, _>("deployment_id"),
            "deployment_id": row.get::<Option<String>, _>("deployment_id"),
            "request_id": row.get::<Option<String>, _>("request_id"),
            "job_id": row.get::<Option<String>, _>("job_id"),
            "revision_id": row.get::<Option<String>, _>("revision_id"),
            "status": row.get::<String, _>("status"),
            "deduplicated": true,
        }))));
    }

    let by_hash = sqlx::query(
        "SELECT r.deployment_id, r.request_id, r.job_id,
                COALESCE(d.status, 'queued') AS status,
                d.revision_id
         FROM webhook_receipts r
         LEFT JOIN deployments d ON d.id = r.deployment_id
         WHERE r.stack_id = ? AND r.provider = ? AND r.payload_hash = ?",
    )
    .bind(stack_id)
    .bind(provider)
    .bind(payload_hash)
    .fetch_optional(&mut *tx)
    .await?;

    if let Some(row) = by_hash {
        return Ok(Some(Json(json!({
            "id": row.get::<Option<String>, _>("deployment_id"),
            "deployment_id": row.get::<Option<String>, _>("deployment_id"),
            "request_id": row.get::<Option<String>, _>("request_id"),
            "job_id": row.get::<Option<String>, _>("job_id"),
            "revision_id": row.get::<Option<String>, _>("revision_id"),
            "status": row.get::<String, _>("status"),
            "deduplicated": true,
        }))));
    }

    Ok(None)
}

async fn reject_if_stale_revision(
    tx: &mut sqlx::SqliteConnection,
    stack_id: &str,
    verified: &VerifiedDelivery,
) -> Result<(), PolicyError> {
    let latest = sqlx::query(
        "SELECT revision_no, source_timestamp
         FROM deployment_revisions
         WHERE stack_id = ?
         ORDER BY revision_no DESC
         LIMIT 1",
    )
    .bind(stack_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(latest_row) = latest else {
        return Ok(());
    };
    let latest_rev_no: i64 = latest_row.get("revision_no");
    let latest_ts: Option<i64> = latest_row.get("source_timestamp");

    if let (Some(in_ts), Some(prev_ts)) = (verified.source_timestamp, latest_ts)
        && in_ts < prev_ts
    {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "STALE_REVISION",
            "webhook timestamp precedes latest verified stack revision",
        ));
    }

    let superseded: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM deployment_revisions
         WHERE stack_id = ? AND revision_no < ?
           AND ((? IS NOT NULL AND commit_sha = ?) OR (? IS NOT NULL AND image_digest = ?))",
    )
    .bind(stack_id)
    .bind(latest_rev_no)
    .bind(verified.commit_sha.as_deref())
    .bind(verified.commit_sha.as_deref())
    .bind(verified.image_digest.as_deref())
    .bind(verified.image_digest.as_deref())
    .fetch_one(&mut *tx)
    .await?;

    if superseded > 0 {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "STALE_REVISION",
            "superseded commit or image digest rejected to prevent downgrade",
        ));
    }

    Ok(())
}

async fn ingest_deploy_webhook(
    State(state): State<AppState>,
    Path(stack_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, PolicyError> {
    let key = state.crypto_key()?;
    let stack_uuid = Uuid::parse_str(stack_id.trim()).map_err(|_| {
        PolicyError::new(StatusCode::NOT_FOUND, "STACK_NOT_FOUND", "stack not found")
    })?;
    let stack_id = stack_uuid.to_string();

    let sig_header = single_header(&headers, "x-hub-signature-256").ok_or_else(|| {
        PolicyError::new(
            StatusCode::UNAUTHORIZED,
            "MISSING_SIGNATURE",
            "X-Hub-Signature-256 header required",
        )
    })?;
    let provided_mac = decode_sha256_sig(sig_header).ok_or_else(|| {
        PolicyError::new(
            StatusCode::UNAUTHORIZED,
            "INVALID_SIGNATURE",
            "malformed X-Hub-Signature-256",
        )
    })?;

    let event_name = single_header(&headers, "x-github-event")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            PolicyError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_WEBHOOK_HEADERS",
                "X-GitHub-Event header required",
            )
        })?;

    let delivery_id = single_header(&headers, "x-github-delivery")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(|| {
            PolicyError::new(
                StatusCode::BAD_REQUEST,
                "INVALID_WEBHOOK_HEADERS",
                "X-GitHub-Delivery header required",
            )
        })?;

    let mut conn = state.db.acquire().await?;
    let stack = sqlx::query_as::<_, WebhookStackRow>(
        "SELECT id, node_id, name, env, source_type,
                git_repo_id, git_repo_url, git_branch, image_ref,
                ghcr_owner_id, ghcr_owner, ghcr_package, ghcr_tag,
                env_version, webhook_secret_enc, auto_deploy
         FROM stacks
         WHERE id = ? AND archived_at IS NULL",
    )
    .bind(&stack_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| PolicyError::new(StatusCode::NOT_FOUND, "STACK_NOT_FOUND", "stack not found"))?;
    drop(conn);

    // Decrypt stack secret and verify HMAC on raw bytes in constant time BEFORE JSON parsing.
    let secret_bytes = crypto::open(
        key,
        "stacks",
        &stack.id,
        "webhook_secret",
        &stack.webhook_secret_enc,
    )
    .map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            "failed to decrypt webhook secret",
        )
    })?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret_bytes).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            "invalid HMAC secret",
        )
    })?;
    mac.update(&body);
    let expected_mac = mac.finalize().into_bytes();
    if !bool::from(expected_mac.as_slice().ct_eq(&provided_mac)) {
        audit_denial(
            &state,
            "webhook:unauthenticated",
            Some(&stack.node_id),
            "webhook.signature_failed",
            json!({ "stack_id": stack.id, "delivery_id": delivery_id }),
        )
        .await?;
        return Err(PolicyError::new(
            StatusCode::UNAUTHORIZED,
            "INVALID_SIGNATURE",
            "webhook signature verification failed",
        ));
    }

    let payload_hash = sha256_hex(&body);
    let payload: Value = serde_json::from_slice(&body).map_err(|_| {
        PolicyError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_JSON",
            "malformed webhook JSON",
        )
    })?;

    let verified = match stack.source_type.as_str() {
        "git_repo" => verify_github_push(&stack, &event_name, &payload),
        "ghcr_image" => verify_ghcr_package(&stack, &event_name, &payload),
        _ => Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "SOURCE_NOT_WEBHOOK_ENABLED",
            "stack source_type does not accept webhook deployments",
        )),
    };
    let verified = match verified {
        Ok(v) => v,
        Err(err) => {
            audit_denial(
                &state,
                "webhook:attribution_rejected",
                Some(&stack.node_id),
                "webhook.rejected",
                json!({
                    "stack_id": stack.id,
                    "delivery_id": delivery_id,
                    "code": err.code,
                }),
            )
            .await?;
            return Err(err);
        }
    };

    let now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;

    if let Some(existing) = existing_receipt_response(
        &mut tx,
        &stack.id,
        verified.provider,
        &delivery_id,
        &payload_hash,
    )
    .await?
    {
        tx.commit().await?;
        return Ok(existing);
    }

    if let Err(e) = reject_if_stale_revision(&mut tx, &stack.id, &verified).await {
        tx.rollback().await?;
        audit_denial(
            &state,
            verified.actor,
            Some(&stack.node_id),
            "webhook.stale_rejected",
            json!({
                "stack_id": stack.id,
                "delivery_id": delivery_id,
                "commit_sha": verified.commit_sha,
                "image_digest": verified.image_digest,
            }),
        )
        .await?;
        return Err(e);
    }

    if stack.auto_deploy == 0 {
        audit_event(
            &mut tx,
            verified.actor,
            Some(&stack.node_id),
            "webhook.ignored",
            json!({
                "stack_id": stack.id,
                "delivery_id": delivery_id,
                "reason": "auto_deploy_disabled",
            }),
        )
        .await?;
        tx.commit().await?;
        return Ok(Json(json!({
            "id": Value::Null,
            "status": "ignored",
            "reason": "auto_deploy_disabled",
            "deduplicated": false,
        })));
    }

    let node_uuid = Uuid::parse_str(&stack.node_id).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INVALID_NODE",
            "bad node uuid",
        )
    })?;
    let (_, node_target) = load_node_target(&mut tx, node_uuid).await?;
    if node_target.env.as_deref() != Some(stack.env.as_str()) {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "ENV_NODE_MISMATCH",
            "stack environment does not match node environment",
        ));
    }

    let max_rev_no: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(revision_no), 0) FROM deployment_revisions WHERE stack_id = ?",
    )
    .bind(&stack.id)
    .fetch_one(&mut *tx)
    .await?;
    let next_rev_no = max_rev_no + 1;
    let rev_id = Uuid::new_v4().to_string();

    let manifest_hash = sha256_hex(
        json!({
            "stack_id": stack.id,
            "revision_no": next_rev_no,
            "provider": verified.provider,
            "ref": verified.ref_name,
            "commit_sha": verified.commit_sha,
            "image_digest": verified.image_digest,
            "git_repo_url": stack.git_repo_url,
            "image_ref": stack.image_ref,
            "env_version": stack.env_version,
        })
        .to_string()
        .as_bytes(),
    );

    sqlx::query(
        "INSERT INTO deployment_revisions (
            id, stack_id, revision_no, source_type, commit_sha, image_digest,
            manifest_hash, compose_snapshot_enc, env_version, source_timestamp, created_by, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)",
    )
    .bind(&rev_id)
    .bind(&stack.id)
    .bind(next_rev_no)
    .bind(&stack.source_type)
    .bind(&verified.commit_sha)
    .bind(&verified.image_digest)
    .bind(&manifest_hash)
    .bind(stack.env_version)
    .bind(verified.source_timestamp)
    .bind(verified.actor)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query("UPDATE stacks SET revision = ?, updated_at = ? WHERE id = ?")
        .bind(next_rev_no)
        .bind(now)
        .bind(&stack.id)
        .execute(&mut *tx)
        .await?;

    let job_payload = json!({
        "stack_id": stack.id,
        "stack_name": stack.name,
        "env": stack.env,
        "revision_id": rev_id,
        "revision_no": next_rev_no,
        "provider": verified.provider,
        "ref": verified.ref_name,
        "commit_sha": verified.commit_sha,
        "image_digest": verified.image_digest,
    });

    let is_prod = stack.env == "prod";
    let request_id = if is_prod {
        let req_id = Uuid::new_v4().to_string();
        let req_hash = params_hash(&job_payload);
        let req_summary = sanitize_json_summary(&job_payload).to_string();
        sqlx::query(
            "INSERT INTO action_requests (
                id, requester_actor, requester_user_id, node_id, action_scope,
                resource_id, params_hash, params_json, target_revision, reason,
                status, expires_at, created_at
             ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, 'awaiting_approval', ?, ?)",
        )
        .bind(&req_id)
        .bind(verified.actor)
        .bind(&stack.node_id)
        .bind(verified.method)
        .bind(&stack.id)
        .bind(&req_hash)
        .bind(&req_summary)
        .bind(node_target.revision)
        .bind(format!(
            "Signed {} webhook delivery for {}",
            verified.provider, stack.name
        ))
        .bind(now + APPROVAL_TTL_SECS)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        Some(req_id)
    } else {
        None
    };

    let job_outcome = jobs::enqueue(
        &mut tx,
        EnqueueJob {
            node_id: &stack.node_id,
            actor: verified.actor,
            request_id: request_id.as_deref(),
            operation_id: None,
            approval_id: None,
            method: verified.method,
            target_type: "stack",
            target_id: &stack.id,
            payload: &job_payload,
            idempotency_key: &format!("webhook:{}:{}", verified.provider, payload_hash),
            status: if is_prod {
                JobInitialStatus::AwaitingApproval
            } else {
                JobInitialStatus::Queued
            },
            exclusive_deploy: true,
            retryable_pre_exec: !is_prod,
            max_attempts: if is_prod { 1 } else { 2 },
        },
        now,
    )
    .await?;

    let dep_status = if is_prod {
        "awaiting_approval"
    } else {
        "queued"
    };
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
    .bind(&rev_id)
    .bind(&job_outcome.job_id)
    .bind(request_id.as_deref())
    .bind(verified.trigger_type)
    .bind(verified.actor)
    .bind(dep_status)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let receipt_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO webhook_receipts (
            id, stack_id, provider, delivery_id, payload_hash,
            event_name, ref_name, source_repo_id, commit_sha, image_digest,
            deployment_id, request_id, job_id, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&receipt_id)
    .bind(&stack.id)
    .bind(verified.provider)
    .bind(&delivery_id)
    .bind(&payload_hash)
    .bind(&event_name)
    .bind(&verified.ref_name)
    .bind(&verified.source_repo_id)
    .bind(verified.commit_sha.as_deref())
    .bind(verified.image_digest.as_deref())
    .bind(&deployment_id)
    .bind(request_id.as_deref())
    .bind(&job_outcome.job_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        verified.actor,
        Some(&stack.node_id),
        if is_prod {
            "webhook.prod.proposal"
        } else {
            "webhook.queued"
        },
        sanitize_json_summary(&json!({
            "stack_id": stack.id,
            "deployment_id": deployment_id,
            "request_id": request_id,
            "job_id": job_outcome.job_id,
            "revision_no": next_rev_no,
            "provider": verified.provider,
            "delivery_id": delivery_id,
        })),
    )
    .await?;

    tx.commit().await?;

    Ok(Json(json!({
        "id": deployment_id,
        "deployment_id": deployment_id,
        "request_id": request_id,
        "job_id": job_outcome.job_id,
        "revision_id": rev_id,
        "status": dep_status,
        "deduplicated": false,
    })))
}
