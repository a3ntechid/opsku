use crate::{
    AppState,
    approvals::{
        ApprovalBinding, PolicyError, apply_security_headers, audit_denial, audit_event,
        consume_approval_in_tx, load_node_target, resolve_for_request, sanitize_json_summary,
    },
    policy::{
        Action, Decision, Target, TargetKind, action_scope_for_rpc, authorize, params_hash,
        resource_id_for_rpc,
    },
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, OriginalUri, Path, Query, State},
    http::{HeaderMap, Method, StatusCode},
    middleware,
    routing::{get, post},
};
use chrono::Utc;
use opsku_protocol::{
    Envelope, ErrorCode, FrameKind, JobAckEvent, JobProgressEvent, JobResultEvent, JobStartAck,
    JobStartParams, JobStatusParams, JobStatusReply, RpcRequest, is_valid_job_step,
    redact_sensitive_text,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection, SqlitePool};
use tokio::sync::broadcast;
use uuid::Uuid;

pub const LEASE_TTL_SECS: i64 = 45;
pub const JOB_DEADLINE_SECS: i64 = 900;
pub const MAX_REPLAY_LIMIT: i64 = 200;
pub const DEFAULT_REPLAY_LIMIT: i64 = 100;
pub const MAX_STORED_EVENTS_PER_JOB: i64 = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobInitialStatus {
    AwaitingApproval,
    Queued,
}

impl JobInitialStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingApproval => "awaiting_approval",
            Self::Queued => "queued",
        }
    }
}

pub struct EnqueueJob<'a> {
    pub node_id: &'a str,
    pub actor: &'a str,
    pub request_id: Option<&'a str>,
    pub operation_id: Option<&'a str>,
    pub approval_id: Option<&'a str>,
    pub method: &'a str,
    pub target_type: &'a str,
    pub target_id: &'a str,
    pub payload: &'a Value,
    pub idempotency_key: &'a str,
    pub status: JobInitialStatus,
    pub exclusive_deploy: bool,
    pub retryable_pre_exec: bool,
    pub max_attempts: i64,
}

#[derive(Debug, Clone)]
pub struct EnqueueOutcome {
    pub job_id: String,
    pub deduplicated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobEventRecord {
    pub id: i64,
    pub job_id: String,
    pub attempt: i64,
    pub seq: i64,
    pub step: Option<String>,
    pub kind: String,
    pub summary: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobGap {
    pub after_seq: i64,
    pub before_seq: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobEventsPage {
    pub job_id: String,
    pub after: i64,
    pub next_after: i64,
    pub latest_seq: i64,
    pub oldest_seq: Option<i64>,
    pub truncated: bool,
    pub gaps: Vec<JobGap>,
    pub events: Vec<JobEventRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobBroadcast {
    pub job_id: String,
    pub seq: i64,
    pub step: Option<String>,
    pub status: Option<String>,
    pub summary: String,
    pub terminal: bool,
}

pub struct JobHub {
    tx: broadcast::Sender<JobBroadcast>,
}

impl Default for JobHub {
    fn default() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self { tx }
    }
}

impl JobHub {
    pub fn subscribe(&self) -> broadcast::Receiver<JobBroadcast> {
        self.tx.subscribe()
    }

    pub fn publish(&self, msg: JobBroadcast) {
        let _ = self.tx.send(msg);
    }
}

pub(crate) fn routes(state: AppState) -> Router {
    Router::new()
        .route("/jobs/{id}", get(get_job))
        .route("/jobs/{id}/events", get(get_job_events))
        .route("/nodes/{id}/jobs", post(enqueue_node_job))
        .layer(DefaultBodyLimit::max(65_536))
        .layer(middleware::from_fn(apply_security_headers))
        .with_state(state)
}

fn backoff_secs_for_attempt(attempt: i64) -> i64 {
    match attempt {
        1 => 10,
        _ => 60,
    }
}

/// Enqueues a durable job inside the caller's active `BEGIN IMMEDIATE` transaction.
pub async fn enqueue(
    tx: &mut SqliteConnection,
    input: EnqueueJob<'_>,
    now_unix: i64,
) -> Result<EnqueueOutcome, PolicyError> {
    let idem = input.idempotency_key.trim();
    if idem.is_empty() || idem.len() > 256 || input.method.trim().is_empty() {
        return Err(PolicyError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_JOB",
            "idempotency_key and method are required",
        ));
    }
    let payload_hash = params_hash(input.payload);
    let existing =
        sqlx::query("SELECT id, node_id, method, payload_hash FROM jobs WHERE idempotency_key = ?")
            .bind(idem)
            .fetch_optional(&mut *tx)
            .await?;

    if let Some(row) = existing {
        let ex_id: String = row.get("id");
        let ex_node: String = row.get("node_id");
        let ex_method: String = row.get("method");
        let ex_hash: String = row.get("payload_hash");
        if ex_node == input.node_id && ex_method == input.method && ex_hash == payload_hash {
            return Ok(EnqueueOutcome {
                job_id: ex_id,
                deduplicated: true,
            });
        }
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "IDEMPOTENCY_CONFLICT",
            "idempotency_key already used with a different job payload",
        ));
    }

    let job_id = Uuid::new_v4().to_string();
    let max_attempts = input.max_attempts.clamp(1, 3);
    let payload_str = input.payload.to_string();

    sqlx::query(
        "INSERT INTO jobs (
            id, request_id, operation_id, approval_id, node_id, actor,
            method, target_type, target_id, idempotency_key, payload_hash, payload_json,
            exclusive_deploy, retryable_pre_exec, status, max_attempts, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&job_id)
    .bind(input.request_id)
    .bind(input.operation_id)
    .bind(input.approval_id)
    .bind(input.node_id)
    .bind(input.actor)
    .bind(input.method)
    .bind(input.target_type)
    .bind(input.target_id)
    .bind(idem)
    .bind(&payload_hash)
    .bind(&payload_str)
    .bind(if input.exclusive_deploy { 1i64 } else { 0i64 })
    .bind(if input.retryable_pre_exec { 1i64 } else { 0i64 })
    .bind(input.status.as_str())
    .bind(max_attempts)
    .bind(now_unix)
    .bind(now_unix)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut *tx,
        input.actor,
        Some(input.node_id),
        "job.enqueue",
        json!({
            "job_id": job_id,
            "method": input.method,
            "target_type": input.target_type,
            "target_id": input.target_id,
            "status": input.status.as_str(),
            "idempotency_key": idem,
        }),
    )
    .await?;

    Ok(EnqueueOutcome {
        job_id,
        deduplicated: false,
    })
}

pub async fn read_events(
    db: &SqlitePool,
    job_id: &str,
    after_seq: i64,
    limit: i64,
) -> Result<JobEventsPage, PolicyError> {
    let job_row =
        sqlx::query("SELECT last_seq, has_gaps, truncated_before_seq FROM jobs WHERE id = ?")
            .bind(job_id)
            .fetch_optional(db)
            .await?
            .ok_or_else(|| PolicyError::new(StatusCode::NOT_FOUND, "NOT_FOUND", "job not found"))?;

    let latest_seq: i64 = job_row.get("last_seq");
    let truncated_before_seq: Option<i64> = job_row.get("truncated_before_seq");
    let after = after_seq.max(0);
    let capped_limit = limit.clamp(1, MAX_REPLAY_LIMIT);

    let oldest_seq: Option<i64> =
        sqlx::query_scalar("SELECT MIN(seq) FROM job_events WHERE job_id = ?")
            .bind(job_id)
            .fetch_one(db)
            .await?;

    let mut rows = sqlx::query(
        "SELECT id, job_id, attempt, seq, step, kind, summary, created_at
         FROM job_events
         WHERE job_id = ? AND seq > ?
         ORDER BY seq ASC
         LIMIT ?",
    )
    .bind(job_id)
    .bind(after)
    .bind(capped_limit + 1)
    .fetch_all(db)
    .await?;

    let has_more = rows.len() > capped_limit as usize;
    if has_more {
        rows.truncate(capped_limit as usize);
    }

    let events: Vec<JobEventRecord> = rows
        .into_iter()
        .map(|r| JobEventRecord {
            id: r.get("id"),
            job_id: r.get("job_id"),
            attempt: r.get("attempt"),
            seq: r.get("seq"),
            step: r.get("step"),
            kind: r.get("kind"),
            summary: r.get("summary"),
            created_at: r.get("created_at"),
        })
        .collect();

    let pruned_missed = truncated_before_seq.is_some_and(|t| after < t);
    let truncated = pruned_missed || has_more;

    let mut gaps = Vec::new();
    let mut expected_prev = if pruned_missed {
        events.first().map_or(after, |e| e.seq - 1)
    } else {
        after
    };
    for ev in &events {
        if ev.seq > expected_prev + 1 {
            gaps.push(JobGap {
                after_seq: expected_prev,
                before_seq: ev.seq,
            });
        }
        expected_prev = ev.seq;
    }

    let next_after = events.last().map_or(after, |e| e.seq);

    Ok(JobEventsPage {
        job_id: job_id.to_string(),
        after,
        next_after,
        latest_seq,
        oldest_seq,
        truncated,
        gaps,
        events,
    })
}

#[derive(Deserialize)]
struct JobEventsQuery {
    #[serde(default)]
    after: i64,
    limit: Option<i64>,
}

async fn get_job(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::Operations,
            id: Some(job_id.clone()),
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadOperations,
    )?;

    let row = sqlx::query(
        "SELECT id, request_id, operation_id, approval_id, node_id, actor, method,
                target_type, target_id, idempotency_key, payload_hash, payload_json,
                exclusive_deploy, retryable_pre_exec, status, step, attempt, max_attempts,
                lease_expires_at, deadline_at, next_retry_at, started_at, last_seq,
                has_gaps, truncated_before_seq, error_code, error_message, result_json,
                created_at, updated_at, finished_at
         FROM jobs WHERE id = ?",
    )
    .bind(&job_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| PolicyError::new(StatusCode::NOT_FOUND, "NOT_FOUND", "job not found"))?;

    let payload_val = serde_json::from_str::<Value>(row.get("payload_json"))
        .map(|v| sanitize_json_summary(&v))
        .unwrap_or_else(|_| json!({}));
    let result_val = row
        .get::<Option<String>, _>("result_json")
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .map(|v| sanitize_json_summary(&v));

    Ok(Json(json!({
        "id": row.get::<String, _>("id"),
        "request_id": row.get::<Option<String>, _>("request_id"),
        "operation_id": row.get::<Option<String>, _>("operation_id"),
        "approval_id": row.get::<Option<String>, _>("approval_id"),
        "node_id": row.get::<String, _>("node_id"),
        "actor": row.get::<String, _>("actor"),
        "method": row.get::<String, _>("method"),
        "target_type": row.get::<String, _>("target_type"),
        "target_id": row.get::<String, _>("target_id"),
        "idempotency_key": row.get::<String, _>("idempotency_key"),
        "payload_hash": row.get::<String, _>("payload_hash"),
        "payload": payload_val,
        "exclusive_deploy": row.get::<i64, _>("exclusive_deploy") == 1,
        "retryable_pre_exec": row.get::<i64, _>("retryable_pre_exec") == 1,
        "status": row.get::<String, _>("status"),
        "step": row.get::<Option<String>, _>("step"),
        "attempt": row.get::<i64, _>("attempt"),
        "max_attempts": row.get::<i64, _>("max_attempts"),
        "lease_expires_at": row.get::<Option<i64>, _>("lease_expires_at"),
        "deadline_at": row.get::<Option<i64>, _>("deadline_at"),
        "next_retry_at": row.get::<Option<i64>, _>("next_retry_at"),
        "started_at": row.get::<Option<i64>, _>("started_at"),
        "last_seq": row.get::<i64, _>("last_seq"),
        "has_gaps": row.get::<i64, _>("has_gaps") == 1,
        "truncated_before_seq": row.get::<Option<i64>, _>("truncated_before_seq"),
        "error_code": row.get::<Option<String>, _>("error_code"),
        "error_message": row.get::<Option<String>, _>("error_message"),
        "result": result_val,
        "created_at": row.get::<i64, _>("created_at"),
        "updated_at": row.get::<i64, _>("updated_at"),
        "finished_at": row.get::<Option<i64>, _>("finished_at"),
    })))
}

async fn get_job_events(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    Query(q): Query<JobEventsQuery>,
) -> Result<Json<JobEventsPage>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::Operations,
            id: Some(job_id.clone()),
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadOperations,
    )?;

    let limit = q.limit.unwrap_or(DEFAULT_REPLAY_LIMIT);
    let page = read_events(&state.db, &job_id, q.after, limit).await?;
    Ok(Json(page))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnqueueNodeJobBody {
    method: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    approval_id: Option<String>,
    idempotency_key: String,
    #[serde(default = "default_true")]
    exclusive_deploy: bool,
    #[serde(default)]
    retryable_pre_exec: bool,
}

fn default_true() -> bool {
    true
}

async fn enqueue_node_job(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(node_id): Path<Uuid>,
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
    let body: EnqueueNodeJobBody = serde_json::from_value(raw).map_err(|_| {
        PolicyError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            "invalid job enqueue payload",
        )
    })?;

    let node_id_str = node_id.to_string();
    let now_unix = Utc::now().timestamp();
    let now_rfc = Utc::now().to_rfc3339();
    let clean_approval = body
        .approval_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let (node_name, target) = load_node_target(&mut tx, node_id).await?;
    let is_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM nodes WHERE id = ?")
            .bind(&node_id_str)
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or(false);
    if is_revoked {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "NODE_REVOKED",
            "node has been revoked",
        ));
    }

    let decision = authorize(
        &ctx,
        &target,
        &Action::DispatchRpc {
            method: body.method.clone(),
            params: body.params.clone(),
            dry_run: body.dry_run,
        },
    )?;

    let op_id = Uuid::new_v4().to_string();
    if decision == Decision::RequireProdApproval {
        let Some(ref apr_id) = clean_approval else {
            audit_event(
                &mut tx,
                &ctx.actor,
                Some(&node_id_str),
                "job.approval_required",
                json!({ "method": body.method }),
            )
            .await?;
            tx.commit().await?;
            return Err(PolicyError::new(
                StatusCode::PRECONDITION_REQUIRED,
                "APPROVAL_REQUIRED",
                "production job requires an approved single-use approval_id",
            ));
        };
        let action_scope = action_scope_for_rpc(&body.method, &body.params);
        let resource_id = resource_id_for_rpc(&body.method, &body.params, &node_name);
        let expected_hash = params_hash(&body.params);
        if let Err(err) = consume_approval_in_tx(
            &mut tx,
            &ApprovalBinding {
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
            let _ = tx.rollback().await;
            let _ = audit_denial(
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
            .await;
            return Err(err);
        }
    }

    let resource_id = resource_id_for_rpc(&body.method, &body.params, &node_name);
    let outcome = enqueue(
        &mut tx,
        EnqueueJob {
            node_id: &node_id_str,
            actor: &ctx.actor,
            request_id: None,
            operation_id: None,
            approval_id: clean_approval.as_deref(),
            method: &body.method,
            target_type: "node",
            target_id: &resource_id,
            payload: &body.params,
            idempotency_key: &body.idempotency_key,
            status: JobInitialStatus::Queued,
            exclusive_deploy: body.exclusive_deploy,
            retryable_pre_exec: body.retryable_pre_exec
                && !matches!(body.method.as_str(), "backup.restore"),
            max_attempts: if body.retryable_pre_exec
                && !matches!(body.method.as_str(), "backup.restore")
            {
                3
            } else {
                1
            },
        },
        now_unix,
    )
    .await?;

    if !outcome.deduplicated {
        sqlx::query(
            "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?)",
        )
        .bind(&op_id)
        .bind(&node_id_str)
        .bind(&ctx.actor)
        .bind(&body.method)
        .bind(format!("job-op-{}", outcome.job_id))
        .bind(if body.dry_run { 1i64 } else { 0i64 })
        .bind(&clean_approval)
        .bind(&now_rfc)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE jobs SET operation_id = ? WHERE id = ?")
            .bind(&op_id)
            .bind(&outcome.job_id)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;

    let status_code = if outcome.deduplicated {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((
        status_code,
        Json(json!({
            "job_id": outcome.job_id,
            "status": "queued",
            "deduplicated": outcome.deduplicated,
        })),
    ))
}

async fn prune_old_progress_events_tx(
    tx: &mut SqliteConnection,
    job_id: &str,
) -> Result<(), sqlx::Error> {
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM job_events WHERE job_id = ?")
        .bind(job_id)
        .fetch_one(&mut *tx)
        .await?;
    let excess = total - MAX_STORED_EVENTS_PER_JOB;
    if excess <= 0 {
        return Ok(());
    }
    let deleted_max_seq: Option<i64> = sqlx::query_scalar(
        "SELECT MAX(seq) FROM (
            SELECT seq FROM job_events
            WHERE job_id = ? AND kind = 'progress'
            ORDER BY seq ASC
            LIMIT ?
        )",
    )
    .bind(job_id)
    .bind(excess)
    .fetch_one(&mut *tx)
    .await?;

    if let Some(max_del) = deleted_max_seq {
        sqlx::query(
            "DELETE FROM job_events
             WHERE id IN (
                 SELECT id FROM job_events
                 WHERE job_id = ? AND kind = 'progress'
                 ORDER BY seq ASC
                 LIMIT ?
             )",
        )
        .bind(job_id)
        .bind(excess)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE jobs
             SET truncated_before_seq = CASE
                 WHEN truncated_before_seq IS NULL OR truncated_before_seq < ? THEN ?
                 ELSE truncated_before_seq
             END
             WHERE id = ?",
        )
        .bind(max_del)
        .bind(max_del)
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
    }
    Ok(())
}

struct IngestResult {
    accepted: bool,
    broadcast: Option<JobBroadcast>,
    ack_seq: Option<u64>,
}

async fn ingest_progress_tx(
    tx: &mut SqliteConnection,
    auth_node_id: Uuid,
    ev: &JobProgressEvent,
    now_unix: i64,
) -> Result<IngestResult, sqlx::Error> {
    let job_id_str = ev.job_id.to_string();
    let row =
        sqlx::query("SELECT node_id, status, attempt, last_seq, has_gaps FROM jobs WHERE id = ?")
            .bind(&job_id_str)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(row) = row else {
        return Ok(IngestResult {
            accepted: false,
            broadcast: None,
            ack_seq: None,
        });
    };

    let job_node: String = row.get("node_id");
    let status: String = row.get("status");
    let attempt: i64 = row.get("attempt");
    let last_seq: i64 = row.get("last_seq");
    let has_gaps: i64 = row.get("has_gaps");

    if job_node != auth_node_id.to_string() || i64::from(ev.attempt) != attempt || ev.seq == 0 {
        return Ok(IngestResult {
            accepted: false,
            broadcast: None,
            ack_seq: None,
        });
    }
    if !matches!(status.as_str(), "claimed" | "running" | "reconciling") {
        let seq_i64 = i64::try_from(ev.seq).unwrap_or(i64::MAX);
        if seq_i64 <= last_seq
            && matches!(
                status.as_str(),
                "succeeded" | "failed" | "rolled_back" | "cancelled"
            )
        {
            return Ok(IngestResult {
                accepted: true,
                broadcast: None,
                ack_seq: Some(ev.seq),
            });
        }
        return Ok(IngestResult {
            accepted: false,
            broadcast: None,
            ack_seq: None,
        });
    }

    let seq_i64 = i64::try_from(ev.seq).unwrap_or(i64::MAX);
    let clean_step = ev
        .step
        .as_deref()
        .filter(|s| is_valid_job_step(s))
        .map(str::to_string);
    let clean_summary = redact_sensitive_text(&ev.summary);

    let ins = sqlx::query(
        "INSERT OR IGNORE INTO job_events (job_id, attempt, seq, step, kind, summary, created_at)
         VALUES (?, ?, ?, ?, 'progress', ?, ?)",
    )
    .bind(&job_id_str)
    .bind(attempt)
    .bind(seq_i64)
    .bind(&clean_step)
    .bind(&clean_summary)
    .bind(now_unix)
    .execute(&mut *tx)
    .await?;

    if ins.rows_affected() == 0 {
        // Duplicate sequence: acknowledge idempotently without duplicating state or fanout.
        return Ok(IngestResult {
            accepted: true,
            broadcast: None,
            ack_seq: Some(ev.seq),
        });
    }

    let gap_detected = has_gaps == 1 || seq_i64 > last_seq + 1;
    let new_last = last_seq.max(seq_i64);
    sqlx::query(
        "UPDATE jobs
         SET last_seq = ?,
             has_gaps = ?,
             step = COALESCE(?, step),
             status = CASE WHEN status = 'claimed' THEN 'running' ELSE status END,
             started_at = COALESCE(started_at, ?),
             lease_expires_at = ?,
             updated_at = ?
         WHERE id = ?",
    )
    .bind(new_last)
    .bind(if gap_detected { 1i64 } else { 0i64 })
    .bind(&clean_step)
    .bind(now_unix)
    .bind(now_unix + LEASE_TTL_SECS)
    .bind(now_unix)
    .bind(&job_id_str)
    .execute(&mut *tx)
    .await?;

    prune_old_progress_events_tx(&mut *tx, &job_id_str).await?;
    crate::deployments::sync_from_job_tx(&mut *tx, &job_id_str, "running", None, now_unix).await?;
    crate::backups::sync_from_job_tx(&mut *tx, &job_id_str, "running", None, now_unix).await?;

    Ok(IngestResult {
        accepted: true,
        broadcast: Some(JobBroadcast {
            job_id: job_id_str,
            seq: seq_i64,
            step: clean_step,
            status: Some("running".to_string()),
            summary: clean_summary,
            terminal: false,
        }),
        ack_seq: Some(ev.seq),
    })
}

async fn ingest_result_tx(
    tx: &mut SqliteConnection,
    auth_node_id: Uuid,
    ev: &JobResultEvent,
    now_unix: i64,
) -> Result<IngestResult, sqlx::Error> {
    if !matches!(
        ev.status.as_str(),
        "succeeded" | "failed" | "rolled_back" | "cancelled"
    ) || ev.seq == 0
    {
        return Ok(IngestResult {
            accepted: false,
            broadcast: None,
            ack_seq: None,
        });
    }

    let job_id_str = ev.job_id.to_string();
    let row = sqlx::query(
        "SELECT node_id, status, attempt, last_seq, has_gaps, actor, method, operation_id
         FROM jobs WHERE id = ?",
    )
    .bind(&job_id_str)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(IngestResult {
            accepted: false,
            broadcast: None,
            ack_seq: None,
        });
    };

    let job_node: String = row.get("node_id");
    let status: String = row.get("status");
    let attempt: i64 = row.get("attempt");
    let last_seq: i64 = row.get("last_seq");
    let has_gaps: i64 = row.get("has_gaps");
    let actor: String = row.get("actor");
    let method: String = row.get("method");
    let operation_id: Option<String> = row.get("operation_id");

    if job_node != auth_node_id.to_string() || i64::from(ev.attempt) != attempt {
        return Ok(IngestResult {
            accepted: false,
            broadcast: None,
            ack_seq: None,
        });
    }
    if !matches!(status.as_str(), "claimed" | "running" | "reconciling") {
        let seq_i64 = i64::try_from(ev.seq).unwrap_or(i64::MAX);
        if status == ev.status && seq_i64 <= last_seq {
            return Ok(IngestResult {
                accepted: true,
                broadcast: None,
                ack_seq: Some(ev.seq),
            });
        }
        return Ok(IngestResult {
            accepted: false,
            broadcast: None,
            ack_seq: None,
        });
    }

    let seq_i64 = i64::try_from(ev.seq).unwrap_or(i64::MAX);
    let clean_step = ev
        .step
        .as_deref()
        .filter(|s| is_valid_job_step(s))
        .map(str::to_string);
    let clean_summary = redact_sensitive_text(&ev.summary);

    let ins = sqlx::query(
        "INSERT OR IGNORE INTO job_events (job_id, attempt, seq, step, kind, summary, created_at)
         VALUES (?, ?, ?, ?, 'result', ?, ?)",
    )
    .bind(&job_id_str)
    .bind(attempt)
    .bind(seq_i64)
    .bind(&clean_step)
    .bind(&clean_summary)
    .bind(now_unix)
    .execute(&mut *tx)
    .await?;

    let gap_detected = has_gaps == 1 || (ins.rows_affected() > 0 && seq_i64 > last_seq + 1);
    let new_last = last_seq.max(seq_i64);
    let err_code = ev.error.as_ref().map(|e| format!("{:?}", e.code));
    let err_msg = ev.error.as_ref().map(|e| redact_sensitive_text(&e.message));
    let result_val = json!({
        "ok": ev.status == "succeeded",
        "status": ev.status,
        "summary": clean_summary,
        "data": ev.result,
        "error": ev.error,
    });
    let result_str = result_val.to_string();

    sqlx::query(
        "UPDATE jobs
         SET status = ?,
             step = COALESCE(?, step),
             last_seq = ?,
             has_gaps = ?,
             lease_owner = NULL,
             lease_expires_at = NULL,
             error_code = ?,
             error_message = ?,
             result_json = ?,
             finished_at = ?,
             updated_at = ?
         WHERE id = ?",
    )
    .bind(&ev.status)
    .bind(&clean_step)
    .bind(new_last)
    .bind(if gap_detected { 1i64 } else { 0i64 })
    .bind(&err_code)
    .bind(&err_msg)
    .bind(&result_str)
    .bind(now_unix)
    .bind(now_unix)
    .bind(&job_id_str)
    .execute(&mut *tx)
    .await?;

    if let Some(ref op_id) = operation_id {
        let now_rfc = Utc::now().to_rfc3339();
        sqlx::query(
            "UPDATE operations SET status = ?, result_json = ?, finished_at = ? WHERE id = ?",
        )
        .bind(&ev.status)
        .bind(&result_str)
        .bind(&now_rfc)
        .bind(op_id)
        .execute(&mut *tx)
        .await?;
    }

    crate::deployments::sync_from_job_tx(
        &mut *tx,
        &job_id_str,
        &ev.status,
        Some(&result_val),
        now_unix,
    )
    .await?;
    crate::backups::sync_from_job_tx(
        &mut *tx,
        &job_id_str,
        &ev.status,
        Some(&result_val),
        now_unix,
    )
    .await?;

    audit_event(
        &mut *tx,
        &actor,
        Some(&job_node),
        "job.finished",
        json!({
            "job_id": job_id_str,
            "method": method,
            "attempt": attempt,
            "status": ev.status,
            "summary": clean_summary,
        }),
    )
    .await
    .map_err(|_| sqlx::Error::Protocol("audit write failed".into()))?;

    Ok(IngestResult {
        accepted: true,
        broadcast: Some(JobBroadcast {
            job_id: job_id_str,
            seq: seq_i64,
            step: clean_step,
            status: Some(ev.status.clone()),
            summary: clean_summary,
            terminal: true,
        }),
        ack_seq: Some(ev.seq),
    })
}

async fn send_job_ack(state: &AppState, node_id: Uuid, job_id: Uuid, attempt: u32, acked_seq: u64) {
    let ack_env = Envelope::new(
        FrameKind::Event,
        "job.ack",
        serde_json::to_value(JobAckEvent {
            job_id,
            attempt,
            acked_seq,
        })
        .unwrap_or_default(),
    );
    let _ = state.hub.send_to_agent(node_id, ack_env).await;
}

pub async fn handle_job_progress(
    state: &AppState,
    auth_node_id: Uuid,
    ev: JobProgressEvent,
    now_unix: i64,
) {
    let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
        return;
    };
    let Ok(res) = ingest_progress_tx(&mut tx, auth_node_id, &ev, now_unix).await else {
        let _ = tx.rollback().await;
        return;
    };
    if !res.accepted || tx.commit().await.is_err() {
        return;
    }
    if let Some(b) = res.broadcast {
        state.job_hub.publish(b);
    }
    if let Some(seq) = res.ack_seq {
        send_job_ack(state, auth_node_id, ev.job_id, ev.attempt, seq).await;
    }
}

pub async fn handle_job_result(
    state: &AppState,
    auth_node_id: Uuid,
    ev: JobResultEvent,
    now_unix: i64,
) {
    let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
        return;
    };
    let Ok(res) = ingest_result_tx(&mut tx, auth_node_id, &ev, now_unix).await else {
        let _ = tx.rollback().await;
        return;
    };
    if !res.accepted || tx.commit().await.is_err() {
        return;
    }
    if let Some(b) = res.broadcast {
        state.job_hub.publish(b);
    }
    if let Some(seq) = res.ack_seq {
        send_job_ack(state, auth_node_id, ev.job_id, ev.attempt, seq).await;
    }
}

pub async fn reconcile_on_boot(db: &SqlitePool, now_unix: i64) -> Result<u64, sqlx::Error> {
    let res = sqlx::query(
        "UPDATE jobs
         SET status = 'reconciling', lease_owner = NULL, updated_at = ?
         WHERE status IN ('claimed', 'running')",
    )
    .bind(now_unix)
    .execute(db)
    .await?;
    Ok(res.rows_affected())
}

pub async fn on_agent_disconnected(
    db: &SqlitePool,
    node_id: Uuid,
    now_unix: i64,
) -> Result<u64, sqlx::Error> {
    let res = sqlx::query(
        "UPDATE jobs
         SET status = 'reconciling', updated_at = ?
         WHERE node_id = ? AND status IN ('claimed', 'running')",
    )
    .bind(now_unix)
    .bind(node_id.to_string())
    .execute(db)
    .await?;
    Ok(res.rows_affected())
}

async fn mark_needs_review(
    state: &AppState,
    job_id: &str,
    node_id: &str,
    actor: &str,
    reason: &str,
    now_unix: i64,
) {
    let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
        return;
    };
    let upd = sqlx::query(
        "UPDATE jobs
         SET status = 'needs_review',
             lease_owner = NULL,
             lease_expires_at = NULL,
             error_code = 'UNCERTAIN_OUTCOME',
             error_message = ?,
             updated_at = ?
         WHERE id = ? AND status IN ('claimed', 'running', 'reconciling')",
    )
    .bind(redact_sensitive_text(reason))
    .bind(now_unix)
    .bind(job_id)
    .execute(&mut *tx)
    .await;
    if !matches!(upd, Ok(r) if r.rows_affected() == 1) {
        let _ = tx.rollback().await;
        return;
    }
    let _ =
        crate::deployments::sync_from_job_tx(&mut tx, job_id, "needs_review", None, now_unix).await;
    let _ = crate::backups::sync_from_job_tx(&mut tx, job_id, "needs_review", None, now_unix).await;
    if audit_event(
        &mut tx,
        actor,
        Some(node_id),
        "job.needs_review",
        json!({ "job_id": job_id, "reason": redact_sensitive_text(reason) }),
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        return;
    }
    let _ = tx.commit().await;
}

struct JobRunMeta<'a> {
    job_id: &'a str,
    node_id: &'a str,
    actor: &'a str,
    operation_id: Option<&'a str>,
    attempt: i64,
    max_attempts: i64,
    retryable_pre_exec: bool,
}

struct PreExecFailure<'a> {
    retryable_err: bool,
    error_code: &'a str,
    error_message: &'a str,
}

async fn mark_failed_or_retry_pre_exec(
    state: &AppState,
    meta: &JobRunMeta<'_>,
    failure: PreExecFailure<'_>,
    now_unix: i64,
) {
    let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
        return;
    };
    let clean_msg = redact_sensitive_text(failure.error_message);
    if meta.retryable_pre_exec && failure.retryable_err && meta.attempt < meta.max_attempts {
        let next_retry = now_unix + backoff_secs_for_attempt(meta.attempt);
        let upd = sqlx::query(
            "UPDATE jobs
             SET status = 'queued',
                 lease_owner = NULL,
                 lease_expires_at = NULL,
                 next_retry_at = ?,
                 error_code = ?,
                 error_message = ?,
                 updated_at = ?
             WHERE id = ? AND status IN ('claimed', 'reconciling') AND started_at IS NULL",
        )
        .bind(next_retry)
        .bind(failure.error_code)
        .bind(&clean_msg)
        .bind(now_unix)
        .bind(meta.job_id)
        .execute(&mut *tx)
        .await;
        if matches!(upd, Ok(r) if r.rows_affected() == 1) {
            let _ = tx.commit().await;
            return;
        }
        let _ = tx.rollback().await;
        return;
    }

    let final_code =
        if meta.retryable_pre_exec && failure.retryable_err && meta.attempt >= meta.max_attempts {
            "MAX_RETRIES_EXHAUSTED"
        } else {
            failure.error_code
        };
    let upd = sqlx::query(
        "UPDATE jobs
         SET status = 'failed',
             lease_owner = NULL,
             lease_expires_at = NULL,
             next_retry_at = NULL,
             error_code = ?,
             error_message = ?,
             finished_at = ?,
             updated_at = ?
         WHERE id = ? AND status IN ('claimed', 'reconciling')",
    )
    .bind(final_code)
    .bind(&clean_msg)
    .bind(now_unix)
    .bind(now_unix)
    .bind(meta.job_id)
    .execute(&mut *tx)
    .await;

    if !matches!(upd, Ok(r) if r.rows_affected() == 1) {
        let _ = tx.rollback().await;
        return;
    }

    if let Some(op_id) = meta.operation_id {
        let now_rfc = Utc::now().to_rfc3339();
        let _ = sqlx::query(
            "UPDATE operations SET status = 'failed', result_json = ?, finished_at = ? WHERE id = ?",
        )
        .bind(json!({ "ok": false, "error_code": final_code, "message": clean_msg }).to_string())
        .bind(&now_rfc)
        .bind(op_id)
        .execute(&mut *tx)
        .await;
    }
    let _ =
        crate::deployments::sync_from_job_tx(&mut tx, meta.job_id, "failed", None, now_unix).await;
    let _ = crate::backups::sync_from_job_tx(&mut tx, meta.job_id, "failed", None, now_unix).await;

    if audit_event(
        &mut tx,
        meta.actor,
        Some(meta.node_id),
        "job.failed",
        json!({
            "job_id": meta.job_id,
            "attempt": meta.attempt,
            "error_code": final_code,
            "message": clean_msg,
        }),
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        return;
    }
    let _ = tx.commit().await;
}

struct ReconcileJobCtx<'a> {
    job_id: Uuid,
    node_id: Uuid,
    meta: JobRunMeta<'a>,
    started_at: Option<i64>,
    deadline_at: Option<i64>,
}

async fn apply_reconcile_reply(
    state: &AppState,
    ctx: ReconcileJobCtx<'_>,
    reply: JobStatusReply,
    now_unix: i64,
) {
    let job_id = ctx.job_id;
    let node_id = ctx.node_id;
    let meta = ctx.meta;

    if reply.state == "unknown" {
        if ctx.started_at.is_none() && meta.retryable_pre_exec && meta.attempt < meta.max_attempts {
            mark_failed_or_retry_pre_exec(
                state,
                &meta,
                PreExecFailure {
                    retryable_err: true,
                    error_code: "AGENT_JOB_UNKNOWN",
                    error_message: "agent did not record pre-exec job; scheduling retry",
                },
                now_unix,
            )
            .await;
        } else {
            mark_needs_review(
                state,
                meta.job_id,
                meta.node_id,
                meta.actor,
                "agent reported unknown state for in-flight job",
                now_unix,
            )
            .await;
        }
        return;
    }

    let mut events = reply.replayed_events;
    events.sort_by_key(|e| e.seq);

    let is_terminal = matches!(
        reply.state.as_str(),
        "succeeded" | "failed" | "rolled_back" | "cancelled"
    );

    let mut broadcasts = Vec::new();
    let mut ack_max: u64 = 0;

    if let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await {
        for ev in &events {
            if is_terminal && ev.kind == "result" {
                continue;
            }
            let p_ev = JobProgressEvent {
                job_id,
                attempt: reply.attempt,
                seq: ev.seq,
                step: ev.step.clone(),
                summary: ev.summary.clone(),
            };
            if let Ok(res) = ingest_progress_tx(&mut tx, node_id, &p_ev, now_unix).await
                && res.accepted
            {
                if let Some(b) = res.broadcast {
                    broadcasts.push(b);
                }
                if let Some(s) = res.ack_seq {
                    ack_max = ack_max.max(s);
                }
            }
        }

        if is_terminal {
            let term_entry = events.iter().rev().find(|e| e.kind == "result");
            let term_seq = term_entry.map(|e| e.seq).unwrap_or(reply.last_seq.max(1));
            let term_step = term_entry.and_then(|e| e.step.clone());
            let term_summary = term_entry
                .map(|e| e.summary.clone())
                .unwrap_or_else(|| format!("reconciled terminal state {}", reply.state));
            let t_ev = JobResultEvent {
                job_id,
                attempt: reply.attempt,
                seq: term_seq,
                status: reply.state.clone(),
                step: term_step,
                summary: term_summary,
                result: reply.result.as_ref().and_then(|r| r.data.clone()),
                error: reply.result.as_ref().and_then(|r| r.error.clone()),
            };
            if let Ok(res) = ingest_result_tx(&mut tx, node_id, &t_ev, now_unix).await
                && res.accepted
            {
                if let Some(b) = res.broadcast {
                    broadcasts.push(b);
                }
                if let Some(s) = res.ack_seq {
                    ack_max = ack_max.max(s);
                }
            }
        } else if reply.state == "running" {
            if ctx.deadline_at.is_some_and(|d| d <= now_unix) {
                let _ = tx.rollback().await;
                mark_needs_review(
                    state,
                    meta.job_id,
                    meta.node_id,
                    meta.actor,
                    "job exceeded deadline while running",
                    now_unix,
                )
                .await;
                return;
            }
            let _ = sqlx::query(
                "UPDATE jobs
                 SET status = 'running',
                     lease_owner = ?,
                     lease_expires_at = ?,
                     started_at = COALESCE(started_at, ?),
                     updated_at = ?
                 WHERE id = ? AND status = 'reconciling'",
            )
            .bind(&state.instance_id)
            .bind(now_unix + LEASE_TTL_SECS)
            .bind(now_unix)
            .bind(now_unix)
            .bind(meta.job_id)
            .execute(&mut *tx)
            .await;
        }

        if tx.commit().await.is_ok() {
            for b in broadcasts {
                state.job_hub.publish(b);
            }
            if ack_max > 0 {
                send_job_ack(state, node_id, job_id, reply.attempt, ack_max).await;
            }
        }
    }
}

pub async fn reconcile_and_dispatch_at(state: &AppState, now_unix: i64) {
    // 1. Expire stale leases and deadlines into 'reconciling' (still holding node lock).
    // Guard with a lock-free read so the 2s worker does not take a SQLite write lock when idle.
    let has_stale_jobs: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM jobs
             WHERE status IN ('claimed', 'running')
               AND ((lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
                 OR (deadline_at IS NOT NULL AND deadline_at <= ?))
         )",
    )
    .bind(now_unix)
    .bind(now_unix)
    .fetch_one(&state.db)
    .await
    .unwrap_or(false);

    if has_stale_jobs {
        let _ = sqlx::query(
            "UPDATE jobs
             SET status = 'reconciling', updated_at = ?
             WHERE status IN ('claimed', 'running')
               AND ((lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
                 OR (deadline_at IS NOT NULL AND deadline_at <= ?))",
        )
        .bind(now_unix)
        .bind(now_unix)
        .bind(now_unix)
        .execute(&state.db)
        .await;
    }

    // 2. Reconcile 'reconciling' jobs for connected nodes.
    let reconciling_rows = sqlx::query(
        "SELECT id, node_id, actor, operation_id, attempt, max_attempts,
                retryable_pre_exec, started_at, deadline_at, last_seq
         FROM jobs
         WHERE status = 'reconciling'
         ORDER BY created_at ASC
         LIMIT 50",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for r in reconciling_rows {
        let job_id_str: String = r.get("id");
        let node_id_str: String = r.get("node_id");
        let Ok(job_id) = Uuid::parse_str(&job_id_str) else {
            continue;
        };
        let Ok(node_id) = Uuid::parse_str(&node_id_str) else {
            continue;
        };
        if !state.hub.is_connected(node_id).await {
            continue;
        }
        let actor: String = r.get("actor");
        let operation_id: Option<String> = r.get("operation_id");
        let attempt: i64 = r.get("attempt");
        let max_attempts: i64 = r.get("max_attempts");
        let retryable_pre_exec = r.get::<i64, _>("retryable_pre_exec") == 1;
        let started_at: Option<i64> = r.get("started_at");
        let deadline_at: Option<i64> = r.get("deadline_at");
        let last_seq: i64 = r.get("last_seq");

        let req_attempt = u32::try_from(attempt.max(1)).unwrap_or(1);
        let status_req = RpcRequest {
            idempotency_key: format!("status-{job_id_str}-{req_attempt}-{now_unix}"),
            actor: actor.clone(),
            timeout_ms: 10_000,
            dry_run: false,
            approval_id: None,
            params: serde_json::to_value(JobStatusParams {
                job_id,
                attempt: req_attempt,
                after_seq: u64::try_from(last_seq.max(0)).unwrap_or(0),
            })
            .unwrap_or_default(),
        };

        if let Ok(resp) = state.hub.call_rpc(node_id, "job.status", status_req).await
            && resp.ok
            && let Some(data) = resp.data
            && let Ok(reply) = serde_json::from_value::<JobStatusReply>(data)
        {
            apply_reconcile_reply(
                state,
                ReconcileJobCtx {
                    job_id,
                    node_id,
                    meta: JobRunMeta {
                        job_id: &job_id_str,
                        node_id: &node_id_str,
                        actor: &actor,
                        operation_id: operation_id.as_deref(),
                        attempt,
                        max_attempts,
                        retryable_pre_exec,
                    },
                    started_at,
                    deadline_at,
                },
                reply,
                now_unix,
            )
            .await;
        }
    }

    // 3. Dispatch eligible queued jobs (at most one active/ambiguous deploy per node).
    let queued_rows = sqlx::query(
        "SELECT j.id, j.node_id, j.actor, j.operation_id, j.approval_id, j.method,
                j.target_type, j.idempotency_key, j.payload_json, j.exclusive_deploy,
                j.retryable_pre_exec, j.attempt, j.max_attempts
         FROM jobs j
         JOIN nodes n ON n.id = j.node_id
         WHERE j.status = 'queued'
           AND (j.next_retry_at IS NULL OR j.next_retry_at <= ?)
           AND n.revoked_at IS NULL
         ORDER BY j.created_at ASC, j.id ASC
         LIMIT 50",
    )
    .bind(now_unix)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for r in queued_rows {
        let job_id_str: String = r.get("id");
        let node_id_str: String = r.get("node_id");
        let Ok(job_id) = Uuid::parse_str(&job_id_str) else {
            continue;
        };
        let Ok(node_id) = Uuid::parse_str(&node_id_str) else {
            continue;
        };
        if !state.hub.is_connected(node_id).await {
            continue;
        }
        let actor: String = r.get("actor");
        let operation_id: Option<String> = r.get("operation_id");
        let approval_id: Option<String> = r.get("approval_id");
        let method: String = r.get("method");
        let target_type: String = r.get("target_type");
        let idempotency_key: String = r.get("idempotency_key");
        let payload_json: String = r.get("payload_json");
        let exclusive_deploy = r.get::<i64, _>("exclusive_deploy") == 1;
        let retryable_pre_exec = r.get::<i64, _>("retryable_pre_exec") == 1;
        let prev_attempt: i64 = r.get("attempt");
        let max_attempts: i64 = r.get("max_attempts");

        let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
            continue;
        };
        if exclusive_deploy {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                    SELECT 1 FROM jobs
                    WHERE node_id = ? AND exclusive_deploy = 1
                      AND status IN ('claimed', 'running', 'reconciling', 'needs_review')
                )",
            )
            .bind(&node_id_str)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(true);
            if blocked {
                let _ = tx.rollback().await;
                continue;
            }
        }

        let new_attempt = prev_attempt + 1;
        let claim = sqlx::query(
            "UPDATE jobs
             SET status = 'claimed',
                 attempt = ?,
                 lease_owner = ?,
                 lease_expires_at = ?,
                 started_at = NULL,
                 next_retry_at = NULL,
                 updated_at = ?
             WHERE id = ? AND status = 'queued'",
        )
        .bind(new_attempt)
        .bind(&state.instance_id)
        .bind(now_unix + LEASE_TTL_SECS)
        .bind(now_unix)
        .bind(&job_id_str)
        .execute(&mut *tx)
        .await;
        if !matches!(claim, Ok(c) if c.rows_affected() == 1) || tx.commit().await.is_err() {
            continue;
        }

        let stored_val: Value = serde_json::from_str(&payload_json).unwrap_or_else(|_| json!({}));
        let params_val: Value = if target_type == "stack" && stored_val.get("stack_id").is_some() {
            match crate::deployments::hydrate_stack_job_params(state, &stored_val).await {
                Ok(hydrated) => hydrated,
                Err(err) => {
                    let meta = JobRunMeta {
                        job_id: &job_id_str,
                        node_id: &node_id_str,
                        actor: &actor,
                        operation_id: operation_id.as_deref(),
                        attempt: new_attempt,
                        max_attempts,
                        retryable_pre_exec: false,
                    };
                    mark_failed_or_retry_pre_exec(
                        state,
                        &meta,
                        PreExecFailure {
                            retryable_err: false,
                            error_code: err.code,
                            error_message: &err.message,
                        },
                        now_unix,
                    )
                    .await;
                    continue;
                }
            }
        } else if matches!(target_type.as_str(), "database" | "backup_schedule")
            && matches!(
                method.as_str(),
                "db.provision" | "backup.run" | "backup.restore"
            )
            && (stored_val.get("database_id").is_some()
                || stored_val.get("schedule_id").is_some()
                || stored_val.get("artifact_id").is_some())
        {
            match crate::backups::hydrate_backup_job_params(state, &method, &stored_val).await {
                Ok(hydrated) => hydrated,
                Err(err) => {
                    let meta = JobRunMeta {
                        job_id: &job_id_str,
                        node_id: &node_id_str,
                        actor: &actor,
                        operation_id: operation_id.as_deref(),
                        attempt: new_attempt,
                        max_attempts,
                        retryable_pre_exec: false,
                    };
                    mark_failed_or_retry_pre_exec(
                        state,
                        &meta,
                        PreExecFailure {
                            retryable_err: false,
                            error_code: err.code,
                            error_message: &err.message,
                        },
                        now_unix,
                    )
                    .await;
                    continue;
                }
            }
        } else {
            stored_val
        };
        let start_req = RpcRequest {
            idempotency_key: idempotency_key.clone(),
            actor: actor.clone(),
            timeout_ms: 10_000,
            dry_run: false,
            approval_id,
            params: serde_json::to_value(JobStartParams {
                job_id,
                attempt: u32::try_from(new_attempt).unwrap_or(1),
                idempotency_key,
                method,
                dry_run: false,
                approval_id: None,
                params: params_val,
            })
            .unwrap_or_default(),
        };

        let meta = JobRunMeta {
            job_id: &job_id_str,
            node_id: &node_id_str,
            actor: &actor,
            operation_id: operation_id.as_deref(),
            attempt: new_attempt,
            max_attempts,
            retryable_pre_exec,
        };

        match state.hub.call_rpc(node_id, "job.start", start_req).await {
            Ok(resp) if resp.ok => {
                let ack = resp
                    .data
                    .and_then(|d| serde_json::from_value::<JobStartAck>(d).ok());
                if ack.is_some_and(|a| a.accepted) {
                    let _ = sqlx::query(
                        "UPDATE jobs
                         SET status = 'running',
                             started_at = COALESCE(started_at, ?),
                             lease_expires_at = ?,
                             deadline_at = COALESCE(deadline_at, ?),
                             updated_at = ?
                         WHERE id = ? AND status = 'claimed' AND attempt = ?",
                    )
                    .bind(now_unix)
                    .bind(now_unix + LEASE_TTL_SECS)
                    .bind(now_unix + JOB_DEADLINE_SECS)
                    .bind(now_unix)
                    .bind(&job_id_str)
                    .bind(new_attempt)
                    .execute(&state.db)
                    .await;
                } else {
                    mark_failed_or_retry_pre_exec(
                        state,
                        &meta,
                        PreExecFailure {
                            retryable_err: false,
                            error_code: "START_REJECTED",
                            error_message: "agent rejected job.start",
                        },
                        now_unix,
                    )
                    .await;
                }
            }
            Ok(resp) => {
                let (code_str, msg, retryable_err) = match resp.error {
                    Some(e) => (
                        format!("{:?}", e.code),
                        e.message,
                        e.code == ErrorCode::ConcurrencyBusy || e.retryable,
                    ),
                    None => ("JOB_START_FAILED".into(), "job.start failed".into(), false),
                };
                mark_failed_or_retry_pre_exec(
                    state,
                    &meta,
                    PreExecFailure {
                        retryable_err,
                        error_code: &code_str,
                        error_message: &msg,
                    },
                    now_unix,
                )
                .await;
            }
            Err((StatusCode::SERVICE_UNAVAILABLE, resp)) => {
                // Agent was offline / channel closed before dispatch.
                let msg = resp
                    .error
                    .map(|e| e.message)
                    .unwrap_or_else(|| "agent offline".into());
                mark_failed_or_retry_pre_exec(
                    state,
                    &meta,
                    PreExecFailure {
                        retryable_err: true,
                        error_code: "AGENT_OFFLINE",
                        error_message: &msg,
                    },
                    now_unix,
                )
                .await;
            }
            Err((_, _resp)) => {
                // Mid-call disconnect or timeout after frame was sent: outcome unknown until reconciled.
                let _ = sqlx::query(
                    "UPDATE jobs SET status = 'reconciling', updated_at = ? WHERE id = ? AND status = 'claimed'",
                )
                .bind(now_unix)
                .bind(&job_id_str)
                .execute(&state.db)
                .await;
            }
        }
    }
}

pub fn spawn_job_worker(state: AppState) {
    tokio::spawn(async move {
        reconcile_and_dispatch_at(&state, Utc::now().timestamp()).await;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        tick.tick().await;
        loop {
            tick.tick().await;
            reconcile_and_dispatch_at(&state, Utc::now().timestamp()).await;
        }
    });
}
