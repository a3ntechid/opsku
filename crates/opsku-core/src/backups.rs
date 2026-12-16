use crate::{
    AppState, approvals,
    approvals::{
        PolicyError, audit_denial, audit_event, consume_approval_in_tx, load_node_target,
        resolve_for_request, sanitize_json_summary,
    },
    crypto,
    jobs::{self, EnqueueJob, JobInitialStatus},
    policy::{
        self, Action, Decision, Target, TargetKind, authorize, backup_schedule_hash_payload,
        params_hash,
    },
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, OriginalUri, Path, State},
    http::{HeaderMap, Method, StatusCode},
    middleware,
    routing::{delete, get, post},
};
use chrono::{DateTime, Duration, Utc};
use opsku_protocol::{DbEngine, S3UploadConfig, is_valid_safe_name, redact_sensitive_text};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};
use uuid::Uuid;

const APPROVAL_TTL_SECS: i64 = 3600;

pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/databases", get(list_databases).post(create_database))
        .route("/databases/{id}/backup-now", post(backup_now))
        .route("/databases/{id}/artifacts", get(list_database_artifacts))
        .route("/databases/{id}/restore", post(restore_database))
        .route("/databases/{id}/unblock", post(unblock_database))
        .route(
            "/backups/schedules",
            get(list_backup_schedules).post(create_backup_schedule),
        )
        .route("/backups/schedules/{id}", delete(delete_backup_schedule))
        .layer(DefaultBodyLimit::max(65_536))
        .layer(middleware::from_fn(approvals::apply_security_headers))
        .with_state(state)
}

fn bad_req(code: &'static str, msg: impl Into<String>) -> PolicyError {
    PolicyError::new(StatusCode::BAD_REQUEST, code, msg)
}

fn is_pinned_db_version(engine: DbEngine, version: &str) -> bool {
    let clean = version.trim();
    match engine {
        DbEngine::Postgres => {
            matches!(
                clean,
                "17-alpine" | "17.2-alpine" | "16-alpine" | "17" | "16"
            )
        }
        DbEngine::Mysql => matches!(clean, "8.4" | "8.0" | "8.4.3" | "8.0.40"),
        DbEngine::Redis => matches!(clean, "7-alpine" | "7.4-alpine" | "7.2-alpine" | "7"),
    }
}

fn db_engine_str(engine: DbEngine) -> &'static str {
    match engine {
        DbEngine::Postgres => "postgres",
        DbEngine::Mysql => "mysql",
        DbEngine::Redis => "redis",
    }
}

fn parse_db_engine(raw: &str) -> Option<DbEngine> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "postgres" => Some(DbEngine::Postgres),
        "mysql" => Some(DbEngine::Mysql),
        "redis" => Some(DbEngine::Redis),
        _ => None,
    }
}

fn validate_clean_optional_path(
    raw: Option<&str>,
    default_val: &str,
) -> Result<String, PolicyError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default_val.to_string());
    };
    if s == "auto" {
        return Ok("auto".to_string());
    }
    let p = std::path::Path::new(s);
    if !p.is_absolute()
        || s.contains('\0')
        || p.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(bad_req(
            "INVALID_PATH",
            "path must be an explicit clean absolute path without traversal",
        ));
    }
    Ok(s.to_string())
}

fn validate_idempotency_key(raw: &str) -> Result<String, PolicyError> {
    let key = raw.trim();
    if key.is_empty() || key.len() > 128 || key.chars().any(char::is_control) {
        return Err(bad_req(
            "INVALID_IDEMPOTENCY_KEY",
            "idempotency_key must be non-empty and <= 128 chars",
        ));
    }
    Ok(key.to_string())
}

fn validate_s3_config(s3: &S3UploadConfig) -> Result<(), PolicyError> {
    if s3.endpoint.trim().is_empty()
        || (!s3.endpoint.starts_with("http://") && !s3.endpoint.starts_with("https://"))
        || s3.bucket.trim().is_empty()
        || !is_valid_safe_name(s3.bucket.trim())
        || s3.region.trim().is_empty()
        || s3.access_key_id.trim().is_empty()
        || s3.secret_access_key.trim().is_empty()
    {
        return Err(bad_req(
            "INVALID_S3_CONFIG",
            "s3 endpoint (http/https), bucket, region, access_key_id, and secret_access_key are required",
        ));
    }
    if let Some(ref prefix) = s3.prefix
        && (prefix.contains("..") || prefix.starts_with('/'))
    {
        return Err(bad_req(
            "INVALID_S3_CONFIG",
            "s3 prefix must be relative without '..'",
        ));
    }
    Ok(())
}

fn seal_json(
    key: &crypto::CryptoKey,
    table: &str,
    row_id: &str,
    field: &str,
    val: &Value,
) -> Result<String, PolicyError> {
    let bytes = serde_json::to_vec(val).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SERIALIZE_ERROR",
            "failed to serialize secret payload",
        )
    })?;
    crypto::seal(key, table, row_id, field, &bytes).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            "failed to seal secret payload",
        )
    })
}

fn open_json(
    key: &crypto::CryptoKey,
    table: &str,
    row_id: &str,
    field: &str,
    enc: &str,
) -> Result<Value, PolicyError> {
    let bytes = crypto::open(key, table, row_id, field, enc).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            format!("failed to decrypt {table}.{field}"),
        )
    })?;
    serde_json::from_slice(&bytes).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            format!("corrupted JSON inside {table}.{field}"),
        )
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateDatabaseBody {
    node_id: Uuid,
    name: String,
    engine: String,
    version: String,
    port: u16,
    #[serde(default)]
    database_name: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    data_dir: Option<String>,
    idempotency_key: String,
    #[serde(default)]
    redis_appendonly: Option<bool>,
    #[serde(default)]
    approval_id: Option<String>,
}

async fn create_database(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<CreateDatabaseBody>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let key = state.crypto_key()?;
    let idem_key = validate_idempotency_key(&body.idempotency_key)?;
    let name = body.name.trim();
    if !is_valid_safe_name(name) {
        return Err(bad_req(
            "INVALID_NAME",
            "database name must be alphanumeric/dash/underscore (max 64)",
        ));
    }
    let Some(engine) = parse_db_engine(&body.engine) else {
        return Err(bad_req(
            "INVALID_ENGINE",
            "engine must be one of: postgres, mysql, redis",
        ));
    };
    let version = body.version.trim();
    if !is_pinned_db_version(engine, version) {
        return Err(bad_req(
            "UNSUPPORTED_VERSION",
            format!("unsupported or unpinned {engine:?} version '{version}'"),
        ));
    }
    if !(1024..=65535).contains(&body.port) {
        return Err(bad_req(
            "INVALID_PORT",
            "port must be between 1024 and 65535",
        ));
    }
    let database_name = match engine {
        DbEngine::Redis => None,
        DbEngine::Postgres | DbEngine::Mysql => {
            let clean = body
                .database_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(name);
            if !is_valid_safe_name(clean) {
                return Err(bad_req("INVALID_DB_NAME", "invalid database_name"));
            }
            Some(clean.to_string())
        }
    };
    let username = match engine {
        DbEngine::Redis => None,
        DbEngine::Postgres | DbEngine::Mysql => {
            let default_user = match engine {
                DbEngine::Postgres => "opsku",
                DbEngine::Mysql => "root",
                DbEngine::Redis => unreachable!(),
            };
            let clean = body
                .username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_user);
            if !is_valid_safe_name(clean) {
                return Err(bad_req("INVALID_USERNAME", "invalid username"));
            }
            Some(clean.to_string())
        }
    };
    let data_dir = validate_clean_optional_path(body.data_dir.as_deref(), "auto")?;
    let password = body
        .password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "opsku-{}{}",
                Uuid::new_v4().simple(),
                Uuid::new_v4().simple()
            )
        });
    if password.contains('\n') || password.contains('\r') || password.contains('\0') {
        return Err(bad_req(
            "INVALID_PASSWORD",
            "password must not contain control or newline characters",
        ));
    }

    let now = Utc::now().timestamp();
    let node_id_str = body.node_id.to_string();
    let engine_s = db_engine_str(engine);

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let (node_name, target) = load_node_target(&mut tx, body.node_id).await?;
    let env_s = target.env.clone().unwrap_or_else(|| "staging".to_string());

    let decision = match authorize(&ctx, &target, &Action::WriteDatabase) {
        Ok(d) => d,
        Err(err) => {
            let _ = tx.rollback().await;
            audit_denial(
                &state,
                &ctx.actor,
                Some(&node_id_str),
                "database.provision.denied",
                json!({ "name": name, "engine": engine_s }),
            )
            .await?;
            return Err(err.into());
        }
    };

    // Idempotent retry support on matching idempotency_key
    if let Some(job_row) =
        sqlx::query("SELECT id, node_id, method, target_id, request_id, status FROM jobs WHERE idempotency_key = ?")
            .bind(&idem_key)
            .fetch_optional(&mut *tx)
            .await?
    {
        let existing_db_id: String = job_row.get("target_id");
        let existing_node: String = job_row.get("node_id");
        let existing_method: String = job_row.get("method");
        if existing_node != node_id_str || existing_method != "db.provision" {
            return Err(PolicyError::new(
                StatusCode::CONFLICT,
                "IDEMPOTENCY_CONFLICT",
                "idempotency_key already used for a different operation",
            ));
        }
        let db_row = sqlx::query(
            "SELECT id, node_id, name, engine, version, env, container_name, host, port, status FROM managed_databases WHERE id = ?",
        )
        .bind(&existing_db_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok((
            StatusCode::OK,
            Json(json!({
                "database_id": db_row.get::<String, _>("id"),
                "node_id": db_row.get::<String, _>("node_id"),
                "name": db_row.get::<String, _>("name"),
                "engine": db_row.get::<String, _>("engine"),
                "version": db_row.get::<String, _>("version"),
                "env": db_row.get::<String, _>("env"),
                "container_name": db_row.get::<String, _>("container_name"),
                "host": db_row.get::<String, _>("host"),
                "port": db_row.get::<i64, _>("port"),
                "status": db_row.get::<String, _>("status"),
                "job_id": job_row.get::<String, _>("id"),
                "request_id": job_row.get::<Option<String>, _>("request_id"),
                "deduplicated": true,
            })),
        ));
    }

    let port_exists: Option<String> = sqlx::query_scalar(
        "SELECT id FROM managed_databases WHERE node_id = ? AND port = ? LIMIT 1",
    )
    .bind(&node_id_str)
    .bind(i64::from(body.port))
    .fetch_optional(&mut *tx)
    .await?;
    if port_exists.is_some() {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "PORT_IN_USE",
            format!(
                "loopback port {} is already allocated on this node",
                body.port
            ),
        ));
    }

    let db_id = Uuid::new_v4().to_string();
    let container_name = format!("opsku-db-{}", &db_id[..8]);
    let creds_enc = seal_json(
        key,
        "managed_databases",
        &db_id,
        "credentials",
        &json!({ "password": password }),
    )?;

    let stored_payload = json!({
        "database_id": db_id,
        "name": name,
        "container_name": container_name,
        "engine": engine_s,
        "version": version,
        "env": env_s,
        "port": body.port,
        "data_dir": data_dir,
        "database_name": database_name,
        "username": username,
        "redis_appendonly": body.redis_appendonly,
    });
    let expected_hash = params_hash(&stored_payload);
    let clean_approval = body
        .approval_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let op_id = Uuid::new_v4().to_string();

    let (initial_status, request_id, approval_for_job) = if decision
        == Decision::RequireProdApproval
    {
        if let Some(ref apr_id) = clean_approval {
            consume_approval_in_tx(
                &mut tx,
                &approvals::ApprovalBinding {
                    approval_id: apr_id,
                    node_id: &node_id_str,
                    action_scope: "db.provision",
                    resource_id: name,
                    params_hash: &expected_hash,
                    target_revision: target.revision,
                    operation_id: &op_id,
                },
                now,
            )
            .await?;
            sqlx::query(
                "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at)
                 VALUES (?, ?, ?, 'db.provision', ?, 0, ?, 'queued', ?)",
            )
            .bind(&op_id)
            .bind(&node_id_str)
            .bind(&ctx.actor)
            .bind(&idem_key)
            .bind(apr_id)
            .bind(Utc::now().to_rfc3339())
            .execute(&mut *tx)
            .await?;
            (JobInitialStatus::Queued, None, Some(apr_id.clone()))
        } else {
            let req_id = Uuid::new_v4().to_string();
            let req_summary = sanitize_json_summary(&stored_payload).to_string();
            sqlx::query(
                "INSERT INTO action_requests (
                    id, requester_actor, requester_user_id, node_id, action_scope,
                    resource_id, params_hash, params_json, target_revision, reason,
                    status, expires_at, created_at
                 ) VALUES (?, ?, ?, ?, 'db.provision', ?, ?, ?, ?, ?, 'awaiting_approval', ?, ?)",
            )
            .bind(&req_id)
            .bind(&ctx.actor)
            .bind(&ctx.user_id)
            .bind(&node_id_str)
            .bind(name)
            .bind(&expected_hash)
            .bind(&req_summary)
            .bind(target.revision)
            .bind(format!(
                "Provision managed {engine_s} database {name} on {node_name}"
            ))
            .bind(now + APPROVAL_TTL_SECS)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            (JobInitialStatus::AwaitingApproval, Some(req_id), None)
        }
    } else {
        sqlx::query(
            "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at)
             VALUES (?, ?, ?, 'db.provision', ?, 0, NULL, 'queued', ?)",
        )
        .bind(&op_id)
        .bind(&node_id_str)
        .bind(&ctx.actor)
        .bind(&idem_key)
        .bind(Utc::now().to_rfc3339())
        .execute(&mut *tx)
        .await?;
        (JobInitialStatus::Queued, None, None)
    };

    sqlx::query(
        "INSERT INTO managed_databases (
            id, node_id, name, engine, version, env, container_name, host, port,
            data_dir, database_name, username, credentials_enc, status,
            created_by, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, '127.0.0.1', ?, ?, ?, ?, ?, 'provisioning', ?, ?, ?)",
    )
    .bind(&db_id)
    .bind(&node_id_str)
    .bind(name)
    .bind(engine_s)
    .bind(version)
    .bind(&env_s)
    .bind(&container_name)
    .bind(i64::from(body.port))
    .bind(&data_dir)
    .bind(&database_name)
    .bind(&username)
    .bind(&creds_enc)
    .bind(&ctx.actor)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let outcome = jobs::enqueue(
        &mut tx,
        EnqueueJob {
            node_id: &node_id_str,
            actor: &ctx.actor,
            request_id: request_id.as_deref(),
            operation_id: if initial_status == JobInitialStatus::Queued {
                Some(&op_id)
            } else {
                None
            },
            approval_id: approval_for_job.as_deref(),
            method: "db.provision",
            target_type: "database",
            target_id: &db_id,
            payload: &stored_payload,
            idempotency_key: &idem_key,
            status: initial_status,
            exclusive_deploy: true,
            retryable_pre_exec: false,
            max_attempts: 1,
        },
        now,
    )
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id_str),
        "database.provision",
        json!({
            "database_id": db_id,
            "name": name,
            "engine": engine_s,
            "version": version,
            "port": body.port,
            "host": "127.0.0.1",
            "job_id": outcome.job_id,
            "request_id": request_id,
        }),
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "database_id": db_id,
            "node_id": node_id_str,
            "name": name,
            "engine": engine_s,
            "version": version,
            "env": env_s,
            "container_name": container_name,
            "host": "127.0.0.1",
            "port": body.port,
            "status": "provisioning",
            "job_id": outcome.job_id,
            "request_id": request_id,
        })),
    ))
}

async fn list_databases(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::Database,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadBackups,
    )?;

    let rows = sqlx::query(
        "SELECT d.id, d.node_id, n.name AS node_name, d.name, d.engine, d.version, d.env,
                d.container_name, d.host, d.port, d.data_dir, d.database_name, d.username,
                d.status, d.schedule_id, d.blocked_reason, d.last_restore_at, d.created_by,
                d.created_at, d.updated_at,
                (SELECT COUNT(*) FROM backup_artifacts a WHERE a.database_id = d.id AND a.quarantined = 0) AS artifact_count,
                (SELECT MAX(a.created_at) FROM backup_artifacts a WHERE a.database_id = d.id AND a.quarantined = 0) AS last_backup_at
         FROM managed_databases d
         JOIN nodes n ON n.id = d.node_id
         ORDER BY d.created_at DESC",
    )
    .fetch_all(&state.db)
    .await?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "node_id": r.get::<String, _>("node_id"),
                "node_name": r.get::<String, _>("node_name"),
                "name": r.get::<String, _>("name"),
                "engine": r.get::<String, _>("engine"),
                "version": r.get::<String, _>("version"),
                "env": r.get::<String, _>("env"),
                "container_name": r.get::<String, _>("container_name"),
                "host": r.get::<String, _>("host"),
                "port": r.get::<i64, _>("port"),
                "data_dir": r.get::<String, _>("data_dir"),
                "database_name": r.get::<Option<String>, _>("database_name"),
                "username": r.get::<Option<String>, _>("username"),
                "status": r.get::<String, _>("status"),
                "schedule_id": r.get::<Option<String>, _>("schedule_id"),
                "blocked_reason": r.get::<Option<String>, _>("blocked_reason"),
                "last_restore_at": r.get::<Option<i64>, _>("last_restore_at"),
                "last_backup_at": r.get::<Option<i64>, _>("last_backup_at"),
                "artifact_count": r.get::<i64, _>("artifact_count"),
                "created_by": r.get::<String, _>("created_by"),
                "created_at": r.get::<i64, _>("created_at"),
                "updated_at": r.get::<i64, _>("updated_at"),
            })
        })
        .collect();

    Ok(Json(json!({ "databases": items })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupNowBody {
    idempotency_key: String,
    #[serde(default)]
    output_dir: Option<String>,
    #[serde(default)]
    s3: Option<S3UploadConfig>,
    #[serde(default)]
    approval_id: Option<String>,
}

async fn backup_now(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(db_id): Path<String>,
    Json(body): Json<BackupNowBody>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let key = state.crypto_key()?;
    let idem_key = validate_idempotency_key(&body.idempotency_key)?;
    let output_dir = validate_clean_optional_path(body.output_dir.as_deref(), "auto")?;
    if let Some(ref s3) = body.s3 {
        validate_s3_config(s3)?;
    }

    let now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;

    let db_row = sqlx::query(
        "SELECT id, node_id, name, engine, version, env, container_name, port, database_name, username, status
         FROM managed_databases WHERE id = ?",
    )
    .bind(&db_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        PolicyError::new(
            StatusCode::NOT_FOUND,
            "DATABASE_NOT_FOUND",
            "managed database not found",
        )
    })?;

    let node_id_str: String = db_row.get("node_id");
    let node_uuid = Uuid::parse_str(&node_id_str)
        .map_err(|_| bad_req("INVALID_NODE_ID", "invalid node_id on database"))?;
    let db_name_label: String = db_row.get("name");
    let container_name: String = db_row.get("container_name");
    let engine_s: String = db_row.get("engine");
    let (_node_name, target) = load_node_target(&mut tx, node_uuid).await?;

    let decision = match authorize(&ctx, &target, &Action::WriteDatabase) {
        Ok(d) => d,
        Err(err) => {
            let _ = tx.rollback().await;
            audit_denial(
                &state,
                &ctx.actor,
                Some(&node_id_str),
                "database.backup.denied",
                json!({ "database_id": db_id }),
            )
            .await?;
            return Err(err.into());
        }
    };

    if let Some(existing) = sqlx::query(
        "SELECT id, method, target_id, request_id, status FROM jobs WHERE idempotency_key = ?",
    )
    .bind(&idem_key)
    .fetch_optional(&mut *tx)
    .await?
    {
        let ex_method: String = existing.get("method");
        let ex_target: String = existing.get("target_id");
        if ex_method != "backup.run" || ex_target != db_id {
            return Err(PolicyError::new(
                StatusCode::CONFLICT,
                "IDEMPOTENCY_CONFLICT",
                "idempotency_key already bound to another database or operation",
            ));
        }
        let ex_job: String = existing.get("id");
        let run_id: Option<String> =
            sqlx::query_scalar("SELECT id FROM backup_runs WHERE job_id = ? LIMIT 1")
                .bind(&ex_job)
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        return Ok((
            StatusCode::OK,
            Json(json!({
                "run_id": run_id,
                "job_id": ex_job,
                "request_id": existing.get::<Option<String>, _>("request_id"),
                "status": existing.get::<String, _>("status"),
                "deduplicated": true,
            })),
        ));
    }

    let run_id = Uuid::new_v4().to_string();
    let s3_summary = body.s3.as_ref().map(|s| {
        json!({
            "endpoint": s.endpoint,
            "bucket": s.bucket,
            "region": s.region,
            "prefix": s.prefix,
        })
    });
    let s3_enc = if let Some(ref s3_cfg) = body.s3 {
        let s3_val = serde_json::to_value(s3_cfg).map_err(|_| {
            PolicyError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SERIALIZE_ERROR",
                "failed to encode s3 configuration",
            )
        })?;
        Some(seal_json(key, "backup_runs", &run_id, "s3", &s3_val)?)
    } else {
        None
    };

    let approval_hash_payload = json!({
        "database_id": db_id,
        "engine": engine_s,
        "target": container_name,
        "output_dir": output_dir,
        "s3": s3_summary,
    });
    let expected_hash = params_hash(&approval_hash_payload);
    let stored_payload = json!({
        "database_id": db_id,
        "backup_run_id": run_id,
        "engine": engine_s,
        "target": container_name,
        "output_dir": output_dir,
        "s3": s3_summary,
        "s3_enc": s3_enc,
    });

    let clean_approval = body
        .approval_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let op_id = Uuid::new_v4().to_string();

    let (initial_status, run_status, request_id, approval_for_job) = if decision
        == Decision::RequireProdApproval
    {
        if let Some(ref apr_id) = clean_approval {
            consume_approval_in_tx(
                &mut tx,
                &approvals::ApprovalBinding {
                    approval_id: apr_id,
                    node_id: &node_id_str,
                    action_scope: "backup.run",
                    resource_id: &container_name,
                    params_hash: &expected_hash,
                    target_revision: target.revision,
                    operation_id: &op_id,
                },
                now,
            )
            .await?;
            sqlx::query(
                "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at)
                 VALUES (?, ?, ?, 'backup.run', ?, 0, ?, 'queued', ?)",
            )
            .bind(&op_id)
            .bind(&node_id_str)
            .bind(&ctx.actor)
            .bind(&idem_key)
            .bind(apr_id)
            .bind(Utc::now().to_rfc3339())
            .execute(&mut *tx)
            .await?;
            (
                JobInitialStatus::Queued,
                "queued",
                None,
                Some(apr_id.clone()),
            )
        } else {
            let req_id = Uuid::new_v4().to_string();
            let req_summary = sanitize_json_summary(&approval_hash_payload).to_string();
            sqlx::query(
                "INSERT INTO action_requests (
                    id, requester_actor, requester_user_id, node_id, action_scope,
                    resource_id, params_hash, params_json, target_revision, reason,
                    status, expires_at, created_at
                 ) VALUES (?, ?, ?, ?, 'backup.run', ?, ?, ?, ?, ?, 'awaiting_approval', ?, ?)",
            )
            .bind(&req_id)
            .bind(&ctx.actor)
            .bind(&ctx.user_id)
            .bind(&node_id_str)
            .bind(&container_name)
            .bind(&expected_hash)
            .bind(&req_summary)
            .bind(target.revision)
            .bind(format!(
                "Manual backup on production database {db_name_label}"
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
             VALUES (?, ?, ?, 'backup.run', ?, 0, NULL, 'queued', ?)",
        )
        .bind(&op_id)
        .bind(&node_id_str)
        .bind(&ctx.actor)
        .bind(&idem_key)
        .bind(Utc::now().to_rfc3339())
        .execute(&mut *tx)
        .await?;
        (JobInitialStatus::Queued, "queued", None, None)
    };

    let outcome = jobs::enqueue(
        &mut tx,
        EnqueueJob {
            node_id: &node_id_str,
            actor: &ctx.actor,
            request_id: request_id.as_deref(),
            operation_id: if initial_status == JobInitialStatus::Queued {
                Some(&op_id)
            } else {
                None
            },
            approval_id: approval_for_job.as_deref(),
            method: "backup.run",
            target_type: "database",
            target_id: &db_id,
            payload: &stored_payload,
            idempotency_key: &idem_key,
            status: initial_status,
            exclusive_deploy: true,
            retryable_pre_exec: false,
            max_attempts: 1,
        },
        now,
    )
    .await?;

    sqlx::query(
        "INSERT INTO backup_runs (id, schedule_id, database_id, node_id, due_at, trigger_type, job_id, request_id, status, created_at)
         VALUES (?, NULL, ?, ?, ?, 'manual', ?, ?, ?, ?)",
    )
    .bind(&run_id)
    .bind(&db_id)
    .bind(&node_id_str)
    .bind(now)
    .bind(&outcome.job_id)
    .bind(request_id.as_deref())
    .bind(run_status)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id_str),
        "database.backup.enqueued",
        sanitize_json_summary(&json!({
            "run_id": run_id,
            "database_id": db_id,
            "job_id": outcome.job_id,
            "request_id": request_id,
        })),
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "run_id": run_id,
            "database_id": db_id,
            "job_id": outcome.job_id,
            "request_id": request_id,
            "status": run_status,
        })),
    ))
}

async fn list_database_artifacts(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(db_id): Path<String>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::Database,
            id: Some(db_id.clone()),
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadBackups,
    )?;

    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM managed_databases WHERE id = ?")
            .bind(&db_id)
            .fetch_optional(&state.db)
            .await?;
    if exists.is_none() {
        return Err(PolicyError::new(
            StatusCode::NOT_FOUND,
            "DATABASE_NOT_FOUND",
            "managed database not found",
        ));
    }

    let art_rows = sqlx::query(
        "SELECT id, run_id, database_id, node_id, target, engine, engine_version, local_path,
                s3_bucket, s3_key, s3_version_id, s3_etag, bytes, sha256,
                gzip_verified, engine_verified, quarantined, quarantine_reason,
                created_by, created_at
         FROM backup_artifacts
         WHERE database_id = ?
         ORDER BY created_at DESC",
    )
    .bind(&db_id)
    .fetch_all(&state.db)
    .await?;

    let artifacts: Vec<Value> = art_rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "run_id": r.get::<Option<String>, _>("run_id"),
                "database_id": r.get::<Option<String>, _>("database_id"),
                "node_id": r.get::<String, _>("node_id"),
                "target": r.get::<String, _>("target"),
                "engine": r.get::<String, _>("engine"),
                "engine_version": r.get::<String, _>("engine_version"),
                "local_path": r.get::<String, _>("local_path"),
                "s3_bucket": r.get::<Option<String>, _>("s3_bucket"),
                "s3_key": r.get::<Option<String>, _>("s3_key"),
                "s3_version_id": r.get::<Option<String>, _>("s3_version_id"),
                "s3_etag": r.get::<Option<String>, _>("s3_etag"),
                "bytes": r.get::<i64, _>("bytes"),
                "sha256": r.get::<String, _>("sha256"),
                "gzip_verified": r.get::<i64, _>("gzip_verified") == 1,
                "engine_verified": r.get::<i64, _>("engine_verified") == 1,
                "quarantined": r.get::<i64, _>("quarantined") == 1,
                "quarantine_reason": r.get::<Option<String>, _>("quarantine_reason"),
                "created_by": r.get::<String, _>("created_by"),
                "created_at": r.get::<i64, _>("created_at"),
            })
        })
        .collect();

    let restore_rows = sqlx::query(
        "SELECT id, artifact_id, job_id, request_id, pre_snapshot_artifact_id,
                status, sentinel_verified, error_message, actor, created_at, finished_at
         FROM backup_restores
         WHERE database_id = ?
         ORDER BY created_at DESC LIMIT 25",
    )
    .bind(&db_id)
    .fetch_all(&state.db)
    .await?;

    let restores: Vec<Value> = restore_rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "artifact_id": r.get::<String, _>("artifact_id"),
                "job_id": r.get::<Option<String>, _>("job_id"),
                "request_id": r.get::<Option<String>, _>("request_id"),
                "pre_snapshot_artifact_id": r.get::<Option<String>, _>("pre_snapshot_artifact_id"),
                "status": r.get::<String, _>("status"),
                "sentinel_verified": r.get::<i64, _>("sentinel_verified") == 1,
                "error_message": r.get::<Option<String>, _>("error_message"),
                "actor": r.get::<String, _>("actor"),
                "created_at": r.get::<i64, _>("created_at"),
                "finished_at": r.get::<Option<i64>, _>("finished_at"),
            })
        })
        .collect();

    Ok(Json(json!({
        "database_id": db_id,
        "artifacts": artifacts,
        "restores": restores,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreDatabaseBody {
    artifact_id: String,
    idempotency_key: String,
    #[serde(default)]
    pre_restore_snapshot: Option<bool>,
    #[serde(default)]
    sentinel_query: Option<String>,
    #[serde(default)]
    sentinel_key: Option<String>,
    #[serde(default)]
    expected_sentinel_value: Option<String>,
    #[serde(default)]
    s3: Option<S3UploadConfig>,
    #[serde(default)]
    approval_id: Option<String>,
}

async fn restore_database(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(db_id): Path<String>,
    Json(body): Json<RestoreDatabaseBody>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let key = state.crypto_key()?;
    let idem_key = validate_idempotency_key(&body.idempotency_key)?;
    let artifact_id = body.artifact_id.trim();
    if artifact_id.is_empty() {
        return Err(bad_req("INVALID_ARTIFACT_ID", "artifact_id is required"));
    }
    if body.pre_restore_snapshot == Some(false) {
        return Err(bad_req(
            "PRE_SNAPSHOT_REQUIRED",
            "verified restore unconditionally requires pre_restore_snapshot = true",
        ));
    }
    if let Some(ref s3) = body.s3 {
        validate_s3_config(s3)?;
    }
    if let Some(ref q) = body.sentinel_query
        && (q.len() > 256 || q.chars().any(char::is_control))
    {
        return Err(bad_req("INVALID_SENTINEL", "sentinel_query invalid"));
    }
    if let Some(ref sk) = body.sentinel_key
        && (sk.is_empty() || sk.len() > 128 || sk.chars().any(char::is_control))
    {
        return Err(bad_req("INVALID_SENTINEL", "sentinel_key invalid"));
    }

    let now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;

    let db_row = sqlx::query(
        "SELECT id, node_id, name, engine, version, env, container_name, status, blocked_reason
         FROM managed_databases WHERE id = ?",
    )
    .bind(&db_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        PolicyError::new(
            StatusCode::NOT_FOUND,
            "DATABASE_NOT_FOUND",
            "managed database not found",
        )
    })?;

    let node_id_str: String = db_row.get("node_id");
    let node_uuid = Uuid::parse_str(&node_id_str)
        .map_err(|_| bad_req("INVALID_NODE_ID", "invalid node_id on database"))?;
    let db_name_label: String = db_row.get("name");
    let container_name: String = db_row.get("container_name");
    let db_status: String = db_row.get("status");
    let blocked_reason: Option<String> = db_row.get("blocked_reason");
    let (_node_name, target) = load_node_target(&mut tx, node_uuid).await?;

    let art_row = sqlx::query(
        "SELECT id, database_id, engine, local_path, s3_bucket, s3_key, sha256, gzip_verified, quarantined
         FROM backup_artifacts WHERE id = ?",
    )
    .bind(artifact_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        PolicyError::new(
            StatusCode::NOT_FOUND,
            "ARTIFACT_NOT_FOUND",
            "backup artifact not found",
        )
    })?;

    let art_owner: Option<String> = art_row.get("database_id");
    if art_owner.as_deref() != Some(db_id.as_str()) {
        let _ = tx.rollback().await;
        audit_denial(
            &state,
            &ctx.actor,
            Some(&node_id_str),
            "database.restore.ownership_denied",
            json!({
                "target_database_id": db_id,
                "artifact_id": artifact_id,
                "artifact_database_id": art_owner,
            }),
        )
        .await?;
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "ARTIFACT_OWNERSHIP_DENIED",
            "backup artifact is not owned by target database",
        ));
    }

    if art_row.get::<i64, _>("quarantined") == 1 || art_row.get::<i64, _>("gzip_verified") != 1 {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "ARTIFACT_UNVERIFIED",
            "artifact is quarantined or failed integrity verification",
        ));
    }

    let decision = match authorize(&ctx, &target, &Action::WriteDatabase) {
        Ok(d) => d,
        Err(err) => {
            let _ = tx.rollback().await;
            audit_denial(
                &state,
                &ctx.actor,
                Some(&node_id_str),
                "database.restore.denied",
                json!({ "database_id": db_id, "artifact_id": artifact_id }),
            )
            .await?;
            return Err(err.into());
        }
    };

    if let Some(existing) = sqlx::query(
        "SELECT id, method, target_id, request_id, status FROM jobs WHERE idempotency_key = ?",
    )
    .bind(&idem_key)
    .fetch_optional(&mut *tx)
    .await?
    {
        let ex_method: String = existing.get("method");
        let ex_target: String = existing.get("target_id");
        if ex_method != "backup.restore" || ex_target != db_id {
            return Err(PolicyError::new(
                StatusCode::CONFLICT,
                "IDEMPOTENCY_CONFLICT",
                "idempotency_key already used for another operation",
            ));
        }
        let ex_job: String = existing.get("id");
        let restore_id: Option<String> =
            sqlx::query_scalar("SELECT id FROM backup_restores WHERE job_id = ? LIMIT 1")
                .bind(&ex_job)
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        return Ok((
            StatusCode::OK,
            Json(json!({
                "restore_id": restore_id,
                "job_id": ex_job,
                "request_id": existing.get::<Option<String>, _>("request_id"),
                "status": existing.get::<String, _>("status"),
                "deduplicated": true,
            })),
        ));
    }

    if db_status == "restore_blocked" || db_status == "quarantined" {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "RESTORE_BLOCKED",
            blocked_reason.unwrap_or_else(|| {
                "database is in restore_blocked state after a previous restore error; reconcile explicitly before retrying".into()
            }),
        ));
    }

    let active_restores: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM backup_restores
         WHERE database_id = ? AND status IN ('awaiting_approval', 'queued', 'running', 'needs_review')",
    )
    .bind(&db_id)
    .fetch_one(&mut *tx)
    .await?;
    if active_restores > 0 {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "RESTORE_IN_PROGRESS",
            "database already has an active or unreconciled restore",
        ));
    }

    let restore_id = Uuid::new_v4().to_string();
    let s3_enc = if let Some(ref s3_cfg) = body.s3 {
        let s3_val = serde_json::to_value(s3_cfg).map_err(|_| {
            PolicyError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SERIALIZE_ERROR",
                "failed to encode s3 configuration",
            )
        })?;
        Some(seal_json(
            key,
            "backup_restores",
            &restore_id,
            "s3",
            &s3_val,
        )?)
    } else {
        None
    };

    let approval_hash_payload = json!({
        "database_id": db_id,
        "artifact_id": artifact_id,
        "target": container_name,
        "pre_restore_snapshot": true,
        "sentinel_query": body.sentinel_query,
        "sentinel_key": body.sentinel_key,
    });
    let expected_hash = params_hash(&approval_hash_payload);

    let stored_payload = json!({
        "database_id": db_id,
        "restore_id": restore_id,
        "artifact_id": artifact_id,
        "target": container_name,
        "pre_restore_snapshot": true,
        "sentinel_query": body.sentinel_query,
        "sentinel_key": body.sentinel_key,
        "expected_sentinel_value": body.expected_sentinel_value,
        "s3_enc": s3_enc,
    });

    let clean_approval = body
        .approval_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let op_id = Uuid::new_v4().to_string();

    let (initial_status, rst_status, request_id, approval_for_job) = if decision
        == Decision::RequireProdApproval
    {
        if let Some(ref apr_id) = clean_approval {
            consume_approval_in_tx(
                &mut tx,
                &approvals::ApprovalBinding {
                    approval_id: apr_id,
                    node_id: &node_id_str,
                    action_scope: "backup.restore",
                    resource_id: &container_name,
                    params_hash: &expected_hash,
                    target_revision: target.revision,
                    operation_id: &op_id,
                },
                now,
            )
            .await?;
            sqlx::query(
                "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at)
                 VALUES (?, ?, ?, 'backup.restore', ?, 0, ?, 'queued', ?)",
            )
            .bind(&op_id)
            .bind(&node_id_str)
            .bind(&ctx.actor)
            .bind(&idem_key)
            .bind(apr_id)
            .bind(Utc::now().to_rfc3339())
            .execute(&mut *tx)
            .await?;
            (
                JobInitialStatus::Queued,
                "queued",
                None,
                Some(apr_id.clone()),
            )
        } else {
            let req_id = Uuid::new_v4().to_string();
            let req_summary = sanitize_json_summary(&approval_hash_payload).to_string();
            sqlx::query(
                "INSERT INTO action_requests (
                    id, requester_actor, requester_user_id, node_id, action_scope,
                    resource_id, params_hash, params_json, target_revision, reason,
                    status, expires_at, created_at
                 ) VALUES (?, ?, ?, ?, 'backup.restore', ?, ?, ?, ?, ?, 'awaiting_approval', ?, ?)",
            )
            .bind(&req_id)
            .bind(&ctx.actor)
            .bind(&ctx.user_id)
            .bind(&node_id_str)
            .bind(&container_name)
            .bind(&expected_hash)
            .bind(&req_summary)
            .bind(target.revision)
            .bind(format!("Verified restore of production database {db_name_label} from artifact {artifact_id}"))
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
             VALUES (?, ?, ?, 'backup.restore', ?, 0, NULL, 'queued', ?)",
        )
        .bind(&op_id)
        .bind(&node_id_str)
        .bind(&ctx.actor)
        .bind(&idem_key)
        .bind(Utc::now().to_rfc3339())
        .execute(&mut *tx)
        .await?;
        (JobInitialStatus::Queued, "queued", None, None)
    };

    let outcome = jobs::enqueue(
        &mut tx,
        EnqueueJob {
            node_id: &node_id_str,
            actor: &ctx.actor,
            request_id: request_id.as_deref(),
            operation_id: if initial_status == JobInitialStatus::Queued {
                Some(&op_id)
            } else {
                None
            },
            approval_id: approval_for_job.as_deref(),
            method: "backup.restore",
            target_type: "database",
            target_id: &db_id,
            payload: &stored_payload,
            idempotency_key: &idem_key,
            status: initial_status,
            exclusive_deploy: true,
            retryable_pre_exec: false,
            max_attempts: 1,
        },
        now,
    )
    .await?;

    sqlx::query(
        "INSERT INTO backup_restores (id, database_id, artifact_id, node_id, job_id, request_id, status, actor, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&restore_id)
    .bind(&db_id)
    .bind(artifact_id)
    .bind(&node_id_str)
    .bind(&outcome.job_id)
    .bind(request_id.as_deref())
    .bind(rst_status)
    .bind(&ctx.actor)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id_str),
        "database.restore.enqueued",
        sanitize_json_summary(&json!({
            "restore_id": restore_id,
            "database_id": db_id,
            "artifact_id": artifact_id,
            "job_id": outcome.job_id,
            "request_id": request_id,
        })),
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "restore_id": restore_id,
            "database_id": db_id,
            "artifact_id": artifact_id,
            "job_id": outcome.job_id,
            "request_id": request_id,
            "status": rst_status,
        })),
    ))
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct UnblockDatabaseBody {
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    approval_id: Option<String>,
}

async fn unblock_database(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(db_id): Path<String>,
    Json(body): Json<UnblockDatabaseBody>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;

    let db_row =
        sqlx::query("SELECT id, node_id, name, status FROM managed_databases WHERE id = ?")
            .bind(&db_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| {
                PolicyError::new(
                    StatusCode::NOT_FOUND,
                    "DATABASE_NOT_FOUND",
                    "managed database not found",
                )
            })?;
    let node_id_str: String = db_row.get("node_id");
    let db_name: String = db_row.get("name");
    let node_uuid =
        Uuid::parse_str(&node_id_str).map_err(|_| bad_req("INVALID_NODE_ID", "invalid node_id"))?;
    let (_node_name, target) = load_node_target(&mut tx, node_uuid).await?;

    let decision = authorize(&ctx, &target, &Action::WriteDatabase)?;
    let clean_reason = body
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("operator reconciled restore state")
        .to_string();

    if decision == Decision::RequireProdApproval {
        let Some(ref apr_id) = body
            .approval_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            return Err(PolicyError::new(
                StatusCode::PRECONDITION_REQUIRED,
                "APPROVAL_REQUIRED",
                "unblocking a production database requires approval_id",
            ));
        };
        let op_id = Uuid::new_v4().to_string();
        let p_hash = params_hash(&json!({ "database_id": db_id, "action": "unblock" }));
        consume_approval_in_tx(
            &mut tx,
            &approvals::ApprovalBinding {
                approval_id: apr_id,
                node_id: &node_id_str,
                action_scope: "db.unblock",
                resource_id: &db_name,
                params_hash: &p_hash,
                target_revision: target.revision,
                operation_id: &op_id,
            },
            now,
        )
        .await?;
    }

    let in_flight: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM backup_restores WHERE database_id = ? AND status IN ('queued', 'running')",
    )
    .bind(&db_id)
    .fetch_one(&mut *tx)
    .await?;
    if in_flight > 0 {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "RESTORE_IN_PROGRESS",
            "cannot unblock while a restore job is still queued or running",
        ));
    }

    sqlx::query(
        "UPDATE backup_restores
         SET status = 'failed',
             error_message = COALESCE(error_message, 'reconciled by operator'),
             finished_at = COALESCE(finished_at, ?)
         WHERE database_id = ? AND status = 'needs_review'",
    )
    .bind(now)
    .bind(&db_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE managed_databases SET status = 'running', blocked_reason = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(now)
    .bind(&db_id)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id_str),
        "database.restore_unblocked",
        json!({ "database_id": db_id, "reason": clean_reason }),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "id": db_id, "status": "running" })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBackupScheduleBody {
    node_id: Uuid,
    #[serde(default)]
    database_id: Option<String>,
    name: String,
    interval_secs: i64,
    params: Value,
    #[serde(default)]
    approval_id: Option<String>,
}

async fn create_backup_schedule(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<CreateBackupScheduleBody>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let name = body.name.trim();
    if name.is_empty()
        || name.len() > 128
        || name.chars().any(char::is_control)
        || body.interval_secs < 300
        || !body.params.is_object()
    {
        return Err(bad_req(
            "INVALID_SCHEDULE",
            "name required, interval_secs must be >= 300, and params must be a JSON object",
        ));
    }

    let clean_db_id = body
        .database_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let id = Uuid::new_v4().to_string();
    let op_id = Uuid::new_v4().to_string();
    let now = Utc::now();
    let now_unix = now.timestamp();
    let next_due = now_unix + body.interval_secs;
    let next_run = (now + Duration::seconds(body.interval_secs)).to_rfc3339();
    let node_id_str = body.node_id.to_string();

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let (node_name, target) = load_node_target(&mut tx, body.node_id).await?;
    if let Some(ref db_id) = clean_db_id {
        let db_node: Option<String> =
            sqlx::query_scalar("SELECT node_id FROM managed_databases WHERE id = ?")
                .bind(db_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(owner_node) = db_node else {
            return Err(PolicyError::new(
                StatusCode::NOT_FOUND,
                "DATABASE_NOT_FOUND",
                "referenced database_id does not exist",
            ));
        };
        if owner_node != node_id_str {
            return Err(bad_req(
                "NODE_MISMATCH",
                "schedule database_id does not reside on node_id",
            ));
        }
    }

    let decision = authorize(&ctx, &target, &Action::CreateBackupSchedule)?;
    let clean_approval = body
        .approval_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if decision == Decision::RequireProdApproval {
        let Some(ref apr_id) = clean_approval else {
            return Err(PolicyError::new(
                StatusCode::PRECONDITION_REQUIRED,
                "APPROVAL_REQUIRED",
                "production backup schedule requires approval_id",
            ));
        };
        let resource_id = policy::resource_id_for_rpc("backup.run", &body.params, &node_name);
        let schedule_payload = backup_schedule_hash_payload(name, body.interval_secs, &body.params);
        let expected_hash = params_hash(&schedule_payload);
        if let Err(err) = consume_approval_in_tx(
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
            audit_denial(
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
            .await?;
            return Err(err);
        }
    }

    let sanitized_params_str = sanitize_json_summary(&body.params).to_string();
    let (stored_params_json, params_enc, backfill_status) = if let Some(key) = state.crypto.as_ref()
    {
        let enc = seal_json(key, "backup_schedules", &id, "params", &body.params)?;
        (sanitized_params_str, Some(enc), "done")
    } else {
        (sanitized_params_str, None, "pending")
    };

    sqlx::query(
        "INSERT INTO backup_schedules (
            id, node_id, database_id, name, interval_secs, params_json, params_enc,
            backfill_status, next_due_unix, enabled, next_run_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
    )
    .bind(&id)
    .bind(&node_id_str)
    .bind(&clean_db_id)
    .bind(name)
    .bind(body.interval_secs)
    .bind(&stored_params_json)
    .bind(&params_enc)
    .bind(backfill_status)
    .bind(next_due)
    .bind(&next_run)
    .bind(now.to_rfc3339())
    .execute(&mut *tx)
    .await?;

    if let Some(ref db_id) = clean_db_id {
        let _ = sqlx::query(
            "UPDATE managed_databases SET schedule_id = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&id)
        .bind(now_unix)
        .bind(db_id)
        .execute(&mut *tx)
        .await;
    }

    sqlx::query(
        "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at, finished_at)
         VALUES (?, ?, ?, 'backup.schedule', ?, 0, ?, 'succeeded', ?, ?)",
    )
    .bind(&op_id)
    .bind(&node_id_str)
    .bind(&ctx.actor)
    .bind(format!("sched-create-{id}"))
    .bind(&clean_approval)
    .bind(now.to_rfc3339())
    .bind(now.to_rfc3339())
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id_str),
        "backup.schedule.create",
        json!({ "schedule_id": id, "database_id": clean_db_id, "name": name }),
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "database_id": clean_db_id,
            "next_run_at": next_run,
            "backfill_status": backfill_status,
        })),
    ))
}

async fn list_backup_schedules(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::BackupSchedule,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadBackups,
    )?;

    let rows = sqlx::query(
        "SELECT id, node_id, database_id, name, interval_secs, params_json, enabled,
                backfill_status, quarantine_reason, last_run_at, last_status, next_run_at
         FROM backup_schedules
         ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let params_val = serde_json::from_str::<Value>(r.get("params_json"))
                .map(|v| sanitize_json_summary(&v))
                .unwrap_or_else(|_| json!({}));
            json!({
                "id": r.get::<String, _>("id"),
                "node_id": r.get::<String, _>("node_id"),
                "database_id": r.get::<Option<String>, _>("database_id"),
                "name": r.get::<String, _>("name"),
                "interval_secs": r.get::<i64, _>("interval_secs"),
                "params": params_val,
                "enabled": r.get::<i64, _>("enabled") == 1,
                "backfill_status": r.get::<String, _>("backfill_status"),
                "quarantine_reason": r.get::<Option<String>, _>("quarantine_reason"),
                "last_run_at": r.get::<Option<String>, _>("last_run_at"),
                "last_status": r.get::<Option<String>, _>("last_status"),
                "next_run_at": r.get::<String, _>("next_run_at"),
            })
        })
        .collect();

    Ok(Json(json!({ "schedules": items })))
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DeleteScheduleQuery {
    #[serde(default)]
    approval_id: Option<String>,
}

async fn delete_backup_schedule(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(sched_id): Path<String>,
    body: Option<Json<DeleteScheduleQuery>>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::DELETE).await?;
    let now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;

    let row = sqlx::query("SELECT id, node_id, name FROM backup_schedules WHERE id = ?")
        .bind(&sched_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            PolicyError::new(
                StatusCode::NOT_FOUND,
                "SCHEDULE_NOT_FOUND",
                "backup schedule not found",
            )
        })?;
    let node_id_str: String = row.get("node_id");
    let sched_name: String = row.get("name");
    let node_uuid = Uuid::parse_str(&node_id_str)
        .map_err(|_| bad_req("INVALID_NODE_ID", "invalid schedule node_id"))?;
    let (_node_name, target) = load_node_target(&mut tx, node_uuid).await?;

    let decision = authorize(&ctx, &target, &Action::CreateBackupSchedule)?;
    if decision == Decision::RequireProdApproval {
        let approval_id = body
            .as_ref()
            .and_then(|j| j.approval_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                PolicyError::new(
                    StatusCode::PRECONDITION_REQUIRED,
                    "APPROVAL_REQUIRED",
                    "deleting a production backup schedule requires approval_id",
                )
            })?;
        let op_id = Uuid::new_v4().to_string();
        let p_hash = params_hash(&json!({ "schedule_id": sched_id, "action": "delete" }));
        consume_approval_in_tx(
            &mut tx,
            &approvals::ApprovalBinding {
                approval_id: &approval_id,
                node_id: &node_id_str,
                action_scope: "backup.schedule.delete",
                resource_id: &sched_name,
                params_hash: &p_hash,
                target_revision: target.revision,
                operation_id: &op_id,
            },
            now,
        )
        .await?;
    }

    sqlx::query("UPDATE managed_databases SET schedule_id = NULL WHERE schedule_id = ?")
        .bind(&sched_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM backup_schedules WHERE id = ?")
        .bind(&sched_id)
        .execute(&mut *tx)
        .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id_str),
        "backup.schedule.delete",
        json!({ "schedule_id": sched_id, "name": sched_name }),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "id": sched_id, "deleted": true })))
}

/// Resumable encryption backfill + strict quarantine for legacy plaintext schedules.
pub async fn run_schedule_backfill(state: &AppState) -> usize {
    let Some(key) = state.crypto.as_ref() else {
        return 0;
    };
    let rows = sqlx::query(
        "SELECT id, node_id, database_id, interval_secs, params_json, params_enc, next_run_at, next_due_unix
         FROM backup_schedules
         WHERE backfill_status = 'pending'
         ORDER BY created_at ASC",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut processed = 0usize;
    let now_unix = Utc::now().timestamp();
    for r in rows {
        let id: String = r.get("id");
        let node_id: String = r.get("node_id");
        let database_id: Option<String> = r.get("database_id");
        let interval_secs: i64 = r.get("interval_secs");
        let raw_params_str: String = r.get("params_json");
        let existing_enc: Option<String> = r.get("params_enc");
        let next_run_at: String = r.get("next_run_at");
        let existing_due: Option<i64> = r.get("next_due_unix");

        let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
            continue;
        };

        let validation_err: Option<String> = (|| {
            if interval_secs < 300 {
                return Some("interval_secs below 300s minimum".to_string());
            }
            let Ok(val) = serde_json::from_str::<Value>(&raw_params_str) else {
                return Some("params_json is not valid JSON".to_string());
            };
            let Some(obj) = val.as_object() else {
                return Some("params_json must be a JSON object".to_string());
            };
            if database_id.is_none() {
                let Some(target) = obj
                    .get("target")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Some("legacy schedule missing required target".to_string());
                };
                if target.contains("..") {
                    return Some("schedule target contains prohibited traversal '..'".to_string());
                }
            }
            if let Some(out_dir) = obj.get("output_dir").and_then(Value::as_str)
                && out_dir.contains("..")
            {
                return Some("schedule output_dir contains prohibited traversal '..'".to_string());
            }
            None
        })();

        if let Some(reason) = validation_err {
            let upd = sqlx::query(
                "UPDATE backup_schedules
                 SET backfill_status = 'quarantined',
                     enabled = 0,
                     quarantine_reason = ?
                 WHERE id = ? AND backfill_status = 'pending'",
            )
            .bind(&reason)
            .bind(&id)
            .execute(&mut *tx)
            .await;
            if matches!(upd, Ok(u) if u.rows_affected() == 1) {
                let _ = audit_event(
                    &mut tx,
                    "system",
                    Some(&node_id),
                    "backup.schedule.quarantined",
                    json!({ "schedule_id": id, "reason": reason }),
                )
                .await;
                if tx.commit().await.is_ok() {
                    processed += 1;
                }
            }
            continue;
        }

        let parsed_val: Value = serde_json::from_str(&raw_params_str).unwrap_or_else(|_| json!({}));
        let sealed_enc = if let Some(enc) = existing_enc {
            enc
        } else {
            match seal_json(key, "backup_schedules", &id, "params", &parsed_val) {
                Ok(e) => e,
                Err(_) => continue,
            }
        };
        let sanitized = sanitize_json_summary(&parsed_val).to_string();
        let due_unix = existing_due.unwrap_or_else(|| {
            DateTime::parse_from_rfc3339(&next_run_at)
                .map(|dt| dt.timestamp())
                .unwrap_or(now_unix + interval_secs.max(300))
        });

        let upd = sqlx::query(
            "UPDATE backup_schedules
             SET params_json = ?,
                 params_enc = ?,
                 backfill_status = 'done',
                 quarantine_reason = NULL,
                 next_due_unix = ?
             WHERE id = ? AND backfill_status = 'pending'",
        )
        .bind(&sanitized)
        .bind(&sealed_enc)
        .bind(due_unix)
        .bind(&id)
        .execute(&mut *tx)
        .await;
        if matches!(upd, Ok(u) if u.rows_affected() == 1)
            && audit_event(
                &mut tx,
                "system",
                Some(&node_id),
                "backup.schedule.backfilled",
                json!({ "schedule_id": id }),
            )
            .await
            .is_ok()
            && tx.commit().await.is_ok()
        {
            processed += 1;
        }
    }
    processed
}

/// Atomically claims all due backup schedules using unique `(schedule_id, due_at)` slots,
/// enqueuing durable `backup.run` jobs and advancing `next_due_unix`.
pub async fn run_due_schedules(state: &AppState) -> usize {
    run_schedule_backfill(state).await;
    let now_unix = Utc::now().timestamp();

    let candidates = sqlx::query(
        "SELECT id, node_id, database_id, interval_secs, next_due_unix, next_run_at
         FROM backup_schedules
         WHERE enabled = 1 AND backfill_status = 'done'",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut claimed = 0usize;
    for r in candidates {
        let sched_id: String = r.get("id");
        let node_id: String = r.get("node_id");
        let database_id: Option<String> = r.get("database_id");
        let interval_secs: i64 = r.get("interval_secs");
        let next_due_opt: Option<i64> = r.get("next_due_unix");
        let next_run_at: String = r.get("next_run_at");

        let due_at = next_due_opt.unwrap_or_else(|| {
            DateTime::parse_from_rfc3339(&next_run_at)
                .map(|dt| dt.timestamp())
                .unwrap_or(i64::MAX)
        });
        if due_at > now_unix {
            continue;
        }

        let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
            continue;
        };
        let run_id = Uuid::new_v4().to_string();
        let ins = sqlx::query(
            "INSERT INTO backup_runs (id, schedule_id, database_id, node_id, due_at, trigger_type, status, created_at)
             VALUES (?, ?, ?, ?, ?, 'scheduled', 'queued', ?)",
        )
        .bind(&run_id)
        .bind(&sched_id)
        .bind(&database_id)
        .bind(&node_id)
        .bind(due_at)
        .bind(now_unix)
        .execute(&mut *tx)
        .await;
        if ins.is_err() {
            // Either unique `(schedule_id, due_at)` already claimed or concurrently modified.
            let _ = tx.rollback().await;
            continue;
        }

        let payload = json!({
            "schedule_id": sched_id,
            "database_id": database_id,
            "backup_run_id": run_id,
        });
        let idem_key = format!("sched-{sched_id}-{due_at}");
        let op_id = Uuid::new_v4().to_string();
        let _ = sqlx::query(
            "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at)
             VALUES (?, ?, 'scheduler', 'backup.run', ?, 0, NULL, 'queued', ?)",
        )
        .bind(&op_id)
        .bind(&node_id)
        .bind(&idem_key)
        .bind(Utc::now().to_rfc3339())
        .execute(&mut *tx)
        .await;

        let target_type = if database_id.is_some() {
            "database"
        } else {
            "backup_schedule"
        };
        let target_id = database_id.as_deref().unwrap_or(&sched_id);
        let Ok(outcome) = jobs::enqueue(
            &mut tx,
            EnqueueJob {
                node_id: &node_id,
                actor: "scheduler",
                request_id: None,
                operation_id: Some(&op_id),
                approval_id: None,
                method: "backup.run",
                target_type,
                target_id,
                payload: &payload,
                idempotency_key: &idem_key,
                status: JobInitialStatus::Queued,
                exclusive_deploy: true,
                retryable_pre_exec: true,
                max_attempts: 2,
            },
            now_unix,
        )
        .await
        else {
            let _ = tx.rollback().await;
            continue;
        };

        let _ = sqlx::query("UPDATE backup_runs SET job_id = ? WHERE id = ?")
            .bind(&outcome.job_id)
            .bind(&run_id)
            .execute(&mut *tx)
            .await;

        let step = interval_secs.max(300);
        let mut next_due = due_at.saturating_add(step);
        while next_due <= now_unix {
            next_due = next_due.saturating_add(step);
        }
        let next_run_str = DateTime::<Utc>::from_timestamp(next_due, 0)
            .unwrap_or_else(|| Utc::now() + Duration::seconds(step))
            .to_rfc3339();

        let _ = sqlx::query(
            "UPDATE backup_schedules SET next_due_unix = ?, next_run_at = ? WHERE id = ?",
        )
        .bind(next_due)
        .bind(&next_run_str)
        .bind(&sched_id)
        .execute(&mut *tx)
        .await;

        if tx.commit().await.is_ok() {
            claimed += 1;
        }
    }
    claimed
}

pub fn spawn_backup_scheduler(state: AppState) {
    tokio::spawn(async move {
        // Run backfill & catch up missed due runs right after core boots.
        let _ = run_due_schedules(&state).await;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
        tick.tick().await;
        loop {
            tick.tick().await;
            let _ = run_due_schedules(&state).await;
        }
    });
}

/// Hydrates DB credentials and S3 secrets strictly in memory immediately before WS `job.start`.
pub(crate) async fn hydrate_backup_job_params(
    state: &AppState,
    method: &str,
    stored: &Value,
) -> Result<Value, PolicyError> {
    let key = state.crypto_key()?;
    let mut conn = state.db.acquire().await?;

    match method {
        "db.provision" => {
            let db_id = stored
                .get("database_id")
                .and_then(Value::as_str)
                .ok_or_else(|| bad_req("MISSING_DB_ID", "missing database_id"))?;
            let row = sqlx::query(
                "SELECT id, name, engine, version, env, container_name, port, data_dir, database_name, username, credentials_enc
                 FROM managed_databases WHERE id = ?",
            )
            .bind(db_id)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| {
                PolicyError::new(
                    StatusCode::NOT_FOUND,
                    "DATABASE_NOT_FOUND",
                    "managed database not found",
                )
            })?;
            let enc: String = row.get("credentials_enc");
            let creds = open_json(key, "managed_databases", db_id, "credentials", &enc)?;
            let password = creds
                .get("password")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();

            Ok(json!({
                "database_id": db_id,
                "name": row.get::<String, _>("name"),
                "container_name": row.get::<String, _>("container_name"),
                "engine": row.get::<String, _>("engine"),
                "version": row.get::<String, _>("version"),
                "env": row.get::<String, _>("env"),
                "port": row.get::<i64, _>("port"),
                "data_dir": row.get::<String, _>("data_dir"),
                "database_name": row.get::<Option<String>, _>("database_name"),
                "username": row.get::<Option<String>, _>("username"),
                "password": password,
                "redis_appendonly": stored.get("redis_appendonly").cloned().unwrap_or(Value::Null),
            }))
        }
        "backup.run" => {
            let mut s3_val: Option<Value> = None;
            if let (Some(run_id), Some(s3_enc)) = (
                stored.get("backup_run_id").and_then(Value::as_str),
                stored.get("s3_enc").and_then(Value::as_str),
            ) {
                s3_val = Some(open_json(key, "backup_runs", run_id, "s3", s3_enc)?);
            }

            let mut sched_params: Option<Value> = None;
            if let Some(sched_id) = stored.get("schedule_id").and_then(Value::as_str) {
                let srow = sqlx::query(
                    "SELECT params_enc FROM backup_schedules WHERE id = ? AND backfill_status = 'done'",
                )
                .bind(sched_id)
                .fetch_optional(&mut *conn)
                .await?
                .ok_or_else(|| {
                    PolicyError::new(
                        StatusCode::NOT_FOUND,
                        "SCHEDULE_NOT_FOUND",
                        "schedule not ready or quarantined",
                    )
                })?;
                if let Some(enc) = srow.get::<Option<String>, _>("params_enc") {
                    let opened = open_json(key, "backup_schedules", sched_id, "params", &enc)?;
                    if s3_val.is_none()
                        && let Some(s) = opened.get("s3").filter(|v| !v.is_null())
                    {
                        s3_val = Some(s.clone());
                    }
                    sched_params = Some(opened);
                }
            }

            if let Some(db_id) = stored.get("database_id").and_then(Value::as_str) {
                let row = sqlx::query(
                    "SELECT id, engine, version, container_name, port, database_name, username, credentials_enc
                     FROM managed_databases WHERE id = ?",
                )
                .bind(db_id)
                .fetch_optional(&mut *conn)
                .await?
                .ok_or_else(|| {
                    PolicyError::new(
                        StatusCode::NOT_FOUND,
                        "DATABASE_NOT_FOUND",
                        "managed database not found",
                    )
                })?;
                let enc: String = row.get("credentials_enc");
                let creds = open_json(key, "managed_databases", db_id, "credentials", &enc)?;
                let password = creds
                    .get("password")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let out_dir = stored
                    .get("output_dir")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        sched_params
                            .as_ref()
                            .and_then(|v| v.get("output_dir"))
                            .and_then(Value::as_str)
                    })
                    .unwrap_or("auto");

                return Ok(json!({
                    "engine": row.get::<String, _>("engine"),
                    "target": row.get::<String, _>("container_name"),
                    "database": row.get::<Option<String>, _>("database_name"),
                    "user": row.get::<Option<String>, _>("username"),
                    "password": password,
                    "port": row.get::<i64, _>("port"),
                    "engine_version": row.get::<String, _>("version"),
                    "database_id": db_id,
                    "output_dir": out_dir,
                    "s3": s3_val,
                }));
            }

            if let Some(sp) = sched_params {
                return Ok(sp);
            }
            Err(bad_req(
                "MISSING_BACKUP_CONTEXT",
                "backup.run job missing database_id and schedule_id",
            ))
        }
        "backup.restore" => {
            let db_id = stored
                .get("database_id")
                .and_then(Value::as_str)
                .ok_or_else(|| bad_req("MISSING_DB_ID", "missing database_id"))?;
            let artifact_id = stored
                .get("artifact_id")
                .and_then(Value::as_str)
                .ok_or_else(|| bad_req("MISSING_ARTIFACT_ID", "missing artifact_id"))?;

            let db_row = sqlx::query(
                "SELECT id, engine, version, container_name, port, database_name, username, credentials_enc
                 FROM managed_databases WHERE id = ?",
            )
            .bind(db_id)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| {
                PolicyError::new(
                    StatusCode::NOT_FOUND,
                    "DATABASE_NOT_FOUND",
                    "managed database not found",
                )
            })?;

            let art_row = sqlx::query(
                "SELECT id, database_id, local_path, s3_key, s3_version_id, sha256, gzip_verified, quarantined
                 FROM backup_artifacts WHERE id = ?",
            )
            .bind(artifact_id)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| {
                PolicyError::new(
                    StatusCode::NOT_FOUND,
                    "ARTIFACT_NOT_FOUND",
                    "backup artifact not found",
                )
            })?;

            let owner: Option<String> = art_row.get("database_id");
            if owner.as_deref() != Some(db_id) {
                return Err(PolicyError::new(
                    StatusCode::FORBIDDEN,
                    "ARTIFACT_OWNERSHIP_DENIED",
                    "artifact does not belong to target database",
                ));
            }
            if art_row.get::<i64, _>("quarantined") == 1
                || art_row.get::<i64, _>("gzip_verified") != 1
            {
                return Err(PolicyError::new(
                    StatusCode::CONFLICT,
                    "ARTIFACT_UNVERIFIED",
                    "artifact is quarantined or unverified",
                ));
            }

            let enc: String = db_row.get("credentials_enc");
            let creds = open_json(key, "managed_databases", db_id, "credentials", &enc)?;
            let password = creds
                .get("password")
                .and_then(Value::as_str)
                .map(str::to_string);

            let s3_val = if let (Some(rst_id), Some(s3_enc)) = (
                stored.get("restore_id").and_then(Value::as_str),
                stored.get("s3_enc").and_then(Value::as_str),
            ) {
                Some(open_json(key, "backup_restores", rst_id, "s3", s3_enc)?)
            } else {
                None
            };

            Ok(json!({
                "engine": db_row.get::<String, _>("engine"),
                "archive_path": art_row.get::<String, _>("local_path"),
                "expected_sha256": art_row.get::<String, _>("sha256"),
                "target": db_row.get::<String, _>("container_name"),
                "database": db_row.get::<Option<String>, _>("database_name"),
                "user": db_row.get::<Option<String>, _>("username"),
                "password": password,
                "port": db_row.get::<i64, _>("port"),
                "engine_version": db_row.get::<String, _>("version"),
                "database_id": db_id,
                "pre_restore_snapshot": true,
                "sentinel_query": stored.get("sentinel_query").cloned().unwrap_or(Value::Null),
                "sentinel_key": stored.get("sentinel_key").cloned().unwrap_or(Value::Null),
                "expected_sentinel_value": stored.get("expected_sentinel_value").cloned().unwrap_or(Value::Null),
                "s3": s3_val,
                "s3_object_key": art_row.get::<Option<String>, _>("s3_key"),
                "s3_version_id": art_row.get::<Option<String>, _>("s3_version_id"),
            }))
        }
        _ => Ok(stored.clone()),
    }
}

struct NewArtifactMeta<'a> {
    run_id: Option<&'a str>,
    database_id: Option<&'a str>,
    node_id: &'a str,
    target: &'a str,
    engine: &'a str,
    engine_version: &'a str,
    actor: &'a str,
    now_unix: i64,
}

async fn insert_verified_artifact(
    tx: &mut SqliteConnection,
    meta: NewArtifactMeta<'_>,
    data: &Value,
) -> Result<Option<String>, sqlx::Error> {
    let Some(local_path) = data.get("archive_path").and_then(Value::as_str) else {
        return Ok(None);
    };
    let Some(sha256) = data.get("sha256").and_then(Value::as_str) else {
        return Ok(None);
    };
    let bytes = data
        .get("bytes")
        .and_then(Value::as_i64)
        .filter(|b| *b > 0)
        .unwrap_or(1);
    let gzip_verified = if data.get("gzip_verified").and_then(Value::as_bool) == Some(true) {
        1i64
    } else {
        0i64
    };
    let engine_verified = if data.get("engine_verified").and_then(Value::as_bool) == Some(true) {
        1i64
    } else {
        gzip_verified
    };
    let s3_obj = data.get("s3").filter(|v| v.is_object());
    let s3_bucket = s3_obj.and_then(|s| s.get("bucket")).and_then(Value::as_str);
    let s3_key = s3_obj.and_then(|s| s.get("key")).and_then(Value::as_str);
    let s3_version_id = s3_obj
        .and_then(|s| s.get("version_id"))
        .and_then(Value::as_str);
    let s3_etag = s3_obj.and_then(|s| s.get("etag")).and_then(Value::as_str);

    let art_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO backup_artifacts (
            id, run_id, database_id, node_id, target, engine, engine_version,
            local_path, s3_bucket, s3_key, s3_version_id, s3_etag, bytes, sha256,
            gzip_verified, engine_verified, quarantined, created_by, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
    )
    .bind(&art_id)
    .bind(meta.run_id)
    .bind(meta.database_id)
    .bind(meta.node_id)
    .bind(meta.target)
    .bind(meta.engine)
    .bind(meta.engine_version)
    .bind(local_path)
    .bind(s3_bucket)
    .bind(s3_key)
    .bind(s3_version_id)
    .bind(s3_etag)
    .bind(bytes)
    .bind(sha256)
    .bind(gzip_verified)
    .bind(engine_verified)
    .bind(meta.actor)
    .bind(meta.now_unix)
    .execute(&mut *tx)
    .await?;

    Ok(Some(art_id))
}

fn extract_err_summary(result_val: Option<&Value>, fallback: &str) -> String {
    result_val
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
        })
        .map(redact_sensitive_text)
        .unwrap_or_else(|| fallback.to_string())
}

/// Atomically updates `managed_databases`, `backup_runs`, `backup_artifacts`, and `backup_restores`
/// inside the caller's job status transition transaction.
pub(crate) async fn sync_from_job_tx(
    tx: &mut SqliteConnection,
    job_id: &str,
    job_status: &str,
    result_val: Option<&Value>,
    now_unix: i64,
) -> Result<(), sqlx::Error> {
    let Some(job_row) =
        sqlx::query("SELECT method, target_type, target_id, node_id, actor FROM jobs WHERE id = ?")
            .bind(job_id)
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Ok(());
    };
    let method: String = job_row.get("method");
    let target_type: String = job_row.get("target_type");
    let target_id: String = job_row.get("target_id");
    let node_id: String = job_row.get("node_id");
    let actor: String = job_row.get("actor");

    if method == "db.provision" && target_type == "database" {
        match job_status {
            "succeeded" => {
                let resolved_data_dir = result_val
                    .and_then(|v| v.get("data"))
                    .and_then(|d| d.get("data_dir"))
                    .and_then(Value::as_str);
                sqlx::query(
                    "UPDATE managed_databases
                     SET status = 'running',
                         data_dir = COALESCE(?, data_dir),
                         blocked_reason = NULL,
                         updated_at = ?
                     WHERE id = ?",
                )
                .bind(resolved_data_dir)
                .bind(now_unix)
                .bind(&target_id)
                .execute(&mut *tx)
                .await?;
            }
            "failed" | "needs_review" | "cancelled" => {
                let reason = extract_err_summary(result_val, "database provisioning failed");
                sqlx::query(
                    "UPDATE managed_databases SET status = 'failed', blocked_reason = ?, updated_at = ? WHERE id = ?",
                )
                .bind(&reason)
                .bind(now_unix)
                .bind(&target_id)
                .execute(&mut *tx)
                .await?;
            }
            _ => {}
        }
        return Ok(());
    }

    if let Some(run_row) =
        sqlx::query("SELECT id, schedule_id, database_id FROM backup_runs WHERE job_id = ? LIMIT 1")
            .bind(job_id)
            .fetch_optional(&mut *tx)
            .await?
    {
        let run_id: String = run_row.get("id");
        let schedule_id: Option<String> = run_row.get("schedule_id");
        let database_id: Option<String> = run_row.get("database_id");

        match job_status {
            "running" => {
                sqlx::query(
                    "UPDATE backup_runs SET status = 'running' WHERE id = ? AND status IN ('queued', 'awaiting_approval')",
                )
                .bind(&run_id)
                .execute(&mut *tx)
                .await?;
            }
            "succeeded" => {
                sqlx::query(
                    "UPDATE backup_runs SET status = 'succeeded', finished_at = ? WHERE id = ?",
                )
                .bind(now_unix)
                .bind(&run_id)
                .execute(&mut *tx)
                .await?;
                if let Some(ref sid) = schedule_id {
                    sqlx::query(
                        "UPDATE backup_schedules SET last_run_at = ?, last_status = 'succeeded' WHERE id = ?",
                    )
                    .bind(Utc::now().to_rfc3339())
                    .bind(sid)
                    .execute(&mut *tx)
                    .await?;
                }
                if let Some(data) = result_val.and_then(|v| v.get("data")) {
                    let (art_target, art_engine, art_ver) = if let Some(ref db_id) = database_id {
                        if let Some(drow) = sqlx::query(
                            "SELECT container_name, engine, version FROM managed_databases WHERE id = ?",
                        )
                        .bind(db_id)
                        .fetch_optional(&mut *tx)
                        .await?
                        {
                            (
                                drow.get::<String, _>("container_name"),
                                drow.get::<String, _>("engine"),
                                drow.get::<String, _>("version"),
                            )
                        } else {
                            (target_id.clone(), "directory".into(), String::new())
                        }
                    } else {
                        (target_id.clone(), "directory".into(), String::new())
                    };
                    let _ = insert_verified_artifact(
                        tx,
                        NewArtifactMeta {
                            run_id: Some(&run_id),
                            database_id: database_id.as_deref(),
                            node_id: &node_id,
                            target: &art_target,
                            engine: &art_engine,
                            engine_version: &art_ver,
                            actor: &actor,
                            now_unix,
                        },
                        data,
                    )
                    .await?;
                }
            }
            "failed" | "needs_review" | "cancelled" => {
                let db_run_status = if job_status == "cancelled" {
                    "cancelled"
                } else {
                    "failed"
                };
                let reason = extract_err_summary(result_val, "backup run failed");
                sqlx::query(
                    "UPDATE backup_runs SET status = ?, error_message = ?, finished_at = ? WHERE id = ?",
                )
                .bind(db_run_status)
                .bind(&reason)
                .bind(now_unix)
                .bind(&run_id)
                .execute(&mut *tx)
                .await?;
                if let Some(ref sid) = schedule_id {
                    sqlx::query(
                        "UPDATE backup_schedules SET last_run_at = ?, last_status = 'failed' WHERE id = ?",
                    )
                    .bind(Utc::now().to_rfc3339())
                    .bind(sid)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            _ => {}
        }
        return Ok(());
    }

    if let Some(rst_row) =
        sqlx::query("SELECT id, database_id FROM backup_restores WHERE job_id = ? LIMIT 1")
            .bind(job_id)
            .fetch_optional(&mut *tx)
            .await?
    {
        let rst_id: String = rst_row.get("id");
        let db_id: String = rst_row.get("database_id");
        match job_status {
            "running" => {
                sqlx::query(
                    "UPDATE backup_restores SET status = 'running' WHERE id = ? AND status IN ('queued', 'awaiting_approval')",
                )
                .bind(&rst_id)
                .execute(&mut *tx)
                .await?;
            }
            "succeeded" => {
                let mut pre_art_id: Option<String> = None;
                if let Some(pre_meta) = result_val
                    .and_then(|v| v.get("data"))
                    .and_then(|d| d.get("pre_restore_snapshot_meta"))
                    .filter(|v| v.is_object())
                    && let Some(drow) = sqlx::query(
                        "SELECT container_name, engine, version FROM managed_databases WHERE id = ?",
                    )
                    .bind(&db_id)
                    .fetch_optional(&mut *tx)
                    .await?
                {
                    let cname: String = drow.get("container_name");
                    let eng: String = drow.get("engine");
                    let ver: String = drow.get("version");
                    pre_art_id = insert_verified_artifact(
                        tx,
                        NewArtifactMeta {
                            run_id: None,
                            database_id: Some(&db_id),
                            node_id: &node_id,
                            target: &cname,
                            engine: &eng,
                            engine_version: &ver,
                            actor: &actor,
                            now_unix,
                        },
                        pre_meta,
                    )
                    .await?;
                }
                let sentinel_ok = result_val
                    .and_then(|v| v.get("data"))
                    .and_then(|d| d.get("sentinel_verified"))
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                sqlx::query(
                    "UPDATE backup_restores
                     SET status = 'succeeded',
                         pre_snapshot_artifact_id = ?,
                         sentinel_verified = ?,
                         finished_at = ?
                     WHERE id = ?",
                )
                .bind(&pre_art_id)
                .bind(if sentinel_ok { 1i64 } else { 0i64 })
                .bind(now_unix)
                .bind(&rst_id)
                .execute(&mut *tx)
                .await?;

                sqlx::query(
                    "UPDATE managed_databases
                     SET status = 'running',
                         blocked_reason = NULL,
                         last_restore_at = ?,
                         updated_at = ?
                     WHERE id = ?",
                )
                .bind(now_unix)
                .bind(now_unix)
                .bind(&db_id)
                .execute(&mut *tx)
                .await?;
            }
            "failed" | "needs_review" => {
                let rst_status = if job_status == "needs_review" {
                    "needs_review"
                } else {
                    "failed"
                };
                let reason =
                    extract_err_summary(result_val, "restore interrupted or failed verification");
                sqlx::query(
                    "UPDATE backup_restores
                     SET status = ?, error_message = ?, finished_at = ?
                     WHERE id = ?",
                )
                .bind(rst_status)
                .bind(&reason)
                .bind(now_unix)
                .bind(&rst_id)
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    "UPDATE managed_databases
                     SET status = 'restore_blocked',
                         blocked_reason = ?,
                         updated_at = ?
                     WHERE id = ?",
                )
                .bind(&reason)
                .bind(now_unix)
                .bind(&db_id)
                .execute(&mut *tx)
                .await?;
            }
            "cancelled" => {
                sqlx::query(
                    "UPDATE backup_restores SET status = 'cancelled', finished_at = ? WHERE id = ?",
                )
                .bind(now_unix)
                .bind(&rst_id)
                .execute(&mut *tx)
                .await?;
            }
            _ => {}
        }
    }

    Ok(())
}
