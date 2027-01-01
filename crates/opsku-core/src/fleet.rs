use crate::{AppState, approvals, auth, auth_error_response, json_with_sec_headers, policy};
use axum::{
    extract::{OriginalUri, Path as AxumPath, Query, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use opsku_protocol::{DiskUsage, MetricsTick};
use serde::Deserialize;
use serde_json::json;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

pub const METRICS_RETENTION_SECS: i64 = 86_400; // 24h
pub const METRICS_DOWNSAMPLE_SECS: i64 = 10;
pub const PRUNE_BATCH_SIZE: i64 = 500;
const MAX_METRICS_POINTS: i64 = 2_000;

/// Selects `/` disk when present and valid, otherwise the mount with highest used fraction.
/// Returns `(None, None, None)` when absent or `total_gb <= 0`.
pub fn select_primary_disk(disks: &[DiskUsage]) -> (Option<String>, Option<f64>, Option<f64>) {
    let valid: Vec<&DiskUsage> = disks
        .iter()
        .filter(|d| {
            !d.mount.trim().is_empty()
                && d.used_gb.is_finite()
                && d.used_gb >= 0.0
                && d.total_gb.is_finite()
                && d.total_gb > 0.0
        })
        .collect();
    if valid.is_empty() {
        return (None, None, None);
    }
    let chosen = valid.iter().copied().find(|d| d.mount == "/").or_else(|| {
        valid.into_iter().max_by(|a, b| {
            let fa = a.used_gb / a.total_gb;
            let fb = b.used_gb / b.total_gb;
            fa.total_cmp(&fb)
        })
    });
    match chosen {
        Some(d) => (Some(d.mount.clone()), Some(d.used_gb), Some(d.total_gb)),
        None => (None, None, None),
    }
}

pub fn parse_rfc3339_unix(raw: Option<&str>) -> Option<i64> {
    raw.and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.timestamp())
}

/// Computes whether node metrics are stale.
/// For agents advertising an interval: stale after `max(45s, 2.5 * interval)`.
/// For legacy agents with no interval: relies on verified transport liveness when connected.
pub fn compute_metrics_stale(
    now_unix: i64,
    last_seen_unix: Option<i64>,
    interval_secs: Option<i64>,
    connected: bool,
) -> bool {
    let Some(seen) = last_seen_unix else {
        return true;
    };
    let age = now_unix.saturating_sub(seen);
    match interval_secs.filter(|v| *v > 0) {
        Some(interval) => {
            let threshold = 45_i64.max((interval.saturating_mul(5)) / 2);
            age > threshold
        }
        None => {
            if connected {
                false
            } else {
                age > 45
            }
        }
    }
}

pub async fn prune_expired_metrics(db: &SqlitePool, now_unix: i64) -> Result<u64, sqlx::Error> {
    let cutoff = now_unix - METRICS_RETENTION_SECS;
    let has_expired: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM node_metrics_history WHERE recorded_at < ?)",
    )
    .bind(cutoff)
    .fetch_one(db)
    .await?;
    if !has_expired {
        return Ok(0);
    }
    let res = sqlx::query(
        "DELETE FROM node_metrics_history
         WHERE id IN (
             SELECT id FROM node_metrics_history
             WHERE recorded_at < ?
             ORDER BY recorded_at ASC
             LIMIT ?
         )",
    )
    .bind(cutoff)
    .bind(PRUNE_BATCH_SIZE)
    .execute(db)
    .await?;
    Ok(res.rows_affected())
}

pub async fn record_metrics_sample(
    db: &SqlitePool,
    node_id: &str,
    tick: &MetricsTick,
    now_unix: i64,
) -> Result<bool, sqlx::Error> {
    let latest: Option<i64> =
        sqlx::query_scalar("SELECT MAX(recorded_at) FROM node_metrics_history WHERE node_id = ?")
            .bind(node_id)
            .fetch_one(db)
            .await?;
    if let Some(prev) = latest
        && now_unix.saturating_sub(prev) < METRICS_DOWNSAMPLE_SECS
    {
        return Ok(false);
    }

    let (disk_mount, disk_used_gb, disk_total_gb) = select_primary_disk(&tick.disks);
    let mem_used_mb = i64::try_from(tick.mem_used_mb).unwrap_or(i64::MAX);
    let mem_total_mb = i64::try_from(tick.mem_total_mb).unwrap_or(i64::MAX);
    let net_rx_bps = tick.net_rx_bps.and_then(|v| i64::try_from(v).ok());
    let net_tx_bps = tick.net_tx_bps.and_then(|v| i64::try_from(v).ok());

    sqlx::query(
        "INSERT INTO node_metrics_history
            (node_id, cpu_pct, mem_used_mb, mem_total_mb, disk_mount, disk_used_gb, disk_total_gb, net_rx_bps, net_tx_bps, recorded_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(node_id)
    .bind(f64::from(tick.cpu_pct))
    .bind(mem_used_mb)
    .bind(mem_total_mb)
    .bind(disk_mount)
    .bind(disk_used_gb)
    .bind(disk_total_gb)
    .bind(net_rx_bps)
    .bind(net_tx_bps)
    .bind(now_unix)
    .execute(db)
    .await?;

    let _ = prune_expired_metrics(db, now_unix).await;
    Ok(true)
}

/// On Core restart, mark previously online non-revoked nodes as unconfirmed until reconnect (§4.3).
pub async fn mark_online_unconfirmed(db: &SqlitePool) -> Result<u64, sqlx::Error> {
    let res = sqlx::query(
        "UPDATE nodes SET status = 'unconfirmed' WHERE status = 'online' AND revoked_at IS NULL",
    )
    .execute(db)
    .await?;
    Ok(res.rows_affected())
}

#[derive(Debug, Deserialize)]
pub struct MetricsQuery {
    #[serde(default = "default_window")]
    pub window: String,
}

fn default_window() -> String {
    "1h".to_string()
}

pub async fn get_node_metrics(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    AxumPath(node_id): AxumPath<Uuid>,
    headers: HeaderMap,
    Query(q): Query<MetricsQuery>,
) -> Response {
    let ctx = match auth::resolve(&state, &headers).await {
        Ok(c) => c,
        Err(e) => return auth_error_response(e),
    };
    if let Err(e) = approvals::check_session_prefix(&ctx, orig_uri.path()) {
        return auth_error_response(e);
    }

    let window_secs: i64 = match q.window.as_str() {
        "1h" => 3_600,
        "6h" => 21_600,
        "24h" => 86_400,
        _ => {
            return json_with_sec_headers(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": {
                        "code": "INVALID_WINDOW",
                        "message": "window must be 1h, 6h, or 24h",
                        "retryable": false
                    }
                }),
            );
        }
    };

    let node_id_str = node_id.to_string();
    let node_row = match sqlx::query(
        "SELECT n.env, n.status, n.last_seen_at, n.features_json, n.metrics_interval_secs, n.revoked_at, n.last_metrics_json, COALESCE(r.revision, 1) AS revision
         FROM nodes n
         LEFT JOIN node_revisions r ON r.node_id = n.id
         WHERE n.id = ?",
    )
    .bind(&node_id_str)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return auth_error_response(auth::AuthError::NotFound),
        Err(_) => return auth_error_response(auth::AuthError::Unavailable),
    };

    let target = policy::Target {
        kind: policy::TargetKind::Node,
        id: Some(node_id_str.clone()),
        node_id: Some(node_id_str.clone()),
        env: Some(node_row.get::<String, _>("env")),
        revision: node_row.get::<i64, _>("revision"),
    };
    if let Err(e) = policy::authorize(&ctx, &target, &policy::Action::ReadMetrics) {
        return auth_error_response(e);
    }

    let now_unix = Utc::now().timestamp();
    let cutoff = now_unix - window_secs;

    let rows = match sqlx::query(
        "SELECT recorded_at, cpu_pct, mem_used_mb, mem_total_mb, disk_mount, disk_used_gb, disk_total_gb, net_rx_bps, net_tx_bps
         FROM node_metrics_history
         WHERE node_id = ? AND recorded_at >= ?
         ORDER BY recorded_at ASC
         LIMIT ?",
    )
    .bind(&node_id_str)
    .bind(cutoff)
    .bind(MAX_METRICS_POINTS)
    .fetch_all(&state.db)
    .await
    {
        Ok(r) => r,
        Err(_) => return auth_error_response(auth::AuthError::Unavailable),
    };

    let last_seen_at: Option<String> = node_row.get("last_seen_at");
    let interval_secs: Option<i64> = node_row.get("metrics_interval_secs");
    let connected = state.hub.is_connected(node_id).await;
    let metrics_stale = compute_metrics_stale(
        now_unix,
        parse_rfc3339_unix(last_seen_at.as_deref()),
        interval_secs,
        connected,
    );
    let features: serde_json::Value =
        serde_json::from_str(node_row.get("features_json")).unwrap_or_else(|_| json!([]));

    let fallback_mount = node_row
        .get::<Option<String>, _>("last_metrics_json")
        .and_then(|s| serde_json::from_str::<MetricsTick>(&s).ok())
        .and_then(|t| select_primary_disk(&t.disks).0);

    let disk_mount = rows
        .last()
        .and_then(|r| r.get::<Option<String>, _>("disk_mount"))
        .or(fallback_mount);

    let points: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "recorded_at": r.get::<i64, _>("recorded_at"),
                "cpu_pct": r.get::<f64, _>("cpu_pct"),
                "mem_used_mb": r.get::<i64, _>("mem_used_mb"),
                "mem_total_mb": r.get::<i64, _>("mem_total_mb"),
                "disk_mount": r.get::<Option<String>, _>("disk_mount"),
                "disk_used_gb": r.get::<Option<f64>, _>("disk_used_gb"),
                "disk_total_gb": r.get::<Option<f64>, _>("disk_total_gb"),
                "net_rx_bps": r.get::<Option<i64>, _>("net_rx_bps"),
                "net_tx_bps": r.get::<Option<i64>, _>("net_tx_bps"),
            })
        })
        .collect();

    json_with_sec_headers(
        StatusCode::OK,
        json!({
            "node_id": node_id_str,
            "window": q.window,
            "status": node_row.get::<String, _>("status"),
            "connected": connected,
            "metrics_stale": metrics_stale,
            "disk_mount": disk_mount,
            "interval_secs": interval_secs,
            "features": features,
            "last_seen_at": last_seen_at,
            "revoked_at": node_row.get::<Option<i64>, _>("revoked_at"),
            "points": points,
        }),
    )
}

#[derive(Debug, Deserialize)]
pub struct RevokeNodeQuery {
    pub approval_id: Option<String>,
}

pub async fn revoke_node(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    AxumPath(node_id): AxumPath<Uuid>,
    headers: HeaderMap,
    Query(q): Query<RevokeNodeQuery>,
) -> Response {
    let (ctx, session_hash) =
        match approvals::resolve_for_request(&state, &headers, orig_uri.path(), &Method::DELETE)
            .await
        {
            Ok(v) => v,
            Err(e) => return auth_error_response(e),
        };

    let now_unix = Utc::now().timestamp();
    let node_id_str = node_id.to_string();

    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(t) => t,
        Err(_) => return auth_error_response(auth::AuthError::Unavailable),
    };

    let (node_name, target) = match approvals::load_node_target(&mut tx, node_id).await {
        Ok(v) => v,
        Err(e) => return auth_error_response(e),
    };

    let decision = match policy::authorize(&ctx, &target, &policy::Action::RevokeNode) {
        Ok(d) => d,
        Err(e) => {
            let _ = approvals::audit_event(
                &mut tx,
                &ctx.actor,
                Some(&node_id_str),
                "node.revoke.denied",
                json!({ "env": target.env }),
            )
            .await;
            let _ = tx.commit().await;
            return auth_error_response(e);
        }
    };

    // Human admin session revocation requires fresh step-up reauthentication (5m).
    if ctx.kind == auth::AuthKind::Session {
        let Some(ref sess_hash) = session_hash else {
            return auth_error_response(auth::AuthError::Unauthorized);
        };
        let session = match auth::live_session(&mut tx, sess_hash).await {
            Ok(s) => s,
            Err(e) => return auth_error_response(e),
        };
        if auth::require_step_up(&session, now_unix).is_err() {
            let _ = approvals::audit_event(
                &mut tx,
                &ctx.actor,
                Some(&node_id_str),
                "node.revoke.step_up_required",
                json!({ "env": target.env }),
            )
            .await;
            let _ = tx.commit().await;
            return json_with_sec_headers(
                StatusCode::FORBIDDEN,
                json!({
                    "error": {
                        "code": "STEP_UP_REQUIRED",
                        "message": "recent reauthentication required",
                        "retryable": false
                    }
                }),
            );
        }
    }

    let already_revoked: Option<Option<i64>> =
        match sqlx::query_scalar("SELECT revoked_at FROM nodes WHERE id = ?")
            .bind(&node_id_str)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(v) => v,
            Err(_) => return auth_error_response(auth::AuthError::Unavailable),
        };
    match already_revoked {
        None => return auth_error_response(auth::AuthError::NotFound),
        Some(Some(_)) => {
            return json_with_sec_headers(
                StatusCode::CONFLICT,
                json!({
                    "error": {
                        "code": "ALREADY_REVOKED",
                        "message": "node is already revoked",
                        "retryable": false
                    }
                }),
            );
        }
        Some(None) => {}
    }

    let clean_approval = q
        .approval_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let op_id = Uuid::new_v4().to_string();

    if decision == policy::Decision::RequireProdApproval {
        let Some(ref apr_id) = clean_approval else {
            if approvals::audit_event(
                &mut tx,
                &ctx.actor,
                Some(&node_id_str),
                "node.revoke.approval_required",
                json!({ "env": target.env }),
            )
            .await
            .is_err()
                || tx.commit().await.is_err()
            {
                return auth_error_response(auth::AuthError::Unavailable);
            }
            return json_with_sec_headers(
                StatusCode::PRECONDITION_REQUIRED,
                json!({
                    "error": {
                        "code": "APPROVAL_REQUIRED",
                        "message": "production node revocation requires approved approval_id",
                        "retryable": false
                    }
                }),
            );
        };
        let empty_hash = policy::params_hash(&json!({}));
        if let Err(err) = approvals::consume_approval_in_tx(
            &mut tx,
            &approvals::ApprovalBinding {
                approval_id: apr_id,
                node_id: &node_id_str,
                action_scope: "node.revoke",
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
            let _ = approvals::audit_denial(
                &state,
                &ctx.actor,
                Some(&node_id_str),
                "approval.consume_denied",
                json!({
                    "approval_id": apr_id,
                    "method": "node.revoke",
                    "code": err.code,
                }),
            )
            .await;
            let mut res = err.into_response();
            auth::security_headers(&mut res);
            return res;
        }
        let now_rfc = Utc::now().to_rfc3339();
        if sqlx::query(
            "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at, finished_at)
             VALUES (?, ?, ?, 'node.revoke', ?, 0, ?, 'succeeded', ?, ?)",
        )
        .bind(&op_id)
        .bind(&node_id_str)
        .bind(&ctx.actor)
        .bind(format!("revoke-{op_id}"))
        .bind(apr_id)
        .bind(&now_rfc)
        .bind(&now_rfc)
        .execute(&mut *tx)
        .await
        .is_err()
        {
            return auth_error_response(auth::AuthError::Unavailable);
        }
    }

    let upd = match sqlx::query(
        "UPDATE nodes SET status = 'revoked', revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(now_unix)
    .bind(&node_id_str)
    .execute(&mut *tx)
    .await
    {
        Ok(r) => r,
        Err(_) => return auth_error_response(auth::AuthError::Unavailable),
    };
    if upd.rows_affected() != 1 {
        return json_with_sec_headers(
            StatusCode::CONFLICT,
            json!({
                "error": {
                    "code": "ALREADY_REVOKED",
                    "message": "node is already revoked",
                    "retryable": false
                }
            }),
        );
    }

    let _ = sqlx::query("DELETE FROM enrollment_tokens WHERE node_id = ? AND used_at IS NULL")
        .bind(&node_id_str)
        .execute(&mut *tx)
        .await;

    if approvals::audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id_str),
        "node.revoke",
        json!({ "name": node_name, "env": target.env, "revoked_at": now_unix }),
    )
    .await
    .is_err()
        || tx.commit().await.is_err()
    {
        return auth_error_response(auth::AuthError::Unavailable);
    }

    // Immediately terminate active agent socket and any PTY/log streams bound to this node.
    state.hub.disconnect_node(node_id).await;

    json_with_sec_headers(
        StatusCode::OK,
        json!({
            "ok": true,
            "node_id": node_id_str,
            "status": "revoked",
            "revoked_at": now_unix,
        }),
    )
}
