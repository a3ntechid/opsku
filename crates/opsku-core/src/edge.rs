use crate::{
    AppState, approvals,
    approvals::{
        PolicyError, audit_denial, audit_event, consume_approval_in_tx, load_node_target,
        resolve_for_request,
    },
    auth, crypto,
    policy::{Action, Decision, Target, TargetKind, authorize, params_hash},
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Extension, OriginalUri, Path, State},
    http::{HeaderMap, Method, StatusCode},
    middleware,
    routing::{delete, get, post},
};
use chrono::Utc;
use opsku_protocol::{
    EdgeRouteEntry, RpcRequest, is_valid_ipv4_or_cidr, is_valid_safe_name, redact_sensitive_text,
};
use reqwest::redirect::Policy as RedirectPolicy;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use uuid::Uuid;

const APPROVAL_TTL_SECS: i64 = 3600;
const PROTECTED_PORTS: &[u16] = &[22, 80, 443, 3000, 8090];

pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/domains", get(list_domains).post(create_domain))
        .route("/domains/{id}/sync", post(sync_domain))
        .route("/domains/{id}", delete(delete_domain))
        .route(
            "/firewall/rules",
            get(list_firewall_rules).post(create_firewall_rule),
        )
        .route("/firewall/rules/{id}/revoke", post(revoke_firewall_rule))
        .layer(DefaultBodyLimit::max(65_536))
        .layer(middleware::from_fn(approvals::apply_security_headers))
        .with_state(state)
}

fn bad_req(code: &'static str, msg: impl Into<String>) -> PolicyError {
    PolicyError::new(StatusCode::BAD_REQUEST, code, msg)
}

pub fn normalize_edge_hostname(raw: &str) -> Option<String> {
    let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 || !h.contains('.') {
        return None;
    }
    let valid_labels = h.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    if valid_labels { Some(h) } else { None }
}

pub fn is_reserved_edge_hostname(norm: &str) -> bool {
    norm == "a3ntech.id"
        || norm.ends_with(".a3ntech.id")
        || norm == "busyratech.web.id"
        || norm.ends_with(".busyratech.web.id")
        || norm == "localhost"
        || norm.ends_with(".localhost")
        || norm.ends_with(".local")
        || norm.ends_with(".internal")
}

fn has_feature(features_json: &str, feat: &str) -> bool {
    serde_json::from_str::<Vec<String>>(features_json)
        .map(|v| v.iter().any(|f| f == feat))
        .unwrap_or(false)
}

fn node_features_supports_fw_lease(features_json: &str) -> bool {
    has_feature(features_json, "fw_lease_v1")
}

fn detect_client_ipv4(
    state: &AppState,
    headers: &HeaderMap,
    peer_opt: Option<SocketAddr>,
) -> (Option<String>, Option<String>) {
    let Some(peer_sa) = peer_opt else {
        return (None, Some("client socket peer unresolved".to_string()));
    };
    let peer = peer_sa.ip().to_canonical();
    let trusted_proxy = state
        .trusted_proxy_cidrs
        .iter()
        .any(|net| net.contains(&peer));

    let has_fwd = headers.contains_key("cf-connecting-ip")
        || headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-real-ip");

    if trusted_proxy {
        let Some(fwd) = auth::single_header(headers, "cf-connecting-ip")
            .and_then(|s| s.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
        else {
            return (
                None,
                Some("trusted proxy missing validated CF-Connecting-IP header".to_string()),
            );
        };
        if fwd.is_unspecified() || fwd.is_multicast() {
            return (
                None,
                Some("forwarded client IP is unspecified or multicast".to_string()),
            );
        }
        return match fwd {
            IpAddr::V4(v4) => (Some(v4.to_string()), None),
            IpAddr::V6(_) => (
                None,
                Some("only IPv4 quick firewall leases are supported".to_string()),
            ),
        };
    }

    if has_fwd {
        return (
            None,
            Some("forwarding header ignored from untrusted peer; quick IP disabled".to_string()),
        );
    }

    match peer {
        IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_multicast() => {
            (Some(v4.to_string()), None)
        }
        IpAddr::V4(_) => (
            None,
            Some("peer IPv4 is unspecified or multicast".to_string()),
        ),
        IpAddr::V6(_) => (
            None,
            Some("IPv6 peer detected; IPv4 quick lease unavailable".to_string()),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateDomainBody {
    stack_id: String,
    hostname: String,
    target_port: u16,
    provider: String,
    #[serde(default)]
    tunnel_id: Option<String>,
    #[serde(default)]
    cf_account_id: Option<String>,
    #[serde(default)]
    cf_api_token: Option<String>,
    #[serde(default)]
    cf_api_base: Option<String>,
    #[serde(default)]
    caddy_dir: Option<String>,
    #[serde(default)]
    cloudflared_config: Option<String>,
    #[serde(default)]
    approval_id: Option<String>,
}

async fn create_domain(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<CreateDomainBody>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let key = state.crypto_key()?;
    let Some(hostname) = normalize_edge_hostname(&body.hostname) else {
        return Err(bad_req(
            "INVALID_HOSTNAME",
            "invalid normalized DNS hostname",
        ));
    };
    if is_reserved_edge_hostname(&hostname) {
        return Err(PolicyError::new(
            StatusCode::FORBIDDEN,
            "RESERVED_HOSTNAME",
            format!("hostname '{hostname}' is reserved for control-plane/infrastructure use"),
        ));
    }
    if body.target_port == 0 || PROTECTED_PORTS.contains(&body.target_port) {
        return Err(bad_req(
            "PROTECTED_PORT",
            "target_port cannot point to reserved SSH/control/edge ports",
        ));
    }
    let provider = body.provider.trim();
    if !matches!(provider, "caddy" | "cloudflare_local" | "cloudflare_remote") {
        return Err(bad_req(
            "INVALID_PROVIDER",
            "provider must be caddy, cloudflare_local, or cloudflare_remote",
        ));
    }

    let tunnel_id = body
        .tunnel_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let cf_account_id = body
        .cf_account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let cf_api_base = body
        .cf_api_base
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(ref tid) = tunnel_id
        && !is_valid_safe_name(tid)
    {
        return Err(bad_req("INVALID_TUNNEL_ID", "invalid tunnel_id"));
    }
    if provider == "cloudflare_remote" {
        if tunnel_id.is_none() || cf_account_id.is_none() {
            return Err(bad_req(
                "MISSING_CF_FIELDS",
                "cloudflare_remote requires tunnel_id and cf_account_id",
            ));
        }
        let Some(ref tok) = body
            .cf_api_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(bad_req(
                "MISSING_CF_TOKEN",
                "cloudflare_remote requires scoped cf_api_token",
            ));
        };
        let _ = tok;
        if let Some(ref base) = cf_api_base
            && !(base.starts_with("https://")
                || base.starts_with("http://127.0.0.1:")
                || base.starts_with("http://[::1]:"))
        {
            return Err(bad_req(
                "INVALID_CF_BASE",
                "cf_api_base must use https:// (or loopback for local test)",
            ));
        }
    }

    let now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;

    let stack_row = sqlx::query(
        "SELECT id, node_id, name, status FROM stacks WHERE id = ? AND archived_at IS NULL",
    )
    .bind(body.stack_id.trim())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        PolicyError::new(
            StatusCode::NOT_FOUND,
            "STACK_NOT_FOUND",
            "target stack not found or archived",
        )
    })?;

    let rev_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM deployment_revisions WHERE stack_id = ?")
            .bind(body.stack_id.trim())
            .fetch_one(&mut *tx)
            .await?;
    let stack_status: String = stack_row.get("status");
    if rev_count == 0 && stack_status == "draft" {
        return Err(bad_req(
            "UNVERIFIED_STACK",
            "stack must have at least one revision before binding an edge domain",
        ));
    }

    let node_id_str: String = stack_row.get("node_id");
    let node_uuid = Uuid::parse_str(&node_id_str)
        .map_err(|_| bad_req("INVALID_NODE_ID", "stack has invalid node_id"))?;
    let (_node_name, target) = load_node_target(&mut tx, node_uuid).await?;

    let decision = match authorize(&ctx, &target, &Action::WriteEdge) {
        Ok(d) => d,
        Err(err) => {
            let _ = tx.rollback().await;
            audit_denial(
                &state,
                &ctx.actor,
                Some(&node_id_str),
                "edge.domain.create_denied",
                json!({ "hostname": hostname }),
            )
            .await?;
            return Err(err.into());
        }
    };

    let dup_exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM edge_domains WHERE hostname = ? LIMIT 1")
            .bind(&hostname)
            .fetch_optional(&mut *tx)
            .await?;
    if dup_exists.is_some() {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "DUPLICATE_HOSTNAME",
            format!("hostname '{hostname}' is already registered"),
        ));
    }

    let payload_for_hash = json!({
        "stack_id": body.stack_id.trim(),
        "hostname": hostname,
        "target_port": body.target_port,
        "provider": provider,
    });
    let expected_hash = params_hash(&payload_for_hash);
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
                "adding an edge domain on production requires approval_id",
            ));
        };
        let op_id = Uuid::new_v4().to_string();
        consume_approval_in_tx(
            &mut tx,
            &approvals::ApprovalBinding {
                approval_id: apr_id,
                node_id: &node_id_str,
                action_scope: "edge.route_sync",
                resource_id: &hostname,
                params_hash: &expected_hash,
                target_revision: target.revision,
                operation_id: &op_id,
            },
            now,
        )
        .await?;
    }

    let domain_id = Uuid::new_v4().to_string();
    let cf_token_enc = if let Some(tok) = body
        .cf_api_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let enc = crypto::seal(
            key,
            "edge_domains",
            &domain_id,
            "cf_api_token",
            tok.as_bytes(),
        )
        .map_err(|_| {
            PolicyError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "CRYPTO_ERROR",
                "failed to encrypt Cloudflare token",
            )
        })?;
        Some(enc)
    } else {
        None
    };

    sqlx::query(
        "INSERT INTO edge_domains (
            id, node_id, stack_id, hostname, target_port, provider,
            tunnel_id, cf_account_id, cf_api_token_enc, cf_api_base,
            revision, desired_state, observed_state, created_by, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'pending', 'unapplied', ?, ?, ?)",
    )
    .bind(&domain_id)
    .bind(&node_id_str)
    .bind(body.stack_id.trim())
    .bind(&hostname)
    .bind(i64::from(body.target_port))
    .bind(provider)
    .bind(&tunnel_id)
    .bind(&cf_account_id)
    .bind(&cf_token_enc)
    .bind(&cf_api_base)
    .bind(&ctx.actor)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let _ = (&body.caddy_dir, &body.cloudflared_config);
    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id_str),
        "edge.domain.create",
        json!({
            "domain_id": domain_id,
            "stack_id": body.stack_id.trim(),
            "hostname": hostname,
            "target_port": body.target_port,
            "provider": provider,
        }),
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": domain_id,
            "node_id": node_id_str,
            "stack_id": body.stack_id.trim(),
            "hostname": hostname,
            "target_port": body.target_port,
            "provider": provider,
            "desired_state": "pending",
            "observed_state": "unapplied",
            "revision": 1,
        })),
    ))
}

async fn list_domains(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::EdgeDomain,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadEdge,
    )?;

    let rows = sqlx::query(
        "SELECT d.id, d.node_id, n.name AS node_name, d.stack_id, s.name AS stack_name,
                d.hostname, d.target_port, d.provider, d.tunnel_id, d.cf_account_id,
                (d.cf_api_token_enc IS NOT NULL) AS has_cf_token,
                d.revision, d.desired_state, d.observed_state, d.last_synced_at,
                d.last_error, d.created_by, d.created_at, d.updated_at
         FROM edge_domains d
         JOIN nodes n ON n.id = d.node_id
         JOIN stacks s ON s.id = d.stack_id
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
                "stack_id": r.get::<String, _>("stack_id"),
                "stack_name": r.get::<String, _>("stack_name"),
                "hostname": r.get::<String, _>("hostname"),
                "target_port": r.get::<i64, _>("target_port"),
                "provider": r.get::<String, _>("provider"),
                "tunnel_id": r.get::<Option<String>, _>("tunnel_id"),
                "cf_account_id": r.get::<Option<String>, _>("cf_account_id"),
                "has_cf_token": r.get::<i64, _>("has_cf_token") == 1,
                "revision": r.get::<i64, _>("revision"),
                "desired_state": r.get::<String, _>("desired_state"),
                "observed_state": r.get::<String, _>("observed_state"),
                "last_synced_at": r.get::<Option<i64>, _>("last_synced_at"),
                "last_error": r.get::<Option<String>, _>("last_error"),
                "created_by": r.get::<String, _>("created_by"),
                "created_at": r.get::<i64, _>("created_at"),
                "updated_at": r.get::<i64, _>("updated_at"),
            })
        })
        .collect();

    Ok(Json(json!({ "domains": items })))
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SyncDomainBody {
    #[serde(default)]
    caddy_dir: Option<String>,
    #[serde(default)]
    cloudflared_config: Option<String>,
    #[serde(default)]
    approval_id: Option<String>,
}

async fn load_provider_routes(
    conn: &mut SqliteConnection,
    node_id: &str,
    provider: &str,
    exclude_id: Option<&str>,
) -> Result<Vec<EdgeRouteEntry>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, hostname, target_port, revision FROM edge_domains
         WHERE node_id = ? AND provider = ? AND desired_state != 'deleting'
         ORDER BY hostname ASC",
    )
    .bind(node_id)
    .bind(provider)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows
        .into_iter()
        .filter(|r| exclude_id.is_none_or(|ex| r.get::<String, _>("id") != ex))
        .map(|r| EdgeRouteEntry {
            hostname: r.get("hostname"),
            target_port: u16::try_from(r.get::<i64, _>("target_port")).unwrap_or(80),
            revision: r.get("revision"),
        })
        .collect())
}

async fn cloudflare_remote_apply(
    token: &str,
    cf_api_base: Option<&str>,
    account_id: &str,
    tunnel_id: &str,
    routes: &[EdgeRouteEntry],
) -> Result<(), (bool, String)> {
    let base = cf_api_base
        .map(|b| b.trim_end_matches('/'))
        .unwrap_or("https://api.cloudflare.com");
    let client = reqwest::Client::builder()
        .redirect(RedirectPolicy::none())
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| (false, format!("cf http client error: {e}")))?;

    let cfg_url =
        format!("{base}/client/v4/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations");

    // Version check read first
    let cur_res = client
        .get(&cfg_url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| (true, redact_sensitive_text(&e.to_string())))?;
    if !cur_res.status().is_success() {
        return Err((
            cur_res.status().is_server_error(),
            format!("cloudflare remote GET returned HTTP {}", cur_res.status()),
        ));
    }
    let cur_json: Value = cur_res
        .json()
        .await
        .map_err(|e| (true, format!("invalid cloudflare remote response: {e}")))?;
    let expected_version = cur_json
        .get("result")
        .and_then(|r| r.get("version"))
        .and_then(Value::as_i64)
        .unwrap_or(1);

    let mut ingress: Vec<Value> = routes
        .iter()
        .map(|r| {
            json!({
                "hostname": r.hostname,
                "service": format!("http://127.0.0.1:{}", r.target_port),
            })
        })
        .collect();
    ingress.push(json!({ "service": "http_status:404" }));

    let put_res = client
        .put(&cfg_url)
        .bearer_auth(token)
        .json(&json!({
            "expected_version": expected_version,
            "config": { "ingress": ingress }
        }))
        .send()
        .await
        .map_err(|e| (true, redact_sensitive_text(&e.to_string())))?;

    if !put_res.status().is_success() {
        return Err((
            put_res.status().is_server_error(),
            format!("cloudflare remote PUT returned HTTP {}", put_res.status()),
        ));
    }
    let put_json: Value = put_res
        .json()
        .await
        .map_err(|e| (true, format!("invalid cloudflare PUT json: {e}")))?;
    if put_json.get("success").and_then(Value::as_bool) != Some(true) {
        return Err((
            false,
            "cloudflare remote rejected update (success!=true)".into(),
        ));
    }
    Ok(())
}

async fn sync_domain(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(domain_id): Path<String>,
    body: Option<Json<SyncDomainBody>>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let req_body = body.map(|b| b.0).unwrap_or_default();
    let now = Utc::now().timestamp();

    let (
        node_id_str,
        hostname,
        target_port,
        provider,
        tunnel_id,
        cf_account_id,
        cf_token_enc,
        cf_api_base,
        cur_rev,
        routes,
    ) = {
        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "SELECT id, node_id, hostname, target_port, provider, tunnel_id, cf_account_id,
                    cf_api_token_enc, cf_api_base, revision, desired_state
             FROM edge_domains WHERE id = ?",
        )
        .bind(&domain_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            PolicyError::new(
                StatusCode::NOT_FOUND,
                "DOMAIN_NOT_FOUND",
                "edge domain not found",
            )
        })?;
        if row.get::<String, _>("desired_state") == "deleting" {
            return Err(PolicyError::new(
                StatusCode::CONFLICT,
                "DOMAIN_DELETING",
                "edge domain is pending deletion",
            ));
        }
        let nid: String = row.get("node_id");
        let node_uuid = Uuid::parse_str(&nid)
            .map_err(|_| bad_req("INVALID_NODE_ID", "invalid node_id on domain"))?;
        let (_node_name, target) = load_node_target(&mut tx, node_uuid).await?;
        let decision = authorize(&ctx, &target, &Action::WriteEdge)?;

        let host: String = row.get("hostname");
        let tport = u16::try_from(row.get::<i64, _>("target_port")).unwrap_or(80);
        let prov: String = row.get("provider");
        let hash_val = params_hash(&json!({
            "hostname": host,
            "target_port": tport,
            "provider": prov,
        }));

        if decision == Decision::RequireProdApproval {
            let clean_apr = req_body
                .approval_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let Some(apr_id) = clean_apr else {
                let req_id = Uuid::new_v4().to_string();
                sqlx::query(
                    "INSERT INTO action_requests (
                        id, requester_actor, requester_user_id, node_id, action_scope,
                        resource_id, params_hash, params_json, target_revision, reason,
                        status, expires_at, created_at
                     ) VALUES (?, ?, ?, ?, 'edge.route_sync', ?, ?, ?, ?, ?, 'awaiting_approval', ?, ?)",
                )
                .bind(&req_id)
                .bind(&ctx.actor)
                .bind(&ctx.user_id)
                .bind(&nid)
                .bind(&host)
                .bind(&hash_val)
                .bind(json!({ "hostname": host, "target_port": tport, "provider": prov }).to_string())
                .bind(target.revision)
                .bind(format!("Sync edge route {host} -> 127.0.0.1:{tport}"))
                .bind(now + APPROVAL_TTL_SECS)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                return Ok((
                    StatusCode::ACCEPTED,
                    Json(json!({
                        "id": domain_id,
                        "hostname": host,
                        "status": "awaiting_approval",
                        "request_id": req_id,
                    })),
                ));
            };
            let op_id = Uuid::new_v4().to_string();
            consume_approval_in_tx(
                &mut tx,
                &approvals::ApprovalBinding {
                    approval_id: &apr_id,
                    node_id: &nid,
                    action_scope: "edge.route_sync",
                    resource_id: &host,
                    params_hash: &hash_val,
                    target_revision: target.revision,
                    operation_id: &op_id,
                },
                now,
            )
            .await?;
        }

        sqlx::query(
            "UPDATE edge_domains SET observed_state = 'syncing', updated_at = ? WHERE id = ?",
        )
        .bind(now)
        .bind(&domain_id)
        .execute(&mut *tx)
        .await?;

        let routes = load_provider_routes(&mut tx, &nid, &prov, None).await?;
        tx.commit().await?;
        (
            nid,
            host,
            tport,
            prov,
            row.get::<Option<String>, _>("tunnel_id"),
            row.get::<Option<String>, _>("cf_account_id"),
            row.get::<Option<String>, _>("cf_api_token_enc"),
            row.get::<Option<String>, _>("cf_api_base"),
            row.get::<i64, _>("revision"),
            routes,
        )
    };

    let sync_res: Result<(), (&'static str, String)> = if provider == "cloudflare_remote" {
        let key = state.crypto_key()?;
        let enc = cf_token_enc.as_deref().ok_or_else(|| {
            PolicyError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "MISSING_CF_TOKEN",
                "encrypted cloudflare token missing",
            )
        })?;
        let tok_bytes = crypto::open(key, "edge_domains", &domain_id, "cf_api_token", enc)
            .map_err(|_| {
                PolicyError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "CRYPTO_ERROR",
                    "failed decrypting cloudflare token",
                )
            })?;
        let token = String::from_utf8(tok_bytes).map_err(|_| {
            PolicyError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "CRYPTO_ERROR",
                "corrupted cloudflare token",
            )
        })?;
        let acct = cf_account_id.as_deref().unwrap_or("");
        let tid = tunnel_id.as_deref().unwrap_or("");
        cloudflare_remote_apply(&token, cf_api_base.as_deref(), acct, tid, &routes)
            .await
            .map_err(|(_retry, msg)| ("error", msg))
    } else {
        let node_uuid = Uuid::parse_str(&node_id_str).expect("valid uuid");
        let rpc = RpcRequest {
            idempotency_key: format!("edge-sync-{domain_id}-v{cur_rev}-{now}"),
            actor: ctx.actor.clone(),
            timeout_ms: 25_000,
            dry_run: false,
            approval_id: None,
            params: json!({
                "hostname": hostname,
                "target_port": target_port,
                "provider": provider,
                "routes": routes,
                "tunnel_id": tunnel_id,
                "caddy_dir": req_body.caddy_dir,
                "cloudflared_config": req_body.cloudflared_config,
            }),
        };
        match state.hub.call_rpc(node_uuid, "edge.route_sync", rpc).await {
            Ok(resp) if resp.ok => Ok(()),
            Ok(resp) => {
                let is_unsup = resp
                    .error
                    .as_ref()
                    .is_some_and(|e| e.code == opsku_protocol::ErrorCode::ModuleUnavailable);
                let msg = resp
                    .error
                    .map(|e| redact_sensitive_text(&e.message))
                    .unwrap_or_else(|| "edge sync failed".into());
                Err((if is_unsup { "unsupported" } else { "error" }, msg))
            }
            Err((_st, resp)) => {
                let msg = resp
                    .error
                    .map(|e| redact_sensitive_text(&e.message))
                    .unwrap_or_else(|| "node offline or edge rpc timed out".into());
                Err(("error", msg))
            }
        }
    };

    let finish_now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let (obs_state, last_err, desired) = match sync_res {
        Ok(()) => {
            sqlx::query(
                "UPDATE edge_domains
                 SET desired_state = 'active',
                     observed_state = 'active',
                     last_synced_at = ?,
                     last_error = NULL,
                     revision = revision + 1,
                     updated_at = ?
                 WHERE id = ?",
            )
            .bind(finish_now)
            .bind(finish_now)
            .bind(&domain_id)
            .execute(&mut *tx)
            .await?;
            ("active", Value::Null, "active")
        }
        Err((obs, msg)) => {
            sqlx::query(
                "UPDATE edge_domains
                 SET observed_state = ?,
                     last_error = ?,
                     updated_at = ?
                 WHERE id = ?",
            )
            .bind(obs)
            .bind(&msg)
            .bind(finish_now)
            .bind(&domain_id)
            .execute(&mut *tx)
            .await?;
            (obs, json!(msg), "pending")
        }
    };
    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id_str),
        "edge.domain.sync",
        json!({
            "domain_id": domain_id,
            "hostname": hostname,
            "observed_state": obs_state,
        }),
    )
    .await?;
    tx.commit().await?;

    let status = if obs_state == "active" {
        StatusCode::OK
    } else if obs_state == "unsupported" {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        StatusCode::BAD_GATEWAY
    };
    Ok((
        status,
        Json(json!({
            "id": domain_id,
            "hostname": hostname,
            "desired_state": desired,
            "observed_state": obs_state,
            "last_synced_at": if obs_state == "active" { json!(finish_now) } else { Value::Null },
            "last_error": last_err,
        })),
    ))
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DeleteDomainBody {
    #[serde(default)]
    caddy_dir: Option<String>,
    #[serde(default)]
    cloudflared_config: Option<String>,
    #[serde(default)]
    approval_id: Option<String>,
}

async fn delete_domain(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(domain_id): Path<String>,
    body: Option<Json<DeleteDomainBody>>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::DELETE).await?;
    let req_body = body.map(|b| b.0).unwrap_or_default();
    let now = Utc::now().timestamp();

    let (
        node_id_str,
        hostname,
        provider,
        tunnel_id,
        cf_account_id,
        cf_token_enc,
        cf_api_base,
        remaining_routes,
    ) = {
        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "SELECT id, node_id, hostname, provider, tunnel_id, cf_account_id, cf_api_token_enc, cf_api_base
             FROM edge_domains WHERE id = ?",
        )
        .bind(&domain_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            PolicyError::new(StatusCode::NOT_FOUND, "DOMAIN_NOT_FOUND", "edge domain not found")
        })?;
        let nid: String = row.get("node_id");
        let node_uuid =
            Uuid::parse_str(&nid).map_err(|_| bad_req("INVALID_NODE_ID", "invalid node_id"))?;
        let (_node_name, target) = load_node_target(&mut tx, node_uuid).await?;
        let decision = authorize(&ctx, &target, &Action::WriteEdge)?;
        let host: String = row.get("hostname");
        let prov: String = row.get("provider");

        if decision == Decision::RequireProdApproval {
            let Some(ref apr_id) = req_body
                .approval_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            else {
                return Err(PolicyError::new(
                    StatusCode::PRECONDITION_REQUIRED,
                    "APPROVAL_REQUIRED",
                    "removing an edge domain in production requires approval_id",
                ));
            };
            let op_id = Uuid::new_v4().to_string();
            let p_hash =
                params_hash(&json!({ "hostname": host, "provider": prov, "action": "delete" }));
            consume_approval_in_tx(
                &mut tx,
                &approvals::ApprovalBinding {
                    approval_id: apr_id,
                    node_id: &nid,
                    action_scope: "edge.route_remove",
                    resource_id: &host,
                    params_hash: &p_hash,
                    target_revision: target.revision,
                    operation_id: &op_id,
                },
                now,
            )
            .await?;
        }

        // Persist tombstone BEFORE confirming external removal
        sqlx::query(
            "UPDATE edge_domains
             SET desired_state = 'deleting',
                 observed_state = 'deleting',
                 updated_at = ?
             WHERE id = ?",
        )
        .bind(now)
        .bind(&domain_id)
        .execute(&mut *tx)
        .await?;

        let rem = load_provider_routes(&mut tx, &nid, &prov, Some(&domain_id)).await?;
        tx.commit().await?;
        (
            nid,
            host,
            prov,
            row.get::<Option<String>, _>("tunnel_id"),
            row.get::<Option<String>, _>("cf_account_id"),
            row.get::<Option<String>, _>("cf_api_token_enc"),
            row.get::<Option<String>, _>("cf_api_base"),
            rem,
        )
    };

    let remove_res: Result<(), String> = if provider == "cloudflare_remote" {
        let key = state.crypto_key()?;
        let enc = cf_token_enc.as_deref().ok_or_else(|| {
            PolicyError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "MISSING_CF_TOKEN",
                "encrypted cloudflare token missing",
            )
        })?;
        let tok_bytes = crypto::open(key, "edge_domains", &domain_id, "cf_api_token", enc)
            .map_err(|_| {
                PolicyError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "CRYPTO_ERROR",
                    "failed decrypting cloudflare token",
                )
            })?;
        let token = String::from_utf8(tok_bytes).unwrap_or_default();
        let acct = cf_account_id.as_deref().unwrap_or("");
        let tid = tunnel_id.as_deref().unwrap_or("");
        cloudflare_remote_apply(&token, cf_api_base.as_deref(), acct, tid, &remaining_routes)
            .await
            .map_err(|(_, m)| m)
    } else {
        let node_uuid = Uuid::parse_str(&node_id_str).expect("valid uuid");
        let rpc = RpcRequest {
            idempotency_key: format!("edge-rm-{domain_id}-{now}"),
            actor: ctx.actor.clone(),
            timeout_ms: 25_000,
            dry_run: false,
            approval_id: None,
            params: json!({
                "hostname": hostname,
                "provider": provider,
                "remaining_routes": remaining_routes,
                "tunnel_id": tunnel_id,
                "caddy_dir": req_body.caddy_dir,
                "cloudflared_config": req_body.cloudflared_config,
            }),
        };
        match state
            .hub
            .call_rpc(node_uuid, "edge.route_remove", rpc)
            .await
        {
            Ok(resp) if resp.ok => Ok(()),
            Ok(resp) => Err(resp
                .error
                .map(|e| redact_sensitive_text(&e.message))
                .unwrap_or_else(|| "edge removal rejected".into())),
            Err((_st, resp)) => Err(resp
                .error
                .map(|e| redact_sensitive_text(&e.message))
                .unwrap_or_else(|| "agent unreachable to confirm route removal".into())),
        }
    };

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let fin_now = Utc::now().timestamp();
    match remove_res {
        Ok(()) => {
            sqlx::query("DELETE FROM edge_domains WHERE id = ?")
                .bind(&domain_id)
                .execute(&mut *tx)
                .await?;
            audit_event(
                &mut tx,
                &ctx.actor,
                Some(&node_id_str),
                "edge.domain.delete_confirmed",
                json!({ "domain_id": domain_id, "hostname": hostname }),
            )
            .await?;
            tx.commit().await?;
            Ok((
                StatusCode::OK,
                Json(json!({ "id": domain_id, "deleted": true, "observed_state": "deleted" })),
            ))
        }
        Err(reason) => {
            // Preserve tombstone visibly until external removal is confirmed!
            sqlx::query(
                "UPDATE edge_domains
                 SET observed_state = 'error',
                     last_error = ?,
                     updated_at = ?
                 WHERE id = ?",
            )
            .bind(&reason)
            .bind(fin_now)
            .bind(&domain_id)
            .execute(&mut *tx)
            .await?;
            audit_event(
                &mut tx,
                &ctx.actor,
                Some(&node_id_str),
                "edge.domain.delete_unconfirmed",
                json!({ "domain_id": domain_id, "hostname": hostname, "reason": reason }),
            )
            .await?;
            tx.commit().await?;
            Err(PolicyError::new(
                StatusCode::BAD_GATEWAY,
                "REMOVAL_UNCONFIRMED",
                format!("edge route removal unconfirmed; tombstone preserved: {reason}"),
            ))
        }
    }
}

async fn list_firewall_rules(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    peer_opt: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::FirewallRule,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadFirewall,
    )?;

    let (detected_ip, quick_reason) = detect_client_ipv4(
        &state,
        &headers,
        peer_opt.map(|Extension(ConnectInfo(s))| s),
    );

    let rows = sqlx::query(
        "SELECT f.id, f.node_id, n.name AS node_name, f.rule_name, f.iface, f.dest_ip, f.port,
                f.protocol, f.source_ips_json, f.ttl_secs, f.expires_at, f.state, f.request_id,
                f.created_by, f.attempts, f.next_retry_at, f.last_error, f.last_observed_at,
                f.created_at, f.updated_at, f.revoked_at
         FROM firewall_rules f
         JOIN nodes n ON n.id = f.node_id
         ORDER BY f.created_at DESC",
    )
    .fetch_all(&state.db)
    .await?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let ips: Value =
                serde_json::from_str(r.get("source_ips_json")).unwrap_or_else(|_| json!([]));
            json!({
                "id": r.get::<String, _>("id"),
                "node_id": r.get::<String, _>("node_id"),
                "node_name": r.get::<String, _>("node_name"),
                "rule_name": r.get::<String, _>("rule_name"),
                "iface": r.get::<String, _>("iface"),
                "dest_ip": r.get::<String, _>("dest_ip"),
                "port": r.get::<i64, _>("port"),
                "protocol": r.get::<String, _>("protocol"),
                "source_ips": ips,
                "ttl_secs": r.get::<i64, _>("ttl_secs"),
                "expires_at": r.get::<i64, _>("expires_at"),
                "state": r.get::<String, _>("state"),
                "request_id": r.get::<Option<String>, _>("request_id"),
                "created_by": r.get::<String, _>("created_by"),
                "attempts": r.get::<i64, _>("attempts"),
                "next_retry_at": r.get::<Option<i64>, _>("next_retry_at"),
                "last_error": r.get::<Option<String>, _>("last_error"),
                "last_observed_at": r.get::<Option<i64>, _>("last_observed_at"),
                "created_at": r.get::<i64, _>("created_at"),
                "updated_at": r.get::<i64, _>("updated_at"),
                "revoked_at": r.get::<Option<i64>, _>("revoked_at"),
            })
        })
        .collect();

    Ok(Json(json!({
        "rules": items,
        "detected_ip": detected_ip,
        "quick_allow_available": detected_ip.is_some(),
        "quick_allow_reason": quick_reason,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateFirewallRuleBody {
    node_id: Uuid,
    #[serde(default)]
    rule_name: Option<String>,
    #[serde(default = "default_iface")]
    iface: String,
    #[serde(default = "default_dest_ip")]
    dest_ip: String,
    port: u16,
    #[serde(default = "default_proto")]
    protocol: String,
    #[serde(default)]
    source_ips: Vec<String>,
    #[serde(default)]
    allow_my_ip: bool,
    #[serde(default = "default_ttl")]
    ttl_secs: u64,
    #[serde(default)]
    approval_id: Option<String>,
}

fn default_iface() -> String {
    "eth0".into()
}
fn default_dest_ip() -> String {
    "0.0.0.0".into()
}
fn default_proto() -> String {
    "tcp".into()
}
fn default_ttl() -> u64 {
    3600
}

async fn create_firewall_rule(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    peer_opt: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<CreateFirewallRuleBody>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;

    if !body.protocol.trim().eq_ignore_ascii_case("tcp") {
        return Err(bad_req(
            "INVALID_PROTOCOL",
            "only TCP timed firewall rules are supported; UDP is rejected",
        ));
    }
    if body.port == 0 || PROTECTED_PORTS.contains(&body.port) {
        return Err(bad_req(
            "PROTECTED_PORT",
            format!(
                "port {} is protected and cannot be temporarily opened",
                body.port
            ),
        ));
    }
    if !is_valid_safe_name(body.iface.trim()) {
        return Err(bad_req("INVALID_IFACE", "invalid interface name"));
    }
    if body.dest_ip.trim().parse::<Ipv4Addr>().is_err() {
        return Err(bad_req(
            "INVALID_DEST_IP",
            "dest_ip must be a valid IPv4 address",
        ));
    }

    let mut source_ips: Vec<String> = body
        .source_ips
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if body.allow_my_ip || source_ips.is_empty() {
        if !body.allow_my_ip && source_ips.is_empty() {
            return Err(bad_req(
                "MISSING_SOURCE_IPS",
                "source_ips (1..=16 IPv4/CIDR entries) required",
            ));
        }
        let (det, reason) = detect_client_ipv4(
            &state,
            &headers,
            peer_opt.map(|Extension(ConnectInfo(s))| s),
        );
        let Some(ip) = det else {
            return Err(bad_req(
                "UNRESOLVED_CLIENT_IP",
                reason.unwrap_or_else(|| "cannot determine client IPv4 safely".into()),
            ));
        };
        if !source_ips.contains(&ip) {
            source_ips.push(ip);
        }
    }

    if source_ips.is_empty() || source_ips.len() > 16 {
        return Err(bad_req(
            "INVALID_SOURCE_IPS",
            "source_ips must contain 1..=16 valid IPv4/CIDR entries",
        ));
    }
    for s in &source_ips {
        if !is_valid_ipv4_or_cidr(s) {
            return Err(bad_req(
                "INVALID_SOURCE_IP",
                format!("invalid IPv4/CIDR entry: {s}"),
            ));
        }
    }

    let ttl_secs = body.ttl_secs;
    if !(60..=86_400).contains(&ttl_secs) {
        return Err(bad_req(
            "INVALID_TTL",
            "ttl_secs must be between 60 and 86400 seconds",
        ));
    }

    let rule_id = Uuid::new_v4().to_string();
    let rule_name = body
        .rule_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("fw-{}", &rule_id[..8]));
    if !is_valid_safe_name(&rule_name) || rule_name.contains('.') || rule_name.contains('@') {
        return Err(bad_req(
            "INVALID_RULE_NAME",
            "rule_name must be safe alphanumeric/dash/underscore",
        ));
    }

    let now = Utc::now().timestamp();
    let expires_at = now + ttl_secs as i64;
    let node_id_str = body.node_id.to_string();
    let src_json = serde_json::to_string(&source_ips).unwrap_or_else(|_| "[]".into());

    let (need_approval_req_id, created_state, should_apply_now) = {
        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        let (_node_name, target) = load_node_target(&mut tx, body.node_id).await?;
        let features_json: String =
            sqlx::query_scalar("SELECT features_json FROM nodes WHERE id = ?")
                .bind(&node_id_str)
                .fetch_one(&mut *tx)
                .await?;
        if !node_features_supports_fw_lease(&features_json) {
            return Err(PolicyError::new(
                StatusCode::CONFLICT,
                "AGENT_UNSUPPORTED_FEATURE",
                "node agent lacks fw_lease_v1 capability; upgrade agent before creating managed firewall leases",
            ));
        }

        let decision = match authorize(&ctx, &target, &Action::WriteFirewall) {
            Ok(d) => d,
            Err(err) => {
                let _ = tx.rollback().await;
                audit_denial(
                    &state,
                    &ctx.actor,
                    Some(&node_id_str),
                    "firewall.rule.denied",
                    json!({ "rule_name": rule_name, "port": body.port }),
                )
                .await?;
                return Err(err.into());
            }
        };

        let port_busy: Option<String> = sqlx::query_scalar(
            "SELECT id FROM firewall_rules
             WHERE node_id = ? AND port = ?
               AND state IN ('awaiting_approval', 'pending', 'active', 'revoke_pending', 'error')
             LIMIT 1",
        )
        .bind(&node_id_str)
        .bind(i64::from(body.port))
        .fetch_optional(&mut *tx)
        .await?;
        if port_busy.is_some() {
            return Err(PolicyError::new(
                StatusCode::CONFLICT,
                "PORT_ALREADY_MANAGED",
                format!(
                    "port {} already has an active, pending, or unconfirmed rule on this node",
                    body.port
                ),
            ));
        }

        let hash_payload = json!({
            "rule_name": rule_name,
            "iface": body.iface.trim(),
            "dest_ip": body.dest_ip.trim(),
            "port": body.port,
            "protocol": "tcp",
            "source_ips": source_ips,
            "ttl_secs": ttl_secs,
        });
        let expected_hash = params_hash(&hash_payload);
        let clean_approval = body
            .approval_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let (req_id, appr_id, init_state) = if decision == Decision::RequireProdApproval {
            if let Some(ref apr) = clean_approval {
                let op_id = Uuid::new_v4().to_string();
                consume_approval_in_tx(
                    &mut tx,
                    &approvals::ApprovalBinding {
                        approval_id: apr,
                        node_id: &node_id_str,
                        action_scope: "fw.allow_temp",
                        resource_id: &rule_name,
                        params_hash: &expected_hash,
                        target_revision: target.revision,
                        operation_id: &op_id,
                    },
                    now,
                )
                .await?;
                (None, Some(apr.clone()), "pending")
            } else {
                let r_id = Uuid::new_v4().to_string();
                sqlx::query(
                    "INSERT INTO action_requests (
                        id, requester_actor, requester_user_id, node_id, action_scope,
                        resource_id, params_hash, params_json, target_revision, reason,
                        status, expires_at, created_at
                     ) VALUES (?, ?, ?, ?, 'fw.allow_temp', ?, ?, ?, ?, ?, 'awaiting_approval', ?, ?)",
                )
                .bind(&r_id)
                .bind(&ctx.actor)
                .bind(&ctx.user_id)
                .bind(&node_id_str)
                .bind(&rule_name)
                .bind(&expected_hash)
                .bind(hash_payload.to_string())
                .bind(target.revision)
                .bind(format!("Temporary TCP port {} access ({ttl_secs}s)", body.port))
                .bind(now + APPROVAL_TTL_SECS)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                (Some(r_id), None, "awaiting_approval")
            }
        } else {
            (None, None, "pending")
        };

        let ins = sqlx::query(
            "INSERT INTO firewall_rules (
                id, node_id, rule_name, iface, dest_ip, port, protocol,
                source_ips_json, ttl_secs, expires_at, state, request_id, approval_id,
                created_by, attempts, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, 'tcp', ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
        )
        .bind(&rule_id)
        .bind(&node_id_str)
        .bind(&rule_name)
        .bind(body.iface.trim())
        .bind(body.dest_ip.trim())
        .bind(i64::from(body.port))
        .bind(&src_json)
        .bind(ttl_secs as i64)
        .bind(expires_at)
        .bind(init_state)
        .bind(&req_id)
        .bind(&appr_id)
        .bind(&ctx.actor)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await;

        if ins.is_err() {
            return Err(PolicyError::new(
                StatusCode::CONFLICT,
                "PORT_OR_RULE_CONFLICT",
                "firewall rule_name or port is already in use",
            ));
        }

        audit_event(
            &mut tx,
            &ctx.actor,
            Some(&node_id_str),
            "firewall.rule.created",
            json!({
                "rule_id": rule_id,
                "rule_name": rule_name,
                "port": body.port,
                "ttl_secs": ttl_secs,
                "state": init_state,
            }),
        )
        .await?;
        tx.commit().await?;

        let apply_now = init_state == "pending";
        (req_id, init_state, apply_now)
    };

    if !should_apply_now {
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "id": rule_id,
                "rule_name": rule_name,
                "state": created_state,
                "request_id": need_approval_req_id,
                "expires_at": expires_at,
            })),
        ));
    }

    let final_state = apply_pending_fw_rule(&state, &rule_id, &ctx.actor).await;
    let status = match final_state.as_str() {
        "active" => StatusCode::CREATED,
        "pending" => StatusCode::ACCEPTED,
        _ => StatusCode::BAD_GATEWAY,
    };
    Ok((
        status,
        Json(json!({
            "id": rule_id,
            "rule_name": rule_name,
            "state": final_state,
            "expires_at": expires_at,
        })),
    ))
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RevokeFirewallBody {
    #[serde(default)]
    approval_id: Option<String>,
}

async fn revoke_firewall_rule(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
    body: Option<Json<RevokeFirewallBody>>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let req_body = body.map(|b| b.0).unwrap_or_default();
    let now = Utc::now().timestamp();

    {
        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        let row =
            sqlx::query("SELECT id, node_id, rule_name, state FROM firewall_rules WHERE id = ?")
                .bind(&rule_id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| {
                    PolicyError::new(
                        StatusCode::NOT_FOUND,
                        "FIREWALL_RULE_NOT_FOUND",
                        "firewall rule not found",
                    )
                })?;
        let cur_state: String = row.get("state");
        if cur_state == "revoked" || cur_state == "expired" {
            tx.commit().await?;
            return Ok((
                StatusCode::OK,
                Json(json!({ "id": rule_id, "state": cur_state })),
            ));
        }
        let nid: String = row.get("node_id");
        let rname: String = row.get("rule_name");
        let node_uuid =
            Uuid::parse_str(&nid).map_err(|_| bad_req("INVALID_NODE_ID", "invalid node_id"))?;
        let (_node_name, target) = load_node_target(&mut tx, node_uuid).await?;
        let decision = authorize(&ctx, &target, &Action::WriteFirewall)?;

        if decision == Decision::RequireProdApproval {
            let Some(ref apr_id) = req_body
                .approval_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            else {
                return Err(PolicyError::new(
                    StatusCode::PRECONDITION_REQUIRED,
                    "APPROVAL_REQUIRED",
                    "manual firewall revoke in production requires approval_id",
                ));
            };
            let op_id = Uuid::new_v4().to_string();
            let p_hash = params_hash(&json!({ "rule_name": rname, "action": "revoke" }));
            consume_approval_in_tx(
                &mut tx,
                &approvals::ApprovalBinding {
                    approval_id: apr_id,
                    node_id: &nid,
                    action_scope: "fw.revoke",
                    resource_id: &rname,
                    params_hash: &p_hash,
                    target_revision: target.revision,
                    operation_id: &op_id,
                },
                now,
            )
            .await?;
        }

        if cur_state == "awaiting_approval" {
            sqlx::query(
                "UPDATE firewall_rules SET state = 'revoked', revoked_at = ?, updated_at = ? WHERE id = ?",
            )
            .bind(now)
            .bind(now)
            .bind(&rule_id)
            .execute(&mut *tx)
            .await?;
            audit_event(
                &mut tx,
                &ctx.actor,
                Some(&nid),
                "firewall.rule.revoked",
                json!({ "rule_id": rule_id, "rule_name": rname }),
            )
            .await?;
            tx.commit().await?;
            return Ok((
                StatusCode::OK,
                Json(json!({ "id": rule_id, "state": "revoked" })),
            ));
        }

        sqlx::query(
            "UPDATE firewall_rules
             SET state = 'revoke_pending',
                 next_retry_at = NULL,
                 updated_at = ?
             WHERE id = ?",
        )
        .bind(now)
        .bind(&rule_id)
        .execute(&mut *tx)
        .await?;
        audit_event(
            &mut tx,
            &ctx.actor,
            Some(&nid),
            "firewall.rule.revoke_requested",
            json!({ "rule_id": rule_id, "rule_name": rname }),
        )
        .await?;
        tx.commit().await?;
    }

    let final_state = reconcile_single_revoke(&state, &rule_id, "revoked").await;
    let status = if final_state == "revoked" {
        StatusCode::OK
    } else {
        StatusCode::BAD_GATEWAY
    };
    let last_error: Option<String> =
        sqlx::query_scalar("SELECT last_error FROM firewall_rules WHERE id = ?")
            .bind(&rule_id)
            .fetch_optional(&state.db)
            .await?
            .flatten();

    Ok((
        status,
        Json(json!({
            "id": rule_id,
            "state": final_state,
            "last_error": last_error,
        })),
    ))
}

async fn apply_pending_fw_rule(state: &AppState, rule_id: &str, actor: &str) -> String {
    let row = match sqlx::query(
        "SELECT f.node_id, f.rule_name, f.iface, f.dest_ip, f.port, f.source_ips_json,
                f.ttl_secs, f.expires_at, n.features_json
         FROM firewall_rules f
         JOIN nodes n ON n.id = f.node_id
         WHERE f.id = ? AND f.state = 'pending'",
    )
    .bind(rule_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(r)) => r,
        _ => return "pending".to_string(),
    };

    let now = Utc::now().timestamp();
    let expires_at: i64 = row.get("expires_at");
    if now >= expires_at {
        let _ = sqlx::query(
            "UPDATE firewall_rules SET state = 'revoke_pending', updated_at = ? WHERE id = ?",
        )
        .bind(now)
        .bind(rule_id)
        .execute(&state.db)
        .await;
        return "revoke_pending".to_string();
    }

    let features_json: String = row.get("features_json");
    if !node_features_supports_fw_lease(&features_json) {
        let _ = sqlx::query(
            "UPDATE firewall_rules SET state = 'error', last_error = 'agent lacks fw_lease_v1', updated_at = ? WHERE id = ?",
        )
        .bind(now)
        .bind(rule_id)
        .execute(&state.db)
        .await;
        return "error".to_string();
    }

    let node_id_str: String = row.get("node_id");
    let Ok(node_uuid) = Uuid::parse_str(&node_id_str) else {
        return "error".into();
    };
    let rule_name: String = row.get("rule_name");
    let iface: String = row.get("iface");
    let dest_ip: String = row.get("dest_ip");
    let port: i64 = row.get("port");
    let ttl_secs: i64 = row.get("ttl_secs");
    let source_ips: Vec<String> =
        serde_json::from_str(row.get("source_ips_json")).unwrap_or_default();

    let rpc = RpcRequest {
        idempotency_key: format!("fw-allow-{rule_id}-{now}"),
        actor: actor.to_string(),
        timeout_ms: 15_000,
        dry_run: false,
        approval_id: None,
        params: json!({
            "rule_name": rule_name,
            "iface": iface,
            "dest_ip": dest_ip,
            "port": port,
            "protocol": "tcp",
            "source_ips": source_ips,
            "ttl_secs": ttl_secs,
            "expires_at_unix": expires_at,
        }),
    };

    match state.hub.call_rpc(node_uuid, "fw.allow_temp", rpc).await {
        Ok(resp) if resp.ok => {
            let _ = sqlx::query(
                "UPDATE firewall_rules
                 SET state = 'active',
                     last_observed_at = ?,
                     last_error = NULL,
                     updated_at = ?
                 WHERE id = ? AND state = 'pending'",
            )
            .bind(Utc::now().timestamp())
            .bind(Utc::now().timestamp())
            .bind(rule_id)
            .execute(&state.db)
            .await;
            "active".to_string()
        }
        Ok(resp) => {
            let msg = resp
                .error
                .map(|e| redact_sensitive_text(&e.message))
                .unwrap_or_else(|| "fw.allow_temp failed".into());
            let _ = sqlx::query(
                "UPDATE firewall_rules SET state = 'error', last_error = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&msg)
            .bind(Utc::now().timestamp())
            .bind(rule_id)
            .execute(&state.db)
            .await;
            "error".to_string()
        }
        Err((_st, resp)) => {
            let msg = resp
                .error
                .map(|e| redact_sensitive_text(&e.message))
                .unwrap_or_else(|| "agent unavailable for fw.allow_temp".into());
            let _ = sqlx::query(
                "UPDATE firewall_rules SET last_error = ?, next_retry_at = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&msg)
            .bind(Utc::now().timestamp() + 10)
            .bind(Utc::now().timestamp())
            .bind(rule_id)
            .execute(&state.db)
            .await;
            "pending".to_string()
        }
    }
}

async fn reconcile_single_revoke(state: &AppState, rule_id: &str, target_terminal: &str) -> String {
    let row = match sqlx::query(
        "SELECT f.node_id, f.rule_name, f.iface, f.dest_ip, f.port, f.attempts, n.features_json
         FROM firewall_rules f
         JOIN nodes n ON n.id = f.node_id
         WHERE f.id = ? AND f.state = 'revoke_pending'",
    )
    .bind(rule_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(r)) => r,
        _ => return "revoke_pending".to_string(),
    };

    let now = Utc::now().timestamp();
    let node_id_str: String = row.get("node_id");
    let rule_name: String = row.get("rule_name");
    let iface: String = row.get("iface");
    let dest_ip: String = row.get("dest_ip");
    let port: i64 = row.get("port");
    let attempts: i64 = row.get("attempts");
    let features_json: String = row.get("features_json");

    // Do not reinterpret legacy agent missing `fw.observe` / unsupported errors as confirmed removal
    if !node_features_supports_fw_lease(&features_json) {
        let msg = "agent lacks fw_lease_v1 capability; cannot confirm permit removal".to_string();
        let _ = sqlx::query(
            "UPDATE firewall_rules
             SET state = 'error',
                 last_error = ?,
                 updated_at = ?
             WHERE id = ?",
        )
        .bind(&msg)
        .bind(now)
        .bind(rule_id)
        .execute(&state.db)
        .await;
        return "error".to_string();
    }

    let Ok(node_uuid) = Uuid::parse_str(&node_id_str) else {
        return "error".to_string();
    };

    let revoke_rpc = RpcRequest {
        idempotency_key: format!("fw-rev-{rule_id}-a{attempts}-{now}"),
        actor: "reconciler".into(),
        timeout_ms: 15_000,
        dry_run: false,
        approval_id: None,
        params: json!({
            "rule_name": rule_name,
            "port": port,
            "iface": iface,
            "dest_ip": dest_ip,
        }),
    };
    let revoke_err = match state.hub.call_rpc(node_uuid, "fw.revoke", revoke_rpc).await {
        Ok(resp) if resp.ok => None,
        Ok(resp) => Some(
            resp.error
                .map(|e| redact_sensitive_text(&e.message))
                .unwrap_or_else(|| "fw.revoke returned error".into()),
        ),
        Err((_st, resp)) => Some(
            resp.error
                .map(|e| redact_sensitive_text(&e.message))
                .unwrap_or_else(|| "agent offline during fw.revoke".into()),
        ),
    };

    // Mandatory independent observation before confirming permit gone & baseline still denying!
    let obs_rpc = RpcRequest {
        idempotency_key: format!("fw-obs-{rule_id}-a{attempts}-{now}"),
        actor: "reconciler".into(),
        timeout_ms: 15_000,
        dry_run: false,
        approval_id: None,
        params: json!({
            "rule_name": rule_name,
            "port": port,
            "iface": iface,
            "dest_ip": dest_ip,
        }),
    };

    let confirmed = match state.hub.call_rpc(node_uuid, "fw.observe", obs_rpc).await {
        Ok(resp) if resp.ok => {
            let data = resp.data.unwrap_or_default();
            let observed = data.get("observed").and_then(Value::as_bool) == Some(true);
            let permit_exists = data
                .get("permit_exists")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let baseline_denies = data
                .get("baseline_denies")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if observed && !permit_exists && baseline_denies {
                Ok(())
            } else {
                Err(format!(
                    "observation mismatch after revoke (observed={observed}, permit_exists={permit_exists}, baseline_denies={baseline_denies})"
                ))
            }
        }
        Ok(resp) => Err(resp
            .error
            .map(|e| redact_sensitive_text(&e.message))
            .unwrap_or_else(|| "fw.observe failed".into())),
        Err((_st, resp)) => Err(revoke_err.unwrap_or_else(|| {
            resp.error
                .map(|e| redact_sensitive_text(&e.message))
                .unwrap_or_else(|| "agent unreachable for fw.observe confirmation".into())
        })),
    };

    let fin_now = Utc::now().timestamp();
    let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
        return "revoke_pending".to_string();
    };

    match confirmed {
        Ok(()) => {
            let _ = sqlx::query(
                "UPDATE firewall_rules
                 SET state = ?,
                     last_observed_at = ?,
                     last_error = NULL,
                     revoked_at = ?,
                     updated_at = ?
                 WHERE id = ?",
            )
            .bind(target_terminal)
            .bind(fin_now)
            .bind(fin_now)
            .bind(fin_now)
            .bind(rule_id)
            .execute(&mut *tx)
            .await;
            let _ = audit_event(
                &mut tx,
                "reconciler",
                Some(&node_id_str),
                &format!("firewall.rule.{target_terminal}"),
                json!({ "rule_id": rule_id, "rule_name": rule_name }),
            )
            .await;
            let _ = tx.commit().await;
            target_terminal.to_string()
        }
        Err(msg) => {
            let new_attempts = attempts + 1;
            let next_state = if new_attempts >= 3 {
                "error"
            } else {
                "revoke_pending"
            };
            let backoff = if new_attempts == 1 { 10 } else { 60 };
            let _ = sqlx::query(
                "UPDATE firewall_rules
                 SET state = ?,
                     attempts = ?,
                     next_retry_at = ?,
                     last_error = ?,
                     updated_at = ?
                 WHERE id = ?",
            )
            .bind(next_state)
            .bind(new_attempts)
            .bind(if next_state == "revoke_pending" {
                Some(fin_now + backoff)
            } else {
                None
            })
            .bind(&msg)
            .bind(fin_now)
            .bind(rule_id)
            .execute(&mut *tx)
            .await;
            if next_state == "error" {
                let _ = audit_event(
                    &mut tx,
                    "reconciler",
                    Some(&node_id_str),
                    "firewall.rule.revoke_error",
                    json!({ "rule_id": rule_id, "rule_name": rule_name, "error": msg }),
                )
                .await;
            }
            let _ = tx.commit().await;
            next_state.to_string()
        }
    }
}

/// Core firewall & expiry reconciler: promotes expired active leases to `revoke_pending` (without
/// requiring a second approval) and verifies observed agent state before releasing port locks.
pub async fn reconcile_firewall_once(state: &AppState) -> usize {
    let now = Utc::now().timestamp();
    // 1. Mark expired active/pending leases as revoke_pending
    if let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await {
        let _ = sqlx::query(
            "UPDATE firewall_rules
             SET state = 'revoke_pending',
                 next_retry_at = NULL,
                 updated_at = ?
             WHERE state IN ('active', 'pending') AND expires_at <= ?",
        )
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await;
        let _ = tx.commit().await;
    }

    let mut work_count = 0usize;

    // 2. Apply pending rules on online nodes whose retry backoff elapsed
    let pending_ids: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM firewall_rules
         WHERE state = 'pending' AND expires_at > ?
           AND (next_retry_at IS NULL OR next_retry_at <= ?)",
    )
    .bind(now)
    .bind(now)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for id in pending_ids {
        let _ = apply_pending_fw_rule(state, &id, "reconciler").await;
        work_count += 1;
    }

    // 3. Reconcile revoke_pending rules (expired or manual) & verify observed state
    let rev_rows = sqlx::query(
        "SELECT id, expires_at FROM firewall_rules
         WHERE state = 'revoke_pending'
           AND (next_retry_at IS NULL OR next_retry_at <= ?)",
    )
    .bind(now)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for r in rev_rows {
        let id: String = r.get("id");
        let exp: i64 = r.get("expires_at");
        let target = if now >= exp { "expired" } else { "revoked" };
        let _ = reconcile_single_revoke(state, &id, target).await;
        work_count += 1;
    }

    // 4. Reconcile active leases via fw.observe to confirm baseline + permit health
    let active_rows = sqlx::query(
        "SELECT f.id, f.node_id, f.rule_name, f.port, f.iface, f.dest_ip, n.features_json
         FROM firewall_rules f
         JOIN nodes n ON n.id = f.node_id
         WHERE f.state = 'active'",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for r in active_rows {
        let id: String = r.get("id");
        let nid: String = r.get("node_id");
        let rname: String = r.get("rule_name");
        let port: i64 = r.get("port");
        let iface: String = r.get("iface");
        let dest_ip: String = r.get("dest_ip");
        let feats: String = r.get("features_json");
        let Ok(node_uuid) = Uuid::parse_str(&nid) else {
            continue;
        };
        if !node_features_supports_fw_lease(&feats) || !state.hub.is_connected(node_uuid).await {
            continue;
        }
        let obs_rpc = RpcRequest {
            idempotency_key: format!("fw-hb-obs-{id}-{now}"),
            actor: "reconciler".into(),
            timeout_ms: 10_000,
            dry_run: false,
            approval_id: None,
            params: json!({
                "rule_name": rname,
                "port": port,
                "iface": iface,
                "dest_ip": dest_ip,
            }),
        };
        if let Ok(resp) = state.hub.call_rpc(node_uuid, "fw.observe", obs_rpc).await
            && resp.ok
            && let Some(data) = resp.data
        {
            let permit_ok = data.get("permit_exists").and_then(Value::as_bool) == Some(true);
            let baseline_ok = data.get("baseline_denies").and_then(Value::as_bool) == Some(true);
            if permit_ok && baseline_ok {
                let _ = sqlx::query(
                    "UPDATE firewall_rules SET last_observed_at = ?, updated_at = ? WHERE id = ?",
                )
                .bind(Utc::now().timestamp())
                .bind(Utc::now().timestamp())
                .bind(&id)
                .execute(&state.db)
                .await;
            }
        }
        work_count += 1;
    }

    work_count
}

pub fn spawn_edge_firewall_reconciler(state: AppState) {
    tokio::spawn(async move {
        let _ = reconcile_firewall_once(&state).await;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        tick.tick().await;
        loop {
            tick.tick().await;
            let _ = reconcile_firewall_once(&state).await;
        }
    });
}
