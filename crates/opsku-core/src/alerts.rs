use crate::{
    AppState, approvals,
    approvals::{
        PolicyError, audit_denial, audit_event, resolve_for_request, sanitize_json_summary,
    },
    crypto,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, OriginalUri, Path, Query, State},
    http::{HeaderMap, Method, StatusCode},
    middleware,
    routing::{get, patch, post},
};
use chrono::Utc;
use hmac::{Hmac, Mac};
use opsku_core_policy::{Action, Target, TargetKind, authorize};
use opsku_protocol::{MetricsTick, redact_sensitive_text};
use reqwest::redirect::Policy as RedirectPolicy;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::{Row, SqliteConnection};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use url::Url;
use uuid::Uuid;

use crate::policy as opsku_core_policy;

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_PAGE_LIMIT: i64 = 50;
const MAX_PAGE_LIMIT: i64 = 200;
const OUTBOX_LEASE_SECS: i64 = 30;
const MAX_DELIVERY_ATTEMPTS: i64 = 3;

pub fn routes(state: AppState) -> Router {
    Router::new()
        .route(
            "/alerts/rules",
            get(list_alert_rules).post(create_alert_rule),
        )
        .route(
            "/alerts/rules/{id}",
            patch(update_alert_rule).delete(delete_alert_rule),
        )
        .route("/alerts/rules/{id}/test", post(test_alert_rule))
        .route("/alerts/events", get(list_alert_events))
        .layer(DefaultBodyLimit::max(65_536))
        .layer(middleware::from_fn(approvals::apply_security_headers))
        .with_state(state)
}

fn bad_req(code: &'static str, msg: impl Into<String>) -> PolicyError {
    PolicyError::new(StatusCode::BAD_REQUEST, code, msg)
}

fn hmac_sha256_hex(secret: &[u8], body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac accepts any key len");
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in &bytes {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn is_valid_kind(kind: &str) -> bool {
    matches!(
        kind,
        "offline" | "high_cpu" | "high_mem" | "high_disk" | "failed_deploy" | "failed_backup"
    )
}

fn is_metric_kind(kind: &str) -> bool {
    matches!(kind, "high_cpu" | "high_mem" | "high_disk")
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ((s[0] & 0xfe00) == 0xfc00)
        || ((s[0] & 0xffc0) == 0xfe80)
        || (s[0] == 0x2001 && s[1] == 0x0db8)
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_host_allowlisted(state: &AppState, host: &str, port: u16) -> bool {
    let hp = format!("{host}:{port}");
    state
        .alert_allowed_hosts
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&hp) || a.eq_ignore_ascii_case(host))
}

fn validate_destination_url_syntax(
    state: &AppState,
    raw: &str,
) -> Result<(Url, bool), PolicyError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|_| bad_req("INVALID_DESTINATION", "destination URL is malformed"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(bad_req(
            "BLOCKED_DESTINATION",
            "destination URL must not embed credentials",
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(bad_req(
            "INVALID_DESTINATION",
            "destination URL missing host",
        ));
    };
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| bad_req("INVALID_DESTINATION", "destination URL missing port"))?;
    let allowlisted = is_host_allowlisted(state, host, port);

    if parsed.scheme() != "https" && !(allowlisted && parsed.scheme() == "http") {
        return Err(bad_req(
            "BLOCKED_DESTINATION",
            "only https:// destinations are permitted (or explicitly allowlisted receivers)",
        ));
    }
    if allowlisted {
        return Ok((parsed, true));
    }

    let host_l = host.trim_end_matches('.').to_ascii_lowercase();
    if host_l == "localhost"
        || host_l.ends_with(".localhost")
        || host_l.ends_with(".local")
        || host_l.ends_with(".internal")
        || host_l == "metadata.google.internal"
    {
        return Err(bad_req(
            "BLOCKED_DESTINATION",
            "private, local, or metadata hostnames are blocked",
        ));
    }
    let host_unbracketed = host_l.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_unbracketed.parse::<IpAddr>()
        && is_blocked_ip(ip)
    {
        return Err(bad_req(
            "BLOCKED_DESTINATION",
            "private, loopback, or metadata IP destinations are blocked",
        ));
    }
    Ok((parsed, false))
}

async fn resolve_verified_http_client(
    state: &AppState,
    raw_url: &str,
) -> Result<(reqwest::Client, Url), String> {
    let (parsed, allowlisted) = validate_destination_url_syntax(state, raw_url)
        .map_err(|e| format!("{}: {}", e.code, e.message))?;
    let host = parsed.host_str().unwrap_or("");
    let port = parsed.port_or_known_default().unwrap_or(443);

    if allowlisted {
        let client = reqwest::Client::builder()
            .redirect(RedirectPolicy::none())
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| format!("http client build failed: {e}"))?;
        return Ok((client, parsed));
    }

    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host_clean, port))
        .await
        .map_err(|e| format!("dns lookup failed for alert destination: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err("dns lookup returned zero addresses".into());
    }
    for sa in &addrs {
        if is_blocked_ip(sa.ip()) {
            return Err("BLOCKED_DESTINATION: destination resolves to private/metadata IP".into());
        }
    }

    let mut builder = reqwest::Client::builder()
        .redirect(RedirectPolicy::none())
        .timeout(std::time::Duration::from_secs(10));
    if host_clean.parse::<IpAddr>().is_err() {
        builder = builder.resolve(host_clean, addrs[0]);
    }
    let client = builder
        .build()
        .map_err(|e| format!("http client build failed: {e}"))?;
    Ok((client, parsed))
}

fn seal_destination(
    key: &crypto::CryptoKey,
    rule_id: &str,
    val: &Value,
) -> Result<String, PolicyError> {
    let bytes = serde_json::to_vec(val).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SERIALIZE_ERROR",
            "failed encoding destination",
        )
    })?;
    crypto::seal(key, "alert_rules", rule_id, "destination", &bytes).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            "failed sealing alert destination",
        )
    })
}

fn open_destination(key: &crypto::CryptoKey, rule_id: &str, enc: &str) -> Result<Value, String> {
    let bytes = crypto::open(key, "alert_rules", rule_id, "destination", enc)
        .map_err(|_| "failed decrypting alert destination".to_string())?;
    serde_json::from_slice(&bytes).map_err(|_| "corrupted encrypted destination JSON".to_string())
}

fn sanitize_err_with_secrets(raw: &str, secrets: &[&str]) -> String {
    let mut out = redact_sensitive_text(raw);
    for &s in secrets {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            out = out.replace(trimmed, "[REDACTED]");
        }
    }
    if out.len() > 400 {
        out.truncate(400);
    }
    out
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationInput {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    bot_token: Option<String>,
    #[serde(default)]
    chat_id: Option<String>,
    #[serde(default)]
    api_base: Option<String>,
}

fn build_sealed_destination(
    state: &AppState,
    key: &crypto::CryptoKey,
    rule_id: &str,
    channel: &str,
    dest: &DestinationInput,
) -> Result<(String, String), PolicyError> {
    match channel {
        "webhook" => {
            let raw_url = dest
                .url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    bad_req("INVALID_DESTINATION", "webhook requires destination.url")
                })?;
            let (parsed, _) = validate_destination_url_syntax(state, raw_url)?;
            let host = parsed.host_str().unwrap_or("webhook");
            let port_disp = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            let hint = format!("webhook://{}://{host}{port_disp}", parsed.scheme());
            let clean_secret = dest
                .secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let enc = seal_destination(
                key,
                rule_id,
                &json!({
                    "url": raw_url,
                    "secret": clean_secret,
                }),
            )?;
            Ok((enc, hint))
        }
        "telegram" => {
            let token = dest
                .bot_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    bad_req(
                        "INVALID_DESTINATION",
                        "telegram requires destination.bot_token",
                    )
                })?;
            let chat_id = dest
                .chat_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    bad_req(
                        "INVALID_DESTINATION",
                        "telegram requires destination.chat_id",
                    )
                })?;
            let api_base = dest
                .api_base
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("https://api.telegram.org");
            validate_destination_url_syntax(state, api_base)?;
            let hint = format!("telegram:{chat_id}");
            let enc = seal_destination(
                key,
                rule_id,
                &json!({
                    "bot_token": token,
                    "chat_id": chat_id,
                    "api_base": api_base,
                }),
            )?;
            Ok((enc, hint))
        }
        _ => Err(bad_req(
            "INVALID_CHANNEL",
            "channel must be telegram or webhook",
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAlertRuleBody {
    name: String,
    kind: String,
    #[serde(default)]
    node_id: Option<Uuid>,
    #[serde(default)]
    threshold: Option<f64>,
    channel: String,
    destination: DestinationInput,
    #[serde(default = "default_cooldown")]
    cooldown_secs: i64,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

fn default_cooldown() -> i64 {
    300
}
fn default_enabled() -> bool {
    true
}

async fn create_alert_rule(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<CreateAlertRuleBody>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let key = state.crypto_key()?;
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return Err(bad_req(
            "INVALID_NAME",
            "alert rule name required (max 128 chars)",
        ));
    }
    let kind = body.kind.trim();
    if !is_valid_kind(kind) {
        return Err(bad_req(
            "INVALID_KIND",
            "kind must be offline, high_cpu, high_mem, high_disk, failed_deploy, or failed_backup",
        ));
    }
    let channel = body.channel.trim();
    if !matches!(channel, "telegram" | "webhook") {
        return Err(bad_req(
            "INVALID_CHANNEL",
            "channel must be telegram or webhook",
        ));
    }
    if !(60..=86_400).contains(&body.cooldown_secs) {
        return Err(bad_req(
            "INVALID_COOLDOWN",
            "cooldown_secs must be between 60 and 86400",
        ));
    }
    if is_metric_kind(kind) {
        let Some(th) = body.threshold else {
            return Err(bad_req(
                "MISSING_THRESHOLD",
                "metric alert rules require threshold (1..=100)",
            ));
        };
        if !th.is_finite() || !(1.0..=100.0).contains(&th) {
            return Err(bad_req(
                "INVALID_THRESHOLD",
                "threshold must be between 1 and 100",
            ));
        }
    }

    let node_id_str = body.node_id.map(|u| u.to_string());
    let rule_id = Uuid::new_v4().to_string();
    let (dest_enc, dest_hint) =
        build_sealed_destination(&state, key, &rule_id, channel, &body.destination)?;

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let target = Target {
        kind: TargetKind::AlertRule,
        id: Some(rule_id.clone()),
        node_id: node_id_str.clone(),
        env: None,
        revision: 0,
    };
    if let Err(err) = authorize(&ctx, &target, &Action::WriteAlerts) {
        let _ = tx.rollback().await;
        audit_denial(
            &state,
            &ctx.actor,
            node_id_str.as_deref(),
            "alert.rule.create_denied",
            json!({ "name": name, "kind": kind }),
        )
        .await?;
        return Err(err.into());
    }

    if let Some(ref nid) = node_id_str {
        let exists: Option<String> = sqlx::query_scalar("SELECT id FROM nodes WHERE id = ?")
            .bind(nid)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            return Err(PolicyError::new(
                StatusCode::NOT_FOUND,
                "NODE_NOT_FOUND",
                "referenced node_id not found",
            ));
        }
    }

    let now = Utc::now().timestamp();
    sqlx::query(
        "INSERT INTO alert_rules (
            id, name, kind, node_id, threshold, channel, destination_enc, destination_hint,
            cooldown_secs, enabled, created_by, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&rule_id)
    .bind(name)
    .bind(kind)
    .bind(&node_id_str)
    .bind(if is_metric_kind(kind) {
        body.threshold
    } else {
        None
    })
    .bind(channel)
    .bind(&dest_enc)
    .bind(&dest_hint)
    .bind(body.cooldown_secs)
    .bind(if body.enabled { 1i64 } else { 0i64 })
    .bind(&ctx.actor)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        node_id_str.as_deref(),
        "alert.rule.create",
        json!({
            "rule_id": rule_id,
            "name": name,
            "kind": kind,
            "channel": channel,
            "destination_hint": dest_hint,
        }),
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": rule_id,
            "name": name,
            "kind": kind,
            "node_id": node_id_str,
            "threshold": if is_metric_kind(kind) { body.threshold } else { None },
            "channel": channel,
            "destination_hint": dest_hint,
            "cooldown_secs": body.cooldown_secs,
            "enabled": body.enabled,
            "created_at": now,
        })),
    ))
}

async fn list_alert_rules(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::AlertRule,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadAlerts,
    )?;

    let rows = sqlx::query(
        "SELECT r.id, r.name, r.kind, r.node_id, n.name AS node_name, r.threshold,
                r.channel, r.destination_hint, r.cooldown_secs, r.enabled,
                r.created_by, r.created_at, r.updated_at
         FROM alert_rules r
         LEFT JOIN nodes n ON n.id = r.node_id
         ORDER BY r.created_at DESC",
    )
    .fetch_all(&state.db)
    .await?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "name": r.get::<String, _>("name"),
                "kind": r.get::<String, _>("kind"),
                "node_id": r.get::<Option<String>, _>("node_id"),
                "node_name": r.get::<Option<String>, _>("node_name"),
                "threshold": r.get::<Option<f64>, _>("threshold"),
                "channel": r.get::<String, _>("channel"),
                "destination_hint": r.get::<String, _>("destination_hint"),
                "cooldown_secs": r.get::<i64, _>("cooldown_secs"),
                "enabled": r.get::<i64, _>("enabled") == 1,
                "created_by": r.get::<String, _>("created_by"),
                "created_at": r.get::<i64, _>("created_at"),
                "updated_at": r.get::<i64, _>("updated_at"),
            })
        })
        .collect();

    Ok(Json(json!({ "rules": items })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateAlertRuleBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    threshold: Option<f64>,
    #[serde(default)]
    cooldown_secs: Option<i64>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    destination: Option<DestinationInput>,
}

async fn update_alert_rule(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
    Json(body): Json<UpdateAlertRuleBody>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::PATCH).await?;
    let key = state.crypto_key()?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::AlertRule,
            id: Some(rule_id.clone()),
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::WriteAlerts,
    )?;

    let row = sqlx::query(
        "SELECT id, name, kind, node_id, threshold, channel, destination_enc, destination_hint, cooldown_secs, enabled
         FROM alert_rules WHERE id = ?",
    )
    .bind(&rule_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        PolicyError::new(StatusCode::NOT_FOUND, "ALERT_RULE_NOT_FOUND", "alert rule not found")
    })?;

    let kind: String = row.get("kind");
    let channel: String = row.get("channel");
    let node_id_opt: Option<String> = row.get("node_id");
    let new_name = match body.name {
        Some(ref s) => {
            let t = s.trim();
            if t.is_empty() || t.len() > 128 || t.chars().any(char::is_control) {
                return Err(bad_req("INVALID_NAME", "invalid rule name"));
            }
            t.to_string()
        }
        None => row.get("name"),
    };
    let new_cooldown = match body.cooldown_secs {
        Some(c) if (60..=86_400).contains(&c) => c,
        Some(_) => {
            return Err(bad_req(
                "INVALID_COOLDOWN",
                "cooldown_secs must be 60..=86400",
            ));
        }
        None => row.get("cooldown_secs"),
    };
    let new_threshold = match body.threshold {
        Some(th) => {
            if !is_metric_kind(&kind) {
                None
            } else if !th.is_finite() || !(1.0..=100.0).contains(&th) {
                return Err(bad_req("INVALID_THRESHOLD", "threshold must be 1..=100"));
            } else {
                Some(th)
            }
        }
        None => row.get("threshold"),
    };
    let new_enabled = body
        .enabled
        .unwrap_or_else(|| row.get::<i64, _>("enabled") == 1);
    let (new_enc, new_hint) = if let Some(ref dest_in) = body.destination {
        build_sealed_destination(&state, key, &rule_id, &channel, dest_in)?
    } else {
        (row.get("destination_enc"), row.get("destination_hint"))
    };

    let now = Utc::now().timestamp();
    sqlx::query(
        "UPDATE alert_rules
         SET name = ?, threshold = ?, destination_enc = ?, destination_hint = ?,
             cooldown_secs = ?, enabled = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(&new_name)
    .bind(new_threshold)
    .bind(&new_enc)
    .bind(&new_hint)
    .bind(new_cooldown)
    .bind(if new_enabled { 1i64 } else { 0i64 })
    .bind(now)
    .bind(&rule_id)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        node_id_opt.as_deref(),
        "alert.rule.update",
        json!({ "rule_id": rule_id, "enabled": new_enabled }),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({
        "id": rule_id,
        "name": new_name,
        "threshold": new_threshold,
        "destination_hint": new_hint,
        "cooldown_secs": new_cooldown,
        "enabled": new_enabled,
        "updated_at": now,
    })))
}

async fn delete_alert_rule(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::DELETE).await?;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::AlertRule,
            id: Some(rule_id.clone()),
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::WriteAlerts,
    )?;

    let row = sqlx::query("SELECT name, node_id FROM alert_rules WHERE id = ?")
        .bind(&rule_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            PolicyError::new(
                StatusCode::NOT_FOUND,
                "ALERT_RULE_NOT_FOUND",
                "alert rule not found",
            )
        })?;
    let rname: String = row.get("name");
    let node_id_opt: Option<String> = row.get("node_id");

    sqlx::query("DELETE FROM alert_rules WHERE id = ?")
        .bind(&rule_id)
        .execute(&mut *tx)
        .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        node_id_opt.as_deref(),
        "alert.rule.delete",
        json!({ "rule_id": rule_id, "name": rname }),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "id": rule_id, "deleted": true })))
}

async fn test_alert_rule(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::AlertRule,
            id: Some(rule_id.clone()),
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::WriteAlerts,
    )?;

    let row = sqlx::query("SELECT id, name, kind, node_id, channel FROM alert_rules WHERE id = ?")
        .bind(&rule_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| {
            PolicyError::new(
                StatusCode::NOT_FOUND,
                "ALERT_RULE_NOT_FOUND",
                "alert rule not found",
            )
        })?;

    let rname: String = row.get("name");
    let kind: String = row.get("kind");
    let node_id_opt: Option<String> = row.get("node_id");
    let channel: String = row.get("channel");
    let now = Utc::now().timestamp();
    let ev_id = Uuid::new_v4().to_string();
    let dedup = format!("test-{ev_id}");
    let summary = format!("Test notification for rule '{rname}' ({kind})");
    let payload_json = json!({
        "test": true,
        "rule_id": rule_id,
        "rule_name": rname,
        "kind": kind,
        "summary": summary,
        "triggered_at": now,
    })
    .to_string();

    {
        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "INSERT INTO alert_events (
                id, rule_id, node_id, kind, channel, dedup_key, summary, payload_json,
                delivery_status, attempts, is_test, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, 1, ?, ?)",
        )
        .bind(&ev_id)
        .bind(&rule_id)
        .bind(&node_id_opt)
        .bind(&kind)
        .bind(&channel)
        .bind(&dedup)
        .bind(&summary)
        .bind(&payload_json)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        audit_event(
            &mut tx,
            &ctx.actor,
            node_id_opt.as_deref(),
            "alert.rule.test",
            json!({ "rule_id": rule_id, "event_id": ev_id }),
        )
        .await?;
        tx.commit().await?;
    }

    let _ = deliver_claimed_or_single(&state, &ev_id, true, now).await;

    let res_row = sqlx::query(
        "SELECT delivery_status, attempts, sent_at, last_error FROM alert_events WHERE id = ?",
    )
    .bind(&ev_id)
    .fetch_one(&state.db)
    .await?;

    Ok(Json(json!({
        "event_id": ev_id,
        "delivery_status": res_row.get::<String, _>("delivery_status"),
        "attempts": res_row.get::<i64, _>("attempts"),
        "sent_at": res_row.get::<Option<i64>, _>("sent_at"),
        "last_error": res_row.get::<Option<String>, _>("last_error"),
    })))
}

#[derive(Debug, Deserialize, Default)]
struct ListAlertEventsQuery {
    limit: Option<i64>,
    rule_id: Option<String>,
    node_id: Option<String>,
    status: Option<String>,
}

async fn list_alert_events(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Query(q): Query<ListAlertEventsQuery>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize(
        &ctx,
        &Target {
            kind: TargetKind::AlertRule,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadAlerts,
    )?;

    let limit = q
        .limit
        .unwrap_or(DEFAULT_PAGE_LIMIT)
        .clamp(1, MAX_PAGE_LIMIT);
    let rows = sqlx::query(
        "SELECT e.id, e.rule_id, r.name AS rule_name, e.node_id, n.name AS node_name,
                e.kind, e.channel, e.dedup_key, e.summary, e.payload_json,
                e.delivery_status, e.attempts, e.next_retry_at, e.sent_at,
                e.last_error, e.is_test, e.created_at, e.updated_at
         FROM alert_events e
         JOIN alert_rules r ON r.id = e.rule_id
         LEFT JOIN nodes n ON n.id = e.node_id
         WHERE (? IS NULL OR e.rule_id = ?)
           AND (? IS NULL OR e.node_id = ?)
           AND (? IS NULL OR e.delivery_status = ?)
         ORDER BY e.created_at DESC, e.rowid DESC
         LIMIT ?",
    )
    .bind(q.rule_id.as_deref().filter(|s| !s.is_empty()))
    .bind(q.rule_id.as_deref().filter(|s| !s.is_empty()))
    .bind(q.node_id.as_deref().filter(|s| !s.is_empty()))
    .bind(q.node_id.as_deref().filter(|s| !s.is_empty()))
    .bind(q.status.as_deref().filter(|s| !s.is_empty()))
    .bind(q.status.as_deref().filter(|s| !s.is_empty()))
    .bind(limit)
    .fetch_all(&state.db)
    .await?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let payload_val = serde_json::from_str::<Value>(r.get("payload_json"))
                .map(|v| sanitize_json_summary(&v))
                .unwrap_or_else(|_| json!({}));
            json!({
                "id": r.get::<String, _>("id"),
                "rule_id": r.get::<String, _>("rule_id"),
                "rule_name": r.get::<String, _>("rule_name"),
                "node_id": r.get::<Option<String>, _>("node_id"),
                "node_name": r.get::<Option<String>, _>("node_name"),
                "kind": r.get::<String, _>("kind"),
                "channel": r.get::<String, _>("channel"),
                "dedup_key": r.get::<String, _>("dedup_key"),
                "summary": redact_sensitive_text(r.get("summary")),
                "payload": payload_val,
                "delivery_status": r.get::<String, _>("delivery_status"),
                "attempts": r.get::<i64, _>("attempts"),
                "next_retry_at": r.get::<Option<i64>, _>("next_retry_at"),
                "sent_at": r.get::<Option<i64>, _>("sent_at"),
                "last_error": r.get::<Option<String>, _>("last_error"),
                "is_test": r.get::<i64, _>("is_test") == 1,
                "created_at": r.get::<i64, _>("created_at"),
                "updated_at": r.get::<i64, _>("updated_at"),
            })
        })
        .collect();

    Ok(Json(json!({ "events": items })))
}

struct NodeEvalCtx<'a> {
    node_id: &'a str,
    node_name: &'a str,
    node_status: &'a str,
    last_seen_at: Option<&'a str>,
    last_metrics_json: Option<&'a str>,
}

async fn check_rule_node_trigger(
    conn: &mut SqliteConnection,
    kind: &str,
    threshold: Option<f64>,
    ctx: NodeEvalCtx<'_>,
) -> Option<(String, String, Value)> {
    let NodeEvalCtx {
        node_id,
        node_name,
        node_status,
        last_seen_at,
        last_metrics_json,
    } = ctx;
    match kind {
        "offline" => {
            if node_status == "offline" {
                let tag = last_seen_at.unwrap_or("never");
                Some((
                    format!("offline:{node_id}:{tag}"),
                    format!("Node {node_name} is offline (last seen: {tag})"),
                    json!({ "node_id": node_id, "node_name": node_name, "status": "offline", "last_seen_at": tag }),
                ))
            } else {
                None
            }
        }
        "high_cpu" => {
            let raw = last_metrics_json?;
            let tick = serde_json::from_str::<MetricsTick>(raw).ok()?;
            let th = threshold?;
            if f64::from(tick.cpu_pct) >= th {
                Some((
                    String::new(),
                    format!(
                        "High CPU on {node_name}: {:.1}% (threshold {:.1}%)",
                        tick.cpu_pct, th
                    ),
                    json!({ "node_id": node_id, "node_name": node_name, "cpu_pct": tick.cpu_pct, "threshold": th }),
                ))
            } else {
                None
            }
        }
        "high_mem" => {
            let raw = last_metrics_json?;
            let tick = serde_json::from_str::<MetricsTick>(raw).ok()?;
            if tick.mem_total_mb == 0 {
                return None;
            }
            let pct = (tick.mem_used_mb as f64 / tick.mem_total_mb as f64) * 100.0;
            let th = threshold?;
            if pct >= th {
                Some((
                    String::new(),
                    format!("High memory on {node_name}: {pct:.1}% (threshold {th:.1}%)"),
                    json!({ "node_id": node_id, "node_name": node_name, "mem_pct": pct, "threshold": th }),
                ))
            } else {
                None
            }
        }
        "high_disk" => {
            let raw = last_metrics_json?;
            let tick = serde_json::from_str::<MetricsTick>(raw).ok()?;
            let max_disk = tick
                .disks
                .iter()
                .filter(|d| d.total_gb > 0.0)
                .map(|d| (&d.mount, (d.used_gb / d.total_gb) * 100.0))
                .max_by(|a, b| a.1.total_cmp(&b.1))?;
            let th = threshold?;
            if max_disk.1 >= th {
                Some((
                    String::new(),
                    format!(
                        "High disk usage on {node_name} ({}): {:.1}% (threshold {:.1}%)",
                        max_disk.0, max_disk.1, th
                    ),
                    json!({ "node_id": node_id, "node_name": node_name, "mount": max_disk.0, "disk_pct": max_disk.1, "threshold": th }),
                ))
            } else {
                None
            }
        }
        "failed_deploy" => {
            let row = sqlx::query(
                "SELECT d.id, s.name AS stack_name, d.status
                 FROM deployments d
                 JOIN stacks s ON s.id = d.stack_id
                 WHERE d.node_id = ? AND d.status IN ('failed', 'rolled_back')
                 ORDER BY COALESCE(d.finished_at, d.created_at) DESC
                 LIMIT 1",
            )
            .bind(node_id)
            .fetch_optional(&mut *conn)
            .await
            .ok()??;
            let dep_id: String = row.get("id");
            let stack_name: String = row.get("stack_name");
            let st: String = row.get("status");
            Some((
                format!("deploy:{dep_id}"),
                format!("Deployment {dep_id} for stack {stack_name} on {node_name} ended as {st}"),
                json!({ "node_id": node_id, "node_name": node_name, "deployment_id": dep_id, "stack_name": stack_name, "status": st }),
            ))
        }
        "failed_backup" => {
            let run_row = sqlx::query(
                "SELECT id, error_message, created_at FROM backup_runs
                 WHERE node_id = ? AND status = 'failed'
                 ORDER BY COALESCE(finished_at, created_at) DESC LIMIT 1",
            )
            .bind(node_id)
            .fetch_optional(&mut *conn)
            .await
            .ok()?;
            let rst_row = sqlx::query(
                "SELECT id, error_message, created_at FROM backup_restores
                 WHERE node_id = ? AND status IN ('failed', 'needs_review')
                 ORDER BY COALESCE(finished_at, created_at) DESC LIMIT 1",
            )
            .bind(node_id)
            .fetch_optional(&mut *conn)
            .await
            .ok()?;

            let picked = match (run_row, rst_row) {
                (Some(r1), Some(r2)) => {
                    if r1.get::<i64, _>("created_at") >= r2.get::<i64, _>("created_at") {
                        Some((
                            format!("backup-run:{}", r1.get::<String, _>("id")),
                            r1.get::<Option<String>, _>("error_message"),
                        ))
                    } else {
                        Some((
                            format!("backup-restore:{}", r2.get::<String, _>("id")),
                            r2.get::<Option<String>, _>("error_message"),
                        ))
                    }
                }
                (Some(r1), None) => Some((
                    format!("backup-run:{}", r1.get::<String, _>("id")),
                    r1.get::<Option<String>, _>("error_message"),
                )),
                (None, Some(r2)) => Some((
                    format!("backup-restore:{}", r2.get::<String, _>("id")),
                    r2.get::<Option<String>, _>("error_message"),
                )),
                (None, None) => None,
            }?;
            let err_txt = picked
                .1
                .as_deref()
                .map(redact_sensitive_text)
                .unwrap_or_else(|| "verification failure".into());
            Some((
                picked.0.clone(),
                format!("Backup/restore failed on {node_name}: {err_txt}"),
                json!({ "node_id": node_id, "node_name": node_name, "incident": picked.0, "error": err_txt }),
            ))
        }
        _ => None,
    }
}

/// Evaluates all enabled alert rules per node with atomic `(rule_id, node_id)` cooldown checks
/// and deduplicated outbox inserts. Accepts `now_unix` for deterministic synthetic-clock tests.
pub async fn evaluate_alerts_at(state: &AppState, now_unix: i64) -> usize {
    let rules = sqlx::query(
        "SELECT id, name, kind, node_id, threshold, channel, cooldown_secs
         FROM alert_rules WHERE enabled = 1",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let nodes = sqlx::query(
        "SELECT id, name, status, last_seen_at, last_metrics_json
         FROM nodes WHERE revoked_at IS NULL",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut conn = match state.db.acquire().await {
        Ok(c) => c,
        Err(_) => return 0,
    };

    let mut queued = 0usize;
    for r in rules {
        let rule_id: String = r.get("id");
        let rule_name: String = r.get("name");
        let kind: String = r.get("kind");
        let rule_node_filter: Option<String> = r.get("node_id");
        let threshold: Option<f64> = r.get("threshold");
        let channel: String = r.get("channel");
        let cooldown_secs: i64 = r.get("cooldown_secs");

        for n in &nodes {
            let node_id: String = n.get("id");
            if let Some(ref only_node) = rule_node_filter
                && only_node != &node_id
            {
                continue;
            }
            let node_name: String = n.get("name");
            let node_status: String = n.get("status");
            let last_seen_at: Option<String> = n.get("last_seen_at");
            let last_metrics_json: Option<String> = n.get("last_metrics_json");

            let Some((incident_key_raw, summary, mut payload_val)) = check_rule_node_trigger(
                &mut conn,
                &kind,
                threshold,
                NodeEvalCtx {
                    node_id: &node_id,
                    node_name: &node_name,
                    node_status: &node_status,
                    last_seen_at: last_seen_at.as_deref(),
                    last_metrics_json: last_metrics_json.as_deref(),
                },
            )
            .await
            else {
                continue;
            };

            let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
                continue;
            };
            let st_row = sqlx::query(
                "SELECT last_incident_key, cooldown_until FROM alert_state WHERE rule_id = ? AND node_id = ?",
            )
            .bind(&rule_id)
            .bind(&node_id)
            .fetch_optional(&mut *tx)
            .await
            .ok()
            .flatten();

            let (prev_key, prev_cooldown_until) = match st_row {
                Some(sr) => (
                    sr.get::<Option<String>, _>("last_incident_key"),
                    sr.get::<i64, _>("cooldown_until"),
                ),
                None => (None, 0i64),
            };

            // Respect per-(rule_id, node_id) cooldown! Never suppress other nodes.
            if prev_cooldown_until > now_unix {
                let _ = tx.rollback().await;
                continue;
            }

            let dedup_key = if incident_key_raw.is_empty() {
                format!("{kind}:{node_id}:w{prev_cooldown_until}")
            } else {
                // Exact incident keys (`deploy:<id>`, `backup:<id>`, `offline:<node>:<seen>`) never emit twice for same incident
                if prev_key.as_deref() == Some(incident_key_raw.as_str()) {
                    let _ = tx.rollback().await;
                    continue;
                }
                incident_key_raw
            };

            if let Some(obj) = payload_val.as_object_mut() {
                obj.insert("rule_id".into(), json!(rule_id));
                obj.insert("rule_name".into(), json!(rule_name));
                obj.insert("kind".into(), json!(kind));
            }
            let payload_str = sanitize_json_summary(&payload_val).to_string();
            let ev_id = Uuid::new_v4().to_string();
            let clean_summary = redact_sensitive_text(&summary);

            let ins = sqlx::query(
                "INSERT OR IGNORE INTO alert_events (
                    id, rule_id, node_id, kind, channel, dedup_key, summary, payload_json,
                    delivery_status, attempts, is_test, created_at, updated_at
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, 0, ?, ?)",
            )
            .bind(&ev_id)
            .bind(&rule_id)
            .bind(&node_id)
            .bind(&kind)
            .bind(&channel)
            .bind(&dedup_key)
            .bind(&clean_summary)
            .bind(&payload_str)
            .bind(now_unix)
            .bind(now_unix)
            .execute(&mut *tx)
            .await;

            if matches!(ins, Ok(r) if r.rows_affected() == 1) {
                let next_cooldown = now_unix + cooldown_secs.max(60);
                let _ = sqlx::query(
                    "INSERT INTO alert_state (rule_id, node_id, last_incident_key, last_triggered_at, cooldown_until)
                     VALUES (?, ?, ?, ?, ?)
                     ON CONFLICT(rule_id, node_id) DO UPDATE SET
                        last_incident_key = excluded.last_incident_key,
                        last_triggered_at = excluded.last_triggered_at,
                        cooldown_until = excluded.cooldown_until",
                )
                .bind(&rule_id)
                .bind(&node_id)
                .bind(&dedup_key)
                .bind(now_unix)
                .bind(next_cooldown)
                .execute(&mut *tx)
                .await;
                if tx.commit().await.is_ok() {
                    queued += 1;
                }
            }
        }
    }
    queued
}

struct OutboxMsg<'a> {
    channel: &'a str,
    dest_json: &'a Value,
    ev_id: &'a str,
    rule_id: &'a str,
    kind: &'a str,
    summary: &'a str,
    payload: &'a Value,
    now_unix: i64,
}

async fn send_outbox_http(
    state: &AppState,
    msg: OutboxMsg<'_>,
) -> Result<(), (bool, String, Vec<String>)> {
    let OutboxMsg {
        channel,
        dest_json,
        ev_id,
        rule_id,
        kind,
        summary,
        payload,
        now_unix,
    } = msg;
    if channel == "webhook" {
        let raw_url = dest_json
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| (false, "missing webhook url".into(), vec![]))?;
        let secret = dest_json
            .get("secret")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let secrets = if secret.is_empty() {
            vec![]
        } else {
            vec![secret.clone()]
        };

        let (client, parsed_url) = resolve_verified_http_client(state, raw_url)
            .await
            .map_err(|e| (false, e, secrets.clone()))?;

        let body_val = json!({
            "event_id": ev_id,
            "rule_id": rule_id,
            "kind": kind,
            "summary": summary,
            "payload": payload,
            "ts": now_unix,
        });
        let body_bytes =
            serde_json::to_vec(&body_val).map_err(|e| (false, e.to_string(), secrets.clone()))?;

        let mut req = client
            .post(parsed_url)
            .header("Content-Type", "application/json")
            .header("X-Opsku-Event-Id", ev_id);
        if !secret.is_empty() {
            let sig = hmac_sha256_hex(secret.as_bytes(), &body_bytes);
            req = req.header("X-Opsku-Signature-256", format!("sha256={sig}"));
        }

        let res = req
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| (true, e.to_string(), secrets.clone()))?;
        if res.status().is_redirection() {
            return Err((
                false,
                "blocked HTTP redirect on webhook destination".into(),
                secrets,
            ));
        }
        if !res.status().is_success() {
            let st = res.status();
            return Err((true, format!("webhook returned HTTP {st}"), secrets));
        }
        return Ok(());
    }

    // Telegram Bot API
    let token = dest_json
        .get("bot_token")
        .and_then(Value::as_str)
        .ok_or_else(|| (false, "missing telegram bot_token".into(), vec![]))?
        .to_string();
    let chat_id = dest_json
        .get("chat_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            (
                false,
                "missing telegram chat_id".into(),
                vec![token.clone()],
            )
        })?;
    let api_base = dest_json
        .get("api_base")
        .and_then(Value::as_str)
        .unwrap_or("https://api.telegram.org");
    let secrets = vec![token.clone()];

    let full_url = format!("{}/bot{token}/sendMessage", api_base.trim_end_matches('/'));
    let (client, parsed_url) = resolve_verified_http_client(state, &full_url)
        .await
        .map_err(|e| (false, e, secrets.clone()))?;

    let msg_text = format!("[OpsKu] {kind}\n{summary}");
    let res = client
        .post(parsed_url)
        .json(&json!({
            "chat_id": chat_id,
            "text": msg_text,
        }))
        .send()
        .await
        .map_err(|e| (true, e.to_string(), secrets.clone()))?;

    if res.status().is_redirection() {
        return Err((
            false,
            "blocked redirect on Telegram endpoint".into(),
            secrets,
        ));
    }
    if !res.status().is_success() {
        let st = res.status();
        return Err((true, format!("Telegram returned HTTP {st}"), secrets));
    }
    Ok(())
}

async fn deliver_claimed_or_single(
    state: &AppState,
    event_id: &str,
    immediate_test: bool,
    now_unix: i64,
) -> bool {
    let key = match state.crypto_key() {
        Ok(k) => k,
        Err(_) => return false,
    };

    let row_opt = {
        let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
            return false;
        };
        let row = sqlx::query(
            "SELECT e.id, e.rule_id, e.node_id, e.kind, e.channel, e.summary, e.payload_json,
                    e.attempts, r.destination_enc
             FROM alert_events e
             JOIN alert_rules r ON r.id = e.rule_id
             WHERE e.id = ? AND e.delivery_status = 'pending'",
        )
        .bind(event_id)
        .fetch_optional(&mut *tx)
        .await
        .ok()
        .flatten();
        let Some(r) = row else {
            let _ = tx.rollback().await;
            return false;
        };
        let new_attempt = r.get::<i64, _>("attempts") + 1;
        let upd = sqlx::query(
            "UPDATE alert_events
             SET delivery_status = 'sending',
                 lease_owner = ?,
                 lease_expires_at = ?,
                 attempts = ?,
                 updated_at = ?
             WHERE id = ? AND delivery_status = 'pending'",
        )
        .bind(&state.instance_id)
        .bind(now_unix + OUTBOX_LEASE_SECS)
        .bind(new_attempt)
        .bind(now_unix)
        .bind(event_id)
        .execute(&mut *tx)
        .await;
        if !matches!(upd, Ok(u) if u.rows_affected() == 1) || tx.commit().await.is_err() {
            return false;
        }
        (
            r.get::<String, _>("rule_id"),
            r.get::<Option<String>, _>("node_id"),
            r.get::<String, _>("kind"),
            r.get::<String, _>("channel"),
            r.get::<String, _>("summary"),
            r.get::<String, _>("payload_json"),
            r.get::<String, _>("destination_enc"),
            new_attempt,
        )
    };

    let (rule_id, node_id, kind, channel, summary, payload_str, dest_enc, attempt) = row_opt;
    let payload_val: Value = serde_json::from_str(&payload_str).unwrap_or_else(|_| json!({}));

    let res = match open_destination(key, &rule_id, &dest_enc) {
        Ok(dest_json) => {
            send_outbox_http(
                state,
                OutboxMsg {
                    channel: &channel,
                    dest_json: &dest_json,
                    ev_id: event_id,
                    rule_id: &rule_id,
                    kind: &kind,
                    summary: &summary,
                    payload: &payload_val,
                    now_unix,
                },
            )
            .await
        }
        Err(msg) => Err((false, msg, vec![])),
    };

    let fin_now = Utc::now().timestamp();
    let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
        return false;
    };

    match res {
        Ok(()) => {
            let _ = sqlx::query(
                "UPDATE alert_events
                 SET delivery_status = 'sent',
                     sent_at = ?,
                     next_retry_at = NULL,
                     lease_owner = NULL,
                     lease_expires_at = NULL,
                     last_error = NULL,
                     updated_at = ?
                 WHERE id = ?",
            )
            .bind(now_unix.max(fin_now))
            .bind(now_unix)
            .bind(event_id)
            .execute(&mut *tx)
            .await;
            let _ = tx.commit().await;
            true
        }
        Err((retryable, raw_err, secrets)) => {
            let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
            let clean_err = sanitize_err_with_secrets(&raw_err, &secret_refs);
            let will_retry = !immediate_test && retryable && attempt < MAX_DELIVERY_ATTEMPTS;
            let next_status = if will_retry { "pending" } else { "failed" };
            let delay = if attempt <= 1 { 10 } else { 60 };
            let next_retry = if will_retry {
                Some(now_unix + delay)
            } else {
                None
            };

            let _ = sqlx::query(
                "UPDATE alert_events
                 SET delivery_status = ?,
                     next_retry_at = ?,
                     lease_owner = NULL,
                     lease_expires_at = NULL,
                     last_error = ?,
                     updated_at = ?
                 WHERE id = ?",
            )
            .bind(next_status)
            .bind(next_retry)
            .bind(&clean_err)
            .bind(now_unix)
            .bind(event_id)
            .execute(&mut *tx)
            .await;

            if next_status == "failed" {
                let _ = audit_event(
                    &mut tx,
                    "alert_worker",
                    node_id.as_deref(),
                    "alert.delivery.failed",
                    json!({
                        "event_id": event_id,
                        "rule_id": rule_id,
                        "attempts": attempt,
                        "error": clean_err,
                    }),
                )
                .await;
            }
            let _ = tx.commit().await;
            false
        }
    }
}

/// Claims due/expired-lease outbox rows and delivers them independently of rule evaluation
/// (survives restart with zero new incident activity).
pub async fn deliver_pending_alerts_at(state: &AppState, now_unix: i64) -> usize {
    let has_expired_sending: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM alert_events
             WHERE delivery_status = 'sending' AND lease_expires_at <= ?
         )",
    )
    .bind(now_unix)
    .fetch_one(&state.db)
    .await
    .unwrap_or(false);

    if has_expired_sending
        && let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await
    {
        let _ = sqlx::query(
            "UPDATE alert_events
             SET delivery_status = 'pending',
                 lease_owner = NULL,
                 lease_expires_at = NULL,
                 updated_at = ?
             WHERE delivery_status = 'sending' AND lease_expires_at <= ?",
        )
        .bind(now_unix)
        .bind(now_unix)
        .execute(&mut *tx)
        .await;
        let _ = tx.commit().await;
    }

    let due_ids: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM alert_events
         WHERE delivery_status = 'pending'
           AND (next_retry_at IS NULL OR next_retry_at <= ?)
         ORDER BY created_at ASC
         LIMIT 20",
    )
    .bind(now_unix)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut handled = 0usize;
    for id in due_ids {
        let _ = deliver_claimed_or_single(state, &id, false, now_unix).await;
        handled += 1;
    }
    handled
}

pub fn spawn_alert_worker(state: AppState) {
    tokio::spawn(async move {
        let now = Utc::now().timestamp();
        let _ = evaluate_alerts_at(&state, now).await;
        let _ = deliver_pending_alerts_at(&state, now).await;

        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        tick.tick().await;
        loop {
            tick.tick().await;
            let t = Utc::now().timestamp();
            let _ = evaluate_alerts_at(&state, t).await;
            let _ = deliver_pending_alerts_at(&state, t).await;
        }
    });
}
