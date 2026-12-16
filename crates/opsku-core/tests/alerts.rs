use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use opsku_core::{AppState, build_router_with_base, init_db};
use opsku_protocol::{DiskUsage, MetricsTick};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::Row;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicU16, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://busyratech.web.id";
const ADMIN_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";
const SIGNING_KEY: &str = "opsku-alerts-test-signing-key-0123456789abc";

struct CoreInstance {
    state: AppState,
    app: axum::Router,
    srv: tokio::task::JoinHandle<()>,
}

impl Drop for CoreInstance {
    fn drop(&mut self) {
        self.srv.abort();
    }
}

async fn boot_core(db_url: &str, allow_hosts: Vec<String>) -> CoreInstance {
    let db = init_db(db_url).await.expect("init db");
    let state = AppState::new(db, ADMIN_TOKEN.into())
        .with_browser_config(ORIGIN.into(), Vec::new())
        .with_security_config(SIGNING_KEY, None)
        .expect("security config")
        .with_alert_allowlist(allow_hosts);
    let app = build_router_with_base(state.clone(), "/opsku");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_srv = app.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app_srv.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    CoreInstance { state, app, srv }
}

fn attach_ip(mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo::<SocketAddr>(
            "127.0.0.1:4242".parse().unwrap(),
        ));
    req
}

async fn json_body(res: axum::response::Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

async fn create_admin_session(app: &axum::Router, state: &AppState) -> (String, String) {
    let now = Utc::now().timestamp();
    let user_id: String = match sqlx::query_scalar::<_, String>(
        "SELECT id FROM users WHERE email = 'alert-admin@busyra.id'",
    )
    .fetch_optional(&state.db)
    .await
    .unwrap()
    {
        Some(existing) => existing,
        None => {
            let uid = Uuid::new_v4().to_string();
            sqlx::query(
                "INSERT INTO users (id, name, email, email_verified, password_hash, role, active, allow_shell)
                 VALUES (?, 'Alert Admin', 'alert-admin@busyra.id', 1, NULL, 'admin', 1, 0)",
            )
            .bind(&uid)
            .execute(&state.db)
            .await
            .unwrap();
            uid
        }
    };

    let raw_sess = opsku_protocol::generate_nonce_b64().replace(['+', '/', '='], "");
    let sess_hash = opsku_protocol::sha256_hex(raw_sess.as_bytes());
    sqlx::query(
        "INSERT INTO user_sessions (id, token_hash, user_id, credential_revision, created_at, last_seen_at, expires_at, reauthenticated_at)
         VALUES (?, ?, ?, 1, ?, ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&sess_hash)
    .bind(&user_id)
    .bind(now)
    .bind(now)
    .bind(now + 3600)
    .bind(now)
    .execute(&state.db)
    .await
    .unwrap();

    let cookie = format!("opsku_session={raw_sess}");
    let me = app
        .clone()
        .oneshot(attach_ip(
            Request::get("/opsku/api/v1/auth/me")
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(me.status(), StatusCode::OK);
    let csrf = json_body(me).await["csrf"].as_str().unwrap().to_string();
    (cookie, csrf)
}

#[derive(Clone)]
struct CapturedReq {
    path: String,
    headers: String,
    body: Vec<u8>,
}

async fn spawn_receiver(
    status_code: Arc<AtomicU16>,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedReq>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Arc<Mutex<Vec<CapturedReq>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_srv = captured.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap = cap_srv.clone();
            let code_ref = status_code.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end;
                loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        hdr_end = p + 4;
                        break;
                    }
                }
                let hdr_txt = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                let path = hdr_txt
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let clen: usize = hdr_txt
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse().ok())
                    .unwrap_or(0);
                while buf.len() - hdr_end < clen {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = buf[hdr_end..(hdr_end + clen).min(buf.len())].to_vec();
                cap.lock().await.push(CapturedReq {
                    path,
                    headers: hdr_txt.to_ascii_lowercase(),
                    body,
                });

                let code = code_ref.load(Ordering::SeqCst);
                let resp = if code == 302 {
                    "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    format!(
                        "HTTP/1.1 {code} Response\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    (addr, captured, handle)
}

fn verify_hmac_sha256(secret: &[u8], body: &[u8], hdr_line: &str) -> bool {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret).unwrap();
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut expected = String::from("sha256=");
    for b in &bytes {
        let _ = write!(expected, "{b:02x}");
    }
    hdr_line.trim().eq_ignore_ascii_case(&expected)
}

#[tokio::test]
async fn cooldown_per_node() {
    let dir = std::env::temp_dir().join(format!("opsku-alerts-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let webhook_code = Arc::new(AtomicU16::new(200));
    let tg_code = Arc::new(AtomicU16::new(200));
    let (wh_addr, wh_reqs, wh_srv) = spawn_receiver(webhook_code.clone()).await;
    let (tg_addr, tg_reqs, tg_srv) = spawn_receiver(tg_code.clone()).await;

    let core = boot_core(&db_url, vec![wh_addr.to_string(), tg_addr.to_string()]).await;
    let (admin_cookie, admin_csrf) = create_admin_session(&core.app, &core.state).await;

    // 1. Blocked SSRF private & metadata destinations rejected immediately
    for bad_url in [
        "http://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/hook",
        "https://localhost/hook",
    ] {
        let blk = core
            .app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/alerts/rules")
                    .header("cookie", &admin_cookie)
                    .header("x-opsku-csrf", &admin_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "blocked-ssrf",
                            "kind": "offline",
                            "channel": "webhook",
                            "destination": { "url": bad_url }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(
            blk.status(),
            StatusCode::BAD_REQUEST,
            "should block {bad_url}"
        );
    }

    // Enroll two nodes (node A and node B) directly in DB with NULL telemetry first
    let node_a = Uuid::new_v4().to_string();
    let node_b = Uuid::new_v4().to_string();
    let now_rfc = Utc::now().to_rfc3339();
    for (nid, name) in [(&node_a, "node-a"), (&node_b, "node-b")] {
        sqlx::query(
            "INSERT INTO nodes (id, name, env, capabilities_json, detected_modules_json, status, created_at)
             VALUES (?, ?, 'staging', '[\"observe\"]', '[]', 'online', ?)",
        )
        .bind(nid)
        .bind(name)
        .bind(&now_rfc)
        .execute(&core.state.db)
        .await
        .unwrap();
    }

    // 2. Global signed webhook rule for high_cpu >= 80% (cooldown 300s)
    let wh_secret = "webhook-top-secret-never-leak";
    let wh_rule = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/alerts/rules")
                    .header("cookie", &admin_cookie)
                    .header("x-opsku-csrf", &admin_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "cpu-spike",
                            "kind": "high_cpu",
                            "threshold": 80.0,
                            "channel": "webhook",
                            "destination": {
                                "url": format!("http://{wh_addr}/hooks/alerts"),
                                "secret": wh_secret
                            },
                            "cooldown_secs": 300
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let wh_rule_id = wh_rule["id"].as_str().unwrap().to_string();

    let t0 = 1_800_000_000i64;
    // Missing metrics MUST trigger 0 alerts!
    let missing_q = opsku_core::alerts::evaluate_alerts_at(&core.state, t0).await;
    assert_eq!(missing_q, 0);

    // Populate high CPU telemetry on BOTH nodes A and B -> distinct_node_deliveries == 2 (no cross-node suppression)
    let hot_tick = MetricsTick {
        cpu_pct: 94.5,
        load_avg: [2.0, 1.5, 1.0],
        mem_used_mb: 1024,
        mem_total_mb: 4096,
        disks: vec![DiskUsage {
            mount: "/".into(),
            used_gb: 10.0,
            total_gb: 50.0,
        }],
        uptime_sec: 1200,
        net_rx_bps: None,
        net_tx_bps: None,
    };
    let hot_json = serde_json::to_string(&hot_tick).unwrap();
    sqlx::query("UPDATE nodes SET last_metrics_json = ? WHERE id IN (?, ?)")
        .bind(&hot_json)
        .bind(&node_a)
        .bind(&node_b)
        .execute(&core.state.db)
        .await
        .unwrap();

    let queued_t0 = opsku_core::alerts::evaluate_alerts_at(&core.state, t0).await;
    assert_eq!(queued_t0, 2);
    opsku_core::alerts::deliver_pending_alerts_at(&core.state, t0).await;

    let distinct_node_deliveries = wh_reqs.lock().await.len();
    assert_eq!(distinct_node_deliveries, 2);

    // Verify signed HMAC-SHA256 header on both webhook deliveries
    for cap in wh_reqs.lock().await.iter() {
        let sig_line = cap
            .headers
            .lines()
            .find_map(|l| l.strip_prefix("x-opsku-signature-256:"))
            .expect("HMAC header present");
        assert!(verify_hmac_sha256(
            wh_secret.as_bytes(),
            &cap.body,
            sig_line
        ));
    }

    // Re-evaluating same incident inside cooldown MUST emit 0 duplicates
    let same_incident_duplicates =
        opsku_core::alerts::evaluate_alerts_at(&core.state, t0 + 60).await;
    assert_eq!(same_incident_duplicates, 0);

    // Synthetic time crossing 300s cooldown: heal Node B so only Node A crosses cooldown & triggers once
    let cool_tick = MetricsTick {
        cpu_pct: 12.0,
        ..hot_tick
    };
    sqlx::query("UPDATE nodes SET last_metrics_json = ? WHERE id = ?")
        .bind(serde_json::to_string(&cool_tick).unwrap())
        .bind(&node_b)
        .execute(&core.state.db)
        .await
        .unwrap();
    let after_cd = opsku_core::alerts::evaluate_alerts_at(&core.state, t0 + 350).await;
    assert_eq!(after_cd, 1);
    opsku_core::alerts::deliver_pending_alerts_at(&core.state, t0 + 350).await;
    assert_eq!(wh_reqs.lock().await.len(), 3);

    // Redirect blocked on webhook (302 Found -> immediate fail)
    webhook_code.store(302, Ordering::SeqCst);
    let redir_test = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/alerts/rules/{wh_rule_id}/test"))
                    .header("cookie", &admin_cookie)
                    .header("x-opsku-csrf", &admin_csrf)
                    .header("origin", ORIGIN)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(redir_test["delivery_status"], "failed");
    assert!(
        redir_test["last_error"]
            .as_str()
            .unwrap()
            .contains("redirect")
    );

    // 3. Telegram rule formatting test + 3-attempt failure + restart persistence with no new activity
    let tg_token = "bot123456:SECRET_TELEGRAM_TOKEN_XYZ";
    let tg_rule_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/alerts/rules")
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "name": "offline-tg",
                        "kind": "offline",
                        "node_id": node_a,
                        "channel": "telegram",
                        "destination": {
                            "bot_token": tg_token,
                            "chat_id": "-100999888",
                            "api_base": format!("http://{tg_addr}")
                        },
                        "cooldown_secs": 300
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(tg_rule_res.status(), StatusCode::CREATED);
    let tg_rule_id = json_body(tg_rule_res).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Verify Telegram sendMessage formatting on isolated receiver
    let tg_test = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/alerts/rules/{tg_rule_id}/test"))
                    .header("cookie", &admin_cookie)
                    .header("x-opsku-csrf", &admin_csrf)
                    .header("origin", ORIGIN)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(tg_test["delivery_status"], "sent");
    {
        let treqs = tg_reqs.lock().await;
        assert_eq!(treqs.len(), 1);
        assert!(treqs[0].path.ends_with("/sendMessage"));
        let sent_json: Value = serde_json::from_slice(&treqs[0].body).unwrap();
        assert_eq!(sent_json["chat_id"], "-100999888");
        assert!(sent_json["text"].as_str().unwrap().contains("[OpsKu]"));
    }

    // Disable webhook rule (exercises PATCH) before testing Telegram 3-attempt failure + restart persistence
    let disable_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::patch(format!("/opsku/api/v1/alerts/rules/{wh_rule_id}"))
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(disable_res.status(), StatusCode::OK);

    // Fail Telegram receiver (HTTP 500), mark node A offline, trigger attempt 1, then RESTART Core cleanly!
    tg_code.store(500, Ordering::SeqCst);
    sqlx::query("UPDATE nodes SET status = 'offline' WHERE id = ?")
        .bind(&node_a)
        .execute(&core.state.db)
        .await
        .unwrap();
    let t1 = t0 + 1000;
    assert_eq!(
        opsku_core::alerts::evaluate_alerts_at(&core.state, t1).await,
        1
    );
    opsku_core::alerts::deliver_pending_alerts_at(&core.state, t1).await;

    let fail_ev_id: String =
        sqlx::query_scalar("SELECT id FROM alert_events WHERE rule_id = ? AND is_test = 0 LIMIT 1")
            .bind(&tg_rule_id)
            .fetch_one(&core.state.db)
            .await
            .unwrap();

    // Shutdown Core 1 -> Boot fresh Core 2 on same SQLite DB -> retry without any new rule evaluation!
    drop(core);
    let core2 = boot_core(&db_url, vec![wh_addr.to_string(), tg_addr.to_string()]).await;
    let (cookie2, _) = create_admin_session(&core2.app, &core2.state).await;

    // Attempt 2 (+10s backoff) and Attempt 3 (+60s backoff) after restart with NO new evaluation
    opsku_core::alerts::deliver_pending_alerts_at(&core2.state, t1 + 15).await;
    opsku_core::alerts::deliver_pending_alerts_at(&core2.state, t1 + 80).await;

    let ev_row =
        sqlx::query("SELECT delivery_status, attempts, last_error FROM alert_events WHERE id = ?")
            .bind(&fail_ev_id)
            .fetch_one(&core2.state.db)
            .await
            .unwrap();
    let failed_attempts = ev_row.get::<i64, _>("attempts");
    assert_eq!(failed_attempts, 3);
    assert_eq!(ev_row.get::<String, _>("delivery_status"), "failed");

    let ev_list = json_body(
        core2
            .app
            .clone()
            .oneshot(attach_ip(
                Request::get("/opsku/api/v1/alerts/events?status=failed")
                    .header("cookie", &cookie2)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let final_failure_visible =
        ev_list["events"].as_array().unwrap().iter().any(|e| {
            e["id"] == fail_ev_id && e["delivery_status"] == "failed" && e["attempts"] == 3
        });
    assert!(final_failure_visible);

    // Ensure zero leakage of webhook secret or Telegram bot token in rules, events, or audit logs
    let rules_list = json_body(
        core2
            .app
            .clone()
            .oneshot(attach_ip(
                Request::get("/opsku/api/v1/alerts/rules")
                    .header("cookie", &cookie2)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let audits = json_body(
        core2
            .app
            .clone()
            .oneshot(attach_ip(
                Request::get("/opsku/api/v1/audit-logs?limit=50")
                    .header("cookie", &cookie2)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let all_text = format!("{rules_list}{ev_list}{audits}");
    assert!(!all_text.contains(wh_secret));
    assert!(!all_text.contains(tg_token));

    wh_srv.abort();
    tg_srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
