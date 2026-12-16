use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use opsku_core::{AppState, auth, build_router_with_base, init_db};
use opsku_protocol::{AuthChallenge, AuthProve, Envelope, FrameKind, sign_challenge};
use serde_json::{Value, json};
use sqlx::Row;
use std::net::SocketAddr;
use std::time::Duration;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message, client::IntoClientRequest},
};
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://busyratech.web.id";
const ADMIN_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";
const SIGNING_KEY: &str = "opsku-fleet-test-signing-key-0123456789";
const PASSWORD: &str = "Correct-Horse-Battery-Staple-42!";

struct TestEnv {
    state: AppState,
    app: axum::Router,
    addr: SocketAddr,
    srv: tokio::task::JoinHandle<()>,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        self.srv.abort();
    }
}

async fn setup() -> TestEnv {
    let db = init_db("sqlite::memory:").await.expect("init db");
    let state = AppState::new(db, ADMIN_TOKEN.into())
        .with_browser_config(ORIGIN.into(), Vec::new())
        .with_security_config(SIGNING_KEY, None)
        .expect("security config");
    let app = build_router_with_base(state.clone(), "/opsku");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app_srv = app.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app_srv.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    TestEnv {
        state,
        app,
        addr,
        srv,
    }
}

fn connect_info() -> axum::extract::ConnectInfo<SocketAddr> {
    axum::extract::ConnectInfo("127.0.0.1:4242".parse().unwrap())
}

async fn send(app: &axum::Router, mut req: Request<Body>) -> axum::response::Response {
    req.extensions_mut().insert(connect_info());
    app.clone().oneshot(req).await.expect("oneshot")
}

async fn read_json(res: axum::response::Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

fn extract_cookie(res: &axum::response::Response) -> String {
    for val in res.headers().get_all(header::SET_COOKIE) {
        let s = val.to_str().unwrap();
        if let Some(pair) = s.split(';').next()
            && pair.starts_with("opsku_session=")
        {
            return pair.to_string();
        }
    }
    panic!("missing opsku_session cookie");
}

async fn login_and_reauth(env: &TestEnv, email: &str, password: &str) -> (String, String) {
    let login = send(
        &env.app,
        Request::post("/opsku/api/v1/auth/login")
            .header("origin", ORIGIN)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "email": email, "password": password }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = extract_cookie(&login);
    let me = send(
        &env.app,
        Request::get("/opsku/api/v1/auth/me")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(me.status(), StatusCode::OK);
    let csrf = read_json(me).await["csrf"].as_str().unwrap().to_string();

    let reauth = send(
        &env.app,
        Request::post("/opsku/api/v1/auth/reauth")
            .header("origin", ORIGIN)
            .header("cookie", &cookie)
            .header("x-opsku-csrf", &csrf)
            .header("content-type", "application/json")
            .body(Body::from(json!({ "password": password }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(reauth.status(), StatusCode::OK);
    let new_cookie = extract_cookie(&reauth);
    let me2 = send(
        &env.app,
        Request::get("/opsku/api/v1/auth/me")
            .header("cookie", &new_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(me2.status(), StatusCode::OK);
    let new_csrf = read_json(me2).await["csrf"].as_str().unwrap().to_string();
    (new_cookie, new_csrf)
}

async fn bootstrap_admin(env: &TestEnv, name: &str, email: &str) -> (String, String, String) {
    let code = auth::issue_setup_code(&env.state.db).await.unwrap();
    let res = send(
        &env.app,
        Request::post("/opsku/api/v1/auth/bootstrap")
            .header("origin", ORIGIN)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "setup_code": code,
                    "name": name,
                    "email": email,
                    "password": PASSWORD
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let user_id: String = sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(email)
        .fetch_one(&env.state.db)
        .await
        .unwrap();
    let (cookie, csrf) = login_and_reauth(env, email, PASSWORD).await;
    (user_id, cookie, csrf)
}

async fn create_session_user(
    env: &TestEnv,
    name: &str,
    email: &str,
    role: &str,
    allow_shell: bool,
    reauthed: bool,
) -> (String, String, String) {
    let user_id = Uuid::new_v4().to_string();
    let now = Utc::now().timestamp();
    let reauth_at = if reauthed { Some(now) } else { None };
    sqlx::query(
        "INSERT INTO users (id, name, email, email_verified, password_hash, role, active, allow_shell)
         VALUES (?, ?, ?, 1, NULL, ?, 1, ?)",
    )
    .bind(&user_id)
    .bind(name)
    .bind(email)
    .bind(role)
    .bind(if allow_shell { 1i64 } else { 0i64 })
    .execute(&env.state.db)
    .await
    .unwrap();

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
    .bind(reauth_at)
    .execute(&env.state.db)
    .await
    .unwrap();

    let cookie = format!("opsku_session={raw_sess}");
    let me = send(
        &env.app,
        Request::get("/opsku/api/v1/auth/me")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(me.status(), StatusCode::OK);
    let csrf = read_json(me).await["csrf"].as_str().unwrap().to_string();
    (user_id, cookie, csrf)
}

async fn enroll_node(env: &TestEnv, name: &str, node_env: &str) -> (Uuid, SigningKey) {
    let res = send(
        &env.app,
        Request::post("/api/v1/nodes")
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "name": name, "env": node_env }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let body = read_json(res).await;
    let node_id = Uuid::parse_str(body["node_id"].as_str().unwrap()).unwrap();
    let token = body["enrollment_token"].as_str().unwrap().to_string();

    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
    let enroll_res = send(
        &env.app,
        Request::post("/api/v1/agent/enroll")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "enrollment_token": token,
                    "public_key_b64": pk_b64,
                    "hostname": name,
                    "os": "linux",
                    "arch": "x86_64",
                    "agent_version": "0.1.4"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(enroll_res.status(), StatusCode::OK);
    (node_id, sk)
}

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect_agent_ws(env: &TestEnv, node_id: Uuid, sk: &SigningKey) -> Result<WsStream, ()> {
    let url = format!("ws://{}/api/v1/agent/ws", env.addr);
    let (mut ws, _) = connect_async(&url).await.map_err(|_| ())?;
    let challenge_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .map_err(|_| ())?
        .ok_or(())?
        .map_err(|_| ())?;
    let Message::Text(ch_txt) = challenge_msg else {
        return Err(());
    };
    let ch_env: Envelope = serde_json::from_str(&ch_txt).map_err(|_| ())?;
    assert_eq!(ch_env.msg_type, "auth.challenge");
    let ch: AuthChallenge = serde_json::from_value(ch_env.payload).map_err(|_| ())?;
    let sig = sign_challenge(sk, &ch.nonce_b64, node_id, ch.server_time_unix).map_err(|_| ())?;
    let prove = Envelope::new(
        FrameKind::Res,
        "auth.prove",
        serde_json::to_value(AuthProve {
            node_id,
            signature_b64: sig,
        })
        .unwrap(),
    );
    ws.send(Message::Text(serde_json::to_string(&prove).unwrap().into()))
        .await
        .map_err(|_| ())?;

    let ok_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .map_err(|_| ())?
        .ok_or(())?
        .map_err(|_| ())?;
    let Message::Text(ok_txt) = ok_msg else {
        return Err(());
    };
    let ok_env: Envelope = serde_json::from_str(&ok_txt).map_err(|_| ())?;
    if ok_env.msg_type != "auth.ok" {
        return Err(());
    }
    Ok(ws)
}

#[tokio::test]
async fn late_disconnect() {
    let env = setup().await;
    let (_admin_id, _, _) = bootstrap_admin(&env, "Admin", "admin@example.com").await;
    sqlx::query("UPDATE users SET allow_shell = 1 WHERE email = 'admin@example.com'")
        .execute(&env.state.db)
        .await
        .unwrap();
    let (admin_cookie, admin_csrf) = login_and_reauth(&env, "admin@example.com", PASSWORD).await;

    let (node_id, sk) = enroll_node(&env, "dev-node-1", "dev").await;

    // 1. Connect legacy v0.1.4 socket A
    let mut ws_a = connect_agent_ws(&env, node_id, &sk)
        .await
        .expect("ws_a auth");
    // Send legacy v0.1.4 agent.hello (no metrics_interval_secs, no features)
    let legacy_hello = json!({
        "v": 1,
        "kind": "event",
        "id": Uuid::new_v4(),
        "ts": Utc::now(),
        "type": "agent.hello",
        "payload": {
            "agent_version": "0.1.4",
            "hostname": "dev-node-1",
            "os": "linux",
            "arch": "x86_64",
            "capabilities": ["observe", "shell"],
            "detected_modules": ["systemd"]
        }
    });
    ws_a.send(Message::Text(legacy_hello.to_string().into()))
        .await
        .unwrap();

    // Send legacy v0.1.4 metrics.tick (no net_rx_bps / net_tx_bps)
    let legacy_tick = json!({
        "v": 1,
        "kind": "event",
        "id": Uuid::new_v4(),
        "ts": Utc::now(),
        "type": "metrics.tick",
        "payload": {
            "cpu_pct": 14.5,
            "load_avg": [0.2, 0.15, 0.1],
            "mem_used_mb": 512,
            "mem_total_mb": 2048,
            "disks": [{ "mount": "/", "used_gb": 10.0, "total_gb": 40.0 }],
            "uptime_sec": 1200
        }
    });
    ws_a.send(Message::Text(legacy_tick.to_string().into()))
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;

    // 2. Connect replacement socket B BEFORE socket A closes
    let mut ws_b = connect_agent_ws(&env, node_id, &sk)
        .await
        .expect("ws_b auth");
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Close old socket A late
    let _ = ws_a.close(None).await;
    drop(ws_a);
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Replacement connection must stay online in DB!
    let status: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = ?")
        .bind(node_id.to_string())
        .fetch_one(&env.state.db)
        .await
        .unwrap();
    let replacement_online = status == "online";
    assert!(replacement_online);

    // 3. Check GET /nodes/{id}/metrics returns legacy point with null net_rx_bps / net_tx_bps
    let m_res = send(
        &env.app,
        Request::get(format!("/opsku/api/v1/nodes/{node_id}/metrics?window=1h"))
            .header("cookie", &admin_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(m_res.status(), StatusCode::OK);
    let m_json = read_json(m_res).await;
    let points = m_json["points"].as_array().expect("points array");
    assert!(
        !points.is_empty(),
        "expected at least one recorded metrics point"
    );
    let legacy_net: Option<u64> = points[0]["net_rx_bps"].as_u64();
    assert!(legacy_net.is_none());
    assert!(points[0]["net_tx_bps"].is_null());

    // 4. Wrong Origin rejected with 403 on terminal and logs WS
    let mut bad_term_req = format!("ws://{}/opsku/api/v1/nodes/{node_id}/terminal", env.addr)
        .into_client_request()
        .unwrap();
    bad_term_req
        .headers_mut()
        .insert("cookie", admin_cookie.parse().unwrap());
    bad_term_req
        .headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    let wrong_origin = match connect_async(bad_term_req).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => resp.status().as_u16(),
        other => panic!("expected HTTP 403 rejection, got {other:?}"),
    };
    assert_eq!(wrong_origin, 403);

    let mut bad_logs_req = format!(
        "ws://{}/opsku/api/v1/nodes/{node_id}/logs/ws?source=systemd&target=nginx",
        env.addr
    )
    .into_client_request()
    .unwrap();
    bad_logs_req
        .headers_mut()
        .insert("cookie", admin_cookie.parse().unwrap());
    bad_logs_req
        .headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    let logs_origin_err = match connect_async(bad_logs_req).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => resp.status().as_u16(),
        other => panic!("expected HTTP 403 for logs WS wrong origin, got {other:?}"),
    };
    assert_eq!(logs_origin_err, 403);

    // 5. Revoke node via DELETE /opsku/api/v1/nodes/{id} -> active socket ws_b must close immediately
    let del_res = send(
        &env.app,
        Request::builder()
            .method("DELETE")
            .uri(format!("/opsku/api/v1/nodes/{node_id}"))
            .header("cookie", &admin_cookie)
            .header("origin", ORIGIN)
            .header("x-opsku-csrf", &admin_csrf)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(del_res.status(), StatusCode::OK);

    let revoked_socket_closed = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(msg) = ws_b.next().await {
            if matches!(msg, Ok(Message::Close(_)) | Err(_)) {
                return true;
            }
        }
        true
    })
    .await
    .unwrap_or_default();
    assert!(revoked_socket_closed);

    // Future WS connects from revoked node must be rejected
    assert!(connect_agent_ws(&env, node_id, &sk).await.is_err());

    // Node status stays 'revoked' (not overwritten to 'offline')
    let final_status: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = ?")
        .bind(node_id.to_string())
        .fetch_one(&env.state.db)
        .await
        .unwrap();
    assert_eq!(final_status, "revoked");
}

#[tokio::test]
async fn slow_sampling_60s_stays_online_and_fresh_until_150s() {
    let env = setup().await;
    let (_v_id, v_cookie, _) =
        create_session_user(&env, "Viewer", "viewer@example.com", "viewer", false, false).await;
    let (node_id, sk) = enroll_node(&env, "slow-node", "dev").await;

    let mut ws = connect_agent_ws(&env, node_id, &sk).await.expect("connect");
    let hello = json!({
        "v": 1,
        "kind": "event",
        "id": Uuid::new_v4(),
        "ts": Utc::now(),
        "type": "agent.hello",
        "payload": {
            "agent_version": "0.2.0",
            "hostname": "slow-node",
            "os": "linux",
            "arch": "x86_64",
            "capabilities": ["observe"],
            "detected_modules": ["systemd"],
            "metrics_interval_secs": 60,
            "features": ["metrics_v2", "net_bps"]
        }
    });
    ws.send(Message::Text(hello.to_string().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Backdate last_seen_at by 120s (well past 45s, within 2.5 * 60 = 150s)
    let seen_120 = (Utc::now() - chrono::Duration::seconds(120)).to_rfc3339();
    sqlx::query("UPDATE nodes SET last_seen_at = ? WHERE id = ?")
        .bind(&seen_120)
        .bind(node_id.to_string())
        .execute(&env.state.db)
        .await
        .unwrap();

    let res = send(
        &env.app,
        Request::get("/opsku/api/v1/nodes")
            .header("cookie", &v_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = read_json(res).await;
    let n = body["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == node_id.to_string())
        .unwrap();
    assert_eq!(n["status"], "online");
    assert_eq!(n["metrics_interval_secs"], 60);
    assert_eq!(n["metrics_stale"], false);

    // Backdate last_seen_at by 160s (> 150s): stays online while socket connected, but metrics_stale = true
    let seen_160 = (Utc::now() - chrono::Duration::seconds(160)).to_rfc3339();
    sqlx::query("UPDATE nodes SET last_seen_at = ? WHERE id = ?")
        .bind(&seen_160)
        .bind(node_id.to_string())
        .execute(&env.state.db)
        .await
        .unwrap();

    let m_res = send(
        &env.app,
        Request::get(format!("/opsku/api/v1/nodes/{node_id}/metrics?window=1h"))
            .header("cookie", &v_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(m_res.status(), StatusCode::OK);
    let m_json = read_json(m_res).await;
    assert_eq!(m_json["status"], "online");
    assert_eq!(m_json["metrics_stale"], true);
    assert_eq!(m_json["interval_secs"], 60);
}

#[tokio::test]
async fn disk_fallback_zero_total_null_and_window_pruning() {
    let env = setup().await;
    let (_v_id, v_cookie, _) =
        create_session_user(&env, "Viewer", "v2@example.com", "viewer", false, false).await;
    let (node_id, sk) = enroll_node(&env, "nodocker", "dev").await;

    let mut ws = connect_agent_ws(&env, node_id, &sk).await.expect("connect");

    // Non-Docker host with no `/` mount -> chooses highest used fraction with mount label
    let tick_fallback = json!({
        "v": 1,
        "kind": "event",
        "id": Uuid::new_v4(),
        "ts": Utc::now(),
        "type": "metrics.tick",
        "payload": {
            "cpu_pct": 22.0,
            "load_avg": [0.5, 0.4, 0.3],
            "mem_used_mb": 1000,
            "mem_total_mb": 4000,
            "disks": [
                { "mount": "/zero", "used_gb": 1.0, "total_gb": 0.0 },
                { "mount": "/var", "used_gb": 20.0, "total_gb": 100.0 },
                { "mount": "/srv", "used_gb": 75.0, "total_gb": 100.0 }
            ],
            "uptime_sec": 3600,
            "net_rx_bps": 4096,
            "net_tx_bps": 1024
        }
    });
    ws.send(Message::Text(tick_fallback.to_string().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let m_res = send(
        &env.app,
        Request::get(format!("/opsku/api/v1/nodes/{node_id}/metrics?window=1h"))
            .header("cookie", &v_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(m_res.status(), StatusCode::OK);
    let m_json = read_json(m_res).await;
    assert_eq!(m_json["disk_mount"], "/srv");
    let pts = m_json["points"].as_array().unwrap();
    assert_eq!(pts.len(), 1);
    assert_eq!(pts[0]["disk_mount"], "/srv");
    assert_eq!(pts[0]["net_rx_bps"], 4096);
    assert_eq!(pts[0]["net_tx_bps"], 1024);

    // Invalid window -> 400
    let bad_win = send(
        &env.app,
        Request::get(format!("/opsku/api/v1/nodes/{node_id}/metrics?window=7d"))
            .header("cookie", &v_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(bad_win.status(), StatusCode::BAD_REQUEST);

    // Seed old rows for 6h and >24h windowing checks
    let now_u = Utc::now().timestamp();
    sqlx::query(
        "INSERT INTO node_metrics_history (node_id, cpu_pct, mem_used_mb, mem_total_mb, disk_mount, disk_used_gb, disk_total_gb, net_rx_bps, net_tx_bps, recorded_at)
         VALUES (?, 10.0, 500, 4000, NULL, NULL, NULL, NULL, NULL, ?)",
    )
    .bind(node_id.to_string())
    .bind(now_u - 7_200)
    .execute(&env.state.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO node_metrics_history (node_id, cpu_pct, mem_used_mb, mem_total_mb, disk_mount, disk_used_gb, disk_total_gb, net_rx_bps, net_tx_bps, recorded_at)
         VALUES (?, 5.0, 400, 4000, NULL, NULL, NULL, NULL, NULL, ?)",
    )
    .bind(node_id.to_string())
    .bind(now_u - 90_000)
    .execute(&env.state.db)
    .await
    .unwrap();

    let h1 = read_json(
        send(
            &env.app,
            Request::get(format!("/opsku/api/v1/nodes/{node_id}/metrics?window=1h"))
                .header("cookie", &v_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(h1["points"].as_array().unwrap().len(), 1);

    let h6 = read_json(
        send(
            &env.app,
            Request::get(format!("/opsku/api/v1/nodes/{node_id}/metrics?window=6h"))
                .header("cookie", &v_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(h6["points"].as_array().unwrap().len(), 2);

    // Pruning helper removes rows older than 24h in bounded batches
    let pruned = opsku_core::fleet::prune_expired_metrics(&env.state.db, now_u)
        .await
        .unwrap();
    assert_eq!(pruned, 1);
    let h24 = read_json(
        send(
            &env.app,
            Request::get(format!("/opsku/api/v1/nodes/{node_id}/metrics?window=24h"))
                .header("cookie", &v_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(h24["points"].as_array().unwrap().len(), 2);

    // Zero-total disk helper returns all None
    let zero_disks = vec![opsku_protocol::DiskUsage {
        mount: "/".into(),
        used_gb: 0.0,
        total_gb: 0.0,
    }];
    assert_eq!(
        opsku_core::fleet::select_primary_disk(&zero_disks),
        (None, None, None)
    );
}

#[tokio::test]
async fn prod_revoke_requires_step_up_and_approval_and_viewer_is_observe_only() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) = bootstrap_admin(&env, "Admin One", "a1@example.com").await;
    let (_a2_id, a2_cookie, a2_csrf) =
        create_session_user(&env, "Admin Two", "a2@example.com", "admin", true, true).await;
    let (_v_id, v_cookie, v_csrf) =
        create_session_user(&env, "Viewer", "v3@example.com", "viewer", false, false).await;

    let (prod_id, sk) = enroll_node(&env, "prod-box", "prod").await;
    let mut ws = connect_agent_ws(&env, prod_id, &sk).await.expect("connect");

    // Viewer can read nodes, metrics, lint
    assert_eq!(
        send(
            &env.app,
            Request::get("/opsku/api/v1/nodes")
                .header("cookie", &v_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        send(
            &env.app,
            Request::get(format!("/opsku/api/v1/nodes/{prod_id}/metrics?window=1h"))
                .header("cookie", &v_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        send(
            &env.app,
            Request::post("/opsku/api/v1/compose/lint")
                .header("cookie", &v_cookie)
                .header("origin", ORIGIN)
                .header("x-opsku-csrf", &v_csrf)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "yaml": "services:\n  app:\n    image: nginx:1.27\n" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .status(),
        StatusCode::OK
    );
    // Viewer denied revoke
    assert_eq!(
        send(
            &env.app,
            Request::builder()
                .method("DELETE")
                .uri(format!("/opsku/api/v1/nodes/{prod_id}"))
                .header("cookie", &v_cookie)
                .header("origin", ORIGIN)
                .header("x-opsku-csrf", &v_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // Admin without step-up -> 403
    sqlx::query("UPDATE user_sessions SET reauthenticated_at = NULL WHERE user_id = (SELECT id FROM users WHERE email = 'a1@example.com')")
        .execute(&env.state.db)
        .await
        .unwrap();
    assert_eq!(
        send(
            &env.app,
            Request::builder()
                .method("DELETE")
                .uri(format!("/opsku/api/v1/nodes/{prod_id}"))
                .header("cookie", &a1_cookie)
                .header("origin", ORIGIN)
                .header("x-opsku-csrf", &a1_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // Admin with step-up, no approval on prod -> 428
    sqlx::query("UPDATE user_sessions SET reauthenticated_at = ? WHERE user_id = (SELECT id FROM users WHERE email = 'a1@example.com')")
        .bind(Utc::now().timestamp())
        .execute(&env.state.db)
        .await
        .unwrap();
    assert_eq!(
        send(
            &env.app,
            Request::builder()
                .method("DELETE")
                .uri(format!("/opsku/api/v1/nodes/{prod_id}"))
                .header("cookie", &a1_cookie)
                .header("origin", ORIGIN)
                .header("x-opsku-csrf", &a1_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .status(),
        StatusCode::PRECONDITION_REQUIRED
    );

    // Request approval as admin 1, approve as admin 2, then revoke
    let req_res = send(
        &env.app,
        Request::post("/opsku/api/v1/action-requests")
            .header("cookie", &a1_cookie)
            .header("origin", ORIGIN)
            .header("x-opsku-csrf", &a1_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "node_id": prod_id,
                    "method": "node.revoke",
                    "params": {},
                    "reason": "Decommissioning test prod node"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(req_res.status(), StatusCode::CREATED);
    let req_id = read_json(req_res).await["request_id"]
        .as_str()
        .unwrap()
        .to_string();

    let apr_res = send(
        &env.app,
        Request::post("/opsku/api/v1/approvals")
            .header("cookie", &a2_cookie)
            .header("origin", ORIGIN)
            .header("x-opsku-csrf", &a2_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "request_id": req_id,
                    "typed_name": "prod-box",
                    "reason": "Reviewed and approved"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(apr_res.status(), StatusCode::CREATED);
    let apr_id = read_json(apr_res).await["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ok_res = send(
        &env.app,
        Request::builder()
            .method("DELETE")
            .uri(format!(
                "/opsku/api/v1/nodes/{prod_id}?approval_id={apr_id}"
            ))
            .header("cookie", &a1_cookie)
            .header("origin", ORIGIN)
            .header("x-opsku-csrf", &a1_csrf)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ok_res.status(), StatusCode::OK);

    // Socket closes and audit row exists
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(msg) = ws.next().await {
            if matches!(msg, Ok(Message::Close(_)) | Err(_)) {
                return true;
            }
        }
        true
    })
    .await
    .unwrap_or(false);
    assert!(closed);

    let audit_cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE node_id = ? AND action = 'node.revoke'",
    )
    .bind(prod_id.to_string())
    .fetch_one(&env.state.db)
    .await
    .unwrap();
    assert_eq!(audit_cnt, 1);

    let status_row = sqlx::query("SELECT status, revoked_at FROM nodes WHERE id = ?")
        .bind(prod_id.to_string())
        .fetch_one(&env.state.db)
        .await
        .unwrap();
    assert_eq!(status_row.get::<String, _>("status"), "revoked");
    assert!(status_row.get::<Option<i64>, _>("revoked_at").is_some());
}

#[tokio::test]
async fn stream_channel_isolation_and_viewer_denied_logs_and_terminal() {
    let env = setup().await;
    let (_a_id, a_cookie, _a_csrf) =
        create_session_user(&env, "Admin", "admin-iso@example.com", "admin", true, true).await;
    let (_v_id, v_cookie, _v_csrf) = create_session_user(
        &env,
        "Viewer",
        "viewer-iso@example.com",
        "viewer",
        false,
        false,
    )
    .await;
    let (node_id, sk) = enroll_node(&env, "iso-node", "dev").await;

    let mut agent_ws = connect_agent_ws(&env, node_id, &sk)
        .await
        .expect("agent ws");

    // Viewer denied terminal & logs WS with 403 even with valid Origin
    let mut v_term = format!("ws://{}/opsku/api/v1/nodes/{node_id}/terminal", env.addr)
        .into_client_request()
        .unwrap();
    v_term
        .headers_mut()
        .insert("cookie", v_cookie.parse().unwrap());
    v_term
        .headers_mut()
        .insert("origin", ORIGIN.parse().unwrap());
    let status = match connect_async(v_term).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => r.status(),
        other => panic!("expected 403 for viewer terminal, got {other:?}"),
    };
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut v_logs = format!(
        "ws://{}/opsku/api/v1/nodes/{node_id}/logs/ws?source=systemd&target=nginx",
        env.addr
    )
    .into_client_request()
    .unwrap();
    v_logs
        .headers_mut()
        .insert("cookie", v_cookie.parse().unwrap());
    v_logs
        .headers_mut()
        .insert("origin", ORIGIN.parse().unwrap());
    let lstatus = match connect_async(v_logs).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => r.status(),
        other => panic!("expected 403 for viewer logs, got {other:?}"),
    };
    assert_eq!(lstatus, StatusCode::FORBIDDEN);

    // Admin opens terminal and logs WS concurrently; verify server-assigned channel_ids cannot be hijacked
    let mut term_req = format!("ws://{}/opsku/api/v1/nodes/{node_id}/terminal", env.addr)
        .into_client_request()
        .unwrap();
    term_req
        .headers_mut()
        .insert("cookie", a_cookie.parse().unwrap());
    term_req
        .headers_mut()
        .insert("origin", ORIGIN.parse().unwrap());
    let (mut term_ws, _) = connect_async(term_req).await.expect("term ws");

    let open_msg = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Text(open_txt) = open_msg else {
        panic!("expected term.open");
    };
    let open_env: Envelope = serde_json::from_str(&open_txt).unwrap();
    assert_eq!(open_env.msg_type, "term.open");
    let term_ch = Uuid::parse_str(open_env.payload["channel_id"].as_str().unwrap()).unwrap();

    let mut logs_req = format!(
        "ws://{}/opsku/api/v1/nodes/{node_id}/logs/ws?source=systemd&target=nginx",
        env.addr
    )
    .into_client_request()
    .unwrap();
    logs_req
        .headers_mut()
        .insert("cookie", a_cookie.parse().unwrap());
    logs_req
        .headers_mut()
        .insert("origin", ORIGIN.parse().unwrap());
    let (mut logs_ws, _) = connect_async(logs_req).await.expect("logs ws");

    let sub_msg = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Text(sub_txt) = sub_msg else {
        panic!("expected logs.subscribe");
    };
    let sub_env: Envelope = serde_json::from_str(&sub_txt).unwrap();
    assert_eq!(sub_env.msg_type, "logs.subscribe");
    let logs_ch = Uuid::parse_str(sub_env.payload["channel_id"].as_str().unwrap()).unwrap();
    assert_ne!(term_ch, logs_ch);

    // Terminal client attempts to spoof logs channel_id -> server must rewrite to term_ch
    let spoof = Envelope::new(
        FrameKind::Stream,
        "term.data",
        json!({ "channel_id": logs_ch, "data_b64": "aGk=" }),
    );
    term_ws
        .send(Message::Text(serde_json::to_string(&spoof).unwrap().into()))
        .await
        .unwrap();
    let forwarded = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Text(fwd_txt) = forwarded else {
        panic!("expected forwarded frame");
    };
    let fwd_env: Envelope = serde_json::from_str(&fwd_txt).unwrap();
    assert_eq!(fwd_env.payload["channel_id"], json!(term_ch));

    // Close cleanly
    let _ = term_ws.close(None).await;
    let _ = logs_ws.close(None).await;
}
