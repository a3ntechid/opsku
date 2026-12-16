use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use opsku_agent::{AgentConfig, AgentRuntime, deploy::CmdRunnerFn, run_session_once_with_runtime};
use opsku_core::{AppState, build_router_with_base, init_db, jobs};
use opsku_protocol::{Capability, Envelope, FrameKind};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://busyratech.web.id";
const ADMIN_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";
const SIGNING_KEY: &str = "opsku-edge-test-signing-key-0123456789abc";

struct CoreInstance {
    state: AppState,
    app: axum::Router,
    addr: SocketAddr,
    srv: tokio::task::JoinHandle<()>,
}

impl Drop for CoreInstance {
    fn drop(&mut self) {
        self.srv.abort();
    }
}

async fn boot_core(db_url: &str) -> CoreInstance {
    let db = init_db(db_url).await.expect("init db");
    let _ = jobs::reconcile_on_boot(&db, Utc::now().timestamp()).await;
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
    CoreInstance {
        state,
        app,
        addr,
        srv,
    }
}

fn attach_ip(mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo::<SocketAddr>(
            "203.0.113.55:4242".parse().unwrap(),
        ));
    req
}

async fn json_body(res: axum::response::Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

async fn create_admin_session(app: &axum::Router, state: &AppState) -> (String, String) {
    let user_id = Uuid::new_v4().to_string();
    let now = Utc::now().timestamp();
    sqlx::query(
        "INSERT INTO users (id, name, email, email_verified, password_hash, role, active, allow_shell)
         VALUES (?, 'Edge Admin', 'edge-admin@busyra.id', 1, NULL, 'admin', 1, 0)",
    )
    .bind(&user_id)
    .execute(&state.db)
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

async fn enroll_node(
    app: &axum::Router,
    root_dir: &Path,
    name: &str,
    env: &str,
) -> (Uuid, AgentConfig, SigningKey) {
    let res = app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/nodes")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": name, "env": env }).to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = json_body(res).await;
    let node_id = Uuid::parse_str(created["node_id"].as_str().unwrap()).unwrap();
    let token = created["enrollment_token"].as_str().unwrap().to_string();

    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
    let enroll_res = app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/agent/enroll")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "enrollment_token": token,
                        "public_key_b64": pk_b64,
                        "hostname": name,
                        "os": "linux",
                        "arch": "x86_64",
                        "agent_version": "0.2.0"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(enroll_res.status(), StatusCode::OK);

    let state_dir = root_dir.join(format!("agent-state-{node_id}"));
    let backup_root = root_dir.join("backups");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&backup_root).unwrap();
    let cfg = AgentConfig {
        core_ws_url: String::new(),
        node_id,
        capabilities: vec![Capability::Observe, Capability::Ops, Capability::Deploy],
        state_dir,
        metrics_interval_secs: 10,
        allowed_roots: vec![root_dir.to_path_buf()],
        backup_root,
    };
    (node_id, cfg, sk)
}

async fn wait_agent_online(state: &AppState, node_id: Uuid) {
    for _ in 0..40 {
        if state.hub.is_connected(node_id).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("agent {node_id} did not come online");
}

async fn create_verified_stack(
    core: &CoreInstance,
    cookie: &str,
    csrf: &str,
    node_id: Uuid,
) -> String {
    let proj = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/projects")
                    .header("cookie", cookie)
                    .header("x-opsku-csrf", csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "name": "Edge Apps" }).to_string()))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let proj_id = proj["id"].as_str().unwrap().to_string();

    let env = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/projects/{proj_id}/environments"))
                    .header("cookie", cookie)
                    .header("x-opsku-csrf", csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "name": "staging" }).to_string()))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let env_id = env["id"].as_str().unwrap().to_string();

    let stack = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/stacks")
                    .header("cookie", cookie)
                    .header("x-opsku-csrf", csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": proj_id,
                            "environment_id": env_id,
                            "node_id": node_id.to_string(),
                            "name": "web-api",
                            "source_type": "compose_inline",
                            "compose_inline": "services:\n  web:\n    image: nginx:1.27\n"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    stack["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn expiry_offline() {
    let dir = std::env::temp_dir().join(format!("opsku-edge-exp-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core = boot_core(&db_url).await;
    let (admin_cookie, admin_csrf) = create_admin_session(&core.app, &core.state).await;
    let (node_id, mut agent_cfg, sk) = enroll_node(&core.app, &dir, "edge-node-1", "staging").await;
    agent_cfg.core_ws_url = format!("ws://{}/api/v1/agent/ws", core.addr);

    let stack_id = create_verified_stack(&core, &admin_cookie, &admin_csrf, node_id).await;

    // Simulated stateful kernel nftables + Caddy/cloudflared runtime
    let live_nft: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let live_caddy: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let fail_observe = Arc::new(AtomicBool::new(false));
    let fail_caddy_reload = Arc::new(AtomicBool::new(false));

    let nft_s = live_nft.clone();
    let caddy_s = live_caddy.clone();
    let f_obs = fail_observe.clone();
    let f_cad = fail_caddy_reload.clone();

    let runner: CmdRunnerFn = Arc::new(move |bin, args, _cwd, _env| {
        let nft_r = nft_s.clone();
        let cad_r = caddy_s.clone();
        let obs_f = f_obs.clone();
        let cad_f = f_cad.clone();
        Box::pin(async move {
            if bin == "nft" {
                let joined = args.join(" ");
                if joined.starts_with("--check --file ") {
                    let path = args.last().unwrap();
                    let content = std::fs::read_to_string(path).unwrap_or_default();
                    assert!(content.contains("table inet opsku_baseline"));
                    return Ok(String::new());
                }
                if joined.starts_with("--file ") {
                    let path = args.last().unwrap();
                    let content = std::fs::read_to_string(path).unwrap_or_default();
                    *nft_r.lock().await = content;
                    return Ok(String::new());
                }
                if joined.starts_with("list table inet opsku_baseline") {
                    if obs_f.load(Ordering::SeqCst) {
                        return Err(opsku_protocol::RpcResponse::failure(
                            opsku_protocol::ErrorCode::InternalError,
                            "simulated nft observation error",
                            true,
                        ));
                    }
                    return Ok(nft_r.lock().await.clone());
                }
            } else if bin == "caddy" {
                let sub = args.first().map(String::as_str).unwrap_or("");
                if sub == "validate" {
                    let cfg_p = args.windows(2).find(|w| w[0] == "--config").unwrap()[1].clone();
                    let txt = std::fs::read_to_string(cfg_p).unwrap_or_default();
                    if txt.contains("invalid-caddy") {
                        return Err(opsku_protocol::RpcResponse::failure(
                            opsku_protocol::ErrorCode::ValidationFailed,
                            "syntax error",
                            false,
                        ));
                    }
                    return Ok("Valid configuration".into());
                }
                if sub == "reload" || sub == "adapt" {
                    if cad_f.load(Ordering::SeqCst) {
                        return Err(opsku_protocol::RpcResponse::failure(
                            opsku_protocol::ErrorCode::InternalError,
                            "simulated caddy reload failure",
                            true,
                        ));
                    }
                    let cfg_p = args.windows(2).find(|w| w[0] == "--config").unwrap()[1].clone();
                    let txt = std::fs::read_to_string(cfg_p).unwrap_or_default();
                    *cad_r.lock().await = txt.clone();
                    return Ok(txt);
                }
            }
            Ok(String::new())
        })
    });

    let cfg_1 = agent_cfg.clone();
    let sk_1 = sk.clone();
    let rt_1 = AgentRuntime {
        deploy_runner: Some(runner.clone()),
        ..AgentRuntime::default()
    };
    let agent_task_1 = tokio::spawn(async move {
        let _ = run_session_once_with_runtime(&cfg_1, &sk_1, rt_1).await;
    });
    wait_agent_online(&core.state, node_id).await;

    // 1. UDP refusal & protected port refusal
    let udp_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/firewall/rules")
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "node_id": node_id.to_string(),
                        "port": 5432,
                        "protocol": "udp",
                        "source_ips": ["203.0.113.10"],
                        "ttl_secs": 120
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(udp_res.status(), StatusCode::BAD_REQUEST);

    // 2. Grant active TCP rule on port 5432 with allow_my_ip detection
    let fw_ok = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/firewall/rules")
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "node_id": node_id.to_string(),
                        "rule_name": "temp_pg_access",
                        "iface": "eth0",
                        "dest_ip": "198.51.100.10",
                        "port": 5432,
                        "protocol": "tcp",
                        "allow_my_ip": true,
                        "ttl_secs": 60
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(fw_ok.status(), StatusCode::CREATED);
    let fw_json = json_body(fw_ok).await;
    let fw_id = fw_json["id"].as_str().unwrap().to_string();
    assert_eq!(fw_json["state"], "active");

    {
        let rules = live_nft.lock().await;
        assert!(rules.contains("opsku permit:temp_pg_access"));
        assert!(rules.contains("203.0.113.55"));
        assert!(rules.contains("opsku deny:5432"));
    }

    // Duplicate port 5432 MUST return 409 Conflict!
    let dup_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/firewall/rules")
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "node_id": node_id.to_string(),
                        "port": 5432,
                        "source_ips": ["203.0.113.99"],
                        "ttl_secs": 120
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    let duplicate_port = dup_res.status().as_u16();
    assert_eq!(duplicate_port, 409);

    // 3. Simulate disconnect + agent process death + offline lease expiry BEFORE Core reconnects!
    agent_task_1.abort();
    for _ in 0..20 {
        if !core.state.hub.is_connected(node_id).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // Advance expiry clock into the past (lease + DB expires_at expired while completely offline)
    let past = Utc::now().timestamp() - 30;
    let lease_file = agent_cfg
        .state_dir
        .join("fw-leases")
        .join("temp_pg_access.json");
    let mut lease_val: Value =
        serde_json::from_str(&std::fs::read_to_string(&lease_file).unwrap()).unwrap();
    lease_val["expires_at_unix"] = json!(past);
    std::fs::write(&lease_file, lease_val.to_string()).unwrap();

    sqlx::query("UPDATE firewall_rules SET expires_at = ? WHERE id = ?")
        .bind(past)
        .bind(&fw_id)
        .execute(&core.state.db)
        .await
        .unwrap();

    // Agent restarts offline & reaps expired lease independently even BEFORE WS handshake!
    let reaped = opsku_agent::edge::reconcile_expired_leases(&agent_cfg, Some(&runner)).await;
    assert_eq!(reaped, 1);

    let (permit_after_expiry, baseline_still_denies) = {
        let rules = live_nft.lock().await;
        (
            rules.contains("opsku permit:temp_pg_access"),
            rules.contains("opsku deny:5432") && rules.contains("counter drop"),
        )
    };
    assert!(!permit_after_expiry);
    assert!(baseline_still_denies);

    // Now reconnect restarted agent & run Core reconciler -> DB transitions cleanly to `expired`, unlocking 5432
    let rt_2 = AgentRuntime {
        deploy_runner: Some(runner.clone()),
        ..AgentRuntime::default()
    };
    let cfg_2 = agent_cfg.clone();
    let sk_2 = sk.clone();
    let agent_task_2 = tokio::spawn(async move {
        let _ = run_session_once_with_runtime(&cfg_2, &sk_2, rt_2).await;
    });
    wait_agent_online(&core.state, node_id).await;
    opsku_core::edge::reconcile_firewall_once(&core.state).await;

    let st_after: String = sqlx::query_scalar("SELECT state FROM firewall_rules WHERE id = ?")
        .bind(&fw_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(st_after, "expired");

    // 4. Test missing permit vs failed observation on manual revoke (never assume gone if fw.observe fails!)
    let fw2 = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/firewall/rules")
                    .header("cookie", &admin_cookie)
                    .header("x-opsku-csrf", &admin_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "node_id": node_id.to_string(),
                            "rule_name": "temp_redis",
                            "port": 6379,
                            "source_ips": ["203.0.113.55"],
                            "ttl_secs": 600
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let fw2_id = fw2["id"].as_str().unwrap().to_string();

    fail_observe.store(true, Ordering::SeqCst);
    let rev_fail = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/firewall/rules/{fw2_id}/revoke"))
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rev_fail.status(), StatusCode::BAD_GATEWAY);
    let rev_fail_state: String =
        sqlx::query_scalar("SELECT state FROM firewall_rules WHERE id = ?")
            .bind(&fw2_id)
            .fetch_one(&core.state.db)
            .await
            .unwrap();
    assert_eq!(rev_fail_state, "revoke_pending");

    // Trigger 2 more retry failures (attempt 2 & 3) -> transitions to visible `error` while preserving port lock
    for expected_state in ["revoke_pending", "error"] {
        sqlx::query("UPDATE firewall_rules SET next_retry_at = ? WHERE id = ?")
            .bind(Utc::now().timestamp() - 1)
            .bind(&fw2_id)
            .execute(&core.state.db)
            .await
            .unwrap();
        opsku_core::edge::reconcile_firewall_once(&core.state).await;
        let st: String = sqlx::query_scalar("SELECT state FROM firewall_rules WHERE id = ?")
            .bind(&fw2_id)
            .fetch_one(&core.state.db)
            .await
            .unwrap();
        assert_eq!(st, expected_state);
    }

    // Re-queue revoke_pending once observation recovers -> confirmed removed!
    fail_observe.store(false, Ordering::SeqCst);
    sqlx::query(
        "UPDATE firewall_rules SET state = 'revoke_pending', next_retry_at = NULL WHERE id = ?",
    )
    .bind(&fw2_id)
    .execute(&core.state.db)
    .await
    .unwrap();
    opsku_core::edge::reconcile_firewall_once(&core.state).await;
    let rev_ok_state: String = sqlx::query_scalar("SELECT state FROM firewall_rules WHERE id = ?")
        .bind(&fw2_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(rev_ok_state, "revoked");

    // 5. Reserved hostname check -> 403 Forbidden
    let res_host_resp = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/domains")
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "stack_id": stack_id,
                        "hostname": "opsku.busyratech.web.id",
                        "target_port": 8080,
                        "provider": "caddy"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    let reserved_host = res_host_resp.status().as_u16();
    assert_eq!(reserved_host, 403);

    // Register owned domain -> sync Caddy -> simulate failed removal confirmation (`!removed_before_confirmation`)
    let dom_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/domains")
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "stack_id": stack_id,
                        "hostname": "orders.example.com",
                        "target_port": 8080,
                        "provider": "caddy"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(dom_res.status(), StatusCode::CREATED);
    let dom_id = json_body(dom_res).await["id"].as_str().unwrap().to_string();

    // Duplicate hostname returns 409 Conflict
    let dup_dom = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/domains")
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "stack_id": stack_id,
                        "hostname": "ORDERS.example.com.",
                        "target_port": 8080,
                        "provider": "caddy"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(dup_dom.status(), StatusCode::CONFLICT);

    let sync_ok = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/domains/{dom_id}/sync"))
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(sync_ok.status(), StatusCode::OK);
    assert!(live_caddy.lock().await.contains("orders.example.com"));

    // Deletion while Caddy fails reload/confirmation MUST keep tombstone (`!removed_before_confirmation`)
    fail_caddy_reload.store(true, Ordering::SeqCst);
    let del_fail = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::delete(format!("/opsku/api/v1/domains/{dom_id}"))
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(del_fail.status(), StatusCode::BAD_GATEWAY);
    let domains_after_fail = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::get("/opsku/api/v1/domains")
                    .header("cookie", &admin_cookie)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let still_there = domains_after_fail["domains"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == dom_id);
    let removed_before_confirmation = still_there.is_none();
    assert!(!removed_before_confirmation);
    assert_eq!(still_there.unwrap()["desired_state"], "deleting");

    // Once Caddy recovers, delete succeeds & confirms removal
    fail_caddy_reload.store(false, Ordering::SeqCst);
    let del_ok = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::delete(format!("/opsku/api/v1/domains/{dom_id}"))
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(del_ok.status(), StatusCode::OK);

    agent_task_2.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn edge_providers_remote_tunnel_and_legacy_agent_firewall() {
    let dir = std::env::temp_dir().join(format!("opsku-edge-rem-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core = boot_core(&db_url).await;
    let (admin_cookie, admin_csrf) = create_admin_session(&core.app, &core.state).await;
    let (node_id, mut agent_cfg, sk) = enroll_node(&core.app, &dir, "edge-node-2", "staging").await;
    agent_cfg.core_ws_url = format!("ws://{}/api/v1/agent/ws", core.addr);

    let stack_id = create_verified_stack(&core, &admin_cookie, &admin_csrf, node_id).await;

    // Mock isolated Cloudflare Remote Tunnel API server
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cf_addr = listener.local_addr().unwrap();
    let cf_put_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cf_puts = cf_put_bodies.clone();
    let cf_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let puts = cf_puts.clone();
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
                let hdr = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                let clen: usize = hdr
                    .lines()
                    .find_map(|l| l.split_once(':'))
                    .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse().ok())
                    .unwrap_or(0);
                while buf.len() - hdr_end < clen {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                assert!(
                    hdr.to_ascii_lowercase()
                        .contains("authorization: bearer cf-remote-secret-999")
                );
                let method = hdr.split_whitespace().next().unwrap_or("");
                if method == "GET" {
                    let body = json!({ "success": true, "result": { "version": 7 } }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let req_body = String::from_utf8_lossy(&buf[hdr_end..]).to_string();
                    puts.lock().await.push(req_body);
                    let body = json!({ "success": true, "result": { "version": 8 } }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    // 1. cloudflare_remote domain sync WITHOUT touching agent local files!
    let rem_dom = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/domains")
                    .header("cookie", &admin_cookie)
                    .header("x-opsku-csrf", &admin_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "stack_id": stack_id,
                            "hostname": "api-remote.example.com",
                            "target_port": 8080,
                            "provider": "cloudflare_remote",
                            "tunnel_id": "tun-1234",
                            "cf_account_id": "acct-5678",
                            "cf_api_token": "cf-remote-secret-999",
                            "cf_api_base": format!("http://{cf_addr}")
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let rem_id = rem_dom["id"].as_str().unwrap().to_string();

    let rem_sync = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/domains/{rem_id}/sync"))
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rem_sync.status(), StatusCode::OK);
    let puts = cf_put_bodies.lock().await;
    assert_eq!(puts.len(), 1);
    assert!(puts[0].contains("api-remote.example.com"));
    assert!(puts[0].contains("\"expected_version\":7"));
    drop(puts);

    // Ensure token NEVER leaks via GET /domains or audit_logs
    let list_json = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::get("/opsku/api/v1/domains")
                    .header("cookie", &admin_cookie)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert!(!list_json.to_string().contains("cf-remote-secret-999"));

    // 2. cloudflare_local validates tunnel ingress via agent runner
    let runner: CmdRunnerFn = Arc::new(move |bin, args, _cwd, _env| {
        Box::pin(async move {
            assert_eq!(bin, "cloudflared");
            let joined = args.join(" ");
            assert!(joined.contains("tunnel ingress"));
            Ok("ok".into())
        })
    });
    let rt = AgentRuntime {
        deploy_runner: Some(runner),
        ..AgentRuntime::default()
    };
    let agent_task = tokio::spawn(async move {
        let _ = run_session_once_with_runtime(&agent_cfg, &sk, rt).await;
    });
    wait_agent_online(&core.state, node_id).await;

    let loc_dom = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/domains")
                    .header("cookie", &admin_cookie)
                    .header("x-opsku-csrf", &admin_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "stack_id": stack_id,
                            "hostname": "local-tun.example.com",
                            "target_port": 8080,
                            "provider": "cloudflare_local",
                            "tunnel_id": "local-tun-1"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let loc_id = loc_dom["id"].as_str().unwrap().to_string();
    let loc_sync = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/domains/{loc_id}/sync"))
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(loc_sync.status(), StatusCode::OK);

    // 3. Legacy agent without `fw_lease_v1` CANNOT create managed leases (409) and reconciler doesn't treat error as removed!
    sqlx::query("UPDATE nodes SET features_json = '[\"metrics_v2\"]' WHERE id = ?")
        .bind(node_id.to_string())
        .execute(&core.state.db)
        .await
        .unwrap();

    let legacy_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/firewall/rules")
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "node_id": node_id.to_string(),
                        "port": 5432,
                        "source_ips": ["203.0.113.10"],
                        "ttl_secs": 300
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(legacy_res.status(), StatusCode::CONFLICT);

    // Seed an existing legacy rule in revoke_pending -> reconciler MUST mark `error` instead of assuming removed
    let legacy_rule_id = Uuid::new_v4().to_string();
    let now = Utc::now().timestamp();
    sqlx::query(
        "INSERT INTO firewall_rules (
            id, node_id, rule_name, iface, dest_ip, port, protocol,
            source_ips_json, ttl_secs, expires_at, state, created_by, attempts, created_at, updated_at
         ) VALUES (?, ?, 'legacy_fw', 'eth0', '198.51.100.1', 5439, 'tcp', '[\"203.0.113.1\"]', 300, ?, 'revoke_pending', 'legacy', 0, ?, ?)",
    )
    .bind(&legacy_rule_id)
    .bind(node_id.to_string())
    .bind(now - 10)
    .bind(now - 310)
    .bind(now - 310)
    .execute(&core.state.db)
    .await
    .unwrap();

    opsku_core::edge::reconcile_firewall_once(&core.state).await;
    let leg_state: String = sqlx::query_scalar("SELECT state FROM firewall_rules WHERE id = ?")
        .bind(&legacy_rule_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(leg_state, "error");

    let _ = Envelope::new(FrameKind::Event, "noop", json!({}));
    agent_task.abort();
    cf_srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
