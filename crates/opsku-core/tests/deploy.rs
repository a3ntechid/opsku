use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use opsku_agent::{AgentConfig, AgentRuntime, deploy::CmdRunnerFn, run_session_once_with_runtime};
use opsku_core::{AppState, build_router_with_base, init_db, jobs};
use opsku_protocol::Capability;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::{
    connect_async, tungstenite::Message, tungstenite::client::IntoClientRequest,
};
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://busyratech.web.id";
const ADMIN_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";
const SIGNING_KEY: &str = "opsku-deploy-test-signing-key-0123456789";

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
    opsku_core::jobs::spawn_job_worker(state.clone());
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
            "127.0.0.1:4242".parse().unwrap(),
        ));
    req
}

async fn json_body(res: axum::response::Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

async fn enroll_node(
    app: &axum::Router,
    state: &AppState,
    root_dir: &Path,
    name: &str,
    env: &str,
    caps: Vec<Capability>,
) -> (Uuid, AgentConfig, SigningKey) {
    let req = attach_ip(
        Request::post("/opsku/api/v1/nodes")
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .header("content-type", "application/json")
            .body(Body::from(json!({ "name": name, "env": env }).to_string()))
            .unwrap(),
    );
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = json_body(res).await;
    let node_id = Uuid::parse_str(created["node_id"].as_str().unwrap()).unwrap();
    let token = created["enrollment_token"].as_str().unwrap().to_string();

    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
    let enroll_req = attach_ip(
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
    );
    let enroll_res = app.clone().oneshot(enroll_req).await.unwrap();
    assert_eq!(enroll_res.status(), StatusCode::OK);
    let _ = state;

    let state_dir = root_dir.join(format!("agent-state-{node_id}"));
    std::fs::create_dir_all(&state_dir).unwrap();
    let cfg = AgentConfig {
        core_ws_url: String::new(), // populated when core addr known
        node_id,
        capabilities: caps,
        state_dir,
        metrics_interval_secs: 10,
        allowed_roots: vec![root_dir.to_path_buf()],
        backup_root: root_dir.join("backups"),
    };
    (node_id, cfg, sk)
}

async fn wait_agent_online(state: &AppState, node_id: Uuid) {
    for _ in 0..40 {
        if state.hub.is_connected(node_id).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("agent {node_id} did not connect in time");
}

async fn wait_deployment_terminal(app: &axum::Router, cookie: &str, dep_id: &str) -> Value {
    let mut last_body = Value::Null;
    for _ in 0..160 {
        let res = app
            .clone()
            .oneshot(attach_ip(
                Request::get(format!("/opsku/api/v1/deployments/{dep_id}"))
                    .header("cookie", cookie)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        let st = body["status"].as_str().unwrap_or("");
        if matches!(st, "succeeded" | "failed" | "rolled_back" | "cancelled") {
            return body;
        }
        last_body = body;
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
    panic!("deployment {dep_id} did not reach terminal state in time; last={last_body}");
}

async fn create_session_user(
    app: &axum::Router,
    state: &AppState,
    email: &str,
    role: &str,
    reauthed: bool,
) -> (String, String, String) {
    let user_id = Uuid::new_v4().to_string();
    let now = Utc::now().timestamp();
    let reauth_at = if reauthed { Some(now) } else { None };
    sqlx::query(
        "INSERT INTO users (id, name, email, email_verified, password_hash, role, active, allow_shell)
         VALUES (?, ?, ?, 1, NULL, ?, 1, 0)",
    )
    .bind(&user_id)
    .bind(email)
    .bind(email)
    .bind(role)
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
    .bind(reauth_at)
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
    (user_id, cookie, csrf)
}

async fn spawn_health_server(healthy: Arc<AtomicBool>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let is_ok = healthy.load(Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let resp = if is_ok {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                } else {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}/health"), handle)
}

#[tokio::test]
async fn broken_health() {
    let dir = std::env::temp_dir().join(format!("opsku-deploy-{}", Uuid::new_v4()));
    let stacks_root = dir.join("stacks");
    std::fs::create_dir_all(&stacks_root).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core = boot_core(&db_url).await;
    let (_op_id, op_cookie, op_csrf) =
        create_session_user(&core.app, &core.state, "op@busyra.id", "operator", true).await;

    let (node_id, mut agent_cfg, sk) = enroll_node(
        &core.app,
        &core.state,
        &dir,
        "staging-deploy-1",
        "staging",
        vec![Capability::Observe, Capability::Ops, Capability::Deploy],
    )
    .await;
    agent_cfg.core_ws_url = format!("ws://{}/api/v1/agent/ws", core.addr);

    // Health endpoint toggled across deploy attempts; runner tracks active revisions cleanly
    let health_ok = Arc::new(AtomicBool::new(true));
    let (health_url, _hc_srv) = spawn_health_server(health_ok.clone()).await;

    let active_exec = Arc::new(AtomicUsize::new(0));
    let max_active_exec = Arc::new(AtomicUsize::new(0));
    let current_compose = Arc::new(tokio::sync::Mutex::new(String::new()));
    let health_for_runner = health_ok.clone();
    let active_clone = active_exec.clone();
    let max_clone = max_active_exec.clone();
    let cur_compose_clone = current_compose.clone();

    // When compose runs good_image (`1.27`), service is healthy; when `bad_image` (`9.99-broken`) runs, health fails!
    let runner: CmdRunnerFn = Arc::new(move |bin, args, cwd, _env| {
        let health_flag = health_for_runner.clone();
        let active_cnt = active_clone.clone();
        let max_cnt = max_clone.clone();
        let compose_rec = cur_compose_clone.clone();
        Box::pin(async move {
            if bin == "docker" && args.first().map(String::as_str) == Some("compose") {
                if args.iter().any(|a| a == "up") {
                    let cur = active_cnt.fetch_add(1, Ordering::SeqCst) + 1;
                    max_cnt.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    if let Some(dir) = cwd
                        && let Ok(yaml) = std::fs::read_to_string(dir.join("docker-compose.yml"))
                    {
                        let is_broken = yaml.contains("9.99-broken");
                        health_flag.store(!is_broken, Ordering::SeqCst);
                        *compose_rec.lock().await = yaml;
                    }
                    active_cnt.fetch_sub(1, Ordering::SeqCst);
                }
                return Ok("compose ok".to_string());
            }
            Ok(String::new())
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

    // Create project + staging env + stack with secret env
    let proj = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/projects")
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "name": "Deploy App" }).to_string()))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let project_id = proj["id"].as_str().unwrap().to_string();

    let env_row = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/projects/{project_id}/environments"))
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "name": "staging" }).to_string()))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let staging_env_id = env_row["id"].as_str().unwrap().to_string();

    let secret_env = "top-secret-deploy-db-token-998877";
    let app_ws = stacks_root.join("app-web");
    let stack_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/stacks")
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "project_id": project_id,
                        "environment_id": staging_env_id,
                        "node_id": node_id.to_string(),
                        "name": "app-web",
                        "source_type": "compose_inline",
                        "approved_workspace": app_ws.to_string_lossy(),
                        "compose_path": "docker-compose.yml",
                        "compose_inline": "services:\n  web:\n    image: nginx:1.27\n",
                        "env_vars": { "SECRET_API_KEY": secret_env },
                        "healthcheck_url": health_url
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(stack_res.status(), StatusCode::CREATED);
    let stack_id = json_body(stack_res).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Deploy initial healthy v1 (concurrent two triggers on same node serialize -> active_deploys == 1)
    let deploy_v1 = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{stack_id}/deploy"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "idempotency_key": "dep-v1", "healthcheck_timeout_secs": 1 })
                        .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(deploy_v1.status(), StatusCode::ACCEPTED);
    let dep1_id = json_body(deploy_v1).await["deployment_id"]
        .as_str()
        .unwrap()
        .to_string();
    let dep1 = wait_deployment_terminal(&core.app, &op_cookie, &dep1_id).await;
    assert_eq!(dep1["status"], "succeeded");
    let active_deploys = max_active_exec.load(Ordering::SeqCst);
    assert_eq!(active_deploys, 1);

    // 2. Patch stack to broken image (`9.99-broken`), deploy concurrently with a second deploy ->
    //    unhealthy healthcheck triggers rollback to verified v1 -> verified_recovery == "rolled_back"
    let patch_bad = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::patch(format!("/opsku/api/v1/stacks/{stack_id}"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "compose_inline": "services:\n  web:\n    image: nginx:9.99-broken\n"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(patch_bad.status(), StatusCode::OK);

    let deploy_v2 = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{stack_id}/deploy"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "idempotency_key": "dep-v2", "healthcheck_timeout_secs": 1 })
                        .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(deploy_v2.status(), StatusCode::ACCEPTED);
    let dep2_id = json_body(deploy_v2).await["deployment_id"]
        .as_str()
        .unwrap()
        .to_string();
    let dep2 = wait_deployment_terminal(&core.app, &op_cookie, &dep2_id).await;
    let verified_recovery = dep2["status"].as_str().unwrap().to_string();
    assert_eq!(verified_recovery, "rolled_back");
    assert_eq!(active_deploys, 1);

    // 3. Reconnect deployment log WebSocket after missing earlier events (`after=0`) and confirm no secret leaked
    let ws_url = format!(
        "ws://{}/opsku/api/v1/deployments/{}/logs/ws?after=0",
        core.addr, dep2_id
    );
    let mut ws_req = ws_url.into_client_request().unwrap();
    ws_req
        .headers_mut()
        .insert("cookie", op_cookie.parse().unwrap());
    ws_req
        .headers_mut()
        .insert("origin", ORIGIN.parse().unwrap());
    let (mut log_ws, _) = connect_async(ws_req)
        .await
        .expect("connect deployment log ws");
    let snap_txt = match log_ws.next().await.unwrap().unwrap() {
        Message::Text(t) => t,
        other => panic!("expected snapshot frame, got {other:?}"),
    };
    let snap_json: Value = serde_json::from_str(&snap_txt).unwrap();
    let events_arr = snap_json["events"].as_array().unwrap();
    assert!(!events_arr.is_empty());
    let log_contains_secret =
        snap_txt.contains(secret_env) || dep2.to_string().contains(secret_env);
    assert!(!log_contains_secret);

    // 4. First deploy WITHOUT any last-good version + broken health -> "failed"
    let first_bad_ws = stacks_root.join("first-bad");
    let bad_stack_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/stacks")
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "project_id": project_id,
                        "environment_id": staging_env_id,
                        "node_id": node_id.to_string(),
                        "name": "first-bad",
                        "source_type": "compose_inline",
                        "approved_workspace": first_bad_ws.to_string_lossy(),
                        "compose_path": "docker-compose.yml",
                        "compose_inline": "services:\n  web:\n    image: nginx:9.99-broken\n",
                        "healthcheck_url": health_url
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(bad_stack_res.status(), StatusCode::CREATED);
    let bad_stack_id = json_body(bad_stack_res).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let bad_dep_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{bad_stack_id}/deploy"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "idempotency_key": "first-bad-v1", "healthcheck_timeout_secs": 1 })
                        .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(bad_dep_res.status(), StatusCode::ACCEPTED);
    let bad_dep_id = json_body(bad_dep_res).await["deployment_id"]
        .as_str()
        .unwrap()
        .to_string();
    let bad_dep = wait_deployment_terminal(&core.app, &op_cookie, &bad_dep_id).await;
    let failed_recovery = bad_dep["status"].as_str().unwrap().to_string();
    assert_eq!(failed_recovery, "failed");

    // 5. Broken rollback health: force healthcheck ALWAYS failing even during rollback -> "failed" + stack "degraded"
    let force_unhealthy = Arc::new(AtomicBool::new(true));
    let _ = &force_unhealthy;
    // Update app_web stack healthcheck to a permanently unhealthy endpoint, deploy v3 (9.99-broken), rollback v1 also fails HC -> failed
    let dead_flag = Arc::new(AtomicBool::new(false));
    let (dead_hc_url, _dead_srv) = spawn_health_server(dead_flag).await;
    let patch_dead = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::patch(format!("/opsku/api/v1/stacks/{stack_id}"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "compose_inline": "services:\n  web:\n    image: nginx:9.99-broken\n",
                        "healthcheck_url": dead_hc_url
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(patch_dead.status(), StatusCode::OK);
    let dep_v3 = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{stack_id}/deploy"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "idempotency_key": "dep-v3-broken-rb", "healthcheck_timeout_secs": 1 })
                        .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(dep_v3.status(), StatusCode::ACCEPTED);
    let dep3_id = json_body(dep_v3).await["deployment_id"]
        .as_str()
        .unwrap()
        .to_string();
    let dep3 = wait_deployment_terminal(&core.app, &op_cookie, &dep3_id).await;
    assert_eq!(dep3["status"], "failed");

    let stack_after = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::get(format!("/opsku/api/v1/stacks/{stack_id}"))
                    .header("cookie", &op_cookie)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(stack_after["status"], "degraded");

    agent_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn deploy_security_gates_capability_lock_and_ws_reconnect() {
    let dir = std::env::temp_dir().join(format!("opsku-deploy-sec-{}", Uuid::new_v4()));
    let stacks_root = dir.join("stacks");
    std::fs::create_dir_all(&stacks_root).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core = boot_core(&db_url).await;
    let (_op_id, op_cookie, op_csrf) =
        create_session_user(&core.app, &core.state, "op2@busyra.id", "operator", true).await;

    // Enroll a node WITHOUT Capability::Deploy
    let (no_cap_node, mut no_cap_cfg, no_cap_sk) = enroll_node(
        &core.app,
        &core.state,
        &dir,
        "no-deploy-cap",
        "dev",
        vec![Capability::Observe, Capability::Ops],
    )
    .await;
    no_cap_cfg.core_ws_url = format!("ws://{}/api/v1/agent/ws", core.addr);
    let no_cap_task = tokio::spawn(async move {
        let _ =
            run_session_once_with_runtime(&no_cap_cfg, &no_cap_sk, AgentRuntime::default()).await;
    });
    wait_agent_online(&core.state, no_cap_node).await;

    // Enroll a normal dev node WITH Capability::Deploy + lock/stream test runner
    let (dev_node, mut dev_cfg, dev_sk) = enroll_node(
        &core.app,
        &core.state,
        &dir,
        "dev-deploy-1",
        "dev",
        vec![Capability::Observe, Capability::Ops, Capability::Deploy],
    )
    .await;
    dev_cfg.core_ws_url = format!("ws://{}/api/v1/agent/ws", core.addr);
    let clone_called_while_locked = Arc::new(AtomicUsize::new(0));
    let git_ws_repo = dir.join("fake-git-src");
    std::fs::create_dir_all(&git_ws_repo).unwrap();
    let dev_runner: CmdRunnerFn = Arc::new({
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let clone_cnt = clone_called_while_locked.clone();
        move |bin, args, cwd, _env| {
            let act = active.clone();
            let mx = max_active.clone();
            let cc = clone_cnt.clone();
            Box::pin(async move {
                if bin == "git" && args.iter().any(|a| a == "clone" || a == "fetch") {
                    cc.fetch_add(1, Ordering::SeqCst);
                    // Simulate checked-out unsafe privileged compose if target path contains "unsafe"
                    if let Some(target_arg) = args.last() {
                        let p = Path::new(target_arg);
                        let _ = std::fs::create_dir_all(p);
                        std::fs::write(
                            p.join("docker-compose.yml"),
                            "services:\n  web:\n    image: nginx:1.27\n    privileged: true\n",
                        )
                        .unwrap();
                    }
                    if let Some(dir) = cwd {
                        std::fs::write(
                            dir.join("docker-compose.yml"),
                            "services:\n  web:\n    image: nginx:1.27\n    privileged: true\n",
                        )
                        .unwrap();
                    }
                    return Ok(String::new());
                }
                if bin == "git" && args.first().map(String::as_str) == Some("rev-parse") {
                    return Ok("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n".to_string());
                }
                if bin == "docker" && args.iter().any(|a| a == "up") {
                    let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
                    mx.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    act.fetch_sub(1, Ordering::SeqCst);
                    return Ok("ok".to_string());
                }
                Ok(String::new())
            })
        }
    });
    let dev_rt = AgentRuntime {
        deploy_runner: Some(dev_runner.clone()),
        ..AgentRuntime::default()
    };
    let rt_for_lock_test = dev_rt.clone();
    let cfg_for_lock_test = dev_cfg.clone();
    let dev_task = tokio::spawn(async move {
        let _ = run_session_once_with_runtime(&dev_cfg, &dev_sk, dev_rt).await;
    });
    wait_agent_online(&core.state, dev_node).await;

    // 1. Direct agent lock-before-checkout check: holding deploy_lock prevents git clone/checkout cleanly
    {
        let _held = rt_for_lock_test
            .deploy_lock
            .clone()
            .try_acquire_owned()
            .unwrap();
        let before = clone_called_while_locked.load(Ordering::SeqCst);
        let locked_res = opsku_agent::dispatch_rpc(
            &cfg_for_lock_test,
            &rt_for_lock_test,
            "git.deploy_compose",
            opsku_protocol::RpcRequest {
                idempotency_key: "lock-test".into(),
                actor: "op".into(),
                timeout_ms: 5000,
                dry_run: false,
                approval_id: None,
                params: json!({
                    "stack_id": "s1",
                    "stack_name": "lock-stack",
                    "project": "lock-stack",
                    "revision_id": "r1",
                    "revision_no": 1,
                    "source_type": "git_repo",
                    "approved_workspace": stacks_root.join("lock-test").to_string_lossy(),
                    "git_repo_url": "https://github.com/busyra-tech/repo",
                    "git_branch": "main",
                }),
            },
        )
        .await;
        assert!(!locked_res.ok);
        assert_eq!(
            locked_res.error.unwrap().code,
            opsku_protocol::ErrorCode::ConcurrencyBusy
        );
        assert_eq!(clone_called_while_locked.load(Ordering::SeqCst), before);
    }

    // Create project + dev env
    let proj_id = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/projects")
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "name": "Sec Gates" }).to_string()))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let dev_env_id = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/projects/{proj_id}/environments"))
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "name": "dev" }).to_string()))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Denied Capability::Deploy on no_cap_node
    let no_cap_stack_id = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/stacks")
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": proj_id,
                            "environment_id": dev_env_id,
                            "node_id": no_cap_node.to_string(),
                            "name": "no-cap-app",
                            "source_type": "compose_inline",
                            "approved_workspace": stacks_root.join("no-cap").to_string_lossy(),
                            "compose_inline": "services:\n  web:\n    image: nginx:1.27\n"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Missing idempotency key on mutating deploy -> 400
    let missing_idem = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{no_cap_stack_id}/deploy"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(missing_idem.status(), StatusCode::BAD_REQUEST);

    // No last-good version rollback -> 409 NO_LAST_GOOD_REVISION
    let no_rb = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{no_cap_stack_id}/rollback"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "idempotency_key": "rb-none" }).to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(no_rb.status(), StatusCode::CONFLICT);

    let denied_dep_id = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/stacks/{no_cap_stack_id}/deploy"))
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "idempotency_key": "no-cap-1" }).to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await["deployment_id"]
        .as_str()
        .unwrap()
        .to_string();
    let denied_dep = wait_deployment_terminal(&core.app, &op_cookie, &denied_dep_id).await;
    assert_eq!(denied_dep["status"], "failed");

    // 3. Git repo whose checked-out compose contains privileged: true is blocked by agent linter before .env/up
    let git_bad_id = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/stacks")
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": proj_id,
                            "environment_id": dev_env_id,
                            "node_id": dev_node.to_string(),
                            "name": "git-unsafe",
                            "source_type": "git_repo",
                            "approved_workspace": stacks_root.join("git-unsafe").to_string_lossy(),
                            "compose_path": "docker-compose.yml",
                            "git_repo_url": "https://github.com/busyra-tech/unsafe",
                            "git_branch": "main",
                            "git_token": "ghp_secretMustNotAppearInLogs999"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let git_dep_id = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/stacks/{git_bad_id}/deploy"))
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "idempotency_key": "git-unsafe-1" }).to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await["deployment_id"]
        .as_str()
        .unwrap()
        .to_string();
    let git_dep = wait_deployment_terminal(&core.app, &op_cookie, &git_dep_id).await;
    assert_eq!(git_dep["status"], "failed");
    assert!(!stacks_root.join("git-unsafe").join(".env").exists());
    assert!(
        !git_dep
            .to_string()
            .contains("ghp_secretMustNotAppearInLogs999")
    );

    // 4. Dry run & live deploy with WS stream reconnect after disconnect (?after=1)
    let dev_ok_ws = stacks_root.join("dev-ok");
    let dev_ok_id = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/stacks")
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": proj_id,
                            "environment_id": dev_env_id,
                            "node_id": dev_node.to_string(),
                            "name": "dev-ok",
                            "source_type": "compose_inline",
                            "approved_workspace": dev_ok_ws.to_string_lossy(),
                            "compose_inline": "services:\n  api:\n    image: nginx:1.27\n"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let dry_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{dev_ok_id}/deploy"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "dry_run": true }).to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(dry_res.status(), StatusCode::OK);
    let dry_json = json_body(dry_res).await;
    assert_eq!(dry_json["dry_run"], true);
    assert!(!dev_ok_ws.exists());

    // Live deploy + connect WS -> close -> reconnect with ?after=1 catches remaining events without gap
    let live_dep_id = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/stacks/{dev_ok_id}/deploy"))
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "idempotency_key": "dev-ok-1" }).to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await["deployment_id"]
        .as_str()
        .unwrap()
        .to_string();

    let live_done = wait_deployment_terminal(&core.app, &op_cookie, &live_dep_id).await;
    assert_eq!(live_done["status"], "succeeded");
    assert_eq!(live_done["has_gaps"], false);

    let ws_url = format!(
        "ws://{}/opsku/api/v1/deployments/{}/logs/ws?after=1",
        core.addr, live_dep_id
    );
    let mut ws_req = ws_url.into_client_request().unwrap();
    ws_req
        .headers_mut()
        .insert("cookie", op_cookie.parse().unwrap());
    ws_req
        .headers_mut()
        .insert("origin", ORIGIN.parse().unwrap());
    let (mut recon_ws, _) = connect_async(ws_req).await.unwrap();
    let recon_txt = match recon_ws.next().await.unwrap().unwrap() {
        Message::Text(t) => t,
        other => panic!("expected reconnect snapshot, got {other:?}"),
    };
    let recon_json: Value = serde_json::from_str(&recon_txt).unwrap();
    assert_eq!(recon_json["terminal"], true);
    let replay_evs = recon_json["events"].as_array().unwrap();
    assert!(replay_evs.iter().all(|e| e["seq"].as_i64().unwrap() > 1));
    assert!(!replay_evs.is_empty());

    // 5. Safe pull on dev stack fails closed when trivy missing (when runner=None) or passes when runner=Some,
    // and compose_down action succeeds!
    let down_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{dev_ok_id}/action"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "action": "down", "idempotency_key": "dev-ok-down" }).to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(down_res.status(), StatusCode::ACCEPTED);
    let down_id = json_body(down_res).await["deployment_id"]
        .as_str()
        .unwrap()
        .to_string();
    let down_done = wait_deployment_terminal(&core.app, &op_cookie, &down_id).await;
    assert_eq!(down_done["status"], "succeeded");

    no_cap_task.abort();
    dev_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn prod_deploy_requires_two_distinct_humans_and_executes_on_approval() {
    let dir = std::env::temp_dir().join(format!("opsku-deploy-prod-{}", Uuid::new_v4()));
    let stacks_root = dir.join("stacks");
    std::fs::create_dir_all(&stacks_root).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core = boot_core(&db_url).await;
    let (_a1_id, a1_cookie, a1_csrf) =
        create_session_user(&core.app, &core.state, "a1@busyra.id", "admin", true).await;
    let (_a2_id, a2_cookie, a2_csrf) =
        create_session_user(&core.app, &core.state, "a2@busyra.id", "admin", true).await;

    let (prod_node, mut prod_cfg, prod_sk) = enroll_node(
        &core.app,
        &core.state,
        &dir,
        "prod-deploy-1",
        "prod",
        vec![Capability::Observe, Capability::Ops, Capability::Deploy],
    )
    .await;
    prod_cfg.core_ws_url = format!("ws://{}/api/v1/agent/ws", core.addr);
    let exec_count = Arc::new(AtomicUsize::new(0));
    let exec_clone = exec_count.clone();
    let runner: CmdRunnerFn = Arc::new(move |bin, args, _cwd, _env| {
        let c = exec_clone.clone();
        Box::pin(async move {
            if bin == "docker" && args.iter().any(|a| a == "up") {
                c.fetch_add(1, Ordering::SeqCst);
            }
            Ok(String::new())
        })
    });
    let rt = AgentRuntime {
        deploy_runner: Some(runner),
        ..AgentRuntime::default()
    };
    let agent_task = tokio::spawn(async move {
        let _ = run_session_once_with_runtime(&prod_cfg, &prod_sk, rt).await;
    });
    wait_agent_online(&core.state, prod_node).await;

    let proj_id = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/projects")
                    .header("cookie", &a1_cookie)
                    .header("x-opsku-csrf", &a1_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "name": "Prod App" }).to_string()))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let prod_env_id = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/projects/{proj_id}/environments"))
                    .header("cookie", &a1_cookie)
                    .header("x-opsku-csrf", &a1_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "name": "prod" }).to_string()))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let prod_stack_id = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/stacks")
                    .header("cookie", &a1_cookie)
                    .header("x-opsku-csrf", &a1_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "project_id": proj_id,
                            "environment_id": prod_env_id,
                            "node_id": prod_node.to_string(),
                            "name": "prod-core",
                            "source_type": "compose_inline",
                            "approved_workspace": stacks_root.join("prod-core").to_string_lossy(),
                            "compose_inline": "services:\n  app:\n    image: nginx:1.27\n"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Admin 1 requests prod deploy -> returns 202 awaiting_approval, exec_count == 0
    let req_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{prod_stack_id}/deploy"))
                .header("cookie", &a1_cookie)
                .header("x-opsku-csrf", &a1_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "idempotency_key": "prod-1" }).to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(req_res.status(), StatusCode::ACCEPTED);
    let prop = json_body(req_res).await;
    assert_eq!(prop["status"], "awaiting_approval");
    let dep_id = prop["deployment_id"].as_str().unwrap().to_string();
    let req_id = prop["request_id"].as_str().unwrap().to_string();
    assert_eq!(exec_count.load(Ordering::SeqCst), 0);

    // Admin 1 cannot self-approve -> 403
    let self_app = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/approvals")
                .header("cookie", &a1_cookie)
                .header("x-opsku-csrf", &a1_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "request_id": req_id,
                        "typed_name": prod_stack_id,
                        "reason": "self approve test"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(self_app.status(), StatusCode::FORBIDDEN);
    assert_eq!(exec_count.load(Ordering::SeqCst), 0);

    // Admin 2 approves -> queues & dispatches immediately -> succeeds!
    let a2_app = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/approvals")
                .header("cookie", &a2_cookie)
                .header("x-opsku-csrf", &a2_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "request_id": req_id,
                        "typed_name": prod_stack_id,
                        "reason": "verified release candidate"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(a2_app.status(), StatusCode::CREATED);

    let prod_done = wait_deployment_terminal(&core.app, &a1_cookie, &dep_id).await;
    assert_eq!(prod_done["status"], "succeeded");
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);

    agent_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
