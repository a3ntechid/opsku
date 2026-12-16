use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use opsku_agent::{AgentConfig, AgentRuntime, deploy::CmdRunnerFn, run_session_once_with_runtime};
use opsku_core::{AppState, build_router_with_base, init_db, jobs};
use opsku_protocol::Capability;
use serde_json::{Value, json};
use sqlx::Row;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://busyratech.web.id";
const ADMIN_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";
const SIGNING_KEY: &str = "opsku-backups-test-signing-key-0123456789";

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

async fn wait_job_terminal(state: &AppState, job_id: &str) -> Value {
    for _ in 0..80 {
        let row = sqlx::query(
            "SELECT status, error_code, error_message, result_json FROM jobs WHERE id = ?",
        )
        .bind(job_id)
        .fetch_one(&state.db)
        .await
        .unwrap();
        let status: String = row.get("status");
        if matches!(
            status.as_str(),
            "succeeded" | "failed" | "rolled_back" | "cancelled"
        ) {
            return json!({
                "status": status,
                "error_code": row.get::<Option<String>, _>("error_code"),
                "error_message": row.get::<Option<String>, _>("error_message"),
                "result": row.get::<Option<String>, _>("result_json").and_then(|s| serde_json::from_str::<Value>(&s).ok()),
            });
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("job {job_id} did not reach terminal state");
}

async fn spawn_mock_s3() -> (
    String,
    Arc<Mutex<HashMap<String, Vec<u8>>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let store_srv = store.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = store_srv.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end;
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let hdr_txt = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let first_line = hdr_txt.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_path = parts.next().unwrap_or("/");
                let path = raw_path.split('?').next().unwrap_or("/").to_string();

                let content_len: usize = hdr_txt
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() - header_end < content_len {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();

                if method == "PUT" {
                    st.lock().await.insert(path.clone(), body);
                    let resp = "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nx-amz-version-id: ver-1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "GET" {
                    let data = st.lock().await.get(&path).cloned();
                    match data {
                        Some(bytes) => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&bytes).await;
                        }
                        None => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                }
            });
        }
    });

    (format!("http://{addr}"), store, handle)
}

#[tokio::test]
async fn restore_uses_owned_artifact() {
    let dir = std::env::temp_dir().join(format!("opsku-backups-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core = boot_core(&db_url).await;
    let (_op_id, op_cookie, op_csrf) =
        create_session_user(&core.app, &core.state, "dba@busyra.id", "operator", true).await;

    let (node_id, mut agent_cfg, sk) = enroll_node(&core.app, &dir, "db-node-1", "staging").await;
    agent_cfg.core_ws_url = format!("ws://{}/api/v1/agent/ws", core.addr);

    let (s3_endpoint, _s3_store, _s3_srv) = spawn_mock_s3().await;

    // Stateful simulated Postgres + Redis engine backed by real local files + real gzip/SHA-256
    let sentinel_state: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let mutate_writes = Arc::new(AtomicUsize::new(0));
    let fail_pre_snapshot = Arc::new(AtomicBool::new(false));
    let fail_restore_exec = Arc::new(AtomicBool::new(false));
    let redis_aof_map: Arc<Mutex<HashMap<String, bool>>> = Arc::new(Mutex::new(HashMap::new()));

    let sentinel_r = sentinel_state.clone();
    let writes_r = mutate_writes.clone();
    let pre_fail_r = fail_pre_snapshot.clone();
    let rest_fail_r = fail_restore_exec.clone();
    let aof_r = redis_aof_map.clone();

    let runner: CmdRunnerFn = Arc::new(move |bin, args, _cwd, env| {
        let sent = sentinel_r.clone();
        let wcnt = writes_r.clone();
        let pre_f = pre_fail_r.clone();
        let rst_f = rest_fail_r.clone();
        let aofs = aof_r.clone();
        Box::pin(async move {
            // Ensure no raw password ever passed on CLI args!
            for a in &args {
                assert!(
                    !a.contains("sup3rSecretDbPass"),
                    "CLI arg leaked password: {a}"
                );
            }
            if bin == "docker" {
                let sub = args.first().map(String::as_str).unwrap_or("");
                if sub == "run" {
                    // Assert loopback binding strictly
                    assert!(
                        args.windows(2)
                            .any(|w| w[0] == "-p" && w[1].starts_with("127.0.0.1:")),
                        "expected loopback port bind in {args:?}"
                    );
                    if let Some(name) = args
                        .windows(2)
                        .find(|w| w[0] == "--name")
                        .map(|w| w[1].clone())
                    {
                        let aof = env
                            .iter()
                            .any(|(k, v)| k == "OPSKU_REDIS_AOF" && v == "yes");
                        aofs.lock().await.insert(name.clone(), aof);
                        sent.lock()
                            .await
                            .insert(name, "original-sentinel-v1".into());
                    }
                    return Ok("container-created".to_string());
                }
                if sub == "exec" {
                    let joined = args.join(" ");
                    let cname = args
                        .iter()
                        .skip(1)
                        .find(|a| {
                            !a.starts_with('-')
                                && *a != "pg_dump"
                                && *a != "psql"
                                && *a != "mysqldump"
                                && *a != "mysql"
                                && *a != "redis-cli"
                        })
                        .cloned()
                        .unwrap_or_default();
                    if joined.contains("pg_dump") || joined.contains("mysqldump") {
                        if pre_f.load(Ordering::SeqCst) {
                            return Err(opsku_protocol::RpcResponse::failure(
                                opsku_protocol::ErrorCode::InternalError,
                                "simulated pre-snapshot dump error",
                                false,
                            ));
                        }
                        let cur = sent
                            .lock()
                            .await
                            .get(&cname)
                            .cloned()
                            .unwrap_or_else(|| "original".into());
                        return Ok(format!("-- SQL DUMP\nSENTINEL={cur}\n"));
                    }
                    if joined.contains("psql") && !joined.contains("SELECT") {
                        if rst_f.load(Ordering::SeqCst) {
                            wcnt.fetch_add(1, Ordering::SeqCst);
                            return Err(opsku_protocol::RpcResponse::failure(
                                opsku_protocol::ErrorCode::InternalError,
                                "simulated interrupted sql restore",
                                false,
                            ));
                        }
                        wcnt.fetch_add(1, Ordering::SeqCst);
                        if let Some(dump_txt) = env
                            .iter()
                            .find(|(k, _)| k == "OPSKU_STDIN_PREVIEW")
                            .map(|(_, v)| v.clone())
                            && let Some(val) =
                                dump_txt.lines().find_map(|l| l.strip_prefix("SENTINEL="))
                        {
                            sent.lock().await.insert(cname, val.to_string());
                        }
                        return Ok("RESTORED".into());
                    }
                    if joined.contains("SELECT") {
                        let val = sent.lock().await.get(&cname).cloned().unwrap_or_default();
                        return Ok(val);
                    }
                    if joined.contains("redis-cli") && joined.contains("appendonly") {
                        let aof = aofs.lock().await.get(&cname).copied().unwrap_or(false);
                        return Ok(if aof {
                            "appendonly\nyes\n".into()
                        } else {
                            "appendonly\nno\n".into()
                        });
                    }
                }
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

    // 1. Provision two managed Postgres databases DB1 & DB2 on loopback ports 5432 & 5433
    let db1_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/databases")
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "node_id": node_id.to_string(),
                        "name": "orders-pg",
                        "engine": "postgres",
                        "version": "17-alpine",
                        "port": 5432,
                        "database_name": "orders",
                        "username": "opsku",
                        "idempotency_key": "prov-db1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(db1_res.status(), StatusCode::CREATED);
    let db1 = json_body(db1_res).await;
    assert_eq!(db1["host"], "127.0.0.1");
    let db1_id = db1["database_id"].as_str().unwrap().to_string();
    let db1_container = db1["container_name"].as_str().unwrap().to_string();
    assert_eq!(
        wait_job_terminal(&core.state, db1["job_id"].as_str().unwrap()).await["status"],
        "succeeded"
    );

    // Port collision on same node rejected 409 Conflict
    let port_coll = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/databases")
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "node_id": node_id.to_string(),
                        "name": "other-pg",
                        "engine": "postgres",
                        "version": "17-alpine",
                        "port": 5432,
                        "idempotency_key": "prov-coll"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(port_coll.status(), StatusCode::CONFLICT);

    let db2_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/databases")
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "node_id": node_id.to_string(),
                        "name": "billing-pg",
                        "engine": "postgres",
                        "version": "17-alpine",
                        "port": 5433,
                        "database_name": "billing",
                        "username": "opsku",
                        "idempotency_key": "prov-db2"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(db2_res.status(), StatusCode::CREATED);
    let db2 = json_body(db2_res).await;
    let db2_id = db2["database_id"].as_str().unwrap().to_string();
    assert_eq!(
        wait_job_terminal(&core.state, db2["job_id"].as_str().unwrap()).await["status"],
        "succeeded"
    );

    // 2. Backup DB1 (verified gzip + SHA-256 + S3 mock upload)
    let original = "original-sentinel-v1".to_string();
    let bak_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/databases/{db1_id}/backup-now"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "idempotency_key": "bak-db1-1",
                        "s3": {
                            "endpoint": s3_endpoint,
                            "bucket": "opsku-backups",
                            "region": "auto",
                            "access_key_id": "test-ak",
                            "secret_access_key": "test-secret-do-not-leak"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(bak_res.status(), StatusCode::ACCEPTED);
    let bak_job_id = json_body(bak_res).await["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        wait_job_terminal(&core.state, &bak_job_id).await["status"],
        "succeeded"
    );

    let arts_json = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::get(format!("/opsku/api/v1/databases/{db1_id}/artifacts"))
                    .header("cookie", &op_cookie)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert!(!arts_json.to_string().contains("test-secret-do-not-leak"));
    let db1_art_id = arts_json["artifacts"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let local_archive_path = arts_json["artifacts"][0]["local_path"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Ownership enforcement: restoring DB1's artifact onto DB2 MUST return 403 Forbidden!
    let wrong_owner_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/databases/{db2_id}/restore"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "artifact_id": db1_art_id,
                        "idempotency_key": "rst-wrong-owner"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    let wrong_owner = wrong_owner_res.status().as_u16();
    assert_eq!(wrong_owner, 403);

    // 4. Tamper test: corrupt backup archive on disk BEFORE restore -> tamper_writes == 0!
    let orig_bytes = std::fs::read(&local_archive_path).unwrap();
    let mut tampered = orig_bytes.clone();
    tampered[0] ^= 0xff;
    std::fs::write(&local_archive_path, &tampered).unwrap();

    let writes_before_tamper = mutate_writes.load(Ordering::SeqCst);
    let tamper_rst = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/databases/{db1_id}/restore"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "artifact_id": db1_art_id,
                        "idempotency_key": "rst-tamper"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(tamper_rst.status(), StatusCode::ACCEPTED);
    let tamper_job_id = json_body(tamper_rst).await["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        wait_job_terminal(&core.state, &tamper_job_id).await["status"],
        "failed"
    );
    let tamper_writes = mutate_writes.load(Ordering::SeqCst) - writes_before_tamper;
    assert_eq!(tamper_writes, 0);

    // Restore valid archive bytes, reset restore block if blocked (reconcile/unblock in DB for next step test)
    std::fs::write(&local_archive_path, &orig_bytes).unwrap();
    sqlx::query(
        "UPDATE managed_databases SET status = 'running', blocked_reason = NULL WHERE id = ?",
    )
    .bind(&db1_id)
    .execute(&core.state.db)
    .await
    .unwrap();

    // 5. Pre-snapshot failure -> aborts BEFORE mutating target (pre_snapshot_failure_writes == 0)
    fail_pre_snapshot.store(true, Ordering::SeqCst);
    let writes_before_pre = mutate_writes.load(Ordering::SeqCst);
    let pre_fail_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/databases/{db1_id}/restore"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "artifact_id": db1_art_id,
                        "idempotency_key": "rst-pre-fail"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(pre_fail_res.status(), StatusCode::ACCEPTED);
    let pre_fail_job = json_body(pre_fail_res).await["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        wait_job_terminal(&core.state, &pre_fail_job).await["status"],
        "failed"
    );
    let pre_snapshot_failure_writes = mutate_writes.load(Ordering::SeqCst) - writes_before_pre;
    assert_eq!(pre_snapshot_failure_writes, 0);
    fail_pre_snapshot.store(false, Ordering::SeqCst);

    // 6. While DB is restore_blocked (or in-flight interrupted restore), duplicate restore MUST be blocked!
    let writes_before_dup = mutate_writes.load(Ordering::SeqCst);
    let dup_blocked = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/databases/{db1_id}/restore"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "artifact_id": db1_art_id,
                        "idempotency_key": "rst-dup-blocked"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(dup_blocked.status(), StatusCode::CONFLICT);
    let duplicate_restores = mutate_writes.load(Ordering::SeqCst) - writes_before_dup;
    assert_eq!(duplicate_restores, 0);

    // Unblock DB explicitly, mutate target state to simulate drift, run valid owned restore & verify sentinel!
    sqlx::query(
        "UPDATE managed_databases SET status = 'running', blocked_reason = NULL WHERE id = ?",
    )
    .bind(&db1_id)
    .execute(&core.state.db)
    .await
    .unwrap();
    sentinel_state
        .lock()
        .await
        .insert(db1_container.clone(), "corrupted-drift".to_string());

    let ok_rst = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/databases/{db1_id}/restore"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "artifact_id": db1_art_id,
                        "idempotency_key": "rst-ok-1",
                        "sentinel_query": "SELECT sentinel FROM meta;",
                        "expected_sentinel_value": original
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(ok_rst.status(), StatusCode::ACCEPTED);
    let ok_rst_job = json_body(ok_rst).await["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ok_term = wait_job_terminal(&core.state, &ok_rst_job).await;
    assert_eq!(ok_term["status"], "succeeded");
    let restored_sentinel = sentinel_state
        .lock()
        .await
        .get(&db1_container)
        .cloned()
        .unwrap_or_default();
    assert_eq!(restored_sentinel, original);

    agent_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn backfill_quarantines_invalid_schedules_and_due_recovery_on_restart() {
    let dir = std::env::temp_dir().join(format!("opsku-backfill-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core = boot_core(&db_url).await;
    let (_op_id, op_cookie, op_csrf) =
        create_session_user(&core.app, &core.state, "sched@busyra.id", "operator", true).await;
    let (node_id, mut agent_cfg, sk) =
        enroll_node(&core.app, &dir, "sched-node-1", "staging").await;
    agent_cfg.core_ws_url = format!("ws://{}/api/v1/agent/ws", core.addr);

    let data_dir = dir.join("app-data");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(data_dir.join("hello.txt"), "sched-v1").unwrap();

    let agent_task = tokio::spawn(async move {
        let _ = run_session_once_with_runtime(&agent_cfg, &sk, AgentRuntime::default()).await;
    });
    wait_agent_online(&core.state, node_id).await;

    let past_due = Utc::now().timestamp() - 600;
    let past_rfc = chrono::DateTime::<Utc>::from_timestamp(past_due, 0)
        .unwrap()
        .to_rfc3339();
    let valid_sched_id = Uuid::new_v4().to_string();
    let invalid_sched_id = Uuid::new_v4().to_string();

    // Seed legacy plaintext schedules BEFORE upgrade backfill
    sqlx::query(
        "INSERT INTO backup_schedules (
            id, node_id, name, interval_secs, params_json, backfill_status, next_due_unix, enabled, next_run_at, created_at
         ) VALUES (?, ?, 'legacy-dir', 600, ?, 'pending', ?, 1, ?, ?)",
    )
    .bind(&valid_sched_id)
    .bind(node_id.to_string())
    .bind(
        json!({
            "engine": "directory",
            "target": data_dir.to_string_lossy(),
            "output_dir": "auto",
            "db_password": "legacySecretPassword123",
            "api_token": "legacySecretToken123"
        })
        .to_string(),
    )
    .bind(past_due)
    .bind(&past_rfc)
    .bind(&past_rfc)
    .execute(&core.state.db)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO backup_schedules (
            id, node_id, name, interval_secs, params_json, backfill_status, next_due_unix, enabled, next_run_at, created_at
         ) VALUES (?, ?, 'legacy-bad', 600, ?, 'pending', ?, 1, ?, ?)",
    )
    .bind(&invalid_sched_id)
    .bind(node_id.to_string())
    .bind(
        json!({
            "engine": "directory",
            "target": "../etc/shadow",
            "output_dir": "auto",
            "db_password": "neverLeakQuarantinedSecret"
        })
        .to_string(),
    )
    .bind(past_due)
    .bind(&past_rfc)
    .bind(&past_rfc)
    .execute(&core.state.db)
    .await
    .unwrap();

    // Boot catch-up runs backfill + claims due occurrence exactly once
    let claimed_first = opsku_core::backups::run_due_schedules(&core.state).await;
    assert_eq!(claimed_first, 1);

    // Second immediate tick (or restart) MUST claim 0 duplicate due slots
    let claimed_second = opsku_core::backups::run_due_schedules(&core.state).await;
    assert_eq!(claimed_second, 0);

    // Check valid schedule was encrypted & sanitized, invalid was quarantined cleanly
    let valid_row = sqlx::query(
        "SELECT backfill_status, params_json, params_enc, enabled FROM backup_schedules WHERE id = ?",
    )
    .bind(&valid_sched_id)
    .fetch_one(&core.state.db)
    .await
    .unwrap();
    assert_eq!(valid_row.get::<String, _>("backfill_status"), "done");
    assert!(valid_row.get::<Option<String>, _>("params_enc").is_some());
    let valid_pj = valid_row.get::<String, _>("params_json");
    assert!(!valid_pj.contains("legacySecretPassword123"));
    assert!(!valid_pj.contains("legacySecretToken123"));
    assert!(valid_pj.contains("[REDACTED]"));

    let invalid_row = sqlx::query(
        "SELECT backfill_status, enabled, quarantine_reason FROM backup_schedules WHERE id = ?",
    )
    .bind(&invalid_sched_id)
    .fetch_one(&core.state.db)
    .await
    .unwrap();
    assert_eq!(
        invalid_row.get::<String, _>("backfill_status"),
        "quarantined"
    );
    assert_eq!(invalid_row.get::<i64, _>("enabled"), 0);
    assert!(
        invalid_row
            .get::<Option<String>, _>("quarantine_reason")
            .is_some()
    );

    // Audit event recorded cleanly with zero secrets leaked
    let q_audit: Option<String> = sqlx::query_scalar(
        "SELECT metadata_json FROM audit_logs WHERE action = 'backup.schedule.quarantined' ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(&core.state.db)
    .await
    .unwrap();
    let q_details = q_audit.expect("quarantine audit event");
    assert!(q_details.contains(&invalid_sched_id));
    assert!(!q_details.contains("neverLeakQuarantinedSecret"));

    // Due run job finishes & creates verified artifact
    let run_job_id: String =
        sqlx::query_scalar("SELECT job_id FROM backup_runs WHERE schedule_id = ? AND due_at = ?")
            .bind(&valid_sched_id)
            .bind(past_due)
            .fetch_one(&core.state.db)
            .await
            .unwrap();
    assert_eq!(
        wait_job_terminal(&core.state, &run_job_id).await["status"],
        "succeeded"
    );
    let art_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM backup_artifacts WHERE node_id = ? AND gzip_verified = 1",
    )
    .bind(node_id.to_string())
    .fetch_one(&core.state.db)
    .await
    .unwrap();
    assert_eq!(art_count, 1);

    // DELETE schedule endpoint removes the quarantined schedule
    let del_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::delete(format!(
                "/opsku/api/v1/backups/schedules/{invalid_sched_id}"
            ))
            .header("cookie", &op_cookie)
            .header("x-opsku-csrf", &op_csrf)
            .header("origin", ORIGIN)
            .body(Body::empty())
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(del_res.status(), StatusCode::OK);

    let list_res = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::get("/opsku/api/v1/backups/schedules")
                    .header("cookie", &op_cookie)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(list_res["schedules"].as_array().unwrap().len(), 1);

    agent_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn redis_rdb_roundtrip_aof_rejection_and_mysql_s3_restore() {
    let dir = std::env::temp_dir().join(format!("opsku-engines-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core = boot_core(&db_url).await;
    let (_op_id, op_cookie, op_csrf) =
        create_session_user(&core.app, &core.state, "dba2@busyra.id", "operator", true).await;
    let (node_id, mut agent_cfg, sk) =
        enroll_node(&core.app, &dir, "engines-node-1", "staging").await;
    agent_cfg.core_ws_url = format!("ws://{}/api/v1/agent/ws", core.addr);

    let (s3_endpoint, _s3_store, _s3_srv) = spawn_mock_s3().await;

    let sentinels: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let aofs: Arc<Mutex<HashMap<String, bool>>> = Arc::new(Mutex::new(HashMap::new()));

    let sent_c = sentinels.clone();
    let aof_c = aofs.clone();
    let runner: CmdRunnerFn = Arc::new(move |bin, args, _cwd, env| {
        let sent = sent_c.clone();
        let aof_m = aof_c.clone();
        Box::pin(async move {
            if bin == "docker" {
                let sub = args.first().map(String::as_str).unwrap_or("");
                if sub == "run" {
                    if let Some(cname) = args
                        .windows(2)
                        .find(|w| w[0] == "--name")
                        .map(|w| w[1].clone())
                    {
                        let is_aof = env
                            .iter()
                            .any(|(k, v)| k == "OPSKU_REDIS_AOF" && v == "yes");
                        aof_m.lock().await.insert(cname.clone(), is_aof);
                        sent.lock().await.insert(cname, "redis-sentinel-v1".into());
                    }
                    return Ok("created".into());
                }
                if sub == "cp" {
                    // args: ["cp", rdb_tmp_s, "<cname>:/data/dump.rdb"]
                    if let Some(dest) = args.get(2)
                        && let Some((cname, _)) = dest.split_once(':')
                        && let Some(preview) = env
                            .iter()
                            .find(|(k, _)| k == "OPSKU_RDB_PREVIEW")
                            .map(|(_, v)| v.clone())
                    {
                        sent.lock().await.insert(cname.to_string(), preview);
                    }
                    return Ok(String::new());
                }
                if sub == "stop" || sub == "start" {
                    return Ok(String::new());
                }
                if sub == "exec" {
                    let joined = args.join(" ");
                    let cname = args
                        .iter()
                        .skip(1)
                        .find(|a| {
                            !a.starts_with('-')
                                && *a != "mysqldump"
                                && *a != "mysql"
                                && *a != "redis-cli"
                        })
                        .cloned()
                        .unwrap_or_default();

                    if joined.contains("appendonly") {
                        let aof = aof_m.lock().await.get(&cname).copied().unwrap_or(false);
                        return Ok(if aof {
                            "appendonly\nyes\n".into()
                        } else {
                            "appendonly\nno\n".into()
                        });
                    }
                    if joined.contains("--rdb") {
                        let cur = sent
                            .lock()
                            .await
                            .get(&cname)
                            .cloned()
                            .unwrap_or_else(|| "redis-sentinel-v1".into());
                        return Ok(format!("REDIS0011{cur}"));
                    }
                    if joined.contains("PING") {
                        return Ok("PONG\n".into());
                    }
                    if joined.contains("redis-cli GET") {
                        let cur = sent.lock().await.get(&cname).cloned().unwrap_or_default();
                        return Ok(format!("{cur}\n"));
                    }
                    if joined.contains("mysqldump") {
                        let cur = sent
                            .lock()
                            .await
                            .get(&cname)
                            .cloned()
                            .unwrap_or_else(|| "mysql-sentinel-v1".into());
                        return Ok(format!("-- MYSQL DUMP\nSENTINEL={cur}\n"));
                    }
                    if joined.contains("mysql") && !joined.contains("SELECT") {
                        if let Some(txt) = env
                            .iter()
                            .find(|(k, _)| k == "OPSKU_STDIN_PREVIEW")
                            .map(|(_, v)| v.clone())
                            && let Some(v) = txt.lines().find_map(|l| l.strip_prefix("SENTINEL="))
                        {
                            sent.lock().await.insert(cname, v.to_string());
                        }
                        return Ok(String::new());
                    }
                    if joined.contains("SELECT") {
                        let cur = sent.lock().await.get(&cname).cloned().unwrap_or_default();
                        return Ok(cur);
                    }
                }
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

    // 1. Provision Redis RDB (port 6379) & Redis AOF (port 6380) & MySQL 8.4 (port 3306)
    let rdb_prov = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/databases")
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "node_id": node_id.to_string(),
                            "name": "cache-rdb",
                            "engine": "redis",
                            "version": "7-alpine",
                            "port": 6379,
                            "redis_appendonly": false,
                            "idempotency_key": "prov-rdb"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let rdb_id = rdb_prov["database_id"].as_str().unwrap().to_string();
    let rdb_cname = rdb_prov["container_name"].as_str().unwrap().to_string();
    assert_eq!(
        wait_job_terminal(&core.state, rdb_prov["job_id"].as_str().unwrap()).await["status"],
        "succeeded"
    );

    // Check redis.conf written with strict 0600 permissions
    let conf_dir: String =
        sqlx::query_scalar("SELECT data_dir FROM managed_databases WHERE id = ?")
            .bind(&rdb_id)
            .fetch_one(&core.state.db)
            .await
            .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(std::path::Path::new(&conf_dir).join("redis.conf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let aof_prov = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/databases")
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "node_id": node_id.to_string(),
                            "name": "cache-aof",
                            "engine": "redis",
                            "version": "7-alpine",
                            "port": 6380,
                            "redis_appendonly": true,
                            "idempotency_key": "prov-aof"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let aof_id = aof_prov["database_id"].as_str().unwrap().to_string();
    assert_eq!(
        wait_job_terminal(&core.state, aof_prov["job_id"].as_str().unwrap()).await["status"],
        "succeeded"
    );

    // AOF Redis backup MUST be rejected before snapshotting
    let aof_bak = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/databases/{aof_id}/backup-now"))
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "idempotency_key": "bak-aof-1" }).to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let aof_term = wait_job_terminal(&core.state, aof_bak["job_id"].as_str().unwrap()).await;
    assert_eq!(aof_term["status"], "failed");
    assert!(
        aof_term["error_message"]
            .as_str()
            .unwrap_or("")
            .contains("AOF")
    );

    // Backup RDB Redis -> S3 upload, then delete local archive & restore from S3!
    let s3_cfg = json!({
        "endpoint": s3_endpoint,
        "bucket": "opsku-redis",
        "region": "auto",
        "access_key_id": "test-ak",
        "secret_access_key": "redisSecretKeyDoNotLeak"
    });
    let rdb_bak = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/databases/{rdb_id}/backup-now"))
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "idempotency_key": "bak-rdb-1",
                            "s3": s3_cfg
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        wait_job_terminal(&core.state, rdb_bak["job_id"].as_str().unwrap()).await["status"],
        "succeeded"
    );

    let rdb_arts = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::get(format!("/opsku/api/v1/databases/{rdb_id}/artifacts"))
                    .header("cookie", &op_cookie)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let rdb_art_id = rdb_arts["artifacts"][0]["id"].as_str().unwrap().to_string();
    let rdb_local_path = rdb_arts["artifacts"][0]["local_path"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(rdb_arts["artifacts"][0]["s3_key"].as_str().is_some());
    assert!(
        rdb_arts["artifacts"][0]["engine_verified"]
            .as_bool()
            .unwrap()
    );

    // Delete local archive so restore MUST fetch and checksum-verify from S3
    std::fs::remove_file(&rdb_local_path).unwrap();
    sentinels
        .lock()
        .await
        .insert(rdb_cname.clone(), "drifted-redis".into());

    let rdb_rst = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/databases/{rdb_id}/restore"))
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "artifact_id": rdb_art_id,
                            "idempotency_key": "rst-rdb-1",
                            "sentinel_key": "opsku:sentinel",
                            "expected_sentinel_value": "redis-sentinel-v1",
                            "s3": {
                                "endpoint": s3_endpoint,
                                "bucket": "opsku-redis",
                                "region": "auto",
                                "access_key_id": "test-ak",
                                "secret_access_key": "redisSecretKeyDoNotLeak"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        wait_job_terminal(&core.state, rdb_rst["job_id"].as_str().unwrap()).await["status"],
        "succeeded"
    );
    assert_eq!(
        sentinels.lock().await.get(&rdb_cname).unwrap(),
        "redis-sentinel-v1"
    );

    // 2. MySQL 8.4 backup & restore smoke
    let mysql_prov = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post("/opsku/api/v1/databases")
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "node_id": node_id.to_string(),
                            "name": "ledger-mysql",
                            "engine": "mysql",
                            "version": "8.4",
                            "port": 3306,
                            "database_name": "ledger",
                            "username": "root",
                            "idempotency_key": "prov-mysql"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let my_id = mysql_prov["database_id"].as_str().unwrap().to_string();
    let my_cname = mysql_prov["container_name"].as_str().unwrap().to_string();
    assert_eq!(
        wait_job_terminal(&core.state, mysql_prov["job_id"].as_str().unwrap()).await["status"],
        "succeeded"
    );
    sentinels
        .lock()
        .await
        .insert(my_cname.clone(), "mysql-sentinel-v1".into());

    let my_bak = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/databases/{my_id}/backup-now"))
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "idempotency_key": "bak-mysql-1" }).to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        wait_job_terminal(&core.state, my_bak["job_id"].as_str().unwrap()).await["status"],
        "succeeded"
    );
    let my_arts = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::get(format!("/opsku/api/v1/databases/{my_id}/artifacts"))
                    .header("cookie", &op_cookie)
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    let my_art_id = my_arts["artifacts"][0]["id"].as_str().unwrap().to_string();
    sentinels
        .lock()
        .await
        .insert(my_cname.clone(), "drifted-mysql".into());

    let my_rst = json_body(
        core.app
            .clone()
            .oneshot(attach_ip(
                Request::post(format!("/opsku/api/v1/databases/{my_id}/restore"))
                    .header("cookie", &op_cookie)
                    .header("x-opsku-csrf", &op_csrf)
                    .header("origin", ORIGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "artifact_id": my_art_id,
                            "idempotency_key": "rst-mysql-1",
                            "sentinel_query": "SELECT sentinel FROM meta;",
                            "expected_sentinel_value": "mysql-sentinel-v1"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        wait_job_terminal(&core.state, my_rst["job_id"].as_str().unwrap()).await["status"],
        "succeeded"
    );
    assert_eq!(
        sentinels.lock().await.get(&my_cname).unwrap(),
        "mysql-sentinel-v1"
    );

    agent_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
