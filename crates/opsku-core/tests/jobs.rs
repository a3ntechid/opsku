use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use opsku_agent::jobs::AgentJobManager;
use opsku_agent::{AgentConfig, AgentRuntime};
use opsku_core::{
    AppState, build_router_with_base, init_db,
    jobs::{self, EnqueueJob, JobInitialStatus},
};
use opsku_protocol::{
    AgentHello, AuthChallenge, AuthProve, Capability, Envelope, FrameKind, JobAckEvent,
    JobProgressEvent, JobStartParams, RpcRequest, RpcResponse, sign_challenge,
};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://busyratech.web.id";
const ADMIN_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";
const SIGNING_KEY: &str = "opsku-jobs-test-signing-key-0123456789";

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

async fn enroll_test_node(app: &axum::Router, name: &str, env: &str) -> (Uuid, SigningKey) {
    let mut create_req = Request::post("/opsku/api/v1/nodes")
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .header("content-type", "application/json")
        .body(Body::from(json!({ "name": name, "env": env }).to_string()))
        .unwrap();
    create_req
        .extensions_mut()
        .insert(axum::extract::ConnectInfo::<SocketAddr>(
            "127.0.0.1:4242".parse().unwrap(),
        ));
    let create_res = app.clone().oneshot(create_req).await.unwrap();
    assert_eq!(create_res.status(), StatusCode::CREATED);
    let created: Value =
        serde_json::from_slice(&create_res.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let node_id = Uuid::parse_str(created["node_id"].as_str().unwrap()).unwrap();
    let token = created["enrollment_token"].as_str().unwrap().to_string();

    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
    let mut enroll_req = Request::post("/opsku/api/v1/agent/enroll")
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
        .unwrap();
    enroll_req
        .extensions_mut()
        .insert(axum::extract::ConnectInfo::<SocketAddr>(
            "127.0.0.1:4242".parse().unwrap(),
        ));
    let enroll_res = app.clone().oneshot(enroll_req).await.unwrap();
    assert_eq!(enroll_res.status(), StatusCode::OK);
    (node_id, sk)
}

async fn connect_agent_ws(
    addr: SocketAddr,
    node_id: Uuid,
    sk: &SigningKey,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let url = format!("ws://{addr}/api/v1/agent/ws");
    let (mut ws, _) = connect_async(&url).await.expect("connect agent ws");
    let ch_txt = match ws.next().await {
        Some(Ok(Message::Text(t))) => t,
        other => panic!("expected challenge, got {other:?}"),
    };
    let ch_env: Envelope = serde_json::from_str(&ch_txt).unwrap();
    let ch: AuthChallenge = serde_json::from_value(ch_env.payload).unwrap();
    let sig = sign_challenge(sk, &ch.nonce_b64, node_id, ch.server_time_unix).unwrap();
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
        .unwrap();
    let ok_txt = match ws.next().await {
        Some(Ok(Message::Text(t))) => t,
        other => panic!("expected auth.ok, got {other:?}"),
    };
    let ok_env: Envelope = serde_json::from_str(&ok_txt).unwrap();
    assert_eq!(ok_env.msg_type, "auth.ok");

    let hello = Envelope::new(
        FrameKind::Event,
        "agent.hello",
        serde_json::to_value(AgentHello {
            agent_version: "0.2.0".into(),
            hostname: "worker".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            capabilities: vec![Capability::Observe, Capability::Ops, Capability::Deploy],
            detected_modules: vec!["docker".into()],
            metrics_interval_secs: Some(10),
            features: vec!["jobs_v1".into()],
        })
        .unwrap(),
    );
    ws.send(Message::Text(serde_json::to_string(&hello).unwrap().into()))
        .await
        .unwrap();
    ws
}

fn spawn_agent_loop(
    addr: SocketAddr,
    node_id: Uuid,
    sk: SigningKey,
    cfg: AgentConfig,
    mgr: AgentJobManager,
    drop_after_first_progress: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ws = connect_agent_ws(addr, node_id, &sk).await;
        let rt = AgentRuntime::default();
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Envelope>(64);
        mgr.replay_unacked(&cfg, &out_tx).await;

        loop {
            tokio::select! {
                Some(out_env) = out_rx.recv() => {
                    let is_seq1 = out_env.msg_type == "job.progress"
                        && out_env.payload.get("seq").and_then(|v| v.as_u64()) == Some(1);
                    let txt = serde_json::to_string(&out_env).unwrap();
                    if ws.send(Message::Text(txt.into())).await.is_err() {
                        break;
                    }
                    if drop_after_first_progress && is_seq1 {
                        // Simulate Core/network drop before seq 2..3 and result are ACKed.
                        let _ = ws.close(None).await;
                        break;
                    }
                }
                incoming = ws.next() => {
                    match incoming {
                        Some(Ok(Message::Text(txt))) => {
                            let Ok(env) = serde_json::from_str::<Envelope>(&txt) else { continue };
                            match env.kind {
                                FrameKind::Req => {
                                    let Ok(rpc_req) = serde_json::from_value::<RpcRequest>(env.payload) else { continue };
                                    let resp = match env.msg_type.as_str() {
                                        "job.start" => mgr.handle_job_start(&cfg, &rt, rpc_req, out_tx.clone()).await,
                                        "job.status" => mgr.handle_job_status(&cfg, rpc_req).await,
                                        _ => RpcResponse::success(json!({})),
                                    };
                                    let reply = Envelope::reply(env.id, env.msg_type, serde_json::to_value(resp).unwrap());
                                    if ws.send(Message::Text(serde_json::to_string(&reply).unwrap().into())).await.is_err() {
                                        break;
                                    }
                                }
                                FrameKind::Event if env.msg_type == "job.ack" => {
                                    if let Ok(ack) = serde_json::from_value::<JobAckEvent>(env.payload) {
                                        mgr.handle_job_ack(&cfg, ack).await;
                                    }
                                }
                                _ => {}
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
    })
}

#[tokio::test]
async fn lost_ack_after_execution() {
    let dir = std::env::temp_dir().join(format!("opsku-t6-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core1 = boot_core(&db_url).await;
    let (node_a, sk_a) = enroll_test_node(&core1.app, "node-a", "dev").await;
    let (node_b, sk_b) = enroll_test_node(&core1.app, "node-b", "dev").await;

    let executions_counter = Arc::new(AtomicUsize::new(0));
    let exec_cnt = executions_counter.clone();
    let mgr = AgentJobManager::with_executor(Arc::new(move |_params: JobStartParams| {
        let cnt = exec_cnt.clone();
        Box::pin(async move {
            cnt.fetch_add(1, Ordering::SeqCst);
            RpcResponse::success(json!({ "deployed": true }))
        })
    }));

    let agent_cfg = AgentConfig {
        core_ws_url: format!("ws://{}/api/v1/agent/ws", core1.addr),
        node_id: node_a,
        capabilities: vec![Capability::Observe, Capability::Ops, Capability::Deploy],
        state_dir: dir.join("agent-a-state"),
        metrics_interval_secs: 10,
        allowed_roots: vec![dir.clone()],
        backup_root: dir.join("backups"),
    };

    let now = Utc::now().timestamp();
    let mut tx = core1.state.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let out = jobs::enqueue(
        &mut tx,
        EnqueueJob {
            node_id: &node_a.to_string(),
            actor: "admin:1",
            request_id: None,
            operation_id: None,
            approval_id: None,
            method: "docker.compose_apply",
            target_type: "stack",
            target_id: "web-app",
            payload: &json!({ "project": "web-app" }),
            idempotency_key: "idem-lost-ack-1",
            status: JobInitialStatus::Queued,
            exclusive_deploy: true,
            retryable_pre_exec: true,
            max_attempts: 3,
        },
        now,
    )
    .await
    .expect("enqueue job");
    tx.commit().await.unwrap();
    let job_id = out.job_id;

    // Agent connects, starts job, emits seq=1, then drops before seq=2..3 and result ACK.
    let agent1 = spawn_agent_loop(
        core1.addr,
        node_a,
        sk_a.clone(),
        agent_cfg.clone(),
        mgr.clone(),
        true,
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    jobs::reconcile_and_dispatch_at(&core1.state, now + 1).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), agent1).await;

    // Kill Core #1 between execution and ACK, then boot Core #2 on the same SQLite DB.
    drop(core1);
    let core2 = boot_core(&db_url).await;

    // Reconnect agent to Core #2 and reconcile without re-executing job.
    let _agent2 = spawn_agent_ws_keepalive(
        core2.addr,
        node_a,
        sk_a.clone(),
        agent_cfg.clone(),
        mgr.clone(),
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    jobs::reconcile_and_dispatch_at(&core2.state, now + 2).await;
    tokio::time::sleep(Duration::from_millis(120)).await;

    let executions = executions_counter.load(Ordering::SeqCst);
    assert_eq!(executions, 1);

    // Cursor replay after seq=1 yields [2, 3] (both via Rust reader and HTTP GET /jobs/{id}/events?after=1)
    let page = jobs::read_events(&core2.state.db, &job_id, 1, 100)
        .await
        .expect("read events");
    let replayed_sequences: Vec<i64> = page.events.iter().map(|e| e.seq).collect();
    assert_eq!(replayed_sequences, vec![2, 3]);

    let mut http_events_req = Request::get(format!("/opsku/api/v1/jobs/{job_id}/events?after=1"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .body(Body::empty())
        .unwrap();
    http_events_req
        .extensions_mut()
        .insert(axum::extract::ConnectInfo::<SocketAddr>(
            "127.0.0.1:4242".parse().unwrap(),
        ));
    let http_events_res = core2.app.clone().oneshot(http_events_req).await.unwrap();
    assert_eq!(http_events_res.status(), StatusCode::OK);
    let http_events_json: Value = serde_json::from_slice(
        &http_events_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let http_seqs: Vec<i64> = http_events_json["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(http_seqs, vec![2, 3]);

    // Foreign node B tries to forge a progress event for node A's job -> rejected
    let mut ws_b = connect_agent_ws(core2.addr, node_b, &sk_b).await;
    let foreign_ev = Envelope::new(
        FrameKind::Event,
        "job.progress",
        serde_json::to_value(JobProgressEvent {
            job_id: Uuid::parse_str(&job_id).unwrap(),
            attempt: 1,
            seq: 99,
            step: Some("deploying".into()),
            summary: "spoofed by foreign node".into(),
        })
        .unwrap(),
    );
    ws_b.send(Message::Text(
        serde_json::to_string(&foreign_ev).unwrap().into(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let accepted_foreign_event: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM job_events WHERE job_id = ? AND seq = 99)")
            .bind(&job_id)
            .fetch_one(&core2.state.db)
            .await
            .unwrap();
    assert!(!accepted_foreign_event);

    // Uncertain job on node A (started, agent reports unknown) transitions to needs_review and blocks node A
    let mut tx2 = core2.state.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let j_uncertain = jobs::enqueue(
        &mut tx2,
        EnqueueJob {
            node_id: &node_a.to_string(),
            actor: "admin:1",
            request_id: None,
            operation_id: None,
            approval_id: None,
            method: "docker.compose_apply",
            target_type: "stack",
            target_id: "uncertain-app",
            payload: &json!({ "project": "uncertain-app" }),
            idempotency_key: "idem-uncertain-1",
            status: JobInitialStatus::Queued,
            exclusive_deploy: true,
            retryable_pre_exec: false,
            max_attempts: 1,
        },
        now + 10,
    )
    .await
    .unwrap();
    let j_blocked = jobs::enqueue(
        &mut tx2,
        EnqueueJob {
            node_id: &node_a.to_string(),
            actor: "admin:1",
            request_id: None,
            operation_id: None,
            approval_id: None,
            method: "docker.compose_apply",
            target_type: "stack",
            target_id: "next-app",
            payload: &json!({ "project": "next-app" }),
            idempotency_key: "idem-blocked-1",
            status: JobInitialStatus::Queued,
            exclusive_deploy: true,
            retryable_pre_exec: true,
            max_attempts: 3,
        },
        now + 11,
    )
    .await
    .unwrap();
    // Simulate uncertain mid-flight state: claimed + started_at set + expired lease, agent has no journal for it
    sqlx::query(
        "UPDATE jobs SET status = 'running', attempt = 1, started_at = ?, lease_expires_at = ? WHERE id = ?",
    )
    .bind(now + 10)
    .bind(now + 12)
    .bind(&j_uncertain.job_id)
    .execute(&mut *tx2)
    .await
    .unwrap();
    tx2.commit().await.unwrap();

    jobs::reconcile_and_dispatch_at(&core2.state, now + 20).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let uncertain_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = ?")
        .bind(&j_uncertain.job_id)
        .fetch_one(&core2.state.db)
        .await
        .unwrap();
    assert_eq!(uncertain_status, "needs_review");

    let blocked_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = ?")
        .bind(&j_blocked.job_id)
        .fetch_one(&core2.state.db)
        .await
        .unwrap();
    let uncertain_job_blocks_node = blocked_status == "queued";
    assert!(uncertain_job_blocks_node);

    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_agent_ws_keepalive(
    addr: SocketAddr,
    node_id: Uuid,
    sk: SigningKey,
    cfg: AgentConfig,
    mgr: AgentJobManager,
) -> tokio::task::JoinHandle<()> {
    spawn_agent_loop(addr, node_id, sk, cfg, mgr, false)
}

#[tokio::test]
async fn long_running_61s_job_succeeds_without_blocking_heartbeat() {
    let dir = std::env::temp_dir().join(format!("opsku-t6-61s-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_url = format!("sqlite://{}?mode=rwc", dir.join("core.db").display());
    let core = boot_core(&db_url).await;
    let (node_id, sk) = enroll_test_node(&core.app, "node-61s", "dev").await;

    let gate = Arc::new(tokio::sync::Notify::new());
    let gate_clone = gate.clone();
    let mgr = AgentJobManager::with_executor(Arc::new(move |_params: JobStartParams| {
        let g = gate_clone.clone();
        Box::pin(async move {
            g.notified().await;
            RpcResponse::success(json!({ "long_job": true }))
        })
    }));
    let agent_cfg = AgentConfig {
        core_ws_url: format!("ws://{}/api/v1/agent/ws", core.addr),
        node_id,
        capabilities: vec![Capability::Observe, Capability::Deploy],
        state_dir: dir.join("agent-state"),
        metrics_interval_secs: 10,
        allowed_roots: vec![dir.clone()],
        backup_root: dir.join("backups"),
    };
    let _agent = spawn_agent_ws_keepalive(core.addr, node_id, sk, agent_cfg, mgr);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let now = Utc::now().timestamp();
    let mut tx = core.state.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let out = jobs::enqueue(
        &mut tx,
        EnqueueJob {
            node_id: &node_id.to_string(),
            actor: "admin:1",
            request_id: None,
            operation_id: None,
            approval_id: None,
            method: "docker.compose_apply",
            target_type: "stack",
            target_id: "slow-stack",
            payload: &json!({ "project": "slow-stack" }),
            idempotency_key: "idem-61s-1",
            status: JobInitialStatus::Queued,
            exclusive_deploy: true,
            retryable_pre_exec: true,
            max_attempts: 3,
        },
        now,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Dispatch starts immediately (no 60s RPC block)
    jobs::reconcile_and_dispatch_at(&core.state, now + 1).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // While >60s job is running, regular RPC / heartbeat still responds immediately
    let snap = core
        .state
        .hub
        .call_rpc(
            node_id,
            "sys.snapshot",
            RpcRequest {
                idempotency_key: "snap-during-61s".into(),
                actor: "admin".into(),
                timeout_ms: 2_000,
                dry_run: false,
                approval_id: None,
                params: json!({}),
            },
        )
        .await
        .expect("heartbeat/rpc responsive during >60s job");
    assert!(snap.ok);

    // Simulate +48s (past 45s lease) and +65s (past 60s legacy RPC limit): job.status keeps it running
    jobs::reconcile_and_dispatch_at(&core.state, now + 48).await;
    jobs::reconcile_and_dispatch_at(&core.state, now + 65).await;
    let mid_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = ?")
        .bind(&out.job_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(mid_status, "running");

    // Release long job -> agent finishes and sends job.result
    gate.notify_one();
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let st: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = ?")
            .bind(&out.job_id)
            .fetch_one(&core.state.db)
            .await
            .unwrap();
        if st == "succeeded" {
            break;
        }
    }

    let final_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = ?")
        .bind(&out.job_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(final_status, "succeeded");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stale_attempt_gaps_bounded_replay_and_redaction() {
    let dir = std::env::temp_dir().join(format!("opsku-t6-gaps-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_url = format!("sqlite://{}?mode=rwc", dir.join("core.db").display());
    let core = boot_core(&db_url).await;
    let (node_id, sk) = enroll_test_node(&core.app, "node-gaps", "dev").await;
    let _ws = connect_agent_ws(core.addr, node_id, &sk).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let now = Utc::now().timestamp();
    let mut tx = core.state.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let out = jobs::enqueue(
        &mut tx,
        EnqueueJob {
            node_id: &node_id.to_string(),
            actor: "admin:1",
            request_id: None,
            operation_id: None,
            approval_id: None,
            method: "docker.compose_apply",
            target_type: "stack",
            target_id: "gap-stack",
            payload: &json!({ "project": "gap-stack", "token": "opsku_usr_secret123" }),
            idempotency_key: "idem-gaps-1",
            status: JobInitialStatus::Queued,
            exclusive_deploy: true,
            retryable_pre_exec: true,
            max_attempts: 3,
        },
        now,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE jobs SET status = 'running', attempt = 2, started_at = ? WHERE id = ?")
        .bind(now)
        .bind(&out.job_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let job_uuid = Uuid::parse_str(&out.job_id).unwrap();

    // 1. Stale attempt=1 result must be ignored (never reinterpret late results for another attempt)
    jobs::handle_job_result(
        &core.state,
        node_id,
        opsku_protocol::JobResultEvent {
            job_id: job_uuid,
            attempt: 1,
            seq: 1,
            status: "failed".into(),
            step: Some("deploying".into()),
            summary: "late stale failure".into(),
            result: None,
            error: None,
        },
        now + 1,
    )
    .await;
    let st_after_stale: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = ?")
        .bind(&out.job_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(st_after_stale, "running");

    // 2. Active attempt=2 progress seq=1 (with secret that must be redacted), duplicate seq=1, then seq=3 (gap at seq=2!)
    jobs::handle_job_progress(
        &core.state,
        node_id,
        JobProgressEvent {
            job_id: job_uuid,
            attempt: 2,
            seq: 1,
            step: Some("pulling".into()),
            summary: "using https://git:supersecret@github.com/org/repo and token=opsku_usr_abc123"
                .into(),
        },
        now + 2,
    )
    .await;
    // Duplicate seq=1 dropped idempotently
    jobs::handle_job_progress(
        &core.state,
        node_id,
        JobProgressEvent {
            job_id: job_uuid,
            attempt: 2,
            seq: 1,
            step: Some("pulling".into()),
            summary: "duplicate".into(),
        },
        now + 2,
    )
    .await;
    // Out-of-order seq=3 creates detectable gap (missing seq=2)
    jobs::handle_job_progress(
        &core.state,
        node_id,
        JobProgressEvent {
            job_id: job_uuid,
            attempt: 2,
            seq: 3,
            step: Some("deploying".into()),
            summary: "started container".into(),
        },
        now + 3,
    )
    .await;

    let page_bounded = jobs::read_events(&core.state.db, &out.job_id, 0, 1)
        .await
        .unwrap();
    assert!(page_bounded.truncated);
    assert_eq!(page_bounded.events.len(), 1);
    assert!(!page_bounded.events[0].summary.contains("supersecret"));
    assert!(!page_bounded.events[0].summary.contains("opsku_usr_abc123"));

    let full_page = jobs::read_events(&core.state.db, &out.job_id, 0, 50)
        .await
        .unwrap();
    assert!(!full_page.truncated);
    assert_eq!(full_page.events.len(), 2);
    assert_eq!(full_page.gaps.len(), 1);
    assert_eq!(full_page.gaps[0].after_seq, 1);
    assert_eq!(full_page.gaps[0].before_seq, 3);

    let has_gaps_flag: i64 = sqlx::query_scalar("SELECT has_gaps FROM jobs WHERE id = ?")
        .bind(&out.job_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(has_gaps_flag, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn pre_exec_retries_backoffs_exhausted_and_recovery_tick_without_http() {
    let dir = std::env::temp_dir().join(format!("opsku-t6-retry-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_url = format!("sqlite://{}?mode=rwc", dir.join("core.db").display());
    let core = boot_core(&db_url).await;
    let (node_id, sk) = enroll_test_node(&core.app, "node-retry", "dev").await;

    // Agent refuses job.start with ConcurrencyBusy (confirmed pre-execution transient failure)
    let rt = AgentRuntime::default();
    let held_permit = rt.deploy_lock.clone().acquire_owned().await.unwrap();
    let cfg = AgentConfig {
        core_ws_url: format!("ws://{}/api/v1/agent/ws", core.addr),
        node_id,
        capabilities: vec![Capability::Observe, Capability::Deploy],
        state_dir: dir.join("agent-state"),
        metrics_interval_secs: 10,
        allowed_roots: vec![dir.clone()],
        backup_root: dir.join("backups"),
    };
    let mut ws = connect_agent_ws(core.addr, node_id, &sk).await;
    let mgr = AgentJobManager::default();
    let (out_tx, _out_rx) = tokio::sync::mpsc::channel(16);
    let _agent_task = tokio::spawn(async move {
        while let Some(Ok(Message::Text(txt))) = ws.next().await {
            let Ok(env) = serde_json::from_str::<Envelope>(&txt) else {
                continue;
            };
            if env.kind == FrameKind::Req
                && let Ok(rpc_req) = serde_json::from_value::<RpcRequest>(env.payload)
            {
                let resp = match env.msg_type.as_str() {
                    "job.start" => {
                        mgr.handle_job_start(&cfg, &rt, rpc_req, out_tx.clone())
                            .await
                    }
                    "job.status" => mgr.handle_job_status(&cfg, rpc_req).await,
                    _ => RpcResponse::success(json!({})),
                };
                let reply =
                    Envelope::reply(env.id, env.msg_type, serde_json::to_value(resp).unwrap());
                let _ = ws
                    .send(Message::Text(serde_json::to_string(&reply).unwrap().into()))
                    .await;
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let now = Utc::now().timestamp();
    let mut tx = core.state.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let retry_job = jobs::enqueue(
        &mut tx,
        EnqueueJob {
            node_id: &node_id.to_string(),
            actor: "admin:1",
            request_id: None,
            operation_id: None,
            approval_id: None,
            method: "docker.compose_apply",
            target_type: "stack",
            target_id: "retry-stack",
            payload: &json!({ "project": "retry-stack" }),
            idempotency_key: "idem-retry-1",
            status: JobInitialStatus::Queued,
            exclusive_deploy: true,
            retryable_pre_exec: true,
            max_attempts: 3,
        },
        now,
    )
    .await
    .unwrap();
    // Destructive restore is non-retryable (max_attempts = 1, retryable_pre_exec = false)
    let no_retry_job = jobs::enqueue(
        &mut tx,
        EnqueueJob {
            node_id: &node_id.to_string(),
            actor: "admin:1",
            request_id: None,
            operation_id: None,
            approval_id: None,
            method: "backup.restore",
            target_type: "database",
            target_id: "db-1",
            payload: &json!({ "target": "db-1" }),
            idempotency_key: "idem-no-retry-1",
            status: JobInitialStatus::Queued,
            exclusive_deploy: true,
            retryable_pre_exec: false,
            max_attempts: 1,
        },
        now + 1,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Tick 1 at t=0: attempt 1 fails pre-exec -> next_retry_at = now + 10s; no_retry_job fails immediately!
    jobs::reconcile_and_dispatch_at(&core.state, now).await;
    let r1 = sqlx::query("SELECT status, attempt, next_retry_at FROM jobs WHERE id = ?")
        .bind(&retry_job.job_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(sqlx::Row::get::<String, _>(&r1, "status"), "queued");
    assert_eq!(sqlx::Row::get::<i64, _>(&r1, "attempt"), 1);
    assert_eq!(
        sqlx::Row::get::<Option<i64>, _>(&r1, "next_retry_at"),
        Some(now + 10)
    );

    let nr = sqlx::query("SELECT status, attempt FROM jobs WHERE id = ?")
        .bind(&no_retry_job.job_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(sqlx::Row::get::<String, _>(&nr, "status"), "failed");
    assert_eq!(sqlx::Row::get::<i64, _>(&nr, "attempt"), 1);

    // Tick at t+5 (before 10s backoff) does NOT dispatch attempt 2
    jobs::reconcile_and_dispatch_at(&core.state, now + 5).await;
    let att_mid: i64 = sqlx::query_scalar("SELECT attempt FROM jobs WHERE id = ?")
        .bind(&retry_job.job_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(att_mid, 1);

    // Tick at t+10 (recovery tick with zero new HTTP requests): attempt 2 fails pre-exec -> next_retry_at = t+10+60
    jobs::reconcile_and_dispatch_at(&core.state, now + 10).await;
    let r2 = sqlx::query("SELECT status, attempt, next_retry_at FROM jobs WHERE id = ?")
        .bind(&retry_job.job_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(sqlx::Row::get::<String, _>(&r2, "status"), "queued");
    assert_eq!(sqlx::Row::get::<i64, _>(&r2, "attempt"), 2);
    assert_eq!(
        sqlx::Row::get::<Option<i64>, _>(&r2, "next_retry_at"),
        Some(now + 70)
    );

    // Tick at t+70: attempt 3 exhausts retries -> failed MAX_RETRIES_EXHAUSTED
    jobs::reconcile_and_dispatch_at(&core.state, now + 70).await;
    let r3 = sqlx::query("SELECT status, attempt, error_code FROM jobs WHERE id = ?")
        .bind(&retry_job.job_id)
        .fetch_one(&core.state.db)
        .await
        .unwrap();
    assert_eq!(sqlx::Row::get::<String, _>(&r3, "status"), "failed");
    assert_eq!(sqlx::Row::get::<i64, _>(&r3, "attempt"), 3);
    assert_eq!(
        sqlx::Row::get::<Option<String>, _>(&r3, "error_code").as_deref(),
        Some("MAX_RETRIES_EXHAUSTED")
    );

    drop(held_permit);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_enqueue_prod_approval_and_idempotency_conflict() {
    let dir = std::env::temp_dir().join(format!("opsku-t6-http-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_url = format!("sqlite://{}?mode=rwc", dir.join("core.db").display());
    let core = boot_core(&db_url).await;
    let (prod_node, _sk) = enroll_test_node(&core.app, "prod-node-1", "prod").await;

    let mut req_no_apr = Request::post(format!("/opsku/api/v1/nodes/{prod_node}/jobs"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "method": "docker.compose_apply",
                "params": { "project": "api" },
                "idempotency_key": "http-prod-1"
            })
            .to_string(),
        ))
        .unwrap();
    req_no_apr
        .extensions_mut()
        .insert(axum::extract::ConnectInfo::<SocketAddr>(
            "127.0.0.1:4242".parse().unwrap(),
        ));
    let res_428 = core.app.clone().oneshot(req_no_apr).await.unwrap();
    assert_eq!(res_428.status(), StatusCode::PRECONDITION_REQUIRED);

    // Dev node accepts enqueue + deduplicates identical idempotency_key + rejects conflicting payload with 409
    let (dev_node, _sk2) = enroll_test_node(&core.app, "dev-node-1", "dev").await;
    let body_ok = json!({
        "method": "docker.compose_apply",
        "params": { "project": "web", "token": "opsku_usr_should_not_leak" },
        "idempotency_key": "http-dev-1"
    })
    .to_string();

    let mut r1 = Request::post(format!("/opsku/api/v1/nodes/{dev_node}/jobs"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .header("content-type", "application/json")
        .body(Body::from(body_ok.clone()))
        .unwrap();
    r1.extensions_mut()
        .insert(axum::extract::ConnectInfo::<SocketAddr>(
            "127.0.0.1:4242".parse().unwrap(),
        ));
    let res1 = core.app.clone().oneshot(r1).await.unwrap();
    assert_eq!(res1.status(), StatusCode::ACCEPTED);
    let j1: Value =
        serde_json::from_slice(&res1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let job_id = j1["job_id"].as_str().unwrap().to_string();
    assert_eq!(j1["deduplicated"], false);

    let mut r2 = Request::post(format!("/opsku/api/v1/nodes/{dev_node}/jobs"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .header("content-type", "application/json")
        .body(Body::from(body_ok))
        .unwrap();
    r2.extensions_mut()
        .insert(axum::extract::ConnectInfo::<SocketAddr>(
            "127.0.0.1:4242".parse().unwrap(),
        ));
    let res2 = core.app.clone().oneshot(r2).await.unwrap();
    assert_eq!(res2.status(), StatusCode::OK);
    let j2: Value =
        serde_json::from_slice(&res2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(j2["job_id"], job_id);
    assert_eq!(j2["deduplicated"], true);

    let mut r_conflict = Request::post(format!("/opsku/api/v1/nodes/{dev_node}/jobs"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "method": "docker.compose_apply",
                "params": { "project": "different" },
                "idempotency_key": "http-dev-1"
            })
            .to_string(),
        ))
        .unwrap();
    r_conflict
        .extensions_mut()
        .insert(axum::extract::ConnectInfo::<SocketAddr>(
            "127.0.0.1:4242".parse().unwrap(),
        ));
    let res_409 = core.app.clone().oneshot(r_conflict).await.unwrap();
    assert_eq!(res_409.status(), StatusCode::CONFLICT);

    // GET /jobs/{id} masks secret fields in payload
    let mut get_job_req = Request::get(format!("/opsku/api/v1/jobs/{job_id}"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .body(Body::empty())
        .unwrap();
    get_job_req
        .extensions_mut()
        .insert(axum::extract::ConnectInfo::<SocketAddr>(
            "127.0.0.1:4242".parse().unwrap(),
        ));
    let get_job_res = core.app.clone().oneshot(get_job_req).await.unwrap();
    assert_eq!(get_job_res.status(), StatusCode::OK);
    let job_json: Value =
        serde_json::from_slice(&get_job_res.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(job_json["payload"]["token"], "[REDACTED]");

    let _ = std::fs::remove_dir_all(&dir);
}
