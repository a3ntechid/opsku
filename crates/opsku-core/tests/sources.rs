use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use opsku_core::{AppState, build_router_with_base, init_db, jobs};
use opsku_protocol::{
    AgentHello, AuthChallenge, AuthProve, Capability, Envelope, FrameKind, sign_challenge,
};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::Row;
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
const SIGNING_KEY: &str = "opsku-sources-test-signing-key-0123456789";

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
            "127.0.0.1:4242".parse().unwrap(),
        ));
    req
}

async fn json_body(res: axum::response::Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

async fn enroll_node(app: &axum::Router, name: &str, env: &str) -> (Uuid, SigningKey) {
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
    (node_id, sk)
}

async fn connect_counting_agent(
    addr: SocketAddr,
    node_id: Uuid,
    sk: SigningKey,
    dispatched: Arc<AtomicUsize>,
) -> tokio::task::JoinHandle<()> {
    let ws_url = format!("ws://{addr}/api/v1/agent/ws");
    let (mut ws, _) = connect_async(ws_url).await.expect("ws connect");
    let challenge_raw = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => t,
        other => panic!("expected auth challenge text, got {other:?}"),
    };
    let challenge_env: Envelope = serde_json::from_str(&challenge_raw).unwrap();
    let challenge: AuthChallenge = serde_json::from_value(challenge_env.payload).unwrap();
    let sig = sign_challenge(
        &sk,
        &challenge.nonce_b64,
        node_id,
        challenge.server_time_unix,
    )
    .unwrap();
    let proof = Envelope::new(
        FrameKind::Res,
        "auth.prove",
        serde_json::to_value(AuthProve {
            node_id,
            signature_b64: sig,
        })
        .unwrap(),
    );
    ws.send(Message::Text(serde_json::to_string(&proof).unwrap().into()))
        .await
        .unwrap();

    let ack_raw = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => t,
        other => panic!("expected auth ok, got {other:?}"),
    };
    let ack_env: Envelope = serde_json::from_str(&ack_raw).unwrap();
    assert_eq!(ack_env.msg_type, "auth.ok");

    let hello = Envelope::new(
        FrameKind::Event,
        "agent.hello",
        serde_json::to_value(AgentHello {
            agent_version: "0.2.0".into(),
            hostname: "prod-web-1".into(),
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

    tokio::spawn(async move {
        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Text(t) = msg
                && let Ok(env) = serde_json::from_str::<Envelope>(&t)
                && env.kind == FrameKind::Req
            {
                dispatched.fetch_add(1, Ordering::SeqCst);
            }
        }
    })
}

fn sign_hub_sha256(secret: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac");
    mac.update(body);
    let digest: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256={digest}")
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

#[tokio::test]
async fn webhook_attribution() {
    let dir = std::env::temp_dir().join(format!("opsku-sources-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core = boot_core(&db_url).await;
    let (prod_node, prod_sk) = enroll_node(&core.app, "prod-web-1", "prod").await;
    let dispatched = Arc::new(AtomicUsize::new(0));
    let _agent_task =
        connect_counting_agent(core.addr, prod_node, prod_sk, dispatched.clone()).await;

    let proj_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/projects")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "name": "Busyra Platform", "slug": "busyra-platform" }).to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(proj_res.status(), StatusCode::CREATED);
    let proj = json_body(proj_res).await;
    let project_id = proj["id"].as_str().unwrap().to_string();

    let env_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/projects/{project_id}/environments"))
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "prod" }).to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(env_res.status(), StatusCode::CREATED);
    let env_row = json_body(env_res).await;
    let prod_env_id = env_row["id"].as_str().unwrap().to_string();

    let stack_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/stacks")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "project_id": project_id,
                        "environment_id": prod_env_id,
                        "node_id": prod_node.to_string(),
                        "name": "busyra-api",
                        "source_type": "git_repo",
                        "approved_workspace": "/srv/stacks/busyra-api",
                        "compose_path": "docker-compose.yml",
                        "git_repo_id": 99001122,
                        "git_repo_url": "https://github.com/busyra-tech/busyra-api",
                        "git_branch": "main",
                        "auto_deploy": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(stack_res.status(), StatusCode::CREATED);
    let stack = json_body(stack_res).await;
    let stack_id = stack["id"].as_str().unwrap().to_string();
    let webhook_secret = stack["webhook_secret"]
        .as_str()
        .expect("initial one-time webhook secret")
        .to_string();

    // Missing signature -> 401
    let no_sig = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-no-sig")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(no_sig.status(), StatusCode::UNAUTHORIZED);

    // Wrong repo ID -> 403
    let wrong_repo_payload = serde_json::to_vec(&json!({
        "ref": "refs/heads/main",
        "after": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "deleted": false,
        "repository": { "id": 11111111 }
    }))
    .unwrap();
    let wrong_repo = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-wrong-repo")
                .header(
                    "x-hub-signature-256",
                    sign_hub_sha256(&webhook_secret, &wrong_repo_payload),
                )
                .header("content-type", "application/json")
                .body(Body::from(wrong_repo_payload))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_repo.status(), StatusCode::FORBIDDEN);

    // Wrong branch -> 403
    let wrong_branch_payload = serde_json::to_vec(&json!({
        "ref": "refs/heads/develop",
        "after": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "deleted": false,
        "repository": { "id": 99001122 }
    }))
    .unwrap();
    let wrong_branch = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-wrong-branch")
                .header(
                    "x-hub-signature-256",
                    sign_hub_sha256(&webhook_secret, &wrong_branch_payload),
                )
                .header("content-type", "application/json")
                .body(Body::from(wrong_branch_payload))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_branch.status(), StatusCode::FORBIDDEN);

    // Valid signed prod webhook -> awaiting_approval, dispatched == 0
    let valid_payload = serde_json::to_vec(&json!({
        "ref": "refs/heads/main",
        "after": "1111111111111111111111111111111111111111",
        "deleted": false,
        "repository": { "id": 99001122, "pushed_at": 1760000100 },
        "head_commit": { "id": "1111111111111111111111111111111111111111", "timestamp": "2026-10-10T10:00:00Z" }
    }))
    .unwrap();
    let valid_sig = sign_hub_sha256(&webhook_secret, &valid_payload);
    let valid_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-prod-1")
                .header("x-hub-signature-256", &valid_sig)
                .header("content-type", "application/json")
                .body(Body::from(valid_payload.clone()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(valid_res.status(), StatusCode::OK);
    let valid_prod = json_body(valid_res).await;
    assert_eq!(valid_prod["status"], "awaiting_approval");
    assert!(valid_prod["id"].as_str().is_some());
    assert!(valid_prod["request_id"].as_str().is_some());

    // Retry with same delivery_id AND renamed delivery_id both return original ID
    let retry_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-prod-1-renamed")
                .header("x-hub-signature-256", &valid_sig)
                .header("content-type", "application/json")
                .body(Body::from(valid_payload))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(retry_res.status(), StatusCode::OK);
    let retry = json_body(retry_res).await;
    assert_eq!(retry["id"], valid_prod["id"]);
    assert_eq!(retry["deduplicated"], true);

    // Conflicting reuse of same delivery_id with different payload -> 409
    let conflict_payload = serde_json::to_vec(&json!({
        "ref": "refs/heads/main",
        "after": "2222222222222222222222222222222222222222",
        "deleted": false,
        "repository": { "id": 99001122 }
    }))
    .unwrap();
    let conflict_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-prod-1")
                .header(
                    "x-hub-signature-256",
                    sign_hub_sha256(&webhook_secret, &conflict_payload),
                )
                .header("content-type", "application/json")
                .body(Body::from(conflict_payload))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(conflict_res.status(), StatusCode::CONFLICT);

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(dispatched.load(Ordering::SeqCst), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ghcr_stale_rejection_and_restart_dedup() {
    let dir = std::env::temp_dir().join(format!("opsku-sources-ghcr-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core = boot_core(&db_url).await;
    let (dev_node, _dev_sk) = enroll_node(&core.app, "dev-app-1", "dev").await;

    let proj_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/projects")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "Images App" }).to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    let project_id = json_body(proj_res).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let env_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/projects/{project_id}/environments"))
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "dev" }).to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    let dev_env_id = json_body(env_res).await["id"].as_str().unwrap().to_string();

    let stack_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/stacks")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "project_id": project_id,
                        "environment_id": dev_env_id,
                        "node_id": dev_node.to_string(),
                        "name": "web-container",
                        "source_type": "ghcr_image",
                        "approved_workspace": "/srv/stacks/web-container",
                        "image_ref": "ghcr.io/busyra-tech/web:dev",
                        "ghcr_owner_id": 778899,
                        "ghcr_owner": "busyra-tech",
                        "ghcr_package": "web",
                        "ghcr_tag": "dev",
                        "auto_deploy": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(stack_res.status(), StatusCode::CREATED);
    let stack = json_body(stack_res).await;
    let stack_id = stack["id"].as_str().unwrap().to_string();
    let secret = stack["webhook_secret"].as_str().unwrap().to_string();

    // Newer valid GHCR published payload at 12:00Z -> queued
    let newer_digest = "sha256:111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000";
    let newer_payload = serde_json::to_vec(&json!({
        "action": "published",
        "package": {
            "name": "web",
            "package_type": "container",
            "owner": { "id": 778899, "login": "busyra-tech" },
            "package_version": {
                "name": newer_digest,
                "updated_at": "2026-10-10T12:00:00Z",
                "container_metadata": {
                    "tag": { "name": "dev" },
                    "manifest": { "digest": newer_digest }
                }
            }
        }
    }))
    .unwrap();
    let newer_sig = sign_hub_sha256(&secret, &newer_payload);
    let first_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "package")
                .header("x-github-delivery", "ghcr-1")
                .header("x-hub-signature-256", &newer_sig)
                .header("content-type", "application/json")
                .body(Body::from(newer_payload.clone()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(first_res.status(), StatusCode::OK);
    let first_json = json_body(first_res).await;
    assert_eq!(first_json["status"], "queued");

    // Stale event with earlier timestamp (11:00Z) -> rejected 409
    let stale_digest = "sha256:9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff";
    let stale_payload = serde_json::to_vec(&json!({
        "action": "published",
        "package": {
            "name": "web",
            "package_type": "container",
            "owner": { "id": 778899, "login": "busyra-tech" },
            "package_version": {
                "name": stale_digest,
                "updated_at": "2026-10-10T11:00:00Z",
                "container_metadata": {
                    "tag": { "name": "dev" },
                    "manifest": { "digest": stale_digest }
                }
            }
        }
    }))
    .unwrap();
    let stale_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "package")
                .header("x-github-delivery", "ghcr-stale")
                .header(
                    "x-hub-signature-256",
                    sign_hub_sha256(&secret, &stale_payload),
                )
                .header("content-type", "application/json")
                .body(Body::from(stale_payload))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(stale_res.status(), StatusCode::CONFLICT);

    // Wrong tag -> 403
    let wrong_tag_payload = serde_json::to_vec(&json!({
        "action": "published",
        "package": {
            "name": "web",
            "package_type": "container",
            "owner": { "id": 778899, "login": "busyra-tech" },
            "package_version": {
                "name": newer_digest,
                "updated_at": "2026-10-10T12:05:00Z",
                "container_metadata": {
                    "tag": { "name": "latest" },
                    "manifest": { "digest": newer_digest }
                }
            }
        }
    }))
    .unwrap();
    let wrong_tag_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "package")
                .header("x-github-delivery", "ghcr-wrong-tag")
                .header(
                    "x-hub-signature-256",
                    sign_hub_sha256(&secret, &wrong_tag_payload),
                )
                .header("content-type", "application/json")
                .body(Body::from(wrong_tag_payload))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_tag_res.status(), StatusCode::FORBIDDEN);

    // Drop & reboot Core -> dedup persists across restarts
    drop(core);
    let rebooted = boot_core(&db_url).await;
    let after_restart = rebooted
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "package")
                .header("x-github-delivery", "ghcr-1")
                .header("x-hub-signature-256", &newer_sig)
                .header("content-type", "application/json")
                .body(Body::from(newer_payload))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(after_restart.status(), StatusCode::OK);
    let after_json = json_body(after_restart).await;
    assert_eq!(after_json["id"], first_json["id"]);
    assert_eq!(after_json["deduplicated"], true);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rotation_encryption_lint_and_rbac() {
    let dir = std::env::temp_dir().join(format!("opsku-sources-sec-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("core.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let core = boot_core(&db_url).await;
    let (prod_node, _) = enroll_node(&core.app, "prod-sec-1", "prod").await;
    let (dev_node, _) = enroll_node(&core.app, "dev-sec-1", "dev").await;

    let (_admin_id, admin_cookie, admin_csrf) =
        create_session_user(&core.app, &core.state, "admin@busyra.id", "admin", true).await;
    let (_op_id, op_cookie, op_csrf) =
        create_session_user(&core.app, &core.state, "op@busyra.id", "operator", true).await;
    let (_stale_admin_id, stale_admin_cookie, stale_admin_csrf) = create_session_user(
        &core.app,
        &core.state,
        "admin-stale@busyra.id",
        "admin",
        false,
    )
    .await;

    let proj_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/projects")
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "Vault Project" }).to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(proj_res.status(), StatusCode::CREATED);
    let project_id = json_body(proj_res).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Operator forbidden from creating prod environment
    let op_prod_env = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/projects/{project_id}/environments"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "prod" }).to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(op_prod_env.status(), StatusCode::FORBIDDEN);

    let prod_env_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/projects/{project_id}/environments"))
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "prod" }).to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(prod_env_res.status(), StatusCode::CREATED);
    let prod_env_id = json_body(prod_env_res).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let dev_env_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/projects/{project_id}/environments"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "dev" }).to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(dev_env_res.status(), StatusCode::CREATED);
    let dev_env_id = json_body(dev_env_res).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Unsafe compose fails security linter
    let unsafe_stack = core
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
                        "environment_id": dev_env_id,
                        "node_id": dev_node.to_string(),
                        "name": "unsafe-stack",
                        "source_type": "compose_inline",
                        "compose_inline": "services:\n  app:\n    image: nginx:1.27\n    privileged: true\n"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(unsafe_stack.status(), StatusCode::BAD_REQUEST);

    // Cross-env placement rejected (prod env on dev node)
    let cross_env = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/stacks")
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "project_id": project_id,
                        "environment_id": prod_env_id,
                        "node_id": dev_node.to_string(),
                        "name": "mismatch-stack",
                        "source_type": "compose_inline",
                        "compose_inline": "services:\n  app:\n    image: nginx:1.27\n"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(cross_env.status(), StatusCode::BAD_REQUEST);

    // Valid prod stack with secret env vars + git token
    let secret_env_val = "super-secret-db-dsn-value-xyz";
    let secret_git_token = "ghp_secretTokenValueDoNotLeak1234";
    let created_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/stacks")
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "project_id": project_id,
                        "environment_id": prod_env_id,
                        "node_id": prod_node.to_string(),
                        "name": "secure-prod",
                        "source_type": "git_repo",
                        "approved_workspace": "/srv/stacks/secure-prod",
                        "git_repo_id": 556677,
                        "git_repo_url": "https://github.com/busyra-tech/secure-prod",
                        "git_branch": "main",
                        "git_token": secret_git_token,
                        "env_vars": { "DATABASE_URL": secret_env_val },
                        "auto_deploy": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(created_res.status(), StatusCode::CREATED);
    let created = json_body(created_res).await;
    let stack_id = created["id"].as_str().unwrap().to_string();
    let old_secret = created["webhook_secret"].as_str().unwrap().to_string();

    // Encrypted at rest
    let db_row = sqlx::query(
        "SELECT git_token_enc, env_vars_enc, webhook_secret_enc FROM stacks WHERE id = ?",
    )
    .bind(&stack_id)
    .fetch_one(&core.state.db)
    .await
    .unwrap();
    let git_enc: Option<String> = db_row.get("git_token_enc");
    let env_enc: Option<String> = db_row.get("env_vars_enc");
    let wh_enc: String = db_row.get("webhook_secret_enc");
    let git_raw = git_enc.unwrap();
    let env_raw = env_enc.unwrap();
    assert_eq!(git_raw.split(':').count(), 4);
    assert_eq!(env_raw.split(':').count(), 4);
    assert_eq!(wh_enc.split(':').count(), 4);
    assert!(!git_raw.contains(secret_git_token));
    assert!(!env_raw.contains(secret_env_val));

    // GET /stacks/{id} never exposes raw secret values
    let get_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::get(format!("/opsku/api/v1/stacks/{stack_id}"))
                .header("cookie", &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(get_res.status(), StatusCode::OK);
    let get_bytes = get_res.into_body().collect().await.unwrap().to_bytes();
    let get_text = String::from_utf8_lossy(&get_bytes);
    assert!(!get_text.contains(secret_env_val));
    assert!(!get_text.contains(secret_git_token));
    assert!(!get_text.contains(&old_secret));

    // Audit table never contains raw secrets
    let audit_rows = sqlx::query("SELECT metadata_json FROM audit_logs")
        .fetch_all(&core.state.db)
        .await
        .unwrap();
    for r in audit_rows {
        let meta: String = r.get("metadata_json");
        assert!(!meta.contains(secret_env_val));
        assert!(!meta.contains(secret_git_token));
        assert!(!meta.contains(&old_secret));
    }

    // Operator cannot PATCH or rotate prod stack
    let op_patch = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::patch(format!("/opsku/api/v1/stacks/{stack_id}"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "git_branch": "hacked" }).to_string()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(op_patch.status(), StatusCode::FORBIDDEN);

    let op_rotate = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{stack_id}/rotate-webhook"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(op_rotate.status(), StatusCode::FORBIDDEN);

    // Stale admin session without recent step-up cannot rotate webhook secret
    let stale_rotate = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{stack_id}/rotate-webhook"))
                .header("cookie", &stale_admin_cookie)
                .header("x-opsku-csrf", &stale_admin_csrf)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(stale_rotate.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(stale_rotate).await["error"]["code"],
        "STEP_UP_REQUIRED"
    );

    // Admin rotates webhook secret -> old secret rejected, new accepted
    let rot_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/stacks/{stack_id}/rotate-webhook"))
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rot_res.status(), StatusCode::OK);
    let rot = json_body(rot_res).await;
    let new_secret = rot["webhook_secret"].as_str().unwrap().to_string();
    assert_ne!(new_secret, old_secret);

    let payload = serde_json::to_vec(&json!({
        "ref": "refs/heads/main",
        "after": "3333333333333333333333333333333333333333",
        "deleted": false,
        "repository": { "id": 556677 }
    }))
    .unwrap();

    let old_sig_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-after-rotate-old")
                .header(
                    "x-hub-signature-256",
                    sign_hub_sha256(&old_secret, &payload),
                )
                .header("content-type", "application/json")
                .body(Body::from(payload.clone()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(old_sig_res.status(), StatusCode::UNAUTHORIZED);

    let new_sig_res = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::post(format!("/opsku/api/v1/webhooks/deploy/{stack_id}"))
                .header("x-github-event", "push")
                .header("x-github-delivery", "deliv-after-rotate-new")
                .header(
                    "x-hub-signature-256",
                    sign_hub_sha256(&new_secret, &payload),
                )
                .header("content-type", "application/json")
                .body(Body::from(payload))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(new_sig_res.status(), StatusCode::OK);
    assert_eq!(json_body(new_sig_res).await["status"], "awaiting_approval");

    // Cannot delete prod stack while an awaiting_approval job exists (409 Conflict)
    let del_active = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::delete(format!("/opsku/api/v1/stacks/{stack_id}"))
                .header("cookie", &admin_cookie)
                .header("x-opsku-csrf", &admin_csrf)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(del_active.status(), StatusCode::CONFLICT);

    // Operator can create, patch (dev), bump revision, and delete a dev stack
    let dev_stack_res = core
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
                        "environment_id": dev_env_id,
                        "node_id": dev_node.to_string(),
                        "name": "dev-compose",
                        "source_type": "compose_inline",
                        "compose_inline": "services:\n  web:\n    image: nginx:1.27\n"
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(dev_stack_res.status(), StatusCode::CREATED);
    let dev_stack_id = json_body(dev_stack_res).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let patch_dev = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::patch(format!("/opsku/api/v1/stacks/{dev_stack_id}"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "env_vars": { "set": { "APP_MODE": "sandbox" }, "remove": [] }
                    })
                    .to_string(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(patch_dev.status(), StatusCode::OK);
    let patched = json_body(patch_dev).await;
    assert_eq!(patched["revision"], 2);
    assert_eq!(patched["env_version"], 2);
    assert_eq!(patched["env_keys"], json!(["APP_MODE"]));

    let del_dev = core
        .app
        .clone()
        .oneshot(attach_ip(
            Request::delete(format!("/opsku/api/v1/stacks/{dev_stack_id}"))
                .header("cookie", &op_cookie)
                .header("x-opsku-csrf", &op_csrf)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(del_dev.status(), StatusCode::OK);

    let _ = std::fs::remove_dir_all(&dir);
}
