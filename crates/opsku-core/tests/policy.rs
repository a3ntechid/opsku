use axum::{
    body::Body,
    http::{HeaderMap, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use opsku_core::{
    AppState, auth, build_router_with_base, init_db,
    policy::{Action, Decision, Target, TargetKind, authorize},
};
use opsku_protocol::{Envelope, FrameKind, RpcResponse};
use serde_json::{Value, json};
use sqlx::Row;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::mpsc;
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://busyratech.web.id";
const ADMIN_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";
const SIGNING_KEY: &str = "opsku-test-signing-key-0123456789abcdef";
const PASSWORD: &str = "Correct-Horse-Battery-Staple-42!";

struct TestEnv {
    state: AppState,
    app: axum::Router,
}

async fn setup() -> TestEnv {
    let db = init_db("sqlite::memory:").await.expect("init db");
    let state = AppState::new(db, ADMIN_TOKEN.into())
        .with_browser_config(ORIGIN.into(), Vec::new())
        .with_security_config(SIGNING_KEY, None)
        .expect("security config");
    let app = build_router_with_base(state.clone(), "/opsku");
    TestEnv { state, app }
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

fn extract_session_cookie(res: &axum::response::Response) -> String {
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

async fn create_user_and_login(
    env: &TestEnv,
    admin_cookie: &str,
    admin_csrf: &str,
    name: &str,
    email: &str,
    role: &str,
    allow_shell: bool,
) -> (String, String, String) {
    let res = send(
        &env.app,
        Request::post("/opsku/api/v1/users")
            .header("origin", ORIGIN)
            .header("cookie", admin_cookie)
            .header("x-opsku-csrf", admin_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "name": name,
                    "email": email,
                    "password": PASSWORD,
                    "role": role,
                    "allow_shell": allow_shell,
                    "email_verified": true
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let id = read_json(res).await["id"].as_str().unwrap().to_string();
    let (cookie, csrf) = login_and_reauth(env, email, PASSWORD).await;
    (id, cookie, csrf)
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
    let cookie = extract_session_cookie(&login);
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
    let new_cookie = extract_session_cookie(&reauth);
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

async fn create_node(env: &TestEnv, name: &str, env_name: &str) -> Uuid {
    let res = send(
        &env.app,
        Request::post("/api/v1/nodes")
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "name": name, "env": env_name }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let body = read_json(res).await;
    Uuid::parse_str(body["node_id"].as_str().unwrap()).unwrap()
}

async fn spawn_mock_agent(env: &TestEnv, node_id: Uuid) -> Arc<AtomicUsize> {
    let dispatches = Arc::new(AtomicUsize::new(0));
    let counter = dispatches.clone();
    let hub = env.state.hub.clone();
    let (tx, mut rx) = mpsc::channel::<Envelope>(32);
    hub.register(node_id, tx).await;
    tokio::spawn(async move {
        while let Some(req) = rx.recv().await {
            if req.kind == FrameKind::Req {
                counter.fetch_add(1, Ordering::SeqCst);
                hub.resolve_rpc(req.id, RpcResponse::success(json!({ "ok": true })))
                    .await;
            }
        }
    });
    dispatches
}

async fn create_action_request(
    env: &TestEnv,
    cookie: &str,
    csrf: &str,
    node_id: Uuid,
    method: &str,
    params: Value,
    reason: &str,
) -> (StatusCode, Value) {
    let res = send(
        &env.app,
        Request::post("/opsku/api/v1/action-requests")
            .header("origin", ORIGIN)
            .header("cookie", cookie)
            .header("x-opsku-csrf", csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "node_id": node_id,
                    "method": method,
                    "params": params,
                    "reason": reason
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    let status = res.status();
    (status, read_json(res).await)
}

async fn approve_request(
    env: &TestEnv,
    cookie: &str,
    csrf: &str,
    request_id: &str,
    typed_name: &str,
    reason: &str,
) -> (StatusCode, Value) {
    let res = send(
        &env.app,
        Request::post("/opsku/api/v1/approvals")
            .header("origin", ORIGIN)
            .header("cookie", cookie)
            .header("x-opsku-csrf", csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "request_id": request_id,
                    "typed_name": typed_name,
                    "reason": reason
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    let status = res.status();
    (status, read_json(res).await)
}

#[tokio::test]
async fn one_grant_one_operation() {
    let env = setup().await;
    let (admin1_id, admin1_cookie, admin1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let (_admin2_id, admin2_cookie, admin2_csrf) = create_user_and_login(
        &env,
        &admin1_cookie,
        &admin1_csrf,
        "Admin Two",
        "admin2@example.com",
        "admin",
        true,
    )
    .await;
    let node_id = create_node(&env, "prod-core-1", "prod").await;
    let dispatch_counter = spawn_mock_agent(&env, node_id).await;
    let params = json!({
        "project": "web-app",
        "compose_file": "/opt/stacks/web-app/compose.yml"
    });

    // 1. Missing grant -> 428 PRECONDITION_REQUIRED
    let missing = send(
        &env.app,
        Request::post(format!("/opsku/api/v1/nodes/{node_id}/rpc"))
            .header("origin", ORIGIN)
            .header("cookie", &admin1_cookie)
            .header("x-opsku-csrf", &admin1_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "method": "docker.compose_apply",
                    "idempotency_key": "missing-1",
                    "params": params
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    let missing_grant = missing.status().as_u16();
    assert_eq!(missing_grant, 428);

    // 2. Self-approval rejected -> 403 FORBIDDEN
    let (req_status, req_body) = create_action_request(
        &env,
        &admin1_cookie,
        &admin1_csrf,
        node_id,
        "docker.compose_apply",
        params.clone(),
        "deploy release v2",
    )
    .await;
    assert_eq!(req_status, StatusCode::CREATED);
    let req_id = req_body["request_id"].as_str().unwrap().to_string();
    let resource_id = req_body["resource_id"].as_str().unwrap().to_string();

    let (self_status, _) = approve_request(
        &env,
        &admin1_cookie,
        &admin1_csrf,
        &req_id,
        &resource_id,
        "trying self approve",
    )
    .await;
    let self_approve = self_status.as_u16();
    assert_eq!(self_approve, 403);

    // 3. Stale revision after ABA change-and-change-back -> 409 CONFLICT
    let (ok_status, approval_body) = approve_request(
        &env,
        &admin2_cookie,
        &admin2_csrf,
        &req_id,
        &resource_id,
        "reviewed release v2",
    )
    .await;
    assert_eq!(ok_status, StatusCode::CREATED);
    let stale_grant_id = approval_body["approval_id"].as_str().unwrap().to_string();

    // ABA mutation: prod -> dev -> prod bumps monotonic node_revisions.revision
    sqlx::query("UPDATE nodes SET env = 'dev' WHERE id = ?")
        .bind(node_id.to_string())
        .execute(&env.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE nodes SET env = 'prod' WHERE id = ?")
        .bind(node_id.to_string())
        .execute(&env.state.db)
        .await
        .unwrap();

    let stale = send(
        &env.app,
        Request::post(format!("/opsku/api/v1/nodes/{node_id}/rpc"))
            .header("origin", ORIGIN)
            .header("cookie", &admin1_cookie)
            .header("x-opsku-csrf", &admin1_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "method": "docker.compose_apply",
                    "idempotency_key": "stale-1",
                    "approval_id": stale_grant_id,
                    "params": params
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    let stale_revision = stale.status().as_u16();
    assert_eq!(stale_revision, 409);
    assert_eq!(dispatch_counter.load(Ordering::SeqCst), 0);

    // 4. Fresh grant raced concurrently across BOTH /api/v1 and /opsku/api/v1 -> exactly 1 dispatch
    let (req2_status, req2_body) = create_action_request(
        &env,
        &admin1_cookie,
        &admin1_csrf,
        node_id,
        "docker.compose_apply",
        json!({
            "compose_file": "/opt/stacks/web-app/compose.yml",
            "project": "web-app"
        }),
        "deploy release v2 rebased",
    )
    .await;
    assert_eq!(req2_status, StatusCode::CREATED);
    let req2_id = req2_body["request_id"].as_str().unwrap().to_string();
    let res2_id = req2_body["resource_id"].as_str().unwrap().to_string();

    let (apr2_status, apr2_body) = approve_request(
        &env,
        &admin2_cookie,
        &admin2_csrf,
        &req2_id,
        &res2_id,
        "reviewed rebased v2",
    )
    .await;
    assert_eq!(apr2_status, StatusCode::CREATED);
    let grant_id = apr2_body["approval_id"].as_str().unwrap().to_string();

    let app_a = env.app.clone();
    let app_b = env.app.clone();
    let g_a = grant_id.clone();
    let g_b = grant_id.clone();
    let c_a = admin1_cookie.clone();
    let x_a = admin1_csrf.clone();
    let p_a = params.clone();
    let p_b = params.clone();

    let (res_a, res_b) = tokio::join!(
        send(
            &app_a,
            Request::post(format!("/opsku/api/v1/nodes/{node_id}/rpc"))
                .header("origin", ORIGIN)
                .header("cookie", c_a)
                .header("x-opsku-csrf", x_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "method": "docker.compose_apply",
                        "idempotency_key": "race-opsku",
                        "approval_id": g_a,
                        "params": p_a
                    })
                    .to_string(),
                ))
                .unwrap(),
        ),
        send(
            &app_b,
            Request::post(format!("/api/v1/nodes/{node_id}/rpc"))
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "method": "docker.compose_apply",
                        "idempotency_key": "race-machine",
                        "approval_id": g_b,
                        "params": p_b
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
    );

    let mut statuses = [res_a.status().as_u16(), res_b.status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);

    let dispatches = dispatch_counter.load(Ordering::SeqCst);
    assert_eq!(dispatches, 1);

    let session_actor = format!("user:{admin1_id}");
    let row = sqlx::query("SELECT actor FROM operations WHERE approval_id = ?")
        .bind(&grant_id)
        .fetch_one(&env.state.db)
        .await
        .unwrap();
    let actor: String = row.get("actor");
    if res_a.status() == StatusCode::OK {
        assert_eq!(actor, session_actor);
    } else {
        let (rs, rb) = create_action_request(
            &env,
            &admin1_cookie,
            &admin1_csrf,
            node_id,
            "docker.compose_apply",
            params.clone(),
            "session actor check",
        )
        .await;
        assert_eq!(rs, StatusCode::CREATED);
        let (_, ab) = approve_request(
            &env,
            &admin2_cookie,
            &admin2_csrf,
            rb["request_id"].as_str().unwrap(),
            rb["resource_id"].as_str().unwrap(),
            "approved for session actor check",
        )
        .await;
        let gid = ab["approval_id"].as_str().unwrap();
        let exec = send(
            &env.app,
            Request::post(format!("/opsku/api/v1/nodes/{node_id}/rpc"))
                .header("origin", ORIGIN)
                .header("cookie", &admin1_cookie)
                .header("x-opsku-csrf", &admin1_csrf)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "method": "docker.compose_apply",
                        "idempotency_key": "session-actor-check",
                        "approval_id": gid,
                        "params": params
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(exec.status(), StatusCode::OK);
        let sess_op_actor: String =
            sqlx::query_scalar("SELECT actor FROM operations WHERE approval_id = ?")
                .bind(gid)
                .fetch_one(&env.state.db)
                .await
                .unwrap();
        assert_eq!(sess_op_actor, session_actor);
    }
}

#[tokio::test]
async fn rejects_body_actor_and_unclassified_raw_writes() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let node_id = create_node(&env, "dev-1", "dev").await;

    for (uri, auth_headers) in [
        (format!("/api/v1/nodes/{node_id}/rpc"), false),
        (format!("/opsku/api/v1/nodes/{node_id}/rpc"), true),
    ] {
        let mut builder = Request::post(&uri).header("content-type", "application/json");
        if auth_headers {
            builder = builder
                .header("origin", ORIGIN)
                .header("cookie", &a1_cookie)
                .header("x-opsku-csrf", &a1_csrf);
        } else {
            builder = builder.header("authorization", format!("Bearer {ADMIN_TOKEN}"));
        }
        let body_actor = send(
            &env.app,
            builder
                .body(Body::from(
                    json!({
                        "method": "sys.snapshot",
                        "actor": "spoofed-admin",
                        "idempotency_key": format!("spoof-{}", Uuid::new_v4())
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(body_actor.status(), StatusCode::BAD_REQUEST, "uri={uri}");
    }

    for (method, params) in [
        ("raw.exec", json!({ "cmd": "id" })),
        ("shell.run", json!({})),
        ("svc.action", json!({ "unit": "nginx", "action": "mask" })),
        (
            "docker.action",
            json!({ "container": "web", "action": "exec" }),
        ),
    ] {
        let res = send(
            &env.app,
            Request::post(format!("/opsku/api/v1/nodes/{node_id}/rpc"))
                .header("origin", ORIGIN)
                .header("cookie", &a1_cookie)
                .header("x-opsku-csrf", &a1_csrf)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "method": method,
                        "params": params,
                        "idempotency_key": format!("unclass-{}", Uuid::new_v4())
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "method={method}");
    }
}

#[tokio::test]
async fn rejects_machine_and_apikey_approvals_and_disabled_approver() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let (a2_id, a2_cookie, a2_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Admin Two",
        "admin2@example.com",
        "admin",
        false,
    )
    .await;
    let node_id = create_node(&env, "prod-2", "prod").await;
    let dispatch_counter = spawn_mock_agent(&env, node_id).await;

    let (rs, rb) = create_action_request(
        &env,
        &a1_cookie,
        &a1_csrf,
        node_id,
        "docker.compose_apply",
        json!({ "project": "api", "compose_file": "/opt/api/compose.yml" }),
        "deploy api",
    )
    .await;
    assert_eq!(rs, StatusCode::CREATED);
    let req_id = rb["request_id"].as_str().unwrap();
    let res_id = rb["resource_id"].as_str().unwrap();

    // System token cannot approve
    let sys_apr = send(
        &env.app,
        Request::post("/opsku/api/v1/approvals")
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "request_id": req_id, "typed_name": res_id, "reason": "machine try" })
                    .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(sys_apr.status(), StatusCode::FORBIDDEN);

    // Personal API key cannot approve
    let key_res = send(
        &env.app,
        Request::post("/opsku/api/v1/api-keys")
            .header("origin", ORIGIN)
            .header("cookie", &a2_cookie)
            .header("x-opsku-csrf", &a2_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "name": "ci", "scopes": ["read", "write"] }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(key_res.status(), StatusCode::CREATED);
    let api_key = read_json(key_res).await["key"]
        .as_str()
        .unwrap()
        .to_string();

    let key_apr = send(
        &env.app,
        Request::post("/opsku/api/v1/approvals")
            .header("authorization", format!("Bearer {api_key}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "request_id": req_id, "typed_name": res_id, "reason": "key try" })
                    .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(key_apr.status(), StatusCode::FORBIDDEN);

    // Admin2 approves, then Admin1 disables Admin2 -> grant must fail!
    let (ok_s, ok_b) =
        approve_request(&env, &a2_cookie, &a2_csrf, req_id, res_id, "approved").await;
    assert_eq!(ok_s, StatusCode::CREATED);
    let grant_id = ok_b["approval_id"].as_str().unwrap();

    let disable = send(
        &env.app,
        Request::delete(format!("/opsku/api/v1/users/{a2_id}"))
            .header("origin", ORIGIN)
            .header("cookie", &a1_cookie)
            .header("x-opsku-csrf", &a1_csrf)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(disable.status(), StatusCode::NO_CONTENT);

    let exec = send(
        &env.app,
        Request::post(format!("/opsku/api/v1/nodes/{node_id}/rpc"))
            .header("origin", ORIGIN)
            .header("cookie", &a1_cookie)
            .header("x-opsku-csrf", &a1_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "method": "docker.compose_apply",
                    "idempotency_key": "disabled-approver-1",
                    "approval_id": grant_id,
                    "params": { "project": "api", "compose_file": "/opt/api/compose.yml" }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert!(matches!(
        exec.status(),
        StatusCode::FORBIDDEN | StatusCode::CONFLICT
    ));
    assert_eq!(dispatch_counter.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn aba_target_revision_blocks_stale_approval_issue() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let (_a2_id, a2_cookie, a2_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Admin Two",
        "admin2@example.com",
        "admin",
        false,
    )
    .await;
    let node_id = create_node(&env, "prod-aba", "prod").await;

    let (rs, rb) = create_action_request(
        &env,
        &a1_cookie,
        &a1_csrf,
        node_id,
        "svc.action",
        json!({ "unit": "nginx", "action": "restart" }),
        "restart nginx",
    )
    .await;
    assert_eq!(rs, StatusCode::CREATED);
    let req_id = rb["request_id"].as_str().unwrap();
    let res_id = rb["resource_id"].as_str().unwrap();

    sqlx::query("UPDATE nodes SET name = 'prod-aba-tmp' WHERE id = ?")
        .bind(node_id.to_string())
        .execute(&env.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE nodes SET name = 'prod-aba' WHERE id = ?")
        .bind(node_id.to_string())
        .execute(&env.state.db)
        .await
        .unwrap();

    let (apr_s, _) = approve_request(&env, &a2_cookie, &a2_csrf, req_id, res_id, "late").await;
    assert_eq!(apr_s, StatusCode::CONFLICT);
}

#[tokio::test]
async fn denied_shell_logs_ws_query_token_and_dry_run_parity() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let (_v_id, v_cookie, v_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Viewer",
        "viewer@example.com",
        "viewer",
        false,
    )
    .await;
    let (_op_id, op_cookie, _op_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Operator",
        "op@example.com",
        "operator",
        false,
    )
    .await;
    let (_op_sh_id, op_sh_cookie, _op_sh_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "OpShell",
        "opsh@example.com",
        "operator",
        true,
    )
    .await;

    let dev_node = create_node(&env, "dev-ws", "dev").await;
    let prod_node = create_node(&env, "prod-ws", "prod").await;
    let _ = spawn_mock_agent(&env, prod_node).await;

    // 1. ?token= query-string auth forbidden on BOTH prefixes and BOTH WS endpoints
    for uri in [
        format!("/api/v1/nodes/{dev_node}/terminal?token={ADMIN_TOKEN}"),
        format!("/opsku/api/v1/nodes/{dev_node}/terminal?token={ADMIN_TOKEN}"),
        format!("/api/v1/nodes/{dev_node}/logs/ws?token={ADMIN_TOKEN}&source=docker&target=web"),
        format!(
            "/opsku/api/v1/nodes/{dev_node}/logs/ws?token={ADMIN_TOKEN}&source=docker&target=web"
        ),
    ] {
        let r = send(&env.app, Request::get(&uri).body(Body::empty()).unwrap()).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
    }

    // 2. Viewer denied logs WS & docker.logs RPC
    let v_logs = send(
        &env.app,
        Request::get(format!(
            "/opsku/api/v1/nodes/{dev_node}/logs/ws?source=docker&target=web"
        ))
        .header("origin", ORIGIN)
        .header("cookie", &v_cookie)
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(v_logs.status(), StatusCode::FORBIDDEN);

    let v_docker_logs = send(
        &env.app,
        Request::post(format!("/opsku/api/v1/nodes/{dev_node}/rpc"))
            .header("origin", ORIGIN)
            .header("cookie", &v_cookie)
            .header("x-opsku-csrf", &v_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "method": "docker.logs", "params": { "container": "web" } }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(v_docker_logs.status(), StatusCode::FORBIDDEN);

    // 3. Operator without allow_shell denied dev terminal; with allow_shell denied prod terminal
    let op_no_shell = send(
        &env.app,
        Request::get(format!("/opsku/api/v1/nodes/{dev_node}/terminal"))
            .header("origin", ORIGIN)
            .header("cookie", &op_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(op_no_shell.status(), StatusCode::FORBIDDEN);

    let op_prod_shell = send(
        &env.app,
        Request::get(format!("/opsku/api/v1/nodes/{prod_node}/terminal"))
            .header("origin", ORIGIN)
            .header("cookie", &op_sh_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(op_prod_shell.status(), StatusCode::FORBIDDEN);

    // 4. Machine token denied terminal
    let sys_shell = send(
        &env.app,
        Request::get(format!("/api/v1/nodes/{dev_node}/terminal"))
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(sys_shell.status(), StatusCode::FORBIDDEN);

    // 5. Wrong/missing Origin denied on session WS
    let bad_origin = send(
        &env.app,
        Request::get(format!(
            "/opsku/api/v1/nodes/{dev_node}/logs/ws?source=docker&target=web"
        ))
        .header("origin", "https://evil.example")
        .header("cookie", &op_cookie)
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // 6. dry_run parity: compose_apply dry_run allowed on prod, compose_down / db.provision / edge.route_sync NOT bypassed
    let safe_dry = send(
        &env.app,
        Request::post(format!("/opsku/api/v1/nodes/{prod_node}/rpc"))
            .header("origin", ORIGIN)
            .header("cookie", &a1_cookie)
            .header("x-opsku-csrf", &a1_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "method": "docker.compose_apply",
                    "dry_run": true,
                    "params": { "project": "app", "compose_file": "/opt/app/compose.yml" }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(safe_dry.status(), StatusCode::OK);

    for unsafe_method in [
        "docker.compose_down",
        "git.deploy_compose",
        "edge.route_sync",
        "db.provision",
    ] {
        let r = send(
            &env.app,
            Request::post(format!("/opsku/api/v1/nodes/{prod_node}/rpc"))
                .header("origin", ORIGIN)
                .header("cookie", &a1_cookie)
                .header("x-opsku-csrf", &a1_csrf)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "method": unsafe_method,
                        "dry_run": true,
                        "params": {}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(
            r.status(),
            StatusCode::PRECONDITION_REQUIRED,
            "method={unsafe_method}"
        );
    }

    // 7. Ambiguous target env fails closed in policy::authorize
    let mut h = HeaderMap::new();
    h.insert(
        header::AUTHORIZATION,
        format!("Bearer {ADMIN_TOKEN}").parse().unwrap(),
    );
    let sys_ctx = auth::resolve(&env.state, &h).await.unwrap();
    let ambig = Target {
        kind: TargetKind::Node,
        id: Some(prod_node.to_string()),
        node_id: Some(prod_node.to_string()),
        env: None,
        revision: 1,
    };
    assert!(
        authorize(
            &sys_ctx,
            &ambig,
            &Action::DispatchRpc {
                method: "svc.action".into(),
                params: json!({ "unit": "nginx", "action": "restart" }),
                dry_run: false,
            },
        )
        .is_err()
    );
    let prod_target = Target {
        kind: TargetKind::Node,
        id: Some(prod_node.to_string()),
        node_id: Some(prod_node.to_string()),
        env: Some("prod".into()),
        revision: 1,
    };
    assert_eq!(
        authorize(
            &sys_ctx,
            &prod_target,
            &Action::DispatchRpc {
                method: "backup.run".into(),
                params: json!({}),
                dry_run: false,
            },
        )
        .unwrap(),
        Decision::RequireProdApproval
    );
}

#[tokio::test]
async fn last_admin_race_and_reject_audit_flow() {
    let env = setup().await;
    let (a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let (a2_id, a2_cookie, a2_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Admin Two",
        "admin2@example.com",
        "admin",
        false,
    )
    .await;

    // Concurrent mutual disable -> at least 1 admin remains
    let (r1, r2) = tokio::join!(
        send(
            &env.app,
            Request::delete(format!("/opsku/api/v1/users/{a2_id}"))
                .header("origin", ORIGIN)
                .header("cookie", &a1_cookie)
                .header("x-opsku-csrf", &a1_csrf)
                .body(Body::empty())
                .unwrap(),
        ),
        send(
            &env.app,
            Request::delete(format!("/opsku/api/v1/users/{a1_id}"))
                .header("origin", ORIGIN)
                .header("cookie", &a2_cookie)
                .header("x-opsku-csrf", &a2_csrf)
                .body(Body::empty())
                .unwrap(),
        )
    );
    let active_admins: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1")
            .fetch_one(&env.state.db)
            .await
            .unwrap();
    assert!(active_admins >= 1);
    assert!(r1.status() == StatusCode::NO_CONTENT || r2.status() == StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn reject_request_and_read_audit_operations() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let (_a2_id, a2_cookie, a2_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Admin Two",
        "admin2@example.com",
        "admin",
        false,
    )
    .await;
    let node_id = create_node(&env, "prod-rej", "prod").await;

    let (rs, rb) = create_action_request(
        &env,
        &a1_cookie,
        &a1_csrf,
        node_id,
        "fw.allow_temp",
        json!({ "rule_name": "temp-db", "port": 5432 }),
        "need debug access",
    )
    .await;
    assert_eq!(rs, StatusCode::CREATED);
    let req_id = rb["request_id"].as_str().unwrap();
    let res_id = rb["resource_id"].as_str().unwrap();

    let rej = send(
        &env.app,
        Request::post(format!("/opsku/api/v1/action-requests/{req_id}/reject"))
            .header("origin", ORIGIN)
            .header("cookie", &a2_cookie)
            .header("x-opsku-csrf", &a2_csrf)
            .header("content-type", "application/json")
            .body(Body::from(json!({ "reason": "not justified" }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(rej.status(), StatusCode::OK);

    let (apr_after_rej, _) =
        approve_request(&env, &a2_cookie, &a2_csrf, req_id, res_id, "too late").await;
    assert_eq!(apr_after_rej, StatusCode::CONFLICT);

    let audit_res = send(
        &env.app,
        Request::get("/opsku/api/v1/audit-logs?limit=20")
            .header("cookie", &a1_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(audit_res.status(), StatusCode::OK);
    let audit_json = read_json(audit_res).await;
    assert!(audit_json["audit_logs"].is_array());

    let ops_res = send(
        &env.app,
        Request::get("/opsku/api/v1/operations?limit=20")
            .header("cookie", &a1_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ops_res.status(), StatusCode::OK);
    let ops_json = read_json(ops_res).await;
    assert!(ops_json["operations"].is_array());
}

#[tokio::test]
async fn backup_run_dry_run_requires_approval_on_prod() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let prod_node = create_node(&env, "prod-bak-dry", "prod").await;
    let dispatch_counter = spawn_mock_agent(&env, prod_node).await;

    let res = send(
        &env.app,
        Request::post(format!("/opsku/api/v1/nodes/{prod_node}/rpc"))
            .header("origin", ORIGIN)
            .header("cookie", &a1_cookie)
            .header("x-opsku-csrf", &a1_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "method": "backup.run",
                    "dry_run": true,
                    "params": {
                        "engine": "directory",
                        "target": "/opt/data",
                        "output_dir": "/var/backups/opsku"
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(dispatch_counter.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn consume_approval_failure_rolls_back_and_keeps_grant_unused() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let (_a2_id, a2_cookie, a2_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Admin Two",
        "admin2@example.com",
        "admin",
        false,
    )
    .await;
    let prod_node = create_node(&env, "prod-rb", "prod").await;
    let dispatch_counter = spawn_mock_agent(&env, prod_node).await;
    let params = json!({ "project": "app", "compose_file": "/opt/app/compose.yml" });

    let (rs, rb) = create_action_request(
        &env,
        &a1_cookie,
        &a1_csrf,
        prod_node,
        "docker.compose_apply",
        params.clone(),
        "deploy with rollback check",
    )
    .await;
    assert_eq!(rs, StatusCode::CREATED);
    let (_, ab) = approve_request(
        &env,
        &a2_cookie,
        &a2_csrf,
        rb["request_id"].as_str().unwrap(),
        rb["resource_id"].as_str().unwrap(),
        "approved for rollback check",
    )
    .await;
    let grant_id = ab["approval_id"].as_str().unwrap().to_string();

    // Force UPDATE action_requests to abort AFTER UPDATE approvals succeeded.
    sqlx::query(
        "CREATE TRIGGER fail_mark_executed BEFORE UPDATE OF status ON action_requests
         WHEN NEW.status = 'executed'
         BEGIN SELECT RAISE(ABORT, 'simulated failure'); END",
    )
    .execute(&env.state.db)
    .await
    .unwrap();

    let res = send(
        &env.app,
        Request::post(format!("/opsku/api/v1/nodes/{prod_node}/rpc"))
            .header("origin", ORIGIN)
            .header("cookie", &a1_cookie)
            .header("x-opsku-csrf", &a1_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "method": "docker.compose_apply",
                    "idempotency_key": "rb-fail-1",
                    "approval_id": grant_id,
                    "params": params
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert!(res.status().is_server_error() || res.status() == StatusCode::CONFLICT);
    assert_eq!(dispatch_counter.load(Ordering::SeqCst), 0);

    let consumed_at: Option<i64> =
        sqlx::query_scalar("SELECT consumed_at FROM approvals WHERE id = ?")
            .bind(&grant_id)
            .fetch_one(&env.state.db)
            .await
            .unwrap();
    assert!(
        consumed_at.is_none(),
        "grant must remain unconsumed after tx rollback"
    );

    let denied_audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'approval.consume_denied'",
    )
    .fetch_one(&env.state.db)
    .await
    .unwrap();
    assert!(
        denied_audit >= 1,
        "denial must be audited on separate connection"
    );
}

#[tokio::test]
async fn backup_schedule_binds_name_interval_and_sanitizes_viewer_read() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let (_a2_id, a2_cookie, a2_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Admin Two",
        "admin2@example.com",
        "admin",
        false,
    )
    .await;
    let (_v_id, v_cookie, _v_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Viewer",
        "viewer@example.com",
        "viewer",
        false,
    )
    .await;
    let prod_node = create_node(&env, "prod-sched", "prod").await;
    let inner = json!({
        "engine": "directory",
        "target": "/opt/app",
        "output_dir": "/var/backups/opsku",
        "db_password": "super-secret-password",
        "api_token": "tok_secret_value"
    });
    let (rs, rb) = create_action_request(
        &env,
        &a1_cookie,
        &a1_csrf,
        prod_node,
        "backup.schedule",
        json!({
            "name": "nightly-prod",
            "interval_secs": 86400,
            "params": inner
        }),
        "daily prod backup",
    )
    .await;
    assert_eq!(rs, StatusCode::CREATED);
    let (_, ab) = approve_request(
        &env,
        &a2_cookie,
        &a2_csrf,
        rb["request_id"].as_str().unwrap(),
        rb["resource_id"].as_str().unwrap(),
        "approved daily schedule",
    )
    .await;
    let grant_id = ab["approval_id"].as_str().unwrap().to_string();

    // Tampering interval_secs (86400 -> 300) MUST fail 409
    let tamper_interval = send(
        &env.app,
        Request::post("/opsku/api/v1/backups/schedules")
            .header("origin", ORIGIN)
            .header("cookie", &a1_cookie)
            .header("x-opsku-csrf", &a1_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "node_id": prod_node,
                    "name": "nightly-prod",
                    "interval_secs": 300,
                    "approval_id": grant_id,
                    "params": inner
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(tamper_interval.status(), StatusCode::CONFLICT);

    // Tampering name MUST fail 409
    let tamper_name = send(
        &env.app,
        Request::post("/opsku/api/v1/backups/schedules")
            .header("origin", ORIGIN)
            .header("cookie", &a1_cookie)
            .header("x-opsku-csrf", &a1_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "node_id": prod_node,
                    "name": "other-schedule",
                    "interval_secs": 86400,
                    "approval_id": grant_id,
                    "params": inner
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(tamper_name.status(), StatusCode::CONFLICT);

    // Exact match succeeds 201
    let ok_create = send(
        &env.app,
        Request::post("/opsku/api/v1/backups/schedules")
            .header("origin", ORIGIN)
            .header("cookie", &a1_cookie)
            .header("x-opsku-csrf", &a1_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "node_id": prod_node,
                    "name": "nightly-prod",
                    "interval_secs": 86400,
                    "approval_id": grant_id,
                    "params": inner
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(ok_create.status(), StatusCode::CREATED);

    // Viewer reading schedules MUST see redacted secrets
    let list_res = send(
        &env.app,
        Request::get("/opsku/api/v1/backups/schedules")
            .header("cookie", &v_cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(list_res.status(), StatusCode::OK);
    let body = read_json(list_res).await;
    let sched_params = &body["schedules"][0]["params"];
    assert_eq!(sched_params["db_password"], "[REDACTED]");
    assert_eq!(sched_params["api_token"], "[REDACTED]");
}

#[tokio::test]
async fn terminal_non_ws_get_does_not_consume_prod_grant() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let (a2_id, _a2_cookie, _a2_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Admin Two",
        "admin2@example.com",
        "admin",
        true,
    )
    .await;
    sqlx::query("UPDATE users SET allow_shell = 1 WHERE id = ?")
        .bind(&a2_id)
        .execute(&env.state.db)
        .await
        .unwrap();
    // Re-login after allow_shell update (credential_revision bumped)
    let (a2_cookie, a2_csrf) = login_and_reauth(&env, "admin2@example.com", PASSWORD).await;
    let prod_node = create_node(&env, "prod-term", "prod").await;

    let (rs, rb) = create_action_request(
        &env,
        &a1_cookie,
        &a1_csrf,
        prod_node,
        "node.terminal",
        json!({}),
        "emergency shell",
    )
    .await;
    assert_eq!(rs, StatusCode::CREATED);
    let (_, ab) = approve_request(
        &env,
        &a2_cookie,
        &a2_csrf,
        rb["request_id"].as_str().unwrap(),
        rb["resource_id"].as_str().unwrap(),
        "approved shell",
    )
    .await;
    let grant_id = ab["approval_id"].as_str().unwrap().to_string();

    // Plain HTTP GET without WS upgrade MUST return 426 and NOT consume grant or log terminal.open
    let res = send(
        &env.app,
        Request::get(format!(
            "/opsku/api/v1/nodes/{prod_node}/terminal?approval_id={grant_id}"
        ))
        .header("origin", ORIGIN)
        .header("cookie", &a2_cookie)
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UPGRADE_REQUIRED);

    let consumed_at: Option<i64> =
        sqlx::query_scalar("SELECT consumed_at FROM approvals WHERE id = ?")
            .bind(&grant_id)
            .fetch_one(&env.state.db)
            .await
            .unwrap();
    assert!(
        consumed_at.is_none(),
        "non-WS GET must not burn terminal approval"
    );

    let term_audits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE action = 'terminal.open'")
            .fetch_one(&env.state.db)
            .await
            .unwrap();
    assert_eq!(term_audits, 0, "non-WS GET must not audit terminal.open");
    let _ = a2_csrf;
}

#[tokio::test]
async fn audit_failure_rolls_back_backup_schedule_mutation() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let dev_node = create_node(&env, "dev-audit-rb", "dev").await;

    sqlx::query(
        "CREATE TRIGGER reject_sched_audit BEFORE INSERT ON audit_logs
         WHEN NEW.action = 'backup.schedule.create'
         BEGIN SELECT RAISE(ABORT, 'audit down'); END",
    )
    .execute(&env.state.db)
    .await
    .unwrap();

    let res = send(
        &env.app,
        Request::post("/opsku/api/v1/backups/schedules")
            .header("origin", ORIGIN)
            .header("cookie", &a1_cookie)
            .header("x-opsku-csrf", &a1_csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "node_id": dev_node,
                    "name": "should-rollback",
                    "interval_secs": 3600,
                    "params": { "engine": "directory", "target": "/opt/a", "output_dir": "/var/backups" }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backup_schedules")
        .fetch_one(&env.state.db)
        .await
        .unwrap();
    assert_eq!(count, 0, "schedule insert must roll back when audit fails");
}

#[tokio::test]
async fn viewer_cannot_read_raw_approval_id_and_non_prod_requests_rejected() {
    let env = setup().await;
    let (_a1_id, a1_cookie, a1_csrf) =
        bootstrap_admin(&env, "Admin One", "admin1@example.com").await;
    let (_a2_id, a2_cookie, a2_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Admin Two",
        "admin2@example.com",
        "admin",
        false,
    )
    .await;
    let (_op_id, op_cookie, op_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Operator",
        "op@example.com",
        "operator",
        false,
    )
    .await;
    let (_v_id, v_cookie, v_csrf) = create_user_and_login(
        &env,
        &a1_cookie,
        &a1_csrf,
        "Viewer",
        "viewer@example.com",
        "viewer",
        false,
    )
    .await;

    let dev_node = create_node(&env, "dev-req", "dev").await;
    let prod_node = create_node(&env, "prod-req", "prod").await;

    // Finding #9: viewer cannot propose read RPC; operator cannot propose dev action; admin cannot propose prod read RPC
    let (v_read_s, _) = create_action_request(
        &env,
        &v_cookie,
        &v_csrf,
        prod_node,
        "sys.snapshot",
        json!({}),
        "viewer read try",
    )
    .await;
    assert!(matches!(
        v_read_s,
        StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
    ));

    let (op_dev_s, _) = create_action_request(
        &env,
        &op_cookie,
        &op_csrf,
        dev_node,
        "svc.action",
        json!({ "unit": "nginx", "action": "restart" }),
        "dev restart try",
    )
    .await;
    assert_eq!(op_dev_s, StatusCode::BAD_REQUEST);

    let (adm_read_s, _) = create_action_request(
        &env,
        &a1_cookie,
        &a1_csrf,
        prod_node,
        "sys.snapshot",
        json!({}),
        "prod read try",
    )
    .await;
    assert_eq!(adm_read_s, StatusCode::BAD_REQUEST);

    // Valid prod proposal by operator, approved by admin2
    let (ok_s, ok_b) = create_action_request(
        &env,
        &op_cookie,
        &op_csrf,
        prod_node,
        "svc.action",
        json!({ "unit": "nginx", "action": "restart" }),
        "prod nginx restart",
    )
    .await;
    assert_eq!(ok_s, StatusCode::CREATED);
    let (_, ab) = approve_request(
        &env,
        &a2_cookie,
        &a2_csrf,
        ok_b["request_id"].as_str().unwrap(),
        ok_b["resource_id"].as_str().unwrap(),
        "approved restart",
    )
    .await;
    let real_grant = ab["approval_id"].as_str().unwrap();

    // Finding #8: viewer cannot see raw approval_id; requester (operator) and admin CAN see it
    let v_list = read_json(
        send(
            &env.app,
            Request::get("/opsku/api/v1/action-requests?limit=20")
                .header("cookie", &v_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await,
    )
    .await;
    assert!(v_list["action_requests"][0]["approval_id"].is_null());

    let op_list = read_json(
        send(
            &env.app,
            Request::get("/opsku/api/v1/action-requests?limit=20")
                .header("cookie", &op_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(op_list["action_requests"][0]["approval_id"], real_grant);

    let adm_list = read_json(
        send(
            &env.app,
            Request::get("/opsku/api/v1/action-requests?limit=20")
                .header("cookie", &a1_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(adm_list["action_requests"][0]["approval_id"], real_grant);
}
