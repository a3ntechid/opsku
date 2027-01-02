use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::any,
};
use http_body_util::BodyExt;
use opsku_core::{
    AppState, auth, build_router_with_base, build_router_with_config, config::CoreConfig, init_db,
};
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::sync::Mutex;
use url::Url;

const SIGNING_KEY: &str = "k9X2pQ7mW4vR8nL1zT6bF3yH5cJ0dS9uA2eM";
const ADMIN_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";

#[derive(Clone, Default)]
struct MockWebState {
    hits: Arc<AtomicUsize>,
    api_hits: Arc<AtomicUsize>,
    last_method: Arc<Mutex<String>>,
    last_uri: Arc<Mutex<String>>,
    last_headers: Arc<Mutex<HeaderMap>>,
    last_body: Arc<Mutex<Vec<u8>>>,
    auth_base_url: Arc<Mutex<String>>,
}

async fn mock_web_handler(
    State(st): State<MockWebState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    st.hits.fetch_add(1, Ordering::SeqCst);
    let path = uri.path();
    if path.starts_with("/opsku/api") || path.starts_with("/api") || path.contains("metrics") {
        st.api_hits.fetch_add(1, Ordering::SeqCst);
    }
    *st.last_method.lock().await = method.to_string();
    *st.last_uri.lock().await = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| path.to_string());
    *st.last_headers.lock().await = headers.clone();
    *st.last_body.lock().await = body.to_vec();

    // POST test route returns 303 + two separate Set-Cookie headers
    if method == Method::POST && path == "/opsku/login" {
        let mut res = (StatusCode::SEE_OTHER, "redirecting").into_response();
        res.headers_mut().insert(
            header::LOCATION,
            HeaderValue::from_static("/opsku/dashboard"),
        );
        res.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_static(
                "opsku_a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/opsku; HttpOnly",
            ),
        );
        res.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_static("opsku_b=2; Path=/opsku; SameSite=Lax"),
        );
        return res;
    }

    // Protected route gate (mirrors hooks.server.ts)
    if path == "/opsku/lint" || path == "/opsku/dashboard" {
        let auth_base = st.auth_base_url.lock().await.clone();
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .unwrap();
        let mut req = client.get(format!("{auth_base}/opsku/api/v1/auth/me"));
        if let Some(cookie) = headers.get(header::COOKIE) {
            req = req.header(header::COOKIE, cookie.clone());
        }
        match req.send().await {
            Ok(r) if r.status() == StatusCode::OK => {
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    "<html><body>PRIVATE_CONSOLE_OK</body></html>",
                )
                    .into_response();
            }
            Ok(r) if r.status() == StatusCode::UNAUTHORIZED => {
                let mut res = (StatusCode::FOUND, "").into_response();
                let loc = format!("/opsku/login?next={}", urlencoding_lite(path));
                res.headers_mut()
                    .insert(header::LOCATION, HeaderValue::from_str(&loc).unwrap());
                return res;
            }
            _ => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    "auth service unavailable",
                )
                    .into_response();
            }
        }
    }

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        "<html><body>PUBLIC_WEB_OK</body></html>",
    )
        .into_response()
}

fn urlencoding_lite(s: &str) -> String {
    s.replace('/', "%2F")
}

async fn spawn_mock_web() -> (SocketAddr, MockWebState, tokio::task::JoinHandle<()>) {
    let st = MockWebState::default();
    let app = Router::new()
        .fallback(any(mock_web_handler))
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, st, handle)
}

async fn spawn_core_with_upstream(
    upstream: Option<Url>,
) -> (
    SocketAddr,
    sqlx::SqlitePool,
    CoreConfig,
    tokio::task::JoinHandle<()>,
) {
    let db = init_db("sqlite::memory:").await.expect("init db");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let cfg = CoreConfig {
        bind_addr: addr,
        database_url: "sqlite::memory:".into(),
        signing_key: SIGNING_KEY.into(),
        admin_token: ADMIN_TOKEN.into(),
        base_path: "/opsku".into(),
        public_origin: origin.clone(),
        trusted_proxy_cidrs: vec![],
        sso: None,
        web_upstream: upstream,
    };
    let state = AppState::new(db.clone(), ADMIN_TOKEN.into())
        .with_browser_config(origin, vec![])
        .with_security_config(SIGNING_KEY, None)
        .expect("security config");
    let app = build_router_with_config(state, &cfg);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (addr, db, cfg, handle)
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}

async fn bootstrap_and_login(core_addr: SocketAddr, db: &sqlx::SqlitePool) -> String {
    let setup_code = auth::issue_setup_code(db).await.expect("setup code");
    let origin = format!("http://{core_addr}");
    let client = http_client();
    let boot = client
        .post(format!("{origin}/opsku/api/v1/auth/bootstrap"))
        .header("origin", &origin)
        .json(&json!({
            "setup_code": setup_code,
            "name": "Ops Admin",
            "email": "admin@example.test",
            "password": "CorrectHorseBatteryStaple1!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(boot.status(), StatusCode::CREATED);

    let login = client
        .post(format!("{origin}/opsku/api/v1/auth/login"))
        .header("origin", &origin)
        .json(&json!({
            "email": "admin@example.test",
            "password": "CorrectHorseBatteryStaple1!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let sc = login
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    sc.split(';').next().unwrap().to_string()
}

#[tokio::test]
async fn subpath_guard() {
    let (web_addr, web_state, web_task) = spawn_mock_web().await;
    let upstream = Url::parse(&format!("http://{web_addr}")).unwrap();
    let (core_addr, _db, _cfg, core_task) = spawn_core_with_upstream(Some(upstream)).await;
    let origin = format!("http://{core_addr}");
    let client = http_client();

    *web_state.auth_base_url.lock().await = origin.clone();

    // 1. Forged cookie on protected /opsku/lint -> 302, no private data
    let forged_res = client
        .get(format!("{origin}/opsku/lint"))
        .header("cookie", "opsku_session=forged-token-000000")
        .send()
        .await
        .unwrap();
    let forged_lint = forged_res.status().as_u16();
    let forged_loc = forged_res
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let forged_body = forged_res.text().await.unwrap();
    let body_contains_private_data = forged_body.contains("PRIVATE_CONSOLE_OK");

    assert_eq!(forged_lint, 302);
    assert!(
        forged_loc.starts_with("/opsku/login"),
        "expected login redirect, got {forged_loc}"
    );
    assert!(!body_contains_private_data);

    // 2. Core unavailable during auth check -> 503 fail closed
    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    *web_state.auth_base_url.lock().await = format!("http://127.0.0.1:{dead_port}");

    let unavail_res = client
        .get(format!("{origin}/opsku/dashboard"))
        .header("cookie", "opsku_session=maybe-valid")
        .send()
        .await
        .unwrap();
    let core_unavailable = unavail_res.status().as_u16();
    let unavail_body = unavail_res.text().await.unwrap();
    assert_eq!(core_unavailable, 503);
    assert!(!unavail_body.contains("PRIVATE_CONSOLE_OK"));

    // Restore auth base URL
    *web_state.auth_base_url.lock().await = origin.clone();

    // 3. Unknown API paths and unsupported methods never hit Web
    let hits_before_api = web_state.api_hits.load(Ordering::SeqCst);
    let unknown_api_res = client
        .get(format!("{origin}/opsku/api/v1/does-not-exist"))
        .send()
        .await
        .unwrap();
    let unknown_api = unknown_api_res.status().as_u16();
    let unprefixed_unknown = client
        .get(format!("{origin}/api/v1/does-not-exist"))
        .send()
        .await
        .unwrap();
    let bad_method = client
        .delete(format!("{origin}/opsku/api/v1/health"))
        .send()
        .await
        .unwrap();
    let ws_on_ui = client
        .get(format!("{origin}/opsku/dashboard"))
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .send()
        .await
        .unwrap();
    let web_hit_count_for_api = web_state.api_hits.load(Ordering::SeqCst) - hits_before_api;

    assert_eq!(unknown_api, 404);
    assert_eq!(unprefixed_unknown.status(), StatusCode::NOT_FOUND);
    assert_eq!(bad_method.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(ws_on_ui.status(), StatusCode::NOT_FOUND);
    assert_eq!(web_hit_count_for_api, 0);

    // 4. Root /opsku and /opsku/ proxy to Web (not legacy index_ui)
    let root_no_slash = client.get(format!("{origin}/opsku")).send().await.unwrap();
    assert_eq!(root_no_slash.status(), StatusCode::OK);
    assert!(
        root_no_slash
            .text()
            .await
            .unwrap()
            .contains("PUBLIC_WEB_OK")
    );
    let root_with_slash = client.get(format!("{origin}/opsku/")).send().await.unwrap();
    assert_eq!(root_with_slash.status(), StatusCode::OK);
    assert!(
        root_with_slash
            .text()
            .await
            .unwrap()
            .contains("PUBLIC_WEB_OK")
    );

    // 5. Lookalike prefixes & ambiguous paths never hit Web
    let hits_before_bad = web_state.hits.load(Ordering::SeqCst);
    for bad_path in [
        "/opsku2",
        "/opsku2/dashboard",
        "/opskufoo",
        "/opsku/%2e%2e/etc/passwd",
        "/opsku/a%2fb",
        "/opsku/a%5cb",
        "/opsku//double",
    ] {
        let r = client
            .get(format!("{origin}{bad_path}"))
            .send()
            .await
            .unwrap();
        assert!(
            r.status() == StatusCode::BAD_REQUEST || r.status() == StatusCode::NOT_FOUND,
            "path {bad_path} expected 400/404, got {}",
            r.status()
        );
    }
    assert_eq!(
        web_state.hits.load(Ordering::SeqCst) - hits_before_bad,
        0,
        "bad/lookalike paths must never hit Web"
    );

    // 6. Header & cookie stripping + validated X-Forwarded-*
    let _ = client
        .get(format!("{origin}/opsku/lint"))
        .header(
            "cookie",
            "opsku_session=only-me; busyra_sid=secret_cookie; opsku_challenge=ch123",
        )
        .header("authorization", "Bearer adm_should_strip")
        .header("x-forwarded-host", "evil.attacker.example")
        .header("x-forwarded-proto", "ftp")
        .header("cf-connecting-ip", "9.9.9.9")
        .send()
        .await
        .unwrap();
    let seen = web_state.last_headers.lock().await.clone();
    assert_eq!(
        seen.get(header::COOKIE).and_then(|v| v.to_str().ok()),
        Some("opsku_session=only-me")
    );
    assert!(seen.get(header::AUTHORIZATION).is_none());
    assert!(seen.get("cf-connecting-ip").is_none());
    assert_eq!(
        seen.get("x-forwarded-proto").and_then(|v| v.to_str().ok()),
        Some("http")
    );
    assert_eq!(
        seen.get("x-forwarded-host").and_then(|v| v.to_str().ok()),
        Some(core_addr.to_string().as_str())
    );

    // 7. POST forwarding, query preservation, redirect Policy::none(), multi Set-Cookie preserved
    let post_res = client
        .post(format!(
            "{origin}/opsku/login?step=totp&next=%2Fopsku%2Fdashboard"
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("email=a%40b.test")
        .send()
        .await
        .unwrap();
    assert_eq!(post_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        post_res
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/opsku/dashboard")
    );
    let set_cookies: Vec<&str> = post_res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(
        set_cookies.len(),
        2,
        "must preserve each Set-Cookie individually, got {set_cookies:?}"
    );
    assert!(set_cookies[0].starts_with("opsku_a=1;"));
    assert!(set_cookies[1].starts_with("opsku_b=2;"));
    assert_eq!(*web_state.last_method.lock().await, "POST");
    assert_eq!(
        *web_state.last_uri.lock().await,
        "/opsku/login?step=totp&next=%2Fopsku%2Fdashboard"
    );
    assert_eq!(*web_state.last_body.lock().await, b"email=a%40b.test");

    // 8. Loop-breaker header rejected
    let loop_res = client
        .get(format!("{origin}/opsku/dashboard"))
        .header("x-opsku-proxy-hop", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(loop_res.status(), StatusCode::LOOP_DETECTED);

    core_task.abort();
    web_task.abort();
}

#[tokio::test]
async fn upstream_unavailable_returns_503_while_health_stays_200() {
    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let upstream = Url::parse(&format!("http://127.0.0.1:{dead_port}")).unwrap();
    let (core_addr, _db, _cfg, core_task) = spawn_core_with_upstream(Some(upstream)).await;
    let origin = format!("http://{core_addr}");
    let client = http_client();

    let ui = client
        .get(format!("{origin}/opsku/dashboard"))
        .send()
        .await
        .unwrap();
    assert!(
        ui.status() == StatusCode::BAD_GATEWAY || ui.status() == StatusCode::SERVICE_UNAVAILABLE,
        "expected 502/503, got {}",
        ui.status()
    );
    let health = client
        .get(format!("{origin}/opsku/api/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    core_task.abort();
}

#[tokio::test]
async fn maintenance_ui_has_no_legacy_token_bypass() {
    let db = init_db("sqlite::memory:").await.expect("init db");
    let app = build_router_with_base(AppState::new(db, ADMIN_TOKEN.into()), "/opsku");

    for path in ["/", "/opsku", "/opsku/"] {
        let res = tower::ServiceExt::oneshot(
            app.clone(),
            Request::builder().uri(path).body(Body::empty()).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        assert!(body.contains(r#"<rect x="3" y="4" width="18" height="6" rx="2"/>"#));
        assert!(!body.contains("OPSKU_ADMIN_TOKEN"));
        assert!(!body.contains("sessionStorage"));
        assert!(!body.contains("<script"));
        assert!(!body.contains("<select"));
        assert!(!body.contains("opsku_tok"));
    }
}

#[tokio::test]
async fn session_can_read_sanitized_nodes_only_under_opsku_prefix() {
    let (core_addr, db, _cfg, core_task) = spawn_core_with_upstream(None).await;
    let origin = format!("http://{core_addr}");
    let client = http_client();

    // Create a node with machine admin token
    let created = client
        .post(format!("{origin}/api/v1/nodes"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .json(&json!({ "name": "node-alpha", "env": "dev" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_json: Value = created.json().await.unwrap();
    let node_id = created_json["node_id"].as_str().unwrap();

    // Seed realistic opsku_protocol::MetricsTick payload on the node
    let metrics_tick = opsku_protocol::MetricsTick {
        cpu_pct: 23.5,
        load_avg: [0.42, 0.35, 0.28],
        mem_used_mb: 1536,
        mem_total_mb: 4096,
        disks: vec![
            opsku_protocol::DiskUsage {
                mount: "/".into(),
                used_gb: 18.5,
                total_gb: 50.0,
            },
            opsku_protocol::DiskUsage {
                mount: "/data".into(),
                used_gb: 40.0,
                total_gb: 100.0,
            },
        ],
        uptime_sec: 86_400,
        net_rx_bps: None,
        net_tx_bps: None,
    };
    sqlx::query("UPDATE nodes SET status = 'online', last_metrics_json = ? WHERE id = ?")
        .bind(serde_json::to_string(&metrics_tick).unwrap())
        .bind(node_id)
        .execute(&db)
        .await
        .unwrap();

    // Bootstrap and login as human admin
    let session_cookie = bootstrap_and_login(core_addr, &db).await;

    // 1. Valid session on /opsku/api/v1/nodes -> 200 sanitized node list
    let list_res = client
        .get(format!("{origin}/opsku/api/v1/nodes"))
        .header("cookie", &session_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    assert_eq!(
        list_res
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    let body: Value = list_res.json().await.unwrap();
    let nodes = body["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0]["name"], "node-alpha");
    assert_eq!(nodes[0]["last_metrics"]["mem_used_mb"], 1536);
    assert_eq!(nodes[0]["last_metrics"]["mem_total_mb"], 4096);
    let disks = nodes[0]["last_metrics"]["disks"].as_array().unwrap();
    assert_eq!(disks.len(), 2);
    assert_eq!(disks[0]["mount"], "/");
    assert_eq!(disks[0]["used_gb"], 18.5);
    assert_eq!(disks[0]["total_gb"], 50.0);
    assert!(nodes[0].get("enrollment_token").is_none());
    assert!(nodes[0].get("pubkey").is_none());

    // 2. Unprefixed /api/v1/nodes rejects session cookie
    let unprefixed_session = client
        .get(format!("{origin}/api/v1/nodes"))
        .header("cookie", &session_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(unprefixed_session.status(), StatusCode::UNAUTHORIZED);

    // 3. Session POST writes and RPC require Origin + CSRF under T4 policy
    let create_by_session = client
        .post(format!("{origin}/opsku/api/v1/nodes"))
        .header("cookie", &session_cookie)
        .json(&json!({ "name": "evil", "env": "dev" }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_by_session.status(), StatusCode::FORBIDDEN);

    let rpc_by_session = client
        .post(format!("{origin}/opsku/api/v1/nodes/{node_id}/rpc"))
        .header("cookie", &session_cookie)
        .json(&json!({ "method": "sys.snapshot", "idempotency_key": "k1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_by_session.status(), StatusCode::FORBIDDEN);

    // 4. OPSKU_ADMIN_TOKEN still works on both paths
    for p in ["/api/v1/nodes", "/opsku/api/v1/nodes"] {
        let r = client
            .get(format!("{origin}{p}"))
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    // 5. Forged session cookie denied
    let forged = client
        .get(format!("{origin}/opsku/api/v1/nodes"))
        .header("cookie", "opsku_session=nope")
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::UNAUTHORIZED);

    core_task.abort();
}

#[test]
fn config_validates_web_upstream() {
    use std::collections::HashMap;
    let load = |extra: &[(&str, &str)]| {
        let mut map: HashMap<String, String> = HashMap::new();
        map.insert("OPSKU_SIGNING_KEY".into(), SIGNING_KEY.into());
        map.insert("OPSKU_ADMIN_TOKEN".into(), ADMIN_TOKEN.into());
        for (k, v) in extra {
            map.insert((*k).into(), (*v).into());
        }
        CoreConfig::from_lookup(|k| map.get(k).cloned())
    };

    assert!(load(&[]).unwrap().web_upstream.is_none());
    assert!(
        load(&[("OPSKU_WEB_UPSTREAM", "http://opsku-web:3000")])
            .unwrap()
            .web_upstream
            .is_some()
    );
    assert!(
        load(&[("OPSKU_WEB_UPSTREAM", "http://127.0.0.1:3000/")])
            .unwrap()
            .web_upstream
            .is_some()
    );

    for bad in [
        "http://user:pass@127.0.0.1:3000",
        "http://127.0.0.1:3000?a=1",
        "http://127.0.0.1:3000#frag",
        "file:///etc/passwd",
        "ftp://127.0.0.1:3000",
        "http://127.0.0.1:3000/subpath",
    ] {
        assert!(
            load(&[("OPSKU_WEB_UPSTREAM", bad)]).is_err(),
            "expected error for {bad}"
        );
    }
}

struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_tcp(addr: SocketAddr) {
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {addr}");
}

fn pick_free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn spawn_real_web(node_port: u16, origin: &str, internal_api_url: &str) -> KillOnDrop {
    let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let entry = repo_root.join("apps/web/build/index.js");
    assert!(
        entry.exists(),
        "apps/web/build/index.js missing — run npm --prefix apps/web run build first"
    );
    let child = std::process::Command::new("node")
        .arg(entry)
        .env("HOST", "127.0.0.1")
        .env("PORT", node_port.to_string())
        .env("ORIGIN", origin)
        .env("INTERNAL_API_URL", internal_api_url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn node apps/web/build/index.js");
    KillOnDrop(child)
}

#[tokio::test]
async fn real_web_subpath_e2e() {
    let core_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let core_addr = core_listener.local_addr().unwrap();
    let origin = format!("http://{core_addr}");

    let node_port = pick_free_port();
    let node_addr: SocketAddr = format!("127.0.0.1:{node_port}").parse().unwrap();
    let _web_proc = spawn_real_web(node_port, &origin, &origin);
    wait_tcp(node_addr).await;

    let db = init_db("sqlite::memory:").await.expect("init db");
    let cfg = CoreConfig {
        bind_addr: core_addr,
        database_url: "sqlite::memory:".into(),
        signing_key: SIGNING_KEY.into(),
        admin_token: ADMIN_TOKEN.into(),
        base_path: "/opsku".into(),
        public_origin: origin.clone(),
        trusted_proxy_cidrs: vec![],
        sso: None,
        web_upstream: Some(Url::parse(&format!("http://{node_addr}")).unwrap()),
    };
    let state = AppState::new(db.clone(), ADMIN_TOKEN.into())
        .with_browser_config(origin.clone(), vec![])
        .with_security_config(SIGNING_KEY, None)
        .expect("security config");
    let app = build_router_with_config(state, &cfg);
    let core_task = tokio::spawn(async move {
        let _ = axum::serve(
            core_listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = http_client();

    // 1. Root normalizes to /opsku/ (308 preserved verbatim; SvelteKit 3 emits relative "./opsku/")
    //    and /opsku/ redirects guest -> /opsku/login (302)
    let r_no_slash = client.get(format!("{origin}/opsku")).send().await.unwrap();
    assert_eq!(r_no_slash.status(), StatusCode::PERMANENT_REDIRECT);
    let no_slash_loc = r_no_slash
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("308 redirect must include Location header");
    let resolved_no_slash = Url::parse(&format!("{origin}/opsku"))
        .unwrap()
        .join(no_slash_loc)
        .expect("308 Location must be a valid URI reference");
    assert_eq!(resolved_no_slash.as_str(), format!("{origin}/opsku/"));
    let r_slash = client.get(format!("{origin}/opsku/")).send().await.unwrap();
    assert_eq!(r_slash.status(), StatusCode::FOUND);
    assert_eq!(
        r_slash
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/opsku/login")
    );

    // 2. /opsku/login renders uninitialized setup form with CSP & security headers
    let login_page = client
        .get(format!("{origin}/opsku/login"))
        .send()
        .await
        .unwrap();
    assert_eq!(login_page.status(), StatusCode::OK);
    assert_eq!(
        login_page
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(
        login_page
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        login_page
            .headers()
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        login_page
            .headers()
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let csp = login_page
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        csp.contains("frame-ancestors 'none'"),
        "CSP missing frame-ancestors: {csp}"
    );
    assert!(csp.contains("nonce-"), "CSP missing script nonce: {csp}");
    let login_html = login_page.text().await.unwrap();
    assert!(login_html.contains("Inisialisasi Administrator"));
    assert!(!login_html.contains("OPSKU_ADMIN_TOKEN"));

    // 3. Subpath static asset serves 200 through Core
    let asset_path = if let Some(start) = login_html.find("/opsku/_app/immutable/") {
        let tail = &login_html[start..];
        let end = tail.find(['"', '\'', ' ', '>', ')']).unwrap_or(tail.len());
        tail[..end].to_string()
    } else if let Some(start) = login_html.find("./_app/immutable/") {
        let tail = &login_html[start + 1..];
        let end = tail.find(['"', '\'', ' ', '>', ')']).unwrap_or(tail.len());
        format!("/opsku{}", &tail[..end])
    } else {
        panic!("login HTML must reference _app/immutable/ asset");
    };
    let asset_res = client
        .get(format!("{origin}{asset_path}"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        asset_res.status(),
        StatusCode::OK,
        "asset {asset_path} should be 200"
    );

    // 4. Forged cookie on /opsku/lint -> 302, no private HTML
    let forged = client
        .get(format!("{origin}/opsku/lint"))
        .header("cookie", "opsku_session=forged-session-xyz")
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::FOUND);
    assert_eq!(
        forged
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/opsku/login?next=%2Fopsku%2Flint")
    );
    let forged_body = forged.text().await.unwrap();
    assert!(!forged_body.contains("Ringkasan Armada"));

    // 5. Offline page is public allowlisted
    let offline = client
        .get(format!("{origin}/opsku/offline"))
        .send()
        .await
        .unwrap();
    assert_eq!(offline.status(), StatusCode::OK);
    assert!(offline.text().await.unwrap().contains("Koneksi Terputus"));

    // 6. Unknown API path stays JSON 404 (never SvelteKit HTML)
    let api_404 = client
        .get(format!("{origin}/opsku/api/v1/not-a-route"))
        .send()
        .await
        .unwrap();
    assert_eq!(api_404.status(), StatusCode::NOT_FOUND);
    assert!(
        api_404
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("application/json")
    );

    // 7. Bootstrap & login -> protected routes render 200
    let admin_cookie = bootstrap_and_login(core_addr, &db).await;

    let entry_authed = client
        .get(format!("{origin}/opsku/"))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(entry_authed.status(), StatusCode::FOUND);
    assert_eq!(
        entry_authed
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/opsku/dashboard")
    );

    for (path, expected_text) in [
        ("/opsku/dashboard", "Ringkasan Armada"),
        ("/opsku/servers", "Kelola node armada"),
        ("/opsku/projects", "Proyek &amp; Stack"),
        ("/opsku/databases", "Managed Databases"),
        ("/opsku/domains", "Edge Domains"),
        ("/opsku/firewall", "TTL Firewall Access"),
        ("/opsku/alerts", "Alerts"),
        ("/opsku/lint", "Compose Security Linter"),
        ("/opsku/akun", "Autentikasi Dua Faktor"),
        ("/opsku/settings", "Daftar Pengguna"),
    ] {
        let r = client
            .get(format!("{origin}{path}"))
            .header("cookie", &admin_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "admin {path} should return 200");
        assert_eq!(
            r.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        let body = r.text().await.unwrap();
        assert!(
            body.contains(expected_text),
            "{path} missing {expected_text}"
        );
    }

    // 8. Viewer denied on /opsku/settings with HTTP 403
    let me: Value = client
        .get(format!("{origin}/opsku/api/v1/auth/me"))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_csrf = me["csrf"].as_str().unwrap().to_string();
    let reauth = client
        .post(format!("{origin}/opsku/api/v1/auth/reauth"))
        .header("origin", &origin)
        .header("cookie", &admin_cookie)
        .header("x-opsku-csrf", &admin_csrf)
        .json(&json!({ "password": "CorrectHorseBatteryStaple1!" }))
        .send()
        .await
        .unwrap();
    assert_eq!(reauth.status(), StatusCode::OK);
    let rotated_cookie = reauth
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let me2: Value = client
        .get(format!("{origin}/opsku/api/v1/auth/me"))
        .header("cookie", &rotated_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_cookie = rotated_cookie;
    let admin_csrf = me2["csrf"].as_str().unwrap().to_string();
    let create_viewer = client
        .post(format!("{origin}/opsku/api/v1/users"))
        .header("origin", &origin)
        .header("cookie", &admin_cookie)
        .header("x-opsku-csrf", &admin_csrf)
        .json(&json!({
            "name": "Ops Viewer",
            "email": "viewer@example.test",
            "password": "ViewerPasswordLong123!",
            "role": "viewer"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_viewer.status(), StatusCode::CREATED);

    let viewer_login = client
        .post(format!("{origin}/opsku/api/v1/auth/login"))
        .header("origin", &origin)
        .json(&json!({
            "email": "viewer@example.test",
            "password": "ViewerPasswordLong123!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_login.status(), StatusCode::OK);
    let viewer_cookie = viewer_login
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let viewer_settings = client
        .get(format!("{origin}/opsku/settings"))
        .header("cookie", &viewer_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_settings.status(), StatusCode::FORBIDDEN);

    // 9. Real Web fails closed with 503 when INTERNAL_API_URL is dead
    let dead_port = pick_free_port();
    let web2_port = pick_free_port();
    let web2_addr: SocketAddr = format!("127.0.0.1:{web2_port}").parse().unwrap();
    let _web2_proc = spawn_real_web(web2_port, &origin, &format!("http://127.0.0.1:{dead_port}"));
    wait_tcp(web2_addr).await;

    let fail_res = client
        .get(format!("http://{web2_addr}/opsku/dashboard"))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(fail_res.status(), StatusCode::SERVICE_UNAVAILABLE);

    core_task.abort();
}
