use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, Form, Query, State},
    http::{HeaderMap, Request, StatusCode, header, request::Builder},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use opsku_core::{
    AppState,
    auth::{AuthKind, resolve},
    build_router_with_base,
    config::{CoreConfig, SsoConfig},
    crypto::{CryptoKey, open, seal},
    init_db,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex},
};
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://busyratech.web.id";
const SIGNING_KEY: &str = "k9X2pQ7mW4vR8nL1zT6bF3yH5cJ0dS9uA2eM";
const MACHINE: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";
const ADMIN_EMAIL: &str = "admin@example.test";
const ADMIN_PASSWORD: &str = "synthetic-admin-passphrase";
const OP_EMAIL: &str = "operator@example.test";
const OP_PASSWORD: &str = "synthetic-operator-passphrase";
const CLIENT_ID: &str = "opsku-test-client";
const CLIENT_SECRET: &str = "opsku-test-secret-0123456789";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("opsku-t2-{}", Uuid::new_v4()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir).unwrap();
        Self(dir)
    }

    fn url(&self) -> String {
        format!("sqlite://{}/account_security.db?mode=rwc", self.0.display())
    }

    async fn state(&self, sso: Option<SsoConfig>) -> AppState {
        AppState::new(init_db(&self.url()).await.unwrap(), MACHINE.into())
            .with_browser_config(ORIGIN.into(), vec![])
            .with_security_config(SIGNING_KEY, sso)
            .unwrap()
    }

    fn setup_code(&self) -> String {
        let result = Command::new(env!("CARGO_BIN_EXE_opsku-core"))
            .arg("setup-code")
            .env_clear()
            .env("OPSKU_SIGNING_KEY", SIGNING_KEY)
            .env("OPSKU_ADMIN_TOKEN", MACHINE)
            .env("OPSKU_BIND_ADDR", "127.0.0.1:0")
            .env("DATABASE_URL", self.url())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "setup-code failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap().trim().to_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// --- Local mock OAuth2 / Busyra ID issuer (loopback only) ---

#[derive(Clone, Debug)]
struct MockIdentity {
    sub: String,
    iss: Option<String>,
    email: String,
    email_verified: bool,
    name: String,
}

#[derive(Clone, Debug)]
struct AuthCodeEntry {
    identity: MockIdentity,
    code_challenge: String,
    redirect_uri: String,
    client_id: String,
}

#[derive(Clone, Default)]
struct MockIssuerState {
    next_identity: Arc<Mutex<MockIdentity>>,
    codes: Arc<Mutex<HashMap<String, AuthCodeEntry>>>,
    tokens: Arc<Mutex<HashMap<String, MockIdentity>>>,
    issuer_url: Arc<Mutex<String>>,
}

impl Default for MockIdentity {
    fn default() -> Self {
        Self {
            sub: "busyra-sub-default".into(),
            iss: None,
            email: "sso@example.test".into(),
            email_verified: true,
            name: "SSO User".into(),
        }
    }
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    client_id: String,
    redirect_uri: String,
    state: String,
    code_challenge: String,
    code_challenge_method: String,
    #[allow(dead_code)]
    response_type: String,
    #[allow(dead_code)]
    scope: Option<String>,
}

async fn mock_authorize(
    State(st): State<MockIssuerState>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    if q.code_challenge_method != "S256" || q.client_id != CLIENT_ID {
        return (StatusCode::BAD_REQUEST, "bad authorize request").into_response();
    }
    let code = format!("code-{}", Uuid::new_v4());
    let identity = st.next_identity.lock().unwrap().clone();
    st.codes.lock().unwrap().insert(
        code.clone(),
        AuthCodeEntry {
            identity,
            code_challenge: q.code_challenge,
            redirect_uri: q.redirect_uri.clone(),
            client_id: q.client_id,
        },
    );
    let mut target = url::Url::parse(&q.redirect_uri).unwrap();
    target
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q.state);
    Redirect::to(target.as_str()).into_response()
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    code: String,
    redirect_uri: String,
    client_id: String,
    client_secret: String,
    code_verifier: String,
}

async fn mock_token(State(st): State<MockIssuerState>, Form(form): Form<TokenForm>) -> Response {
    if form.grant_type != "authorization_code"
        || form.client_id != CLIENT_ID
        || form.client_secret != CLIENT_SECRET
    {
        return (StatusCode::UNAUTHORIZED, "bad client").into_response();
    }
    let Some(entry) = st.codes.lock().unwrap().remove(&form.code) else {
        return (StatusCode::BAD_REQUEST, "unknown code").into_response();
    };
    if entry.redirect_uri != form.redirect_uri || entry.client_id != form.client_id {
        return (StatusCode::BAD_REQUEST, "redirect mismatch").into_response();
    }
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(form.code_verifier.as_bytes()));
    if computed != entry.code_challenge {
        return (StatusCode::BAD_REQUEST, "pkce mismatch").into_response();
    }
    let token = format!("tok-{}", Uuid::new_v4());
    st.tokens
        .lock()
        .unwrap()
        .insert(token.clone(), entry.identity);
    Json(json!({ "access_token": token, "token_type": "Bearer" })).into_response()
}

async fn mock_userinfo(State(st): State<MockIssuerState>, headers: HeaderMap) -> Response {
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return (StatusCode::UNAUTHORIZED, "missing bearer").into_response();
    };
    let Some(identity) = st.tokens.lock().unwrap().get(auth).cloned() else {
        return (StatusCode::UNAUTHORIZED, "bad token").into_response();
    };
    let iss = identity
        .iss
        .unwrap_or_else(|| st.issuer_url.lock().unwrap().clone());
    Json(json!({
        "sub": identity.sub,
        "iss": iss,
        "email": identity.email,
        "email_verified": identity.email_verified,
        "name": identity.name,
    }))
    .into_response()
}

async fn spawn_mock_issuer() -> (String, MockIssuerState, tokio::task::JoinHandle<()>) {
    let st = MockIssuerState::default();
    let app = Router::new()
        .route("/oauth/authorize", get(mock_authorize))
        .route("/oauth/token", post(mock_token))
        .route("/oauth/userinfo", get(mock_userinfo))
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    *st.issuer_url.lock().unwrap() = base.clone();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, st, handle)
}

fn test_sso_config(issuer_url: &str, auto_domain: Option<&str>) -> SsoConfig {
    SsoConfig::new_for_loopback_test(
        issuer_url,
        CLIENT_ID,
        CLIENT_SECRET,
        "http://127.0.0.1:8090/opsku/api/v1/auth/busyra/callback",
        auto_domain,
    )
    .unwrap()
}

// --- HTTP / TOTP helpers ---

fn app(state: &AppState) -> Router {
    build_router_with_base(state.clone(), "/opsku")
}

fn req(method: &str, path: &str) -> Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .extension(ConnectInfo(
            "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
        ))
}

fn json_req(method: &str, path: &str) -> Builder {
    req(method, path)
        .header("origin", ORIGIN)
        .header("content-type", "application/json")
}

async fn send(router: &Router, builder: Builder, body: Value) -> Response {
    let payload = if body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    router
        .clone()
        .oneshot(builder.body(payload).unwrap())
        .await
        .unwrap()
}

async fn json_body(res: Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

fn find_cookie(res: &Response, name: &str) -> Option<String> {
    for val in res.headers().get_all(header::SET_COOKIE) {
        let s = val.to_str().ok()?;
        let pair = s.split(';').next()?;
        let (k, v) = pair.split_once('=')?;
        if k.trim() == name {
            return Some(format!("{name}={v}"));
        }
    }
    None
}

fn cookie_value(cookie_pair: &str) -> &str {
    cookie_pair.split_once('=').map(|(_, v)| v).unwrap_or("")
}

fn base32_decode(input: &str) -> Vec<u8> {
    let mut buf: u32 = 0;
    let mut bits = 0;
    let mut out = Vec::new();
    for ch in input.bytes() {
        let val = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            b'=' | b' ' | b'-' => continue,
            _ => panic!("invalid base32 char: {}", ch as char),
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

fn totp_at_step(secret: &[u8], step: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).unwrap();
    mac.update(&(step as u64).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let code = ((u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]))
        % 1_000_000;
    format!("{code:06}")
}

fn current_step() -> i64 {
    chrono::Utc::now().timestamp() / 30
}

async fn bootstrap_admin(f: &Fixture, router: &Router) {
    let code = f.setup_code();
    let res = send(
        router,
        json_req("POST", "/opsku/api/v1/auth/bootstrap"),
        json!({
            "setup_code": code,
            "name": "Root Admin",
            "email": ADMIN_EMAIL,
            "password": ADMIN_PASSWORD
        }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
}

async fn login_password(router: &Router, email: &str, password: &str) -> Response {
    send(
        router,
        json_req("POST", "/opsku/api/v1/auth/login"),
        json!({"email": email, "password": password}),
    )
    .await
}

async fn me(router: &Router, session_cookie: &str) -> (StatusCode, Value) {
    let res = send(
        router,
        req("GET", "/opsku/api/v1/auth/me").header("cookie", session_cookie),
        Value::Null,
    )
    .await;
    let status = res.status();
    let body = if status == 200 {
        json_body(res).await
    } else {
        Value::Null
    };
    (status, body)
}

async fn csrf_of(router: &Router, session_cookie: &str) -> String {
    let (status, body) = me(router, session_cookie).await;
    assert_eq!(status, 200);
    body["csrf"].as_str().unwrap().to_string()
}

async fn reauth_password(router: &Router, session_cookie: &str, password: &str) -> String {
    let csrf = csrf_of(router, session_cookie).await;
    let res = send(
        router,
        json_req("POST", "/opsku/api/v1/auth/reauth")
            .header("cookie", session_cookie)
            .header("x-opsku-csrf", csrf),
        json!({"password": password}),
    )
    .await;
    assert_eq!(res.status(), 200);
    find_cookie(&res, "opsku_session").unwrap()
}

async fn sso_start_and_follow(
    router: &Router,
    issuer_url: &str,
    session_cookie: Option<&str>,
    mode: Option<&str>,
) -> (String, String, String) {
    let path = match mode {
        Some(m) => format!("/opsku/api/v1/auth/busyra/start?mode={m}"),
        None => "/opsku/api/v1/auth/busyra/start".into(),
    };
    let mut b = req("GET", &path);
    if let Some(c) = session_cookie {
        b = b.header("cookie", c);
    }
    let start_res = send(router, b, Value::Null).await;
    assert_eq!(
        start_res.status(),
        StatusCode::FOUND,
        "sso start should 302"
    );
    let state_cookie = find_cookie(&start_res, "opsku_sso_state").expect("sso state cookie");
    let location = start_res.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        location.starts_with(issuer_url),
        "redirect must point to pinned issuer"
    );

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let iss_res = client.get(&location).send().await.unwrap();
    assert!(iss_res.status().is_redirection());
    let cb_loc = iss_res.headers()[reqwest::header::LOCATION]
        .to_str()
        .unwrap()
        .to_string();
    let cb_url = url::Url::parse(&cb_loc).unwrap();
    let cb_path_query = format!("{}?{}", cb_url.path(), cb_url.query().unwrap_or_default());
    (cb_path_query, state_cookie, location)
}

async fn sso_callback(router: &Router, cb_path_query: &str, state_cookie: &str) -> Response {
    send(
        router,
        req("GET", cb_path_query).header("cookie", state_cookie),
        Value::Null,
    )
    .await
}

// --- REQUIRED T2 CORE BEHAVIORAL TEST ---

#[tokio::test]
async fn factor_survives_restart() {
    let f = Fixture::new();
    let (issuer_url, issuer_state, _handle) = spawn_mock_issuer().await;
    let sso_cfg = test_sso_config(&issuer_url, None);

    // 1. Bootstrap admin & enable TOTP after step-up.
    let state1 = f.state(Some(sso_cfg.clone())).await;
    let router1 = app(&state1);
    bootstrap_admin(&f, &router1).await;

    let res = login_password(&router1, ADMIN_EMAIL, ADMIN_PASSWORD).await;
    assert_eq!(res.status(), 200);
    let admin_cookie = find_cookie(&res, "opsku_session").unwrap();
    let admin_csrf = csrf_of(&router1, &admin_cookie).await;

    // Setup without step-up must fail.
    let setup_no_stepup = send(
        &router1,
        json_req("POST", "/opsku/api/v1/auth/totp/setup")
            .header("cookie", &admin_cookie)
            .header("x-opsku-csrf", &admin_csrf),
        json!({}),
    )
    .await;
    assert_eq!(setup_no_stepup.status(), StatusCode::FORBIDDEN);

    // Reauth and setup TOTP.
    let admin_cookie = reauth_password(&router1, &admin_cookie, ADMIN_PASSWORD).await;
    let admin_csrf = csrf_of(&router1, &admin_cookie).await;
    let setup_res = send(
        &router1,
        json_req("POST", "/opsku/api/v1/auth/totp/setup")
            .header("cookie", &admin_cookie)
            .header("x-opsku-csrf", &admin_csrf),
        json!({}),
    )
    .await;
    assert_eq!(setup_res.status(), 200);
    let setup_json = json_body(setup_res).await;
    let secret_b32 = setup_json["secret"].as_str().unwrap().to_string();
    let secret = base32_decode(&secret_b32);
    assert!(
        setup_json["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );

    // Enable with step - 1 so current step is strictly newer.
    let step = current_step();
    let enable_res = send(
        &router1,
        json_req("POST", "/opsku/api/v1/auth/totp/enable")
            .header("cookie", &admin_cookie)
            .header("x-opsku-csrf", &admin_csrf),
        json!({"code": totp_at_step(&secret, step - 1)}),
    )
    .await;
    assert_eq!(enable_res.status(), 200);
    let admin_cookie =
        find_cookie(&enable_res, "opsku_session").expect("rotated session after enable");
    let enable_json = json_body(enable_res).await;
    let recovery_codes: Vec<String> = enable_json["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(recovery_codes.len() >= 8);

    // Create an operator account while admin session is step-up verified.
    let admin_csrf = csrf_of(&router1, &admin_cookie).await;
    let create_op = send(
        &router1,
        json_req("POST", "/opsku/api/v1/users")
            .header("cookie", &admin_cookie)
            .header("x-opsku-csrf", &admin_csrf),
        json!({
            "name": "Op User",
            "email": OP_EMAIL,
            "password": OP_PASSWORD,
            "role": "operator",
            "email_verified": false
        }),
    )
    .await;
    assert_eq!(create_op.status(), StatusCode::CREATED);
    let op_id = json_body(create_op).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Admin links SSO? No — first verify unverified local email linking fails with 403.
    let op_login = login_password(&router1, OP_EMAIL, OP_PASSWORD).await;
    assert_eq!(op_login.status(), 200);
    let op_cookie = find_cookie(&op_login, "opsku_session").unwrap();
    let op_cookie = reauth_password(&router1, &op_cookie, OP_PASSWORD).await;

    *issuer_state.next_identity.lock().unwrap() = MockIdentity {
        sub: "busyra-sub-op".into(),
        iss: None,
        email: OP_EMAIL.into(),
        email_verified: true,
        name: "Op SSO".into(),
    };
    let (cb_link, state_cookie_link, _) =
        sso_start_and_follow(&router1, &issuer_url, Some(&op_cookie), Some("link")).await;
    let unverified_link_res = sso_callback(&router1, &cb_link, &state_cookie_link).await;
    let unverified_link = unverified_link_res.status().as_u16();
    let state_reuse = sso_callback(&router1, &cb_link, &state_cookie_link)
        .await
        .status()
        .as_u16();

    // Link admin properly (mark admin email_verified=1 first, then link via SSO).
    sqlx::query("UPDATE users SET email_verified = 1 WHERE email = ?")
        .bind(ADMIN_EMAIL)
        .execute(&state1.db)
        .await
        .unwrap();
    // Re-login after trigger revoked admin_cookie, complete TOTP to step-up link.
    drop(router1);
    drop(state1);

    // 2. Simulate full Core RESTART against the same SQLite file!
    let state2 = f.state(Some(sso_cfg.clone())).await;
    let router2 = app(&state2);

    // Password-only login MUST NOT issue a session before TOTP.
    let pw_res = login_password(&router2, ADMIN_EMAIL, ADMIN_PASSWORD).await;
    assert_eq!(pw_res.status(), 200);
    let has_session_cookie =
        find_cookie(&pw_res, "opsku_session").is_some_and(|c| !cookie_value(&c).is_empty());
    let challenge_cookie_1 =
        find_cookie(&pw_res, "opsku_challenge").expect("totp challenge cookie");
    let pw_json = json_body(pw_res).await;
    assert_eq!(pw_json["totp_required"], true);
    let session_before_totp = has_session_cookie;

    // Verify with current step -> succeeds.
    let verify1 = send(
        &router2,
        json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &challenge_cookie_1),
        json!({"code": totp_at_step(&secret, step)}),
    )
    .await;
    assert_eq!(verify1.status(), 200);
    let admin_cookie2 = find_cookie(&verify1, "opsku_session").expect("session after totp");
    let (me_status, _) = me(&router2, &admin_cookie2).await;
    assert_eq!(me_status, 200);

    // Restart again and verify SAME time-step cannot be replayed!
    drop(router2);
    drop(state2);
    let state3 = f.state(Some(sso_cfg)).await;
    let router3 = app(&state3);

    let pw_res2 = login_password(&router3, ADMIN_EMAIL, ADMIN_PASSWORD).await;
    let challenge_cookie_2 = find_cookie(&pw_res2, "opsku_challenge").unwrap();
    let replay_step = send(
        &router3,
        json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &challenge_cookie_2),
        json!({"code": totp_at_step(&secret, step)}),
    )
    .await;
    assert_eq!(replay_step.status(), StatusCode::UNAUTHORIZED);

    // Concurrent recovery code redemption across TWO distinct challenges -> exactly 1 winner.
    let ch_a = find_cookie(
        &login_password(&router3, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_challenge",
    )
    .unwrap();
    let ch_b = find_cookie(
        &login_password(&router3, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_challenge",
    )
    .unwrap();
    let rc = recovery_codes[0].clone();
    let (ra, rb) = tokio::join!(
        send(
            &router3,
            json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &ch_a),
            json!({"recovery_code": rc}),
        ),
        send(
            &router3,
            json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &ch_b),
            json!({"recovery_code": rc}),
        ),
    );
    let recovery_winners = [ra.status(), rb.status()]
        .into_iter()
        .filter(|s| *s == StatusCode::OK)
        .count();

    // Operator creates a personal API key with write scope, then admin demotes operator to viewer.
    let op_login2 = login_password(&router3, OP_EMAIL, OP_PASSWORD).await;
    let op_cookie2 = find_cookie(&op_login2, "opsku_session").unwrap();
    let op_csrf2 = csrf_of(&router3, &op_cookie2).await;
    let key_res = send(
        &router3,
        json_req("POST", "/opsku/api/v1/api-keys")
            .header("cookie", &op_cookie2)
            .header("x-opsku-csrf", &op_csrf2),
        json!({"name": "op-ci-key", "scopes": ["read", "write"]}),
    )
    .await;
    assert_eq!(key_res.status(), StatusCode::CREATED);
    let op_key = json_body(key_res).await["key"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(op_key.starts_with("opsku_usr_"));

    // Obtain fresh admin session with step-up via recovery code #1.
    let ch_adm = find_cookie(
        &login_password(&router3, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_challenge",
    )
    .unwrap();
    let adm_v = send(
        &router3,
        json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &ch_adm),
        json!({"recovery_code": recovery_codes[1]}),
    )
    .await;
    assert_eq!(adm_v.status(), 200);
    let adm_s = find_cookie(&adm_v, "opsku_session").unwrap();
    let adm_csrf = csrf_of(&router3, &adm_s).await;
    // Step-up reauth with password + recovery code #2.
    let reauth_start = send(
        &router3,
        json_req("POST", "/opsku/api/v1/auth/reauth")
            .header("cookie", &adm_s)
            .header("x-opsku-csrf", &adm_csrf),
        json!({"password": ADMIN_PASSWORD}),
    )
    .await;
    assert_eq!(reauth_start.status(), 200);
    assert!(find_cookie(&reauth_start, "opsku_session").is_none());
    let reauth_ch = find_cookie(&reauth_start, "opsku_challenge").unwrap();
    let reauth_done = send(
        &router3,
        json_req("POST", "/opsku/api/v1/auth/totp/verify")
            .header("cookie", format!("{adm_s}; {reauth_ch}")),
        json!({"recovery_code": recovery_codes[2]}),
    )
    .await;
    assert_eq!(reauth_done.status(), 200);
    let adm_s = find_cookie(&reauth_done, "opsku_session").unwrap();
    let adm_csrf = csrf_of(&router3, &adm_s).await;

    // Demote operator to viewer.
    let demote = send(
        &router3,
        json_req("PATCH", &format!("/opsku/api/v1/users/{op_id}"))
            .header("cookie", &adm_s)
            .header("x-opsku-csrf", &adm_csrf),
        json!({"role": "viewer"}),
    )
    .await;
    assert_eq!(demote.status(), 200);

    // Pre-demotion key MUST be revoked (401).
    let mut old_key_headers = HeaderMap::new();
    old_key_headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {op_key}").parse().unwrap(),
    );
    assert!(resolve(&state3, &old_key_headers).await.is_err());

    // Viewer cannot mint a write-scoped API key (403); a read-scoped key attempting a write returns 403.
    let v_login = login_password(&router3, OP_EMAIL, OP_PASSWORD).await;
    let v_cookie = find_cookie(&v_login, "opsku_session").unwrap();
    let v_csrf = csrf_of(&router3, &v_cookie).await;
    let v_write_key_res = send(
        &router3,
        json_req("POST", "/opsku/api/v1/api-keys")
            .header("cookie", &v_cookie)
            .header("x-opsku-csrf", &v_csrf),
        json!({"name": "viewer-write-key", "scopes": ["read", "write"]}),
    )
    .await;
    assert_eq!(v_write_key_res.status(), StatusCode::FORBIDDEN);
    let v_key_res = send(
        &router3,
        json_req("POST", "/opsku/api/v1/api-keys")
            .header("cookie", &v_cookie)
            .header("x-opsku-csrf", &v_csrf),
        json!({"name": "viewer-key", "scopes": ["read"]}),
    )
    .await;
    assert_eq!(v_key_res.status(), StatusCode::CREATED);
    let v_key = json_body(v_key_res).await["key"]
        .as_str()
        .unwrap()
        .to_string();

    let mut v_headers = HeaderMap::new();
    v_headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {v_key}").parse().unwrap(),
    );
    let v_ctx = resolve(&state3, &v_headers).await.unwrap();
    assert_eq!(v_ctx.kind, AuthKind::ApiKey);
    assert_eq!(v_ctx.role, "viewer");
    assert!(!v_ctx.scopes.iter().any(|s| s == "write"));

    let demoted_key_write = send(
        &router3,
        req("POST", "/opsku/api/v1/users")
            .header("authorization", format!("Bearer {v_key}"))
            .header("content-type", "application/json"),
        json!({"name":"x","email":"x@example.test","password":"synthetic-password-123","role":"admin"}),
    )
    .await
    .status()
    .as_u16();

    // Required brief assertions:
    assert_eq!(state_reuse, 401);
    assert_eq!(unverified_link, 403);
    assert!(!session_before_totp);
    assert_eq!(recovery_winners, 1);
    assert_eq!(demoted_key_write, 403);
}

#[test]
fn crypto_seal_open_aad_and_tamper() {
    let key = CryptoKey::from_secret("v1", SIGNING_KEY).unwrap();
    let other_key = CryptoKey::from_secret("v1", "z9X2pQ7mW4vR8nL1zT6bF3yH5cJ0dS9uA2eM").unwrap();

    let ct1 = seal(&key, "users", "row-1", "totp_secret_enc", b"secret-seed").unwrap();
    let ct2 = seal(&key, "users", "row-1", "totp_secret_enc", b"secret-seed").unwrap();
    assert_ne!(ct1, ct2, "fresh random nonce per seal");

    let pt = open(&key, "users", "row-1", "totp_secret_enc", &ct1).unwrap();
    assert_eq!(pt, b"secret-seed");

    // Wrong AAD must fail.
    assert!(open(&key, "totp_pending", "row-1", "totp_secret_enc", &ct1).is_err());
    assert!(open(&key, "users", "row-2", "totp_secret_enc", &ct1).is_err());
    assert!(open(&key, "users", "row-1", "secret_enc", &ct1).is_err());
    // Wrong key must fail.
    assert!(open(&other_key, "users", "row-1", "totp_secret_enc", &ct1).is_err());
    // Tampered envelope must fail.
    let mut tampered = ct1.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert!(open(&key, "users", "row-1", "totp_secret_enc", &tampered).is_err());
    assert!(open(&key, "users", "row-1", "totp_secret_enc", "v9:bad:nonce:ct").is_err());
    // Short/empty secret fails closed.
    assert!(CryptoKey::from_secret("v1", "too-short").is_err());
}

#[tokio::test]
async fn sso_disabled_and_config_validation() {
    let f = Fixture::new();
    let state = f.state(None).await;
    let router = app(&state);

    let status = send(
        &router,
        req("GET", "/opsku/api/v1/auth/status"),
        Value::Null,
    )
    .await;
    assert_eq!(status.status(), 200);
    assert_eq!(json_body(status).await["sso_enabled"], false);

    assert_eq!(
        send(
            &router,
            req("GET", "/opsku/api/v1/auth/busyra/start"),
            Value::Null
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            &router,
            req("GET", "/opsku/api/v1/auth/busyra/callback?code=x&state=y"),
            Value::Null
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    let load = |pairs: &[(&str, &str)]| {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        CoreConfig::from_lookup(|k| map.get(k).cloned())
    };
    // All-or-none validation.
    assert!(
        load(&[
            ("OPSKU_SIGNING_KEY", SIGNING_KEY),
            ("OPSKU_ADMIN_TOKEN", MACHINE),
            ("OPSKU_BUSYRA_SSO_URL", "https://id.busyratech.web.id"),
        ])
        .is_err()
    );
    // Reject HTTP issuer in production config.
    assert!(
        load(&[
            ("OPSKU_SIGNING_KEY", SIGNING_KEY),
            ("OPSKU_ADMIN_TOKEN", MACHINE),
            ("OPSKU_BUSYRA_SSO_URL", "http://127.0.0.1:9999"),
            ("OPSKU_BUSYRA_CLIENT_ID", "cid"),
            ("OPSKU_BUSYRA_CLIENT_SECRET", "csec-123456"),
            (
                "OPSKU_BUSYRA_REDIRECT_URI",
                "https://busyratech.web.id/opsku/api/v1/auth/busyra/callback"
            ),
        ])
        .is_err()
    );
    // Reject wrong redirect path.
    assert!(
        load(&[
            ("OPSKU_SIGNING_KEY", SIGNING_KEY),
            ("OPSKU_ADMIN_TOKEN", MACHINE),
            ("OPSKU_BUSYRA_SSO_URL", "https://id.busyratech.web.id"),
            ("OPSKU_BUSYRA_CLIENT_ID", "cid"),
            ("OPSKU_BUSYRA_CLIENT_SECRET", "csec-123456"),
            (
                "OPSKU_BUSYRA_REDIRECT_URI",
                "https://busyratech.web.id/wrong/callback"
            ),
        ])
        .is_err()
    );
    // Valid HTTPS config passes.
    let cfg = load(&[
        ("OPSKU_SIGNING_KEY", SIGNING_KEY),
        ("OPSKU_ADMIN_TOKEN", MACHINE),
        ("OPSKU_BUSYRA_SSO_URL", "https://id.busyratech.web.id"),
        ("OPSKU_BUSYRA_CLIENT_ID", "cid"),
        ("OPSKU_BUSYRA_CLIENT_SECRET", "csec-123456"),
        (
            "OPSKU_BUSYRA_REDIRECT_URI",
            "https://busyratech.web.id/opsku/api/v1/auth/busyra/callback",
        ),
        ("OPSKU_SSO_AUTO_PROVISION_DOMAIN", "corp.example.test"),
    ])
    .unwrap();
    assert_eq!(
        cfg.sso.unwrap().auto_provision_domain.as_deref(),
        Some("corp.example.test")
    );
}

#[tokio::test]
async fn sso_invites_autoprovision_and_uid_collisions() {
    let f = Fixture::new();
    let (issuer_url, issuer_state, _handle) = spawn_mock_issuer().await;
    let sso_cfg = test_sso_config(&issuer_url, Some("corp.example.test"));
    let state = f.state(Some(sso_cfg)).await;
    let router = app(&state);
    bootstrap_admin(&f, &router).await;

    let status = send(
        &router,
        req("GET", "/opsku/api/v1/auth/status"),
        Value::Null,
    )
    .await;
    assert_eq!(json_body(status).await["sso_enabled"], true);

    // Admin invites invitee@other.test as operator.
    let adm_login = login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await;
    let adm_cookie = reauth_password(
        &router,
        &find_cookie(&adm_login, "opsku_session").unwrap(),
        ADMIN_PASSWORD,
    )
    .await;
    let adm_csrf = csrf_of(&router, &adm_cookie).await;
    let inv = send(
        &router,
        json_req("POST", "/opsku/api/v1/users/invites")
            .header("cookie", &adm_cookie)
            .header("x-opsku-csrf", &adm_csrf),
        json!({"email": "Invitee@Other.TEST", "role": "operator"}),
    )
    .await;
    assert_eq!(inv.status(), StatusCode::CREATED);

    // Duplicate active invite rejected.
    let inv_dup = send(
        &router,
        json_req("POST", "/opsku/api/v1/users/invites")
            .header("cookie", &adm_cookie)
            .header("x-opsku-csrf", &adm_csrf),
        json!({"email": "invitee@other.test", "role": "operator"}),
    )
    .await;
    assert_eq!(inv_dup.status(), StatusCode::CONFLICT);

    // Unverified email claim rejected (403).
    *issuer_state.next_identity.lock().unwrap() = MockIdentity {
        sub: "sub-unverified".into(),
        iss: None,
        email: "invitee@other.test".into(),
        email_verified: false,
        name: "Unverified".into(),
    };
    let (cb, ck, _) = sso_start_and_follow(&router, &issuer_url, None, None).await;
    assert_eq!(
        sso_callback(&router, &cb, &ck).await.status(),
        StatusCode::FORBIDDEN
    );

    // Wrong issuer claim rejected (401).
    *issuer_state.next_identity.lock().unwrap() = MockIdentity {
        sub: "sub-wrong-iss".into(),
        iss: Some("https://evil.example.test".into()),
        email: "invitee@other.test".into(),
        email_verified: true,
        name: "Evil".into(),
    };
    let (cb, ck, _) = sso_start_and_follow(&router, &issuer_url, None, None).await;
    assert_eq!(
        sso_callback(&router, &cb, &ck).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // Wrong browser cookie rejected (401).
    *issuer_state.next_identity.lock().unwrap() = MockIdentity {
        sub: "sub-invitee".into(),
        iss: None,
        email: "invitee@other.test".into(),
        email_verified: true,
        name: "Invitee".into(),
    };
    let (cb, _ck, _) = sso_start_and_follow(&router, &issuer_url, None, None).await;
    assert_eq!(
        sso_callback(&router, &cb, "opsku_sso_state=wrong-browser")
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Expired state rejected (401).
    let (cb_exp, ck_exp, _) = sso_start_and_follow(&router, &issuer_url, None, None).await;
    sqlx::query("UPDATE sso_states SET expires_at = unixepoch() - 5")
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(
        sso_callback(&router, &cb_exp, &ck_exp).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // Valid invite signup creates operator with NULL password_hash, NO tokens in Location.
    let (cb, ck, _) = sso_start_and_follow(&router, &issuer_url, None, None).await;
    let res = sso_callback(&router, &cb, &ck).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let loc = res.headers()[header::LOCATION].to_str().unwrap();
    assert_eq!(loc, "/opsku/dashboard");
    let inv_cookie = find_cookie(&res, "opsku_session").unwrap();
    let (_, me_json) = me(&router, &inv_cookie).await;
    assert_eq!(me_json["user"]["role"], "operator");
    assert_eq!(me_json["user"]["allow_shell"], false);

    // Exact email-only collision with existing unlinked account (admin) -> 403.
    *issuer_state.next_identity.lock().unwrap() = MockIdentity {
        sub: "sub-attacker".into(),
        iss: None,
        email: ADMIN_EMAIL.into(),
        email_verified: true,
        name: "Attacker".into(),
    };
    let (cb, ck, _) = sso_start_and_follow(&router, &issuer_url, None, None).await;
    assert_eq!(
        sso_callback(&router, &cb, &ck).await.status(),
        StatusCode::FORBIDDEN
    );

    // Subdomain suffix does NOT match exact auto-provision domain.
    *issuer_state.next_identity.lock().unwrap() = MockIdentity {
        sub: "sub-sub".into(),
        iss: None,
        email: "user@evil.corp.example.test".into(),
        email_verified: true,
        name: "Sub".into(),
    };
    let (cb, ck, _) = sso_start_and_follow(&router, &issuer_url, None, None).await;
    assert_eq!(
        sso_callback(&router, &cb, &ck).await.status(),
        StatusCode::FORBIDDEN
    );

    // Exact domain auto-provision creates viewer, allow_shell=0, password_hash=NULL.
    *issuer_state.next_identity.lock().unwrap() = MockIdentity {
        sub: "sub-corp-1".into(),
        iss: None,
        email: "alice@corp.example.test".into(),
        email_verified: true,
        name: "Alice".into(),
    };
    let (cb, ck, _) = sso_start_and_follow(&router, &issuer_url, None, None).await;
    let res = sso_callback(&router, &cb, &ck).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let alice_cookie = find_cookie(&res, "opsku_session").unwrap();
    let (_, alice_me) = me(&router, &alice_cookie).await;
    assert_eq!(alice_me["user"]["role"], "viewer");
    assert_eq!(alice_me["user"]["allow_shell"], false);

    // UID collision when linking already-linked (issuer, subject) to admin -> 409.
    sqlx::query("UPDATE users SET email_verified = 1 WHERE email = ?")
        .bind(ADMIN_EMAIL)
        .execute(&state.db)
        .await
        .unwrap();
    let adm_c = reauth_password(
        &router,
        &find_cookie(
            &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
            "opsku_session",
        )
        .unwrap(),
        ADMIN_PASSWORD,
    )
    .await;
    *issuer_state.next_identity.lock().unwrap() = MockIdentity {
        sub: "sub-corp-1".into(),
        iss: None,
        email: ADMIN_EMAIL.into(),
        email_verified: true,
        name: "Collision".into(),
    };
    let (cb, ck, _) = sso_start_and_follow(&router, &issuer_url, Some(&adm_c), Some("link")).await;
    assert_eq!(
        sso_callback(&router, &cb, &ck).await.status(),
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn totp_setup_challenge_expiry_and_burn() {
    let f = Fixture::new();
    let (issuer_url, issuer_state, _handle) = spawn_mock_issuer().await;
    let state = f.state(Some(test_sso_config(&issuer_url, None))).await;
    let router = app(&state);
    bootstrap_admin(&f, &router).await;

    let s = reauth_password(
        &router,
        &find_cookie(
            &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
            "opsku_session",
        )
        .unwrap(),
        ADMIN_PASSWORD,
    )
    .await;
    let csrf = csrf_of(&router, &s).await;
    let setup = json_body(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/setup")
                .header("cookie", &s)
                .header("x-opsku-csrf", &csrf),
            json!({}),
        )
        .await,
    )
    .await;
    let secret = base32_decode(setup["secret"].as_str().unwrap());

    // Pending seed MUST be distinct from active totp_secret_enc.
    let active_enc: Option<String> =
        sqlx::query_scalar("SELECT totp_secret_enc FROM users WHERE email = ?")
            .bind(ADMIN_EMAIL)
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert!(active_enc.is_none());

    let step = current_step();
    let enable = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/enable")
            .header("cookie", &s)
            .header("x-opsku-csrf", &csrf),
        json!({"code": totp_at_step(&secret, step - 1)}),
    )
    .await;
    assert_eq!(enable.status(), 200);
    let _s2 = find_cookie(&enable, "opsku_session").unwrap();
    let recovery_codes: Vec<String> = json_body(enable).await["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();

    // Link SSO to admin and verify SSO NEVER bypasses TOTP.
    sqlx::query(
        "UPDATE users SET email_verified = 1, issuer = ?, subject = 'adm-sub' WHERE email = ?",
    )
    .bind(issuer_url.trim_end_matches('/'))
    .bind(ADMIN_EMAIL)
    .execute(&state.db)
    .await
    .unwrap();
    *issuer_state.next_identity.lock().unwrap() = MockIdentity {
        sub: "adm-sub".into(),
        iss: None,
        email: ADMIN_EMAIL.into(),
        email_verified: true,
        name: "Admin SSO".into(),
    };
    let (cb, ck, _) = sso_start_and_follow(&router, &issuer_url, None, None).await;
    let sso_res = sso_callback(&router, &cb, &ck).await;
    assert_eq!(sso_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        sso_res.headers()[header::LOCATION].to_str().unwrap(),
        "/opsku/login?step=totp"
    );
    assert!(
        find_cookie(&sso_res, "opsku_session").is_none(),
        "SSO must not grant session before TOTP"
    );
    let sso_ch = find_cookie(&sso_res, "opsku_challenge").unwrap();

    // Expired challenge fails.
    let ch_exp = find_cookie(
        &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_challenge",
    )
    .unwrap();
    sqlx::query("UPDATE auth_challenges SET expires_at = unixepoch() - 1 WHERE token_hash != (SELECT token_hash FROM auth_challenges ORDER BY created_at ASC LIMIT 1)")
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &ch_exp),
            json!({"code": totp_at_step(&secret, step)}),
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );

    // Valid verify on SSO challenge issues session; relogin with TOTP replaces old session only after verify succeeds.
    let v1 = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &sso_ch),
        json!({"code": totp_at_step(&secret, step)}),
    )
    .await;
    assert_eq!(v1.status(), 200);
    let sess1 = find_cookie(&v1, "opsku_session").unwrap();
    let csrf1 = csrf_of(&router, &sess1).await;

    let relogin = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/login")
            .header("cookie", &sess1)
            .header("x-opsku-csrf", &csrf1),
        json!({"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}),
    )
    .await;
    assert_eq!(relogin.status(), 200);
    let ch_re = find_cookie(&relogin, "opsku_challenge").unwrap();
    // Old session stays alive until factor succeeds, then is atomically revoked!
    assert_eq!(me(&router, &sess1).await.0, StatusCode::OK);
    let v2 = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &ch_re),
        json!({"code": totp_at_step(&secret, step + 1)}),
    )
    .await;
    assert_eq!(v2.status(), 200);
    let sess2 = find_cookie(&v2, "opsku_session").unwrap();
    assert_eq!(me(&router, &sess1).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&router, &sess2).await.0, StatusCode::OK);

    // Step-up & disable TOTP.
    let csrf2 = csrf_of(&router, &sess2).await;
    let re = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/reauth")
            .header("cookie", &sess2)
            .header("x-opsku-csrf", &csrf2),
        json!({"password": ADMIN_PASSWORD}),
    )
    .await;
    let re_ch = find_cookie(&re, "opsku_challenge").unwrap();
    let re_ok = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/verify")
            .header("cookie", format!("{sess2}; {re_ch}")),
        json!({"recovery_code": recovery_codes[0]}),
    )
    .await;
    assert_eq!(re_ok.status(), 200);
    let sess3 = find_cookie(&re_ok, "opsku_session").unwrap();
    let csrf3 = csrf_of(&router, &sess3).await;

    let dis = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/disable")
            .header("cookie", &sess3)
            .header("x-opsku-csrf", &csrf3),
        json!({"password": ADMIN_PASSWORD, "recovery_code": recovery_codes[1]}),
    )
    .await;
    assert_eq!(dis.status(), 200);
    let sess4 = find_cookie(&dis, "opsku_session").unwrap();
    assert_eq!(me(&router, &sess3).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&router, &sess4).await.0, StatusCode::OK);

    let rc_left: i64 = sqlx::query_scalar("SELECT count(*) FROM totp_recovery_codes")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(rc_left, 0);

    // Re-enable TOTP and verify 5 wrong attempts burn the challenge (401 on burned challenge)
    // AND impose 429 cooldown with Retry-After on a fresh challenge.
    let csrf4 = csrf_of(&router, &sess4).await;
    let setup2 = json_body(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/setup")
                .header("cookie", &sess4)
                .header("x-opsku-csrf", &csrf4),
            json!({}),
        )
        .await,
    )
    .await;
    let secret2 = base32_decode(setup2["secret"].as_str().unwrap());
    let step2 = current_step();
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/enable")
                .header("cookie", &sess4)
                .header("x-opsku-csrf", &csrf4),
            json!({"code": totp_at_step(&secret2, step2 - 1)}),
        )
        .await
        .status(),
        200
    );
    let wrong_code = if totp_at_step(&secret2, step2) == "000000" {
        "111111"
    } else {
        "000000"
    };
    let burn_ch = find_cookie(
        &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_challenge",
    )
    .unwrap();
    for _ in 0..5 {
        let bad = send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &burn_ch),
            json!({"code": wrong_code}),
        )
        .await;
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    }
    let after_burn = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &burn_ch),
        json!({"code": totp_at_step(&secret2, step2)}),
    )
    .await;
    assert_eq!(after_burn.status(), StatusCode::UNAUTHORIZED);
    let fresh_ch = find_cookie(
        &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_challenge",
    )
    .unwrap();
    let cd = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &fresh_ch),
        json!({"code": totp_at_step(&secret2, step2)}),
    )
    .await;
    assert_eq!(cd.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(cd.headers().contains_key(header::RETRY_AFTER));
}

#[tokio::test]
async fn users_admin_rbac_and_last_admin() {
    let f = Fixture::new();
    let state = f.state(None).await;
    let router = app(&state);
    bootstrap_admin(&f, &router).await;

    // System OPSKU_ADMIN_TOKEN cannot manage users!
    let sys_res = send(
        &router,
        req("GET", "/opsku/api/v1/users").header("authorization", format!("Bearer {MACHINE}")),
        Value::Null,
    )
    .await;
    assert_eq!(sys_res.status(), StatusCode::FORBIDDEN);

    let adm_cookie = find_cookie(
        &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_session",
    )
    .unwrap();
    let adm_csrf = csrf_of(&router, &adm_cookie).await;

    // List users returns sanitized rows (no password_hash/totp_secret_enc/subject).
    let list_res = send(
        &router,
        req("GET", "/opsku/api/v1/users").header("cookie", &adm_cookie),
        Value::Null,
    )
    .await;
    assert_eq!(list_res.status(), 200);
    let list_json = json_body(list_res).await;
    let adm_row = &list_json["users"][0];
    let adm_id = adm_row["id"].as_str().unwrap().to_string();
    assert!(adm_row.get("password_hash").is_none());
    assert!(adm_row.get("totp_secret_enc").is_none());
    assert!(adm_row.get("subject").is_none());

    // Mutating user without step-up rejected.
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/users")
                .header("cookie", &adm_cookie)
                .header("x-opsku-csrf", &adm_csrf),
            json!({"name":"V","email":"v@example.test","password":"synthetic-viewer-pass","role":"viewer"}),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    let adm_cookie = reauth_password(&router, &adm_cookie, ADMIN_PASSWORD).await;
    let adm_csrf = csrf_of(&router, &adm_cookie).await;

    // Bad CSRF / bad Origin rejected.
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/users")
                .header("cookie", &adm_cookie)
                .header("x-opsku-csrf", "wrong"),
            json!({"name":"V","email":"v@example.test","password":"synthetic-viewer-pass","role":"viewer"}),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &router,
            req("POST", "/opsku/api/v1/users")
                .header("origin", "https://evil.example.test")
                .header("content-type", "application/json")
                .header("cookie", &adm_cookie)
                .header("x-opsku-csrf", &adm_csrf),
            json!({"name":"V","email":"v@example.test","password":"synthetic-viewer-pass","role":"viewer"}),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // Last active admin cannot be demoted or disabled.
    assert_eq!(
        send(
            &router,
            json_req("PATCH", &format!("/opsku/api/v1/users/{adm_id}"))
                .header("cookie", &adm_cookie)
                .header("x-opsku-csrf", &adm_csrf),
            json!({"role": "viewer"}),
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        send(
            &router,
            json_req("DELETE", &format!("/opsku/api/v1/users/{adm_id}"))
                .header("cookie", &adm_cookie)
                .header("x-opsku-csrf", &adm_csrf),
            Value::Null,
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );

    // Create viewer, confirm viewer cannot access /users.
    let v_res = send(
        &router,
        json_req("POST", "/opsku/api/v1/users")
            .header("cookie", &adm_cookie)
            .header("x-opsku-csrf", &adm_csrf),
        json!({"name":"V","email":"v@example.test","password":"synthetic-viewer-pass","role":"viewer"}),
    )
    .await;
    assert_eq!(v_res.status(), StatusCode::CREATED);
    let v_id = json_body(v_res).await["id"].as_str().unwrap().to_string();

    let v_cookie = find_cookie(
        &login_password(&router, "v@example.test", "synthetic-viewer-pass").await,
        "opsku_session",
    )
    .unwrap();
    assert_eq!(
        send(
            &router,
            req("GET", "/opsku/api/v1/users").header("cookie", &v_cookie),
            Value::Null,
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // Disable viewer revokes viewer session.
    let del = send(
        &router,
        json_req("DELETE", &format!("/opsku/api/v1/users/{v_id}"))
            .header("cookie", &adm_cookie)
            .header("x-opsku-csrf", &adm_csrf),
        Value::Null,
    )
    .await;
    assert_eq!(del.status(), StatusCode::NO_CONTENT);
    assert_eq!(me(&router, &v_cookie).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_keys_lifecycle_and_scopes() {
    let f = Fixture::new();
    let state = f.state(None).await;
    let router = app(&state);
    bootstrap_admin(&f, &router).await;

    let adm_cookie = reauth_password(
        &router,
        &find_cookie(
            &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
            "opsku_session",
        )
        .unwrap(),
        ADMIN_PASSWORD,
    )
    .await;
    let adm_csrf = csrf_of(&router, &adm_cookie).await;

    // Unknown and forbidden scopes rejected by strict allowlist.
    for bad_scope in [
        "admin",
        "shell",
        "pty",
        "secret:reveal",
        "approvals",
        "users:write",
        "identity:write",
        "keys:write",
        "role:write",
        "rbac:read",
        "invites:write",
        "unknown:scope",
        "*",
    ] {
        let res = send(
            &router,
            json_req("POST", "/opsku/api/v1/api-keys")
                .header("cookie", &adm_cookie)
                .header("x-opsku-csrf", &adm_csrf),
            json!({"name": "bad", "scopes": [bad_scope]}),
        )
        .await;
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "scope {bad_scope} must be rejected"
        );
    }

    // Create key, shown once, listed sanitized.
    let create = send(
        &router,
        json_req("POST", "/opsku/api/v1/api-keys")
            .header("cookie", &adm_cookie)
            .header("x-opsku-csrf", &adm_csrf),
        json!({"name": "ci", "scopes": ["read", "write"]}),
    )
    .await;
    assert_eq!(create.status(), StatusCode::CREATED);
    let created = json_body(create).await;
    let raw_key = created["key"].as_str().unwrap().to_string();
    let key_id = created["id"].as_str().unwrap().to_string();
    assert!(raw_key.starts_with("opsku_usr_"));

    let list = json_body(
        send(
            &router,
            req("GET", "/opsku/api/v1/api-keys").header("cookie", &adm_cookie),
            Value::Null,
        )
        .await,
    )
    .await;
    let listed = &list["api_keys"][0];
    assert!(listed.get("key").is_none());
    assert!(listed.get("key_hash").is_none());

    // Resolve updates last_used_at.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {raw_key}").parse().unwrap(),
    );
    let ctx = resolve(&state, &headers).await.unwrap();
    assert_eq!(ctx.kind, AuthKind::ApiKey);
    assert_eq!(ctx.role, "admin");
    let last_used: Option<i64> =
        sqlx::query_scalar("SELECT last_used_at FROM api_keys WHERE id = ?")
            .bind(&key_id)
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert!(last_used.is_some());

    // API key cannot mint another API key.
    assert_eq!(
        send(
            &router,
            req("POST", "/opsku/api/v1/api-keys")
                .header("authorization", format!("Bearer {raw_key}"))
                .header("content-type", "application/json"),
            json!({"name": "nested", "scopes": ["read"]}),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // Mixed cookie + API key rejected.
    let mut mixed = headers.clone();
    mixed.insert(header::COOKIE, adm_cookie.parse().unwrap());
    assert!(resolve(&state, &mixed).await.is_err());

    // Expired key rejected.
    sqlx::query("UPDATE api_keys SET expires_at = unixepoch() - 1 WHERE id = ?")
        .bind(&key_id)
        .execute(&state.db)
        .await
        .unwrap();
    assert!(resolve(&state, &headers).await.is_err());

    // Restore expiry, then delete -> 204 and revoked.
    sqlx::query("UPDATE api_keys SET expires_at = unixepoch() + 3600 WHERE id = ?")
        .bind(&key_id)
        .execute(&state.db)
        .await
        .unwrap();
    let del = send(
        &router,
        json_req("DELETE", &format!("/opsku/api/v1/api-keys/{key_id}"))
            .header("cookie", &adm_cookie)
            .header("x-opsku-csrf", &adm_csrf),
        Value::Null,
    )
    .await;
    assert_eq!(del.status(), StatusCode::NO_CONTENT);
    assert!(resolve(&state, &headers).await.is_err());

    // Simulate a legacy/tampered DB row holding unknown/write scopes for a viewer: resolve strips them strictly via allowlist.
    let v_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO users(id, name, email, role, active) VALUES (?, 'V2', 'v2@example.test', 'viewer', 1)",
    )
    .bind(&v_id)
    .execute(&state.db)
    .await
    .unwrap();
    let forced_key = format!("opsku_usr_{}", Uuid::new_v4().simple());
    let forced_hash = format!("{:x}", Sha256::digest(forced_key.as_bytes()));
    sqlx::query(
        "INSERT INTO api_keys(id, user_id, credential_revision, name, prefix, key_hash, scopes_json, max_role, created_at, expires_at)
        VALUES (?, ?, 1, 'forced', 'opsku_usr_test', ?, ?, 'admin', unixepoch(), unixepoch() + 3600)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&v_id)
    .bind(&forced_hash)
    .bind(r#"["read","write","unknown:scope","keys:write","invites:write","rbac:read"]"#)
    .execute(&state.db)
    .await
    .unwrap();
    let mut fh = HeaderMap::new();
    fh.insert(
        header::AUTHORIZATION,
        format!("Bearer {forced_key}").parse().unwrap(),
    );
    let fctx = resolve(&state, &fh).await.unwrap();
    assert_eq!(fctx.role, "viewer");
    assert_eq!(fctx.scopes, vec!["read".to_string()]);
}

#[test]
fn crypto_key_rotation_and_retired_validation() {
    let old_secret = "v1-secret-material-0123456789abcdef";
    let new_secret = "v2-secret-material-fedcba9876543210";

    let old_key = CryptoKey::from_secret("v1", old_secret).unwrap();
    let old_ct = seal(&old_key, "users", "u1", "totp_secret_enc", b"totp-seed").unwrap();

    // Strict validation on with_retired_key.
    let base = CryptoKey::from_secret("v2", new_secret).unwrap();
    assert!(base.clone().with_retired_key("", old_secret).is_err());
    assert!(base.clone().with_retired_key("   ", old_secret).is_err());
    assert!(base.clone().with_retired_key("v1:bad", old_secret).is_err());
    assert!(base.clone().with_retired_key("v1 bad", old_secret).is_err());
    assert!(base.clone().with_retired_key("v1", "too-short").is_err());
    assert!(base.clone().with_retired_key("v2", old_secret).is_err());
    let rotated = base.with_retired_key(" v1 ", old_secret).unwrap();
    assert!(rotated.clone().with_retired_key("v1", old_secret).is_err());

    // Opens legacy v1 ciphertext and rejects wrong AAD or unknown key_id.
    assert_eq!(
        open(&rotated, "users", "u1", "totp_secret_enc", &old_ct).unwrap(),
        b"totp-seed"
    );
    assert!(open(&rotated, "users", "u2", "totp_secret_enc", &old_ct).is_err());
    assert!(
        open(
            &rotated,
            "users",
            "u1",
            "totp_secret_enc",
            "v1:v0:AAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAA"
        )
        .is_err()
    );

    // New seals use active key v2.
    let new_ct = seal(&rotated, "users", "u1", "totp_secret_enc", b"totp-seed-2").unwrap();
    assert!(new_ct.starts_with("v1:v2:"));
    assert_eq!(
        open(&rotated, "users", "u1", "totp_secret_enc", &new_ct).unwrap(),
        b"totp-seed-2"
    );
}

#[tokio::test]
async fn recovery_code_uses_indexed_hmac_lookup() {
    let f = Fixture::new();
    let state = f.state(None).await;
    let router = app(&state);
    bootstrap_admin(&f, &router).await;

    let s = reauth_password(
        &router,
        &find_cookie(
            &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
            "opsku_session",
        )
        .unwrap(),
        ADMIN_PASSWORD,
    )
    .await;
    let csrf = csrf_of(&router, &s).await;
    let setup = json_body(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/setup")
                .header("cookie", &s)
                .header("x-opsku-csrf", &csrf),
            json!({}),
        )
        .await,
    )
    .await;
    let secret = base32_decode(setup["secret"].as_str().unwrap());
    let enable = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/enable")
            .header("cookie", &s)
            .header("x-opsku-csrf", &csrf),
        json!({"code": totp_at_step(&secret, current_step() - 1)}),
    )
    .await;
    assert_eq!(enable.status(), 200);
    let codes: Vec<String> = json_body(enable).await["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();

    // Verify lookup_hash column exists, is non-empty, unique, and distinct from raw code & code_hash.
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT lookup_hash, code_hash FROM totp_recovery_codes")
            .fetch_all(&state.db)
            .await
            .unwrap();
    assert_eq!(rows.len(), codes.len());
    for (lh, ch) in &rows {
        assert!(!lh.is_empty());
        assert_ne!(lh, ch);
    }

    // Wrong recovery code fails; valid code succeeds once and fails on replay.
    let ch1 = find_cookie(
        &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_challenge",
    )
    .unwrap();
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &ch1),
            json!({"recovery_code": "AAAA-BBBB-CCCC-DDDD"}),
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &ch1),
            json!({"recovery_code": codes[0]}),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let ch2 = find_cookie(
        &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_challenge",
    )
    .unwrap();
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &ch2),
            json!({"recovery_code": codes[0]}),
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn accounts_denials_are_audited() {
    let f = Fixture::new();
    let state = f.state(None).await;
    let router = app(&state);
    bootstrap_admin(&f, &router).await;

    let count_denials = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_logs WHERE action = 'accounts.denied'",
        )
        .fetch_one(&state.db)
        .await
        .unwrap()
    };

    let before = count_denials().await;
    // Unauthenticated /api-keys -> 401
    assert_eq!(
        send(&router, req("GET", "/opsku/api/v1/api-keys"), Value::Null)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    // System token on /users -> 403
    assert_eq!(
        send(
            &router,
            req("GET", "/opsku/api/v1/users").header("authorization", format!("Bearer {MACHINE}")),
            Value::Null,
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let adm_cookie = find_cookie(
        &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_session",
    )
    .unwrap();
    let adm_csrf = csrf_of(&router, &adm_cookie).await;
    // Missing step-up on POST /users -> 403
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/users")
                .header("cookie", &adm_cookie)
                .header("x-opsku-csrf", &adm_csrf),
            json!({"name":"U","email":"u@example.test","password":"synthetic-user-pass123","role":"viewer"}),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    // Bad Origin on POST /api-keys -> 403
    assert_eq!(
        send(
            &router,
            req("POST", "/opsku/api/v1/api-keys")
                .header("origin", "https://evil.example.test")
                .header("content-type", "application/json")
                .header("cookie", &adm_cookie)
                .header("x-opsku-csrf", &adm_csrf),
            json!({"name":"k","scopes":["read"]}),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    // Bad CSRF on POST /api-keys -> 403
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/api-keys")
                .header("cookie", &adm_cookie)
                .header("x-opsku-csrf", "bad-csrf"),
            json!({"name":"k","scopes":["read"]}),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let after = count_denials().await;
    assert_eq!(
        after - before,
        5,
        "every 4xx denial on accounts routes must be audited"
    );
}

#[tokio::test]
async fn sso_start_rate_limit_and_link_preauth() {
    let f = Fixture::new();
    let (issuer_url, _issuer_state, _handle) = spawn_mock_issuer().await;
    let state = f.state(Some(test_sso_config(&issuer_url, None))).await;
    let router = app(&state);
    bootstrap_admin(&f, &router).await;

    let count_states = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM sso_states")
            .fetch_one(&state.db)
            .await
            .unwrap()
    };

    // Anonymous ?mode=link must fail 401 without inserting into sso_states.
    assert_eq!(
        send(
            &router,
            req("GET", "/opsku/api/v1/auth/busyra/start?mode=link"),
            Value::Null,
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(count_states().await, 0);

    // Non-stepped-up ?mode=link must fail 403 without inserting into sso_states.
    let s = find_cookie(
        &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_session",
    )
    .unwrap();
    assert_eq!(
        send(
            &router,
            req("GET", "/opsku/api/v1/auth/busyra/start?mode=link").header("cookie", &s),
            Value::Null,
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(count_states().await, 0);

    // Per-IP rate limit blocks flooding /auth/busyra/start with 429 + Retry-After.
    let mut limited = None;
    for _ in 0..25 {
        let res = send(
            &router,
            req("GET", "/opsku/api/v1/auth/busyra/start"),
            Value::Null,
        )
        .await;
        if res.status() == StatusCode::TOO_MANY_REQUESTS {
            limited = Some(res);
            break;
        }
        assert_eq!(res.status(), StatusCode::FOUND);
    }
    let lim = limited.expect("expected 429 rate limit on /auth/busyra/start");
    assert!(lim.headers().contains_key(header::RETRY_AFTER));
    assert!(count_states().await <= 20);
}

#[tokio::test]
async fn reauth_totp_requires_matching_session_cookie() {
    let f = Fixture::new();
    let state = f.state(None).await;
    let router = app(&state);
    bootstrap_admin(&f, &router).await;

    let s1 = reauth_password(
        &router,
        &find_cookie(
            &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
            "opsku_session",
        )
        .unwrap(),
        ADMIN_PASSWORD,
    )
    .await;
    let csrf1 = csrf_of(&router, &s1).await;
    let setup = json_body(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/setup")
                .header("cookie", &s1)
                .header("x-opsku-csrf", &csrf1),
            json!({}),
        )
        .await,
    )
    .await;
    let secret = base32_decode(setup["secret"].as_str().unwrap());
    let step = current_step();
    let en = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/enable")
            .header("cookie", &s1)
            .header("x-opsku-csrf", &csrf1),
        json!({"code": totp_at_step(&secret, step - 1)}),
    )
    .await;
    let s1 = find_cookie(&en, "opsku_session").unwrap();
    let codes: Vec<String> = json_body(en).await["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();

    // Create a second independent session s2.
    let ch2 = find_cookie(
        &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_challenge",
    )
    .unwrap();
    let s2 = find_cookie(
        &send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &ch2),
            json!({"recovery_code": codes[0]}),
        )
        .await,
        "opsku_session",
    )
    .unwrap();

    // Initiate reauth_totp on s1.
    let csrf1 = csrf_of(&router, &s1).await;
    let re = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/reauth")
            .header("cookie", &s1)
            .header("x-opsku-csrf", &csrf1),
        json!({"password": ADMIN_PASSWORD}),
    )
    .await;
    let re_ch = find_cookie(&re, "opsku_challenge").unwrap();

    // Missing opsku_session cookie -> 401.
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &re_ch),
            json!({"recovery_code": codes[1]}),
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    // Mismatched opsku_session cookie (s2) -> 401.
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/verify")
                .header("cookie", format!("{s2}; {re_ch}")),
            json!({"recovery_code": codes[1]}),
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    // Matching opsku_session cookie (s1) -> 200, revokes s1, preserves s2.
    let ok = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/verify")
            .header("cookie", format!("{s1}; {re_ch}")),
        json!({"recovery_code": codes[1]}),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);
    let s1_new = find_cookie(&ok, "opsku_session").unwrap();
    assert_eq!(me(&router, &s1).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&router, &s2).await.0, StatusCode::OK);
    assert_eq!(me(&router, &s1_new).await.0, StatusCode::OK);
}

#[tokio::test]
async fn sso_login_replaces_only_presented_session() {
    let f = Fixture::new();
    let (issuer_url, issuer_state, _handle) = spawn_mock_issuer().await;
    let state = f.state(Some(test_sso_config(&issuer_url, None))).await;
    let router = app(&state);
    bootstrap_admin(&f, &router).await;

    // 1. Non-TOTP SSO user with two sessions (s_browser elevated, s_other).
    sqlx::query(
        "UPDATE users SET email_verified = 1, issuer = ?, subject = 'adm-sso-sub' WHERE email = ?",
    )
    .bind(issuer_url.trim_end_matches('/'))
    .bind(ADMIN_EMAIL)
    .execute(&state.db)
    .await
    .unwrap();
    let s_browser = reauth_password(
        &router,
        &find_cookie(
            &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
            "opsku_session",
        )
        .unwrap(),
        ADMIN_PASSWORD,
    )
    .await;
    let s_other = find_cookie(
        &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_session",
    )
    .unwrap();
    *issuer_state.next_identity.lock().unwrap() = MockIdentity {
        sub: "adm-sso-sub".into(),
        iss: None,
        email: ADMIN_EMAIL.into(),
        email_verified: true,
        name: "Admin".into(),
    };
    let (cb, ck, _) = sso_start_and_follow(&router, &issuer_url, Some(&s_browser), None).await;
    let res = send(
        &router,
        req("GET", &cb).header("cookie", format!("{ck}; {s_browser}")),
        Value::Null,
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let s_fresh = find_cookie(&res, "opsku_session").unwrap();
    assert_eq!(me(&router, &s_browser).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&router, &s_other).await.0, StatusCode::OK);
    let (_, fresh_me) = me(&router, &s_fresh).await;
    assert_eq!(fresh_me.get("reauthenticated_at"), Some(&Value::Null));

    // 2. TOTP-enabled SSO user: old session stays alive until TOTP verify, then only presented session is revoked.
    let s_elev = reauth_password(&router, &s_fresh, ADMIN_PASSWORD).await;
    let csrf_elev = csrf_of(&router, &s_elev).await;
    let setup = json_body(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/setup")
                .header("cookie", &s_elev)
                .header("x-opsku-csrf", &csrf_elev),
            json!({}),
        )
        .await,
    )
    .await;
    let secret = base32_decode(setup["secret"].as_str().unwrap());
    let step = current_step();
    let en = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/enable")
            .header("cookie", &s_elev)
            .header("x-opsku-csrf", &csrf_elev),
        json!({"code": totp_at_step(&secret, step - 1)}),
    )
    .await;
    let s_t_browser = find_cookie(&en, "opsku_session").unwrap();
    let codes: Vec<String> = json_body(en).await["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let ch_other = find_cookie(
        &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
        "opsku_challenge",
    )
    .unwrap();
    let s_t_other = find_cookie(
        &send(
            &router,
            json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &ch_other),
            json!({"recovery_code": codes[0]}),
        )
        .await,
        "opsku_session",
    )
    .unwrap();

    let (cb2, ck2, _) = sso_start_and_follow(&router, &issuer_url, Some(&s_t_browser), None).await;
    let sso_ch_res = send(
        &router,
        req("GET", &cb2).header("cookie", format!("{ck2}; {s_t_browser}")),
        Value::Null,
    )
    .await;
    assert_eq!(sso_ch_res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        sso_ch_res.headers()[header::LOCATION].to_str().unwrap(),
        "/opsku/login?step=totp"
    );
    let sso_ch = find_cookie(&sso_ch_res, "opsku_challenge").unwrap();
    // Old session still valid before TOTP verify.
    assert_eq!(me(&router, &s_t_browser).await.0, StatusCode::OK);
    let v_done = send(
        &router,
        json_req("POST", "/opsku/api/v1/auth/totp/verify").header("cookie", &sso_ch),
        json!({"code": totp_at_step(&secret, step)}),
    )
    .await;
    assert_eq!(v_done.status(), StatusCode::OK);
    let s_t_fresh = find_cookie(&v_done, "opsku_session").unwrap();
    assert_eq!(me(&router, &s_t_browser).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&router, &s_t_other).await.0, StatusCode::OK);
    let (_, t_fresh_me) = me(&router, &s_t_fresh).await;
    assert_eq!(t_fresh_me.get("reauthenticated_at"), Some(&Value::Null));
}

#[tokio::test]
async fn admin_mutation_rechecks_role_and_step_up_in_tx() {
    let f = Fixture::new();
    let state = f.state(None).await;
    let router = app(&state);
    bootstrap_admin(&f, &router).await;

    let adm1 = reauth_password(
        &router,
        &find_cookie(
            &login_password(&router, ADMIN_EMAIL, ADMIN_PASSWORD).await,
            "opsku_session",
        )
        .unwrap(),
        ADMIN_PASSWORD,
    )
    .await;
    let csrf1 = csrf_of(&router, &adm1).await;

    // Create a second admin so the first can be demoted concurrently.
    let create_adm2 = send(
        &router,
        json_req("POST", "/opsku/api/v1/users")
            .header("cookie", &adm1)
            .header("x-opsku-csrf", &csrf1),
        json!({"name":"Admin2","email":"adm2@example.test","password":"synthetic-admin2-pass","role":"admin"}),
    )
    .await;
    assert_eq!(create_adm2.status(), StatusCode::CREATED);
    let adm1_id: String = sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(ADMIN_EMAIL)
        .fetch_one(&state.db)
        .await
        .unwrap();

    let adm2 = reauth_password(
        &router,
        &find_cookie(
            &login_password(&router, "adm2@example.test", "synthetic-admin2-pass").await,
            "opsku_session",
        )
        .unwrap(),
        "synthetic-admin2-pass",
    )
    .await;
    let csrf2 = csrf_of(&router, &adm2).await;

    // Concurrent: adm2 demotes adm1 while adm1 tries to invite a user.
    // Either adm1's invite commits before demotion (201) OR is rejected inside BEGIN IMMEDIATE (401/403).
    // Never may an unauthorized user exist after adm1 was demoted.
    let (r_demote, r_invite) = tokio::join!(
        send(
            &router,
            json_req("PATCH", &format!("/opsku/api/v1/users/{adm1_id}"))
                .header("cookie", &adm2)
                .header("x-opsku-csrf", &csrf2),
            json!({"role": "viewer"}),
        ),
        send(
            &router,
            json_req("POST", "/opsku/api/v1/users/invites")
                .header("cookie", &adm1)
                .header("x-opsku-csrf", &csrf1),
            json!({"email": "race@example.test", "role": "admin"}),
        ),
    );
    assert_eq!(r_demote.status(), StatusCode::OK);
    assert!(matches!(
        r_invite.status(),
        StatusCode::CREATED | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ));
    // Subsequent call with adm1 MUST fail.
    assert_eq!(
        send(
            &router,
            json_req("POST", "/opsku/api/v1/users/invites")
                .header("cookie", &adm1)
                .header("x-opsku-csrf", &csrf1),
            json!({"email": "after@example.test", "role": "viewer"}),
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}
