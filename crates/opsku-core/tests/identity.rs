use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Request, request::Builder},
    response::Response,
};
use http_body_util::BodyExt;
use opsku_core::{AppState, build_router_with_base, init_db};
use serde_json::{Value, json};
use std::{net::SocketAddr, path::PathBuf, process::Command};
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://busyratech.web.id";
const EMAIL: &str = "first@example.test";
const PASSWORD: &str = "synthetic passphrase";
const MACHINE: &str = "synthetic-machine-for-local-tests";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir).unwrap();
        Self(dir)
    }

    fn url(&self) -> String {
        format!("sqlite://{}/identity.db?mode=rwc", self.0.display())
    }

    async fn state(&self) -> AppState {
        AppState::new(init_db(&self.url()).await.unwrap(), MACHINE.into())
    }

    fn setup_code(&self) -> Option<String> {
        let result = Command::new(env!("CARGO_BIN_EXE_opsku-core"))
            .arg("setup-code")
            .env_clear()
            .env(
                "OPSKU_SIGNING_KEY",
                "synthetic-signing-material-for-local-tests",
            )
            .env("OPSKU_ADMIN_TOKEN", MACHINE)
            .env("OPSKU_BIND_ADDR", "127.0.0.1:0")
            .env("DATABASE_URL", self.url())
            .output()
            .unwrap();
        result
            .status
            .success()
            .then(|| String::from_utf8(result.stdout).unwrap().trim().to_owned())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn app(state: &AppState) -> Router {
    build_router_with_base(state.clone(), "/opsku")
}

fn request(method: &str, action: &str) -> Builder {
    Request::builder()
        .method(method)
        .uri(format!("/opsku/api/v1/auth/{action}"))
        .extension(ConnectInfo(
            "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
        ))
}

fn post(action: &str) -> Builder {
    request("POST", action)
        .header("origin", ORIGIN)
        .header("content-type", "application/json")
}

async fn send(app: &Router, req: Builder, body: Value) -> Response {
    app.clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

async fn json_body(res: Response) -> Value {
    serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

fn bootstrap(code: &str) -> Value {
    json!({"setup_code":code,"name":"First Admin","email":"  First@EXAMPLE.test ","password":PASSWORD})
}

fn credentials() -> Value {
    json!({"email":EMAIL,"password":PASSWORD})
}

async fn login(app: &Router) -> String {
    let res = send(app, post("login"), credentials()).await;
    assert_eq!(res.status(), 200);
    let cookie = res.headers()["set-cookie"].to_str().unwrap();
    for flag in ["Path=/opsku", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(cookie.split("; ").any(|s| s == flag));
    }
    assert!(!cookie.to_ascii_lowercase().contains("domain="));
    cookie.split(';').next().unwrap().to_owned()
}

async fn me(app: &Router, cookie: &str) -> Response {
    send(
        app,
        request("GET", "me").header("cookie", cookie),
        Value::Null,
    )
    .await
}

#[tokio::test]
async fn first_admin_race() {
    let fixture = Fixture::new();
    let state = fixture.state().await;
    let router = app(&state);
    let wrong_setup = send(&router, post("bootstrap"), bootstrap("wrong")).await;
    assert_eq!(wrong_setup.status(), 401);
    let code = fixture.setup_code().unwrap();
    let (one, two) = tokio::join!(
        send(&router, post("bootstrap"), bootstrap(&code)),
        send(&router, post("bootstrap"), bootstrap(&code))
    );
    let statuses = [one.status(), two.status()];
    assert_eq!(statuses.iter().filter(|s| **s == 201).count(), 1);
    assert_eq!(statuses.iter().filter(|s| **s == 409).count(), 1);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users WHERE active=1 AND role='admin'")
            .fetch_one(&state.db)
            .await
            .unwrap(),
        1
    );
    assert!(fixture.setup_code().is_none());
    let cookie = login(&router).await;
    let res = me(&router, &cookie).await;
    assert_eq!(res.status(), 200);
    let body = json_body(res).await;
    assert_eq!(body["user"]["email"], EMAIL);
    let csrf = body["csrf"].as_str().unwrap();
    let logout = send(
        &router,
        post("logout")
            .header("cookie", &cookie)
            .header("x-opsku-csrf", csrf),
        json!({}),
    )
    .await;
    assert_eq!(logout.status(), 204);
    assert!(
        logout.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(me(&router, &cookie).await.status(), 401);
    for _ in 0..5 {
        assert_eq!(
            send(
                &router,
                post("login"),
                json!({"email":EMAIL, "password":"wrong"})
            )
            .await
            .status(),
            401
        );
    }
    let limited = send(&router, post("login"), credentials()).await;
    assert_eq!(limited.status(), 429);
    assert!(
        (1..=60).contains(
            &limited.headers()["retry-after"]
                .to_str()
                .unwrap()
                .parse::<i64>()
                .unwrap()
        )
    );
}

#[tokio::test]
async fn storage_reopen_checks_every_connection_and_existing_foreign_keys() {
    let fixture = Fixture::new();
    let db = fixture.state().await.db;
    let mut a = db.acquire().await.unwrap();
    let mut b = db.acquire().await.unwrap();
    for conn in [&mut *a, &mut *b] {
        assert_eq!(
            sqlx::query_scalar::<_, String>("PRAGMA journal_mode")
                .fetch_one(&mut *conn)
                .await
                .unwrap(),
            "wal"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("PRAGMA busy_timeout")
                .fetch_one(&mut *conn)
                .await
                .unwrap(),
            5000
        );
        assert!(
            sqlx::query(
                "INSERT INTO enrollment_tokens VALUES ('orphan','missing','hash','never',NULL)"
            )
            .execute(&mut *conn)
            .await
            .unwrap_err()
            .as_database_error()
            .unwrap()
            .is_foreign_key_violation()
        );
    }
    sqlx::query("PRAGMA foreign_keys=OFF")
        .execute(&mut *a)
        .await
        .unwrap();
    sqlx::query("INSERT INTO enrollment_tokens VALUES ('orphan','missing','hash','never',NULL)")
        .execute(&mut *a)
        .await
        .unwrap();
    drop((a, b));
    db.close().await;
    assert!(init_db(&fixture.url()).await.is_err());
}

async fn initialized(f: &Fixture) -> AppState {
    let state = f.state().await;
    let code = f.setup_code().unwrap();
    assert_eq!(
        send(&app(&state), post("bootstrap"), bootstrap(&code))
            .await
            .status(),
        201
    );
    state
}

#[tokio::test]
async fn last_active_admin_survives_concurrent_demotion_and_disable() {
    let f = Fixture::new();
    let state = initialized(&f).await;
    let db = &state.db;
    sqlx::query("INSERT INTO users(id, name, email, role, active) VALUES (?, 'Second', 'second@example.test', 'admin', 1)")
        .bind(Uuid::new_v4().to_string()).execute(db).await.unwrap();
    let (a, b) = tokio::join!(
        sqlx::query("UPDATE users SET role='viewer' WHERE email=?")
            .bind(EMAIL)
            .execute(db),
        sqlx::query("UPDATE users SET active=0 WHERE name='Second'").execute(db)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    for stmt in [
        "DELETE FROM users WHERE role='admin' AND active=1",
        "UPDATE users SET active=0",
        "UPDATE users SET role='operator'",
        "INSERT OR REPLACE INTO users(id,name,email) SELECT id,name,email FROM users WHERE role='admin' AND active=1",
    ] {
        assert!(
            sqlx::query(stmt)
                .execute(db)
                .await
                .unwrap_err()
                .to_string()
                .contains("last active admin")
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users WHERE role='admin' AND active=1")
            .fetch_one(db)
            .await
            .unwrap(),
        1
    );
}

fn configured(
    origin: &str,
    proxies: &str,
    bind: &str,
) -> Result<opsku_core::config::CoreConfig, opsku_core::config::ConfigError> {
    opsku_core::config::CoreConfig::from_lookup(|k| {
        Some(
            match k {
                "OPSKU_SIGNING_KEY" => "synthetic-signing-material-for-local-tests",
                "OPSKU_ADMIN_TOKEN" => MACHINE,
                "OPSKU_BIND_ADDR" => bind,
                "OPSKU_ALLOW_PUBLIC_BIND" => "true",
                "OPSKU_PUBLIC_ORIGIN" => origin,
                "OPSKU_TRUSTED_PROXY_CIDRS" => proxies,
                _ => return None,
            }
            .into(),
        )
    })
}

#[test]
fn unsafe_proxy_and_origin_config_rejected() {
    let bind = "127.0.0.1:8090";
    for bad in [
        "*",
        "null",
        "http://example.test",
        "https://example.test/",
        "https://user@example.test",
        "https://example.test?k",
        "https://*.example.test",
        "https://example.test:99999",
    ] {
        assert!(configured(bad, "", bind).is_err(), "{bad}");
    }
    for bad in [
        "invalid",
        "0.0.0.0/0",
        "172.16.0.0/16",
        "::/0",
        "127.0.0.1/32,",
    ] {
        assert!(configured(ORIGIN, bad, bind).is_err(), "{bad}");
    }
    assert!(configured(ORIGIN, "127.0.0.1/32,::1/128", bind).is_ok());
    assert!(configured("http://127.0.0.1:8090", "", bind).is_ok());
    assert!(configured("http://127.0.0.1:8090", "", "0.0.0.0:8090").is_err());
}

#[tokio::test]
async fn browser_only_boundary() {
    let f = Fixture::new();
    let state = f.state().await;
    let router = app(&state);
    let status = send(&router, request("GET", "status"), Value::Null).await;
    assert_eq!(status.status(), 200);
    assert_eq!(status.headers()["cache-control"], "private, no-store");
    assert_eq!(
        json_body(status).await,
        json!({"initialized":false,"sso_enabled":false})
    );
    for action in ["login", "bootstrap"] {
        for req in [
            request("POST", action).header("content-type", "application/json"),
            post(action).header("origin", ORIGIN),
            request("POST", action)
                .header("content-type", "application/json")
                .header("origin", "https://other.example.test")
                .header("x-forwarded-host", "other.example.test"),
        ] {
            assert_eq!(send(&router, req, credentials()).await.status(), 403);
        }
        assert_eq!(
            send(
                &router,
                request("POST", action)
                    .header("origin", ORIGIN)
                    .header("content-type", "text/plain"),
                credentials()
            )
            .await
            .status(),
            415
        );
        assert_eq!(
            send(
                &router,
                post(action).header("content-type", "text/plain"),
                credentials()
            )
            .await
            .status(),
            415
        );
    }
    assert_eq!(
        send(&router, Request::get("/api/v1/auth/status"), Value::Null)
            .await
            .status(),
        404
    );
    assert_eq!(
        send(
            &router,
            request("GET", "me").header("authorization", format!("Bearer {MACHINE}")),
            Value::Null
        )
        .await
        .status(),
        401
    );
    assert_eq!(me(&router, "opsku_session=forged").await.status(), 401);
    let mixed = Request::get("/opsku/api/v1/nodes")
        .header("cookie", "opsku_session=forged")
        .header("authorization", format!("Bearer {MACHINE}"));
    assert_eq!(send(&router, mixed, Value::Null).await.status(), 401);
}

#[tokio::test]
async fn setup_expiry_validation_and_audit_are_atomic() {
    let f = Fixture::new();
    let state = f.state().await;
    let router = app(&state);
    let old = f.setup_code().unwrap();
    let code = f.setup_code().unwrap();
    assert!(old != code);
    assert_eq!(
        send(&router, post("bootstrap"), bootstrap(&old))
            .await
            .status(),
        401
    );
    let (hash, ttl): (String, i64) =
        sqlx::query_as("SELECT setup_hash, expires_at-unixepoch() FROM bootstrap_state")
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert!(hash == opsku_protocol::sha256_hex(code.as_bytes()));
    assert!((590..=600).contains(&ttl));
    sqlx::query("UPDATE bootstrap_state SET expires_at=unixepoch()")
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(
        send(&router, post("bootstrap"), bootstrap(&code))
            .await
            .status(),
        401
    );
    let code = f.setup_code().unwrap();
    for (k, v) in [
        ("password", "a".repeat(11)),
        ("password", "é".repeat(129)),
        ("name", " ".into()),
        ("email", "bad@@example.test".into()),
    ] {
        let mut bad = bootstrap(&code);
        bad[k] = v.into();
        assert_eq!(send(&router, post("bootstrap"), bad).await.status(), 400);
    }
    sqlx::query("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(ABORT,'audit unavailable'); END").execute(&state.db).await.unwrap();
    assert_eq!(
        send(&router, post("bootstrap"), bootstrap(&code))
            .await
            .status(),
        503
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users")
            .fetch_one(&state.db)
            .await
            .unwrap(),
        0
    );
    sqlx::query("DROP TRIGGER reject_audit")
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(
        send(&router, post("bootstrap"), bootstrap(&code))
            .await
            .status(),
        201
    );
    assert_eq!(
        send(&router, post("bootstrap"), bootstrap(&old))
            .await
            .status(),
        409
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT setup_hash IS NULL AND expires_at IS NULL FROM bootstrap_state"
        )
        .fetch_one(&state.db)
        .await
        .unwrap()
    );
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert!(hash.starts_with("$argon2id$") && !hash.contains(PASSWORD));
    assert!(sqlx::query_scalar::<_,bool>("SELECT count(*)=1 FROM audit_logs WHERE action='auth.bootstrap' AND actor LIKE 'user:%'").fetch_one(&state.db).await.unwrap());
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT count(*)=2 FROM audit_logs WHERE action='auth.bootstrap.denied'"
        )
        .fetch_one(&state.db)
        .await
        .unwrap()
    );
}

#[tokio::test]
async fn relogin_replaces_only_presented_session_without_step_up() {
    let f = Fixture::new();
    let state = initialized(&f).await;
    let router = app(&state);
    let other = login(&router).await;
    let first = login(&router).await;
    let body = json_body(me(&router, &first).await).await;
    let renew = post("reauth")
        .header("cookie", &first)
        .header("x-opsku-csrf", body["csrf"].as_str().unwrap());
    let renewed = send(&router, renew, json!({"password":PASSWORD})).await;
    assert_eq!(renewed.status(), 200);
    let old = renewed.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let elevated = json_body(me(&router, old).await).await;
    assert!(elevated["reauthenticated_at"].is_number());
    sqlx::query(
        "UPDATE user_sessions SET expires_at=unixepoch()+600 WHERE reauthenticated_at IS NOT NULL",
    )
    .execute(&state.db)
    .await
    .unwrap();

    let req = post("login")
        .header("cookie", old)
        .header("x-opsku-csrf", elevated["csrf"].as_str().unwrap());
    let res = send(&router, req, credentials()).await;
    assert_eq!(res.status(), 200);
    assert_eq!(me(&router, old).await.status(), 401);
    assert_eq!(me(&router, &other).await.status(), 200);
    let fresh = res.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let current = me(&router, fresh).await;
    assert_eq!(current.status(), 200);
    assert_eq!(
        json_body(current).await.get("reauthenticated_at"),
        Some(&Value::Null)
    );
    let lifetime: i64 =
        sqlx::query_scalar("SELECT expires_at-created_at FROM user_sessions WHERE token_hash=?")
            .bind(opsku_protocol::sha256_hex(
                fresh.strip_prefix("opsku_session=").unwrap().as_bytes(),
            ))
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(lifetime, 43200);
}

#[tokio::test]
async fn relogin_failure_keeps_presented_session() {
    let f = Fixture::new();
    let state = initialized(&f).await;
    let router = app(&state);
    let old = login(&router).await;
    let body = json_body(me(&router, &old).await).await;
    let req = |csrf: &str| {
        post("login")
            .header("cookie", &old)
            .header("x-opsku-csrf", csrf)
    };
    let csrf = body["csrf"].as_str().unwrap();
    assert_eq!(
        send(&router, req("invalid"), credentials()).await.status(),
        403
    );
    assert_eq!(me(&router, &old).await.status(), 200);
    let bad = json!({"email":EMAIL,"password":"wrong"});
    assert_eq!(send(&router, req(csrf), bad).await.status(), 401);
    assert_eq!(me(&router, &old).await.status(), 200);
    sqlx::query(
        "CREATE TRIGGER reject_login BEFORE INSERT ON audit_logs WHEN NEW.action='auth.login'
                 BEGIN SELECT RAISE(ABORT,'audit unavailable'); END",
    )
    .execute(&state.db)
    .await
    .unwrap();
    let failed = send(&router, req(csrf), credentials()).await;
    assert_eq!(failed.status(), 503);
    assert!(!failed.headers().contains_key("set-cookie"));
    assert_eq!(me(&router, &old).await.status(), 200);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM user_sessions")
            .fetch_one(&state.db)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn session_rotation_csrf_and_expiry() {
    let f = Fixture::new();
    let state = initialized(&f).await;
    let router = app(&state);
    let first = login(&router).await;
    let token = first.strip_prefix("opsku_session=").unwrap();
    use base64::Engine;
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(token)
            .unwrap()
            .len(),
        32
    );
    let (hash, expires, life): (String, i64, i64) =
        sqlx::query_as("SELECT token_hash,expires_at,expires_at-created_at FROM user_sessions")
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert!(hash == opsku_protocol::sha256_hex(token.as_bytes()));
    assert_eq!(life, 43200);
    let body = json_body(me(&router, &first).await).await;
    assert!(!body.to_string().contains(token) && body["user"].get("password_hash").is_none());
    let csrf = body["csrf"].as_str().unwrap();
    assert_eq!(
        me(&router, &format!("{first}; {first}")).await.status(),
        401
    );
    assert_eq!(
        send(
            &router,
            post("login").header("cookie", &first),
            credentials()
        )
        .await
        .status(),
        403
    );
    for action in ["logout", "reauth"] {
        for req in [
            post(action),
            post(action).header("x-opsku-csrf", "wrong"),
            request("POST", action)
                .header("origin", "null")
                .header("content-type", "application/json")
                .header("x-opsku-csrf", csrf),
        ] {
            assert_eq!(
                send(
                    &router,
                    req.header("cookie", &first),
                    json!({"password":PASSWORD})
                )
                .await
                .status(),
                403
            );
        }
    }
    let renew = || {
        post("reauth")
            .header("cookie", &first)
            .header("x-opsku-csrf", csrf)
    };
    assert_eq!(
        send(&router, renew(), json!({"password":"incorrect"}))
            .await
            .status(),
        401
    );
    let res = send(&router, renew(), json!({"password":PASSWORD})).await;
    assert_eq!(res.status(), 200);
    let second = res.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert!(second != first);
    assert_eq!(me(&router, &first).await.status(), 401);
    assert!(json_body(me(&router, second).await).await["reauthenticated_at"].is_number());
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT expires_at FROM user_sessions WHERE revoked_at IS NULL"
        )
        .fetch_one(&state.db)
        .await
        .unwrap(),
        expires
    );
    assert_eq!(
        send(
            &router,
            post("logout")
                .header("cookie", second)
                .header("x-opsku-csrf", csrf),
            json!({})
        )
        .await
        .status(),
        403
    );
    sqlx::query("UPDATE user_sessions SET last_seen_at=unixepoch()-1800")
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(me(&router, second).await.status(), 401);
    sqlx::query("UPDATE user_sessions SET last_seen_at=unixepoch(),expires_at=unixepoch()")
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(me(&router, second).await.status(), 401);
    // An expired HttpOnly cookie must not lock its browser out of login.
    assert_eq!(
        send(
            &router,
            post("login").header("cookie", second),
            credentials()
        )
        .await
        .status(),
        200
    );
}

#[tokio::test]
async fn system_identity_is_server_derived_and_separate() {
    use opsku_core::auth::{AuthKind, resolve};
    let f = Fixture::new();
    let state = initialized(&f).await;
    let router = app(&state);
    let cookie = login(&router).await;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", cookie.parse().unwrap());
    let user = resolve(&state, &headers).await.unwrap();
    assert_eq!(user.kind, AuthKind::Session);
    assert_eq!(user.role, "admin");
    assert!(user.user_id.is_some());
    let bearer = format!("Bearer {MACHINE}");
    headers.insert("authorization", bearer.parse().unwrap());
    assert!(resolve(&state, &headers).await.is_err());
    headers.remove("cookie");
    let system = resolve(&state, &headers).await.unwrap();
    assert_eq!(system.kind, AuthKind::System);
    assert!(system.user_id.is_none());
    assert_eq!(system.actor, "system");
    let node_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO nodes(id,name,created_at) VALUES (?,'offline',datetime('now'))")
        .bind(&node_id)
        .execute(&state.db)
        .await
        .unwrap();
    for prefix in ["", "/opsku"] {
        let req = || {
            Request::post(format!("{prefix}/api/v1/nodes/{node_id}/rpc"))
                .header("content-type", "application/json")
        };
        let spoof_body = json!({"method":"sys.snapshot", "actor":"pretend-admin"});
        let body = json!({"method":"sys.snapshot"});
        assert_eq!(
            send(&router, req().header("authorization", &bearer), spoof_body)
                .await
                .status(),
            400
        );
        assert_eq!(
            send(&router, req().header("cookie", &cookie), body.clone())
                .await
                .status(),
            if prefix.is_empty() { 401 } else { 403 }
        );
        assert_eq!(
            send(
                &router,
                req()
                    .header("cookie", &cookie)
                    .header("authorization", &bearer),
                body.clone()
            )
            .await
            .status(),
            401
        );
        assert_eq!(
            send(&router, req().header("authorization", &bearer), body)
                .await
                .status(),
            503
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM operations WHERE actor='system'")
            .fetch_one(&state.db)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_logs WHERE action='rpc.sys.snapshot' AND actor='system'"
        )
        .fetch_one(&state.db)
        .await
        .unwrap(),
        2
    );
}

#[tokio::test]
async fn socket_bucket_ignores_forged_headers_survives_reopen_and_escalates() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    let f = Fixture::new();
    let state = f.state().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = app(&state);
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    for i in 2..=7 {
        let mut body = bootstrap("wrong");
        body["email"] = format!("different{i}@example.test").into();
        let body = body.to_string();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST /opsku/api/v1/auth/bootstrap HTTP/1.1\r\nHost: {addr}\r\nOrigin: {ORIGIN}\r\nContent-Type: application/json\r\nCF-Connecting-IP: 127.0.0.{i}\r\nX-Forwarded-For: 127.0.0.{i}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert_eq!(
            response.split_whitespace().nth(1),
            Some(if i < 7 { "401" } else { "429" })
        );
    }
    server.abort();
    state.db.close().await;
    let state = f.state().await;
    let router = app(&state);
    let attempt = || send(&router, post("bootstrap"), bootstrap("wrong"));
    assert_eq!(attempt().await.status(), 429);
    for _ in 5..15 {
        sqlx::query("UPDATE auth_limits SET failed_at=failed_at-61,blocked_until=blocked_until-61")
            .execute(&state.db)
            .await
            .unwrap();
        assert_eq!(attempt().await.status(), 401);
    }
    let limited = attempt().await;
    assert_eq!(limited.status(), 429);
    assert!(
        (890..=900).contains(
            &limited.headers()["retry-after"]
                .to_str()
                .unwrap()
                .parse::<i64>()
                .unwrap()
        )
    );
    sqlx::query("UPDATE auth_limits SET failed_at=failed_at-901,blocked_until=blocked_until-901")
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(attempt().await.status(), 401);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM auth_limits")
            .fetch_one(&state.db)
            .await
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn trusted_proxy_uses_only_one_valid_client_ip_and_independent_account_limit() {
    let f = Fixture::new();
    let cfg = configured(ORIGIN, "127.0.0.1/32", "127.0.0.1:8090").unwrap();
    let state = f
        .state()
        .await
        .with_browser_config(cfg.public_origin, cfg.trusted_proxy_cidrs);
    let router = app(&state);
    let attempt = |i: u8, email: &str| {
        let mut body = bootstrap("wrong");
        body["email"] = email.into();
        send(
            &router,
            post("bootstrap").header("cf-connecting-ip", format!("127.0.0.{i}")),
            body,
        )
    };
    for i in 2..7 {
        assert_eq!(attempt(i, EMAIL).await.status(), 401);
    }
    assert_eq!(attempt(7, "  First@example.test ").await.status(), 429);
    assert_eq!(attempt(7, "other@example.test").await.status(), 401);
    for i in 1..=6 {
        let mut body = bootstrap("wrong");
        body["email"] = format!("fallback{i}@example.test").into();
        let req = post("bootstrap")
            .header("cf-connecting-ip", format!("127.0.0.{i}"))
            .header("cf-connecting-ip", "127.0.0.2");
        assert_eq!(
            send(&router, req, body).await.status(),
            if i < 6 { 401 } else { 429 }
        );
    }
}

#[tokio::test]
async fn active_status_and_revisions_checked_after_restart() {
    let f = Fixture::new();
    let state = initialized(&f).await;
    let cookie = login(&app(&state)).await;
    state.db.close().await;
    let state = f.state().await;
    let router = app(&state);
    assert_eq!(me(&router, &cookie).await.status(), 200);
    let status = json_body(send(&router, request("GET", "status"), Value::Null).await).await;
    assert_eq!(status, json!({"initialized":true,"sso_enabled":false}));
    sqlx::query(
        "INSERT INTO users(id,name,email,role) VALUES (?,'Other','other@example.test','admin')",
    )
    .bind(Uuid::new_v4().to_string())
    .execute(&state.db)
    .await
    .unwrap();
    sqlx::query("UPDATE users SET role='viewer' WHERE email=?")
        .bind(EMAIL)
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(me(&router, &cookie).await.status(), 401);
    let second = login(&router).await;
    assert_eq!(
        json_body(me(&router, &second).await).await["user"]["role"],
        "viewer"
    );
    sqlx::query("UPDATE users SET active=0 WHERE email=?")
        .bind(EMAIL)
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(me(&router, &second).await.status(), 401);
    let disabled = send(&router, post("login"), credentials()).await;
    let unknown = send(
        &router,
        post("login"),
        json!({"email":"missing@example.test","password":PASSWORD}),
    )
    .await;
    assert_eq!(disabled.status(), 401);
    assert_eq!(unknown.status(), 401);
    assert_eq!(json_body(disabled).await, json_body(unknown).await);
    sqlx::query("UPDATE users SET active=1 WHERE email=?")
        .bind(EMAIL)
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(me(&router, &second).await.status(), 401);
}
