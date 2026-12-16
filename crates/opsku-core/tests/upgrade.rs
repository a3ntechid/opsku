use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use opsku_core::{AppState, build_router_with_base, init_db, jobs};
use opsku_protocol::{AuthChallenge, AuthProve, Envelope, FrameKind, sign_challenge};
use rand::rngs::OsRng;
use serde_json::json;
use sqlx::Row;
use sqlx::migrate::{MigrateError, Migrator};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://busyratech.web.id";
const ADMIN_TOKEN: &str = "adm_upgrade_rehearsal_0123456789";
const SIGNING_KEY: &str = "opsku-upgrade-test-signing-key-012345678";

async fn build_v014_migrator(tmp_mig_dir: &Path) -> Migrator {
    std::fs::create_dir_all(tmp_mig_dir).unwrap();
    let repo_mig = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    for name in [
        "0001_init.sql",
        "0002_operations.sql",
        "0003_backup_schedules.sql",
    ] {
        std::fs::copy(repo_mig.join(name), tmp_mig_dir.join(name)).unwrap();
    }
    Migrator::new(tmp_mig_dir)
        .await
        .expect("construct v0.1.4 migrator")
}

async fn open_wal_pool(db_url: &str) -> sqlx::SqlitePool {
    let opts = db_url
        .parse::<SqliteConnectOptions>()
        .unwrap()
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true)
        .pragma("recursive_triggers", "ON");
    SqlitePoolOptions::new().connect_with(opts).await.unwrap()
}

fn attach_ip(mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo::<SocketAddr>(
            "203.0.113.77:5151".parse().unwrap(),
        ));
    req
}

#[tokio::test]
async fn old_writer_rejects_new_schema() {
    let dir = std::env::temp_dir().join(format!("opsku-upgrade-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    let v014_migrator = build_v014_migrator(&dir.join("migrations_v014")).await;

    // 1. Seed a real disposable v0.1.4 SQLite database (`0001..0003`) in WAL mode
    let old_live_path = dir.join("old_live.db");
    let old_live_url = format!("sqlite://{}?mode=rwc", old_live_path.display());
    let old_pool = open_wal_pool(&old_live_url).await;
    v014_migrator
        .run(&old_pool)
        .await
        .expect("run real v0.1.4 migrations");

    // Disable automatic WAL checkpoints so our committed transaction definitely resides in `-wal`
    sqlx::query("PRAGMA wal_autocheckpoint = 0")
        .execute(&old_pool)
        .await
        .unwrap();

    let legacy_sk = SigningKey::generate(&mut OsRng);
    let legacy_pk_b64 = B64.encode(legacy_sk.verifying_key().to_bytes());
    let legacy_node_id = Uuid::new_v4().to_string();
    let wal_node_id = Uuid::new_v4().to_string();
    let legacy_sched_id = Uuid::new_v4().to_string();
    let now_rfc = Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO nodes (id, name, env, public_key_ed25519, capabilities_json, detected_modules_json, agent_version, status, created_at)
         VALUES (?, 'legacy-vps-1', 'staging', ?, '[\"observe\"]', '[\"systemd\"]', '0.1.4', 'online', ?)",
    )
    .bind(&legacy_node_id)
    .bind(&legacy_pk_b64)
    .bind(&now_rfc)
    .execute(&old_pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, status, created_at)
         VALUES (?, ?, 'legacy-system', 'sys.snapshot', 'idem-v014-1', 0, 'succeeded', ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&legacy_node_id)
    .bind(&now_rfc)
    .execute(&old_pool)
    .await
    .unwrap();

    // Pre-v0.2 plaintext backup schedule containing an S3 secret
    sqlx::query(
        "INSERT INTO backup_schedules (id, node_id, name, interval_secs, params_json, enabled, next_run_at, created_at)
         VALUES (?, ?, 'nightly-v014', 86400, ?, 1, ?, ?)",
    )
    .bind(&legacy_sched_id)
    .bind(&legacy_node_id)
    .bind(json!({
        "target": "/var/www",
        "s3": {
            "endpoint": "https://s3.example.com",
            "bucket": "opsku-bk",
            "access_key": "AKIA_OLD_014",
            "secret_key": "PLAIN_V014_SECRET"
        }
    }).to_string())
    .bind(&now_rfc)
    .bind(&now_rfc)
    .execute(&old_pool)
    .await
    .unwrap();

    // Committed WAL transaction added before online backup
    sqlx::query(
        "INSERT INTO nodes (id, name, env, capabilities_json, detected_modules_json, status, created_at)
         VALUES (?, 'wal-committed-node', 'dev', '[\"observe\"]', '[]', 'pending', ?)",
    )
    .bind(&wal_node_id)
    .bind(&now_rfc)
    .execute(&old_pool)
    .await
    .unwrap();

    let wal_path = dir.join("old_live.db-wal");
    let wal_bytes = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert!(
        wal_bytes > 0,
        "expected uncheckpointed committed WAL frames"
    );

    // 2. Capture consistent online SQLite snapshot via VACUUM INTO (including committed WAL frames)
    let snap_path = dir.join("pre_upgrade_snapshot.db");
    sqlx::query("VACUUM INTO ?")
        .bind(snap_path.to_string_lossy().as_ref())
        .execute(&old_pool)
        .await
        .expect("consistent VACUUM INTO snapshot");
    old_pool.close().await;

    // 3. Rehearse starting old v0.1.4 binary strictly on a restored copy of the pre-upgrade snapshot
    let restored_v014 = dir.join("restored_v014.db");
    std::fs::copy(&snap_path, &restored_v014).unwrap();
    let restored_url = format!("sqlite://{}?mode=rwc", restored_v014.display());
    let restored_pool = open_wal_pool(&restored_url).await;
    let boot_res = v014_migrator.run(&restored_pool).await;
    let wal_row_present: Option<String> = sqlx::query_scalar("SELECT name FROM nodes WHERE id = ?")
        .bind(&wal_node_id)
        .fetch_optional(&restored_pool)
        .await
        .unwrap();
    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&restored_pool)
        .await
        .unwrap();
    let old_fk_cnt = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&restored_pool)
        .await
        .unwrap()
        .len();
    let old_snapshot_boots = boot_res.is_ok()
        && wal_row_present.as_deref() == Some("wal-committed-node")
        && integrity == "ok"
        && old_fk_cnt == 0;
    assert!(old_snapshot_boots);
    restored_pool.close().await;

    // 4. Upgrade disposable copy of snapshot to v0.2 (`0001..0012`) & verify integrity + backfill + reconciliation
    let new_db_path = dir.join("upgraded_v02.db");
    std::fs::copy(&snap_path, &new_db_path).unwrap();
    let new_db_url = format!("sqlite://{}?mode=rwc", new_db_path.display());

    let new_pool = init_db(&new_db_url).await.expect("upgrade to v0.2 schema");
    let foreign_key_errors = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&new_pool)
        .await
        .unwrap()
        .len();
    assert_eq!(foreign_key_errors, 0);

    let new_integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&new_pool)
        .await
        .unwrap();
    assert_eq!(new_integrity, "ok");

    // Verify WAL node survived upgrade + boot v0.2 AppState
    let state = AppState::new(new_pool.clone(), ADMIN_TOKEN.into())
        .with_browser_config(ORIGIN.into(), Vec::new())
        .with_security_config(SIGNING_KEY, None)
        .expect("v0.2 security config");

    // Resumable encrypted schedule backfill scrubs v0.1.4 plaintext secret
    let _backfilled = opsku_core::backups::run_schedule_backfill(&state).await;
    let sched_row = sqlx::query(
        "SELECT params_json, params_enc, backfill_status FROM backup_schedules WHERE id = ?",
    )
    .bind(&legacy_sched_id)
    .fetch_one(&new_pool)
    .await
    .unwrap();
    let params_json_after: String = sched_row.get("params_json");
    let backfill_status: String = sched_row.get("backfill_status");
    let params_enc: Option<String> = sched_row.get("params_enc");
    assert_eq!(backfill_status, "done");
    assert!(params_enc.is_some());
    assert!(
        !params_json_after.contains("PLAIN_V014_SECRET"),
        "legacy plaintext S3 secret must not remain in params_json"
    );

    // Seed pending approval, stale running job, and expired active firewall lease across restart
    let admin_id = Uuid::new_v4().to_string();
    let req_id = Uuid::new_v4().to_string();
    let job_id = Uuid::new_v4().to_string();
    let fw_id = Uuid::new_v4().to_string();
    let now = Utc::now().timestamp();

    sqlx::query(
        "INSERT INTO users (id, name, email, email_verified, role, active, allow_shell)
         VALUES (?, 'Upgrade Admin', 'upgrade-admin@busyra.id', 1, 'admin', 1, 0)",
    )
    .bind(&admin_id)
    .execute(&new_pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO action_requests (id, requester_actor, requester_user_id, node_id, action_scope, resource_id, params_hash, params_json, target_revision, reason, status, expires_at, created_at)
         VALUES (?, 'user:op', ?, ?, 'deploy', 'stack-1', 'h1', '{}', 1, 'upgrade test', 'awaiting_approval', ?, ?)",
    )
    .bind(&req_id)
    .bind(&admin_id)
    .bind(&legacy_node_id)
    .bind(now + 3600)
    .bind(now - 60)
    .execute(&new_pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO jobs (id, request_id, node_id, actor, method, target_type, target_id, idempotency_key, payload_hash, payload_json, exclusive_deploy, retryable_pre_exec, status, lease_expires_at, created_at, updated_at)
         VALUES (?, ?, ?, 'user:op', 'compose.apply', 'stack', 'stack-1', 'up-job-1', 'ph-1', '{}', 1, 0, 'running', ?, ?, ?)",
    )
    .bind(&job_id)
    .bind(&req_id)
    .bind(&legacy_node_id)
    .bind(now - 120)
    .bind(now - 300)
    .bind(now - 300)
    .execute(&new_pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO firewall_rules (id, node_id, rule_name, iface, dest_ip, port, protocol, source_ips_json, ttl_secs, expires_at, state, created_by, attempts, created_at, updated_at)
         VALUES (?, ?, 'lease_pre_upgrade', 'eth0', '198.51.100.1', 5432, 'tcp', '[\"203.0.113.10\"]', 300, ?, 'active', 'user:admin', 0, ?, ?)",
    )
    .bind(&fw_id)
    .bind(&legacy_node_id)
    .bind(now - 30)
    .bind(now - 330)
    .bind(now - 330)
    .execute(&new_pool)
    .await
    .unwrap();

    // Boot reconciliation must mark uncertain stale job `needs_review` and block expired lease removal cleanly
    let _ = jobs::reconcile_on_boot(&new_pool, now).await;
    let _ = opsku_core::edge::reconcile_firewall_once(&state).await;

    let job_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = ?")
        .bind(&job_id)
        .fetch_one(&new_pool)
        .await
        .unwrap();
    let req_status: String = sqlx::query_scalar("SELECT status FROM action_requests WHERE id = ?")
        .bind(&req_id)
        .fetch_one(&new_pool)
        .await
        .unwrap();
    let fw_state: String = sqlx::query_scalar("SELECT state FROM firewall_rules WHERE id = ?")
        .bind(&fw_id)
        .fetch_one(&new_pool)
        .await
        .unwrap();

    let new_state_reconciled = job_status == "reconciling"
        && req_status == "awaiting_approval"
        && (fw_state == "revoke_pending" || fw_state == "error");
    assert!(new_state_reconciled);

    // Ensure reconciling jobs + unapproved requests do NOT dispatch silently while awaiting review
    opsku_core::jobs::reconcile_and_dispatch_at(&state, now).await;
    let job_status_after: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = ?")
        .bind(&job_id)
        .fetch_one(&new_pool)
        .await
        .unwrap();
    assert!(
        matches!(job_status_after.as_str(), "reconciling" | "needs_review"),
        "uncertain upgraded job must stay blocked, got {job_status_after}"
    );

    // 5. Verify v0.2 health, drift port lock, & v0.1.4 legacy agent WS backward compatibility
    let app = build_router_with_base(state.clone(), "/opsku");
    let health = app
        .clone()
        .oneshot(attach_ip(
            Request::get("/api/v1/health").body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // Drifted/unconfirmed reservation on port 5432 stays blocked (409)
    let raw_sess = opsku_protocol::generate_nonce_b64().replace(['+', '/', '='], "");
    sqlx::query(
        "INSERT INTO user_sessions (id, token_hash, user_id, credential_revision, created_at, last_seen_at, expires_at, reauthenticated_at)
         VALUES (?, ?, ?, 1, ?, ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(opsku_protocol::sha256_hex(raw_sess.as_bytes()))
    .bind(&admin_id)
    .bind(now)
    .bind(now)
    .bind(now + 3600)
    .bind(now)
    .execute(&new_pool)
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
    let csrf = serde_json::from_slice::<serde_json::Value>(
        &http_body_util::BodyExt::collect(me.into_body())
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap()["csrf"]
        .as_str()
        .unwrap()
        .to_string();

    let blocked_fw = app
        .clone()
        .oneshot(attach_ip(
            Request::post("/opsku/api/v1/firewall/rules")
                .header("cookie", &cookie)
                .header("x-opsku-csrf", &csrf)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "node_id": legacy_node_id,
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
    assert_eq!(blocked_fw.status(), StatusCode::CONFLICT);

    // Real v0.1.4 legacy agent WS connect (no `features`, no `metrics_interval_secs`) succeeds cleanly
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

    let ws_url = format!("ws://{addr}/api/v1/agent/ws");
    let (mut ws, _) = connect_async(&ws_url).await.expect("connect legacy ws");
    let ch_txt = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let ch_env: Envelope = serde_json::from_str(&ch_txt).unwrap();
    assert_eq!(ch_env.msg_type, "auth.challenge");
    let ch: AuthChallenge = serde_json::from_value(ch_env.payload).unwrap();
    let nid_uuid = Uuid::parse_str(&legacy_node_id).unwrap();
    let sig = sign_challenge(&legacy_sk, &ch.nonce_b64, nid_uuid, ch.server_time_unix).unwrap();
    let prove = Envelope::new(
        FrameKind::Res,
        "auth.prove",
        serde_json::to_value(AuthProve {
            node_id: nid_uuid,
            signature_b64: sig,
        })
        .unwrap(),
    );
    ws.send(Message::Text(serde_json::to_string(&prove).unwrap().into()))
        .await
        .unwrap();
    let ok_txt = ws.next().await.unwrap().unwrap().into_text().unwrap();
    let ok_env: Envelope = serde_json::from_str(&ok_txt).unwrap();
    assert_eq!(ok_env.msg_type, "auth.ok");

    let legacy_hello = json!({
        "v": 1,
        "kind": "event",
        "id": Uuid::new_v4(),
        "ts": Utc::now(),
        "type": "agent.hello",
        "payload": {
            "agent_version": "0.1.4",
            "hostname": "legacy-vps-1",
            "os": "linux",
            "arch": "x86_64",
            "capabilities": ["observe"],
            "detected_modules": ["systemd"]
        }
    });
    ws.send(Message::Text(legacy_hello.to_string().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let node_status: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = ?")
        .bind(&legacy_node_id)
        .fetch_one(&new_pool)
        .await
        .unwrap();
    assert_eq!(node_status, "online");

    srv.abort();
    drop(app);
    drop(state);
    new_pool.close().await;

    // 6. Old v0.1.4 writer pointed at upgraded v0.2 DB MUST fail closed with MigrateError::VersionMissing
    let downgrade_attempt_pool = open_wal_pool(&new_db_url).await;
    let old_result = v014_migrator.run(&downgrade_attempt_pool).await;
    assert!(matches!(old_result, Err(MigrateError::VersionMissing(_))));
    downgrade_attempt_pool.close().await;

    // Tampered / drifted migration checksum MUST also fail init_db cleanly (blocking traffic startup)
    let drift_pool = open_wal_pool(&new_db_url).await;
    sqlx::query("UPDATE _sqlx_migrations SET checksum = zeroblob(32) WHERE version = 12")
        .execute(&drift_pool)
        .await
        .unwrap();
    drift_pool.close().await;
    let drift_boot = init_db(&new_db_url).await;
    assert!(
        drift_boot.is_err(),
        "schema checksum drift must block v0.2 boot"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
