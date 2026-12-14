use crate::{
    AppState,
    auth::{
        AuthError, audit, challenge_cookie, check_sso_start_rate_limit, client_ip, cookie_named,
        issue_session, issue_totp_challenge, live_session, normalize_email, require_step_up,
        revoke, security_headers, session_cookie, session_token,
    },
    crypto,
};
use axum::{
    Router,
    extract::{Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use opsku_protocol::{generate_nonce_b64, sha256_hex};
use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::time::Duration;
use uuid::Uuid;

const SSO_STATE_TTL_SECS: i64 = 600;
const SSO_COOKIE_NAME: &str = "opsku_sso_state";

pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/start", get(start))
        .route("/callback", get(callback))
        .with_state(state)
}

fn sso_cookie(state: &AppState, value: &str) -> String {
    let secure = if state.public_origin.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let age = if value.is_empty() {
        "Max-Age=0"
    } else {
        "Max-Age=600"
    };
    format!(
        "{SSO_COOKIE_NAME}={value}; Path=/opsku/api/v1/auth/busyra{secure}; HttpOnly; SameSite=Lax; {age}"
    )
}

fn add_sso_headers(resp: &mut Response, clear_state_cookie: Option<&AppState>) {
    security_headers(resp);
    resp.headers_mut()
        .insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    if let Some(state) = clear_state_cookie {
        resp.headers_mut()
            .append(header::SET_COOKIE, sso_cookie(state, "").parse().unwrap());
    }
}

fn sso_err(state: &AppState, err: AuthError) -> Response {
    let mut resp = err.into_response();
    add_sso_headers(&mut resp, Some(state));
    resp
}

#[derive(Deserialize)]
struct StartQuery {
    mode: Option<String>,
}

async fn start(State(state): State<AppState>, req: Request) -> Response {
    match start_inner(&state, req).await {
        Ok(mut resp) => {
            add_sso_headers(&mut resp, None);
            resp
        }
        Err(err) => {
            let mut resp = err.into_response();
            add_sso_headers(&mut resp, None);
            resp
        }
    }
}

async fn start_inner(state: &AppState, req: Request) -> Result<Response, AuthError> {
    let sso = state.sso.as_deref().ok_or(AuthError::NotFound)?;
    let key = state.crypto.as_deref().ok_or(AuthError::Unavailable)?;
    let ip = client_ip(state, &req)?;
    let Query(query) =
        Query::<StartQuery>::try_from_uri(req.uri()).map_err(|_| AuthError::Invalid)?;
    let headers = req.headers();

    if headers.contains_key(header::AUTHORIZATION) {
        return Err(AuthError::Unauthorized);
    }

    let mode = match query.mode.as_deref() {
        None | Some("login") => "login",
        Some("link") => "link",
        Some(_) => return Err(AuthError::Invalid),
    };

    let now = Utc::now().timestamp();
    let link_token = if mode == "link" {
        Some(
            session_token(headers)?
                .ok_or(AuthError::Unauthorized)?
                .to_string(),
        )
    } else {
        None
    };
    let (link_user_id, link_session_hash, link_credential_revision) =
        if let Some(token) = link_token {
            let hash = sha256_hex(token.as_bytes());
            let mut conn = state.db.acquire().await?;
            let session = live_session(&mut conn, &hash).await?;
            require_step_up(&session, now)?;
            (
                Some(session.user.id),
                Some(hash),
                Some(session.user.credential_revision),
            )
        } else {
            (None, None, None)
        };

    check_sso_start_rate_limit(&state.db, ip, now).await?;

    let row_id = Uuid::new_v4().to_string();
    let state_raw = generate_nonce_b64();
    let browser_raw = generate_nonce_b64();
    let mut verifier_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut verifier_bytes);
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    let code_verifier_enc = crypto::seal(
        key,
        "sso_states",
        &row_id,
        "code_verifier_enc",
        code_verifier.as_bytes(),
    )
    .map_err(|_| AuthError::Unavailable)?;

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query("DELETE FROM sso_states WHERE expires_at <= unixepoch()")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO sso_states(
            id, state_hash, browser_hash, code_verifier_enc, mode,
            link_user_id, link_session_hash, link_credential_revision, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&row_id)
    .bind(sha256_hex(state_raw.as_bytes()))
    .bind(sha256_hex(browser_raw.as_bytes()))
    .bind(&code_verifier_enc)
    .bind(mode)
    .bind(&link_user_id)
    .bind(&link_session_hash)
    .bind(link_credential_revision)
    .bind(now)
    .bind(now + SSO_STATE_TTL_SECS)
    .execute(&mut *tx)
    .await?;

    let actor = link_user_id
        .as_deref()
        .map(|id| format!("user:{id}"))
        .unwrap_or_else(|| "anonymous".into());
    audit(&mut tx, &actor, "auth.sso.start").await?;
    tx.commit().await?;

    let mut authorize = url::Url::parse(&format!("{}/oauth/authorize", sso.normalized_issuer()))
        .map_err(|_| AuthError::Unavailable)?;
    authorize
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &sso.client_id)
        .append_pair("redirect_uri", sso.redirect_uri.as_str())
        .append_pair("scope", "openid email profile")
        .append_pair("state", &state_raw)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256");

    Ok((
        StatusCode::FOUND,
        [
            (header::LOCATION, authorize.to_string()),
            (header::SET_COOKIE, sso_cookie(state, &browser_raw)),
        ],
    )
        .into_response())
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[derive(sqlx::FromRow)]
struct SsoStateRow {
    id: String,
    code_verifier_enc: String,
    mode: String,
    link_user_id: Option<String>,
    link_session_hash: Option<String>,
    link_credential_revision: Option<i64>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct UserInfo {
    sub: String,
    iss: Option<String>,
    email: String,
    #[serde(default)]
    email_verified: bool,
    name: Option<String>,
}

fn redirect_with_cookie(location: &str, cookie: Option<String>) -> Response {
    let mut resp = (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, location.to_string())],
    )
        .into_response();
    if let Some(c) = cookie {
        resp.headers_mut()
            .append(header::SET_COOKIE, c.parse().unwrap());
    }
    resp
}

async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    if state.sso.is_none() {
        return sso_err(&state, AuthError::NotFound);
    }
    match callback_inner(&state, &headers, query).await {
        Ok(mut resp) => {
            add_sso_headers(&mut resp, Some(&state));
            resp
        }
        Err(err) => sso_err(&state, err),
    }
}

async fn audit_denied(state: &AppState, action: &str) {
    if let Ok(mut conn) = state.db.acquire().await {
        let _ = audit(&mut conn, "anonymous", action).await;
    }
}

async fn callback_inner(
    state: &AppState,
    headers: &HeaderMap,
    query: CallbackQuery,
) -> Result<Response, AuthError> {
    let sso = state.sso.as_deref().ok_or(AuthError::NotFound)?;
    let key = state.crypto.as_deref().ok_or(AuthError::Unavailable)?;

    if headers.contains_key(header::AUTHORIZATION) {
        return Err(AuthError::Unauthorized);
    }
    if query.error.is_some() {
        audit_denied(state, "auth.sso.denied").await;
        return Err(AuthError::Unauthorized);
    }
    let code = query
        .code
        .filter(|s| !s.is_empty() && s.len() <= 2048)
        .ok_or(AuthError::Unauthorized)?;
    let state_raw = query
        .state
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .ok_or(AuthError::Unauthorized)?;
    let browser_raw = cookie_named(headers, SSO_COOKIE_NAME)?.ok_or(AuthError::Unauthorized)?;

    // Atomically consume single-use unexpired state bound to browser cookie.
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let consumed = sqlx::query_as::<_, SsoStateRow>(
        "UPDATE sso_states
        SET consumed_at = unixepoch()
        WHERE state_hash = ? AND browser_hash = ? AND consumed_at IS NULL AND expires_at > unixepoch()
        RETURNING id, code_verifier_enc, mode, link_user_id, link_session_hash, link_credential_revision",
    )
    .bind(sha256_hex(state_raw.as_bytes()))
    .bind(sha256_hex(browser_raw.as_bytes()))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = consumed else {
        audit(&mut tx, "anonymous", "auth.sso.state_denied").await?;
        tx.commit().await?;
        return Err(AuthError::Unauthorized);
    };
    tx.commit().await?;

    let verifier_bytes = crypto::open(
        key,
        "sso_states",
        &row.id,
        "code_verifier_enc",
        &row.code_verifier_enc,
    )
    .map_err(|_| AuthError::Unavailable)?;
    let code_verifier = String::from_utf8(verifier_bytes).map_err(|_| AuthError::Unavailable)?;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| AuthError::Unavailable)?;

    let pinned_issuer = sso.normalized_issuer();
    let token_url = format!("{pinned_issuer}/oauth/token");
    let token_res = client
        .post(&token_url)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", sso.redirect_uri.as_str()),
            ("client_id", sso.client_id.as_str()),
            ("client_secret", sso.client_secret.as_str()),
            ("code_verifier", code_verifier.as_str()),
        ])
        .send()
        .await
        .map_err(|_| AuthError::Unavailable)?;
    if !token_res.status().is_success() {
        audit_denied(state, "auth.sso.token_denied").await;
        return Err(AuthError::Unauthorized);
    }
    let token_body: TokenResponse = token_res
        .json()
        .await
        .map_err(|_| AuthError::Unauthorized)?;

    let userinfo_url = format!("{pinned_issuer}/oauth/userinfo");
    let info_res = client
        .get(&userinfo_url)
        .bearer_auth(&token_body.access_token)
        .send()
        .await
        .map_err(|_| AuthError::Unavailable)?;
    if !info_res.status().is_success() {
        audit_denied(state, "auth.sso.userinfo_denied").await;
        return Err(AuthError::Unauthorized);
    }
    let info: UserInfo = info_res.json().await.map_err(|_| AuthError::Unauthorized)?;

    let sub = info.sub.trim();
    if sub.is_empty() || sub.len() > 255 || sub.chars().any(char::is_control) {
        audit_denied(state, "auth.sso.bad_sub").await;
        return Err(AuthError::Unauthorized);
    }
    let iss_ok = info
        .iss
        .as_deref()
        .is_some_and(|iss| iss.trim_end_matches('/') == pinned_issuer);
    if !iss_ok {
        audit_denied(state, "auth.sso.issuer_mismatch").await;
        return Err(AuthError::Unauthorized);
    }
    if !info.email_verified {
        audit_denied(state, "auth.sso.unverified_email").await;
        return Err(AuthError::Forbidden);
    }
    let email = normalize_email(&info.email).map_err(|_| AuthError::Unauthorized)?;
    let display_name = info
        .name
        .map(|n| {
            n.chars()
                .filter(|c| !c.is_control())
                .take(256)
                .collect::<String>()
        })
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| email.split('@').next().unwrap_or("user").to_string());

    let now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;

    if row.mode == "link" {
        let link_uid = row.link_user_id.ok_or(AuthError::Unauthorized)?;
        let link_sh = row.link_session_hash.ok_or(AuthError::Unauthorized)?;
        let link_rev = row
            .link_credential_revision
            .ok_or(AuthError::Unauthorized)?;

        let session = live_session(&mut tx, &link_sh).await?;
        require_step_up(&session, now)?;
        if session.user.id != link_uid || session.user.credential_revision != link_rev {
            return Err(AuthError::Unauthorized);
        }

        let (local_email, local_verified, existing_iss): (String, bool, Option<String>) =
            sqlx::query_as("SELECT email, email_verified, issuer FROM users WHERE id = ?")
                .bind(&link_uid)
                .fetch_one(&mut *tx)
                .await?;
        if existing_iss.is_some() {
            audit(
                &mut tx,
                &format!("user:{link_uid}"),
                "auth.sso.link.conflict",
            )
            .await?;
            tx.commit().await?;
            return Err(AuthError::Conflict);
        }
        if !local_verified || local_email != email {
            audit(
                &mut tx,
                &format!("user:{link_uid}"),
                "auth.sso.link.unverified",
            )
            .await?;
            tx.commit().await?;
            return Err(AuthError::Forbidden);
        }

        let collision: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE issuer = ? AND subject = ? AND id != ?)",
        )
        .bind(&pinned_issuer)
        .bind(sub)
        .bind(&link_uid)
        .fetch_one(&mut *tx)
        .await?;
        if collision {
            audit(
                &mut tx,
                &format!("user:{link_uid}"),
                "auth.sso.link.collision",
            )
            .await?;
            tx.commit().await?;
            return Err(AuthError::Conflict);
        }

        let updated = sqlx::query(
            "UPDATE users SET issuer = ?, subject = ?
            WHERE id = ? AND issuer IS NULL AND subject IS NULL AND email = ? AND email_verified = 1
            AND active = 1 AND credential_revision = ?",
        )
        .bind(&pinned_issuer)
        .bind(sub)
        .bind(&link_uid)
        .bind(&email)
        .bind(link_rev)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(AuthError::Conflict);
        }

        let new_rev: i64 = sqlx::query_scalar("SELECT credential_revision FROM users WHERE id = ?")
            .bind(&link_uid)
            .fetch_one(&mut *tx)
            .await?;
        let new_token = issue_session(
            &mut tx,
            &link_uid,
            new_rev,
            session.expires_at,
            session.reauthenticated_at,
        )
        .await?;
        audit(&mut tx, &format!("user:{link_uid}"), "auth.sso.link").await?;
        tx.commit().await?;
        return Ok(redirect_with_cookie(
            "/opsku/akun",
            Some(session_cookie(state, &new_token)),
        ));
    }

    // Mode: login — resolve strictly by immutable (issuer, subject).
    // If browser already holds a live opsku_session, revoke ONLY that session when the new session is issued.
    let replace_session_hash = match session_token(headers)? {
        Some(tok) => {
            let h = sha256_hex(tok.as_bytes());
            match live_session(&mut tx, &h).await {
                Ok(_) => Some(h),
                Err(AuthError::Unauthorized) => None,
                Err(err) => return Err(err),
            }
        }
        None => None,
    };

    let existing: Option<(String, bool, i64, bool)> = sqlx::query_as(
        "SELECT id, active, credential_revision, totp_secret_enc IS NOT NULL
        FROM users WHERE issuer = ? AND subject = ?",
    )
    .bind(&pinned_issuer)
    .bind(sub)
    .fetch_optional(&mut *tx)
    .await?;

    if let Some((user_id, active, cred_rev, totp_enabled)) = existing {
        if !active {
            audit(&mut tx, &format!("user:{user_id}"), "auth.sso.disabled").await?;
            tx.commit().await?;
            return Err(AuthError::Unauthorized);
        }
        if totp_enabled {
            let ch_raw = issue_totp_challenge(
                &mut tx,
                &user_id,
                cred_rev,
                "sso_totp",
                replace_session_hash.as_deref(),
                None,
            )
            .await?;
            audit(
                &mut tx,
                &format!("user:{user_id}"),
                "auth.sso.totp_required",
            )
            .await?;
            tx.commit().await?;
            return Ok(redirect_with_cookie(
                "/opsku/login?step=totp",
                Some(challenge_cookie(state, &ch_raw)),
            ));
        }
        if let Some(old_hash) = replace_session_hash.as_deref() {
            revoke(&mut tx, old_hash).await?;
        }
        let token = issue_session(&mut tx, &user_id, cred_rev, now + 43200, None).await?;
        audit(&mut tx, &format!("user:{user_id}"), "auth.sso.login").await?;
        tx.commit().await?;
        return Ok(redirect_with_cookie(
            "/opsku/dashboard",
            Some(session_cookie(state, &token)),
        ));
    }

    // No email-only takeover of existing accounts!
    let email_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = ?)")
            .bind(&email)
            .fetch_one(&mut *tx)
            .await?;
    if email_exists {
        audit(&mut tx, "anonymous", "auth.sso.unverified_link").await?;
        tx.commit().await?;
        return Err(AuthError::Forbidden);
    }

    // Check active single-use invite matching exact normalized email.
    let invite: Option<(String, String, bool)> = sqlx::query_as(
        "SELECT id, role, allow_shell FROM user_invites
        WHERE email = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > unixepoch()",
    )
    .bind(&email)
    .fetch_optional(&mut *tx)
    .await?;

    let (user_id, role, allow_shell, invite_id, action) =
        if let Some((inv_id, role, allow_shell)) = invite {
            (
                Uuid::new_v4().to_string(),
                role,
                allow_shell,
                Some(inv_id),
                "auth.sso.invite_signup",
            )
        } else if let Some(domain) = sso.auto_provision_domain.as_deref()
            && email.split_once('@').map(|(_, d)| d) == Some(domain)
        {
            (
                Uuid::new_v4().to_string(),
                "viewer".to_string(),
                false,
                None,
                "auth.sso.auto_provision",
            )
        } else {
            audit(&mut tx, "anonymous", "auth.sso.denied").await?;
            tx.commit().await?;
            return Err(AuthError::Forbidden);
        };

    sqlx::query(
        "INSERT INTO users(id, name, email, email_verified, password_hash, issuer, subject, role, allow_shell)
        VALUES (?, ?, ?, 1, NULL, ?, ?, ?, ?)",
    )
    .bind(&user_id)
    .bind(&display_name)
    .bind(&email)
    .bind(&pinned_issuer)
    .bind(sub)
    .bind(&role)
    .bind(allow_shell)
    .execute(&mut *tx)
    .await?;

    if let Some(inv_id) = invite_id {
        let consumed = sqlx::query(
            "UPDATE user_invites SET consumed_at = unixepoch(), consumed_by_user_id = ?
            WHERE id = ? AND email = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > unixepoch()",
        )
        .bind(&user_id)
        .bind(&inv_id)
        .bind(&email)
        .execute(&mut *tx)
        .await?;
        if consumed.rows_affected() != 1 {
            return Err(AuthError::Conflict);
        }
    }

    if let Some(old_hash) = replace_session_hash.as_deref() {
        revoke(&mut tx, old_hash).await?;
    }
    let token = issue_session(&mut tx, &user_id, 1, now + 43200, None).await?;
    audit(&mut tx, &format!("user:{user_id}"), action).await?;
    tx.commit().await?;
    Ok(redirect_with_cookie(
        "/opsku/dashboard",
        Some(session_cookie(state, &token)),
    ))
}
