use crate::{
    AppState, approvals,
    approvals::{
        PolicyError, audit_denial, audit_event, load_node_target, resolve_for_request,
        sanitize_json_summary,
    },
    auth::{AuthContext, AuthError, AuthKind, live_session, require_step_up, role_rank},
    crypto,
    policy::{Action, Target, TargetKind, authorize},
};
use axum::{
    Json, Router,
    extract::{OriginalUri, Path, Query, State},
    http::{HeaderMap, Method, StatusCode},
    middleware,
    routing::{get, post},
};
use chrono::Utc;
use opsku_protocol::{is_valid_image_ref, is_valid_safe_name, lint_compose_yaml, sha256_hex};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};
use std::collections::BTreeMap;
use url::Url;
use uuid::Uuid;

const MAX_COMPOSE_BYTES: usize = 256 * 1024;
const ALLOWED_ENVS: &[&str] = &["dev", "staging", "prod"];

pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/projects", get(list_projects).post(create_project))
        .route(
            "/projects/{id}/environments",
            get(list_environments).post(create_environment),
        )
        .route("/stacks", get(list_stacks).post(create_stack))
        .route(
            "/stacks/{id}",
            get(get_stack).patch(patch_stack).delete(delete_stack),
        )
        .route("/stacks/{id}/rotate-webhook", post(rotate_webhook))
        .with_state(state)
        .layer(middleware::from_fn(approvals::apply_security_headers))
}

#[derive(Debug, Deserialize)]
struct CreateProjectReq {
    name: String,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateEnvReq {
    name: String,
}

#[derive(Debug, Deserialize, Default)]
struct ListStacksQuery {
    project_id: Option<String>,
    environment_id: Option<String>,
    node_id: Option<String>,
    env: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum EnvVarsInput {
    Replace(BTreeMap<String, String>),
    Patch {
        #[serde(default)]
        set: BTreeMap<String, String>,
        #[serde(default)]
        remove: Vec<String>,
    },
}

#[derive(Debug, Deserialize)]
struct CreateStackReq {
    project_id: String,
    environment_id: String,
    node_id: String,
    name: String,
    source_type: String,
    #[serde(default)]
    approved_workspace: Option<String>,
    #[serde(default)]
    compose_path: Option<String>,
    #[serde(default)]
    compose_inline: Option<String>,
    #[serde(default)]
    git_repo_id: Option<i64>,
    #[serde(default)]
    git_repo_url: Option<String>,
    #[serde(default)]
    git_branch: Option<String>,
    #[serde(default)]
    git_token: Option<String>,
    #[serde(default)]
    image_ref: Option<String>,
    #[serde(default)]
    ghcr_owner_id: Option<i64>,
    #[serde(default)]
    ghcr_owner: Option<String>,
    #[serde(default)]
    ghcr_package: Option<String>,
    #[serde(default)]
    ghcr_tag: Option<String>,
    #[serde(default)]
    registry_auth: Option<String>,
    #[serde(default)]
    env_vars: Option<BTreeMap<String, String>>,
    #[serde(default)]
    auto_deploy: bool,
    #[serde(default)]
    healthcheck_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PatchStackReq {
    #[serde(default)]
    source_type: Option<String>,
    #[serde(default)]
    approved_workspace: Option<Option<String>>,
    #[serde(default)]
    compose_path: Option<Option<String>>,
    #[serde(default)]
    compose_inline: Option<Option<String>>,
    #[serde(default)]
    git_repo_id: Option<Option<i64>>,
    #[serde(default)]
    git_repo_url: Option<Option<String>>,
    #[serde(default)]
    git_branch: Option<Option<String>>,
    #[serde(default)]
    git_token: Option<Option<String>>,
    #[serde(default)]
    image_ref: Option<Option<String>>,
    #[serde(default)]
    ghcr_owner_id: Option<Option<i64>>,
    #[serde(default)]
    ghcr_owner: Option<Option<String>>,
    #[serde(default)]
    ghcr_package: Option<Option<String>>,
    #[serde(default)]
    ghcr_tag: Option<Option<String>>,
    #[serde(default)]
    registry_auth: Option<Option<String>>,
    #[serde(default)]
    env_vars: Option<EnvVarsInput>,
    #[serde(default)]
    auto_deploy: Option<bool>,
    #[serde(default)]
    healthcheck_url: Option<Option<String>>,
}

#[derive(Debug, Clone)]
struct StackSourceConfig {
    source_type: String,
    approved_workspace: Option<String>,
    compose_path: Option<String>,
    git_repo_id: Option<i64>,
    git_repo_url: Option<String>,
    git_branch: Option<String>,
    image_ref: Option<String>,
    ghcr_owner_id: Option<i64>,
    ghcr_owner: Option<String>,
    ghcr_package: Option<String>,
    ghcr_tag: Option<String>,
    auto_deploy: bool,
    healthcheck_url: Option<String>,
}

fn bad_req(code: &'static str, msg: impl Into<String>) -> PolicyError {
    PolicyError::new(StatusCode::BAD_REQUEST, code, msg)
}

fn generate_webhook_secret() -> String {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let hex_part: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    format!("whsec_{hex_part}")
}

fn sanitize_slug(raw: &str) -> Result<String, PolicyError> {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if matches!(ch, '-' | '_' | ' ') && !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.len() < 2
        || trimmed.len() > 48
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(bad_req(
            "INVALID_SLUG",
            "project slug must be 2-48 lowercase alphanumeric/hyphen characters",
        ));
    }
    Ok(trimmed)
}

fn validate_env_name(raw: &str) -> Result<&'static str, PolicyError> {
    let trimmed = raw.trim();
    ALLOWED_ENVS
        .iter()
        .copied()
        .find(|v| *v == trimmed)
        .ok_or_else(|| bad_req("INVALID_ENV", "environment must be dev, staging, or prod"))
}

fn validate_abs_workspace(raw: Option<String>) -> Result<Option<String>, PolicyError> {
    let Some(val) = raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if val.len() > 256
        || !val.starts_with('/')
        || val.contains("..")
        || val.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_req(
            "INVALID_WORKSPACE",
            "approved_workspace must be an absolute normalized path without '..' or whitespace",
        ));
    }
    Ok(Some(val))
}

fn validate_compose_path(raw: Option<String>) -> Result<Option<String>, PolicyError> {
    let Some(val) = raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if val.len() > 160
        || val.starts_with('/')
        || val.contains("..")
        || val.contains('\\')
        || val.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_req(
            "INVALID_COMPOSE_PATH",
            "compose_path must be a relative file path inside approved_workspace",
        ));
    }
    Ok(Some(val))
}

fn validate_https_url(
    raw: Option<String>,
    code: &'static str,
) -> Result<Option<String>, PolicyError> {
    let Some(val) = raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = Url::parse(&val).map_err(|_| bad_req(code, "malformed URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(bad_req(code, "URL scheme must be http or https"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(bad_req(code, "URL must not embed credentials"));
    }
    Ok(Some(val))
}

fn validate_branch_name(raw: Option<String>) -> Result<Option<String>, PolicyError> {
    let Some(val) = raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if val.len() > 128
        || val.contains("..")
        || val.starts_with('/')
        || val.ends_with('/')
        || val.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_req("INVALID_BRANCH", "invalid git branch name"));
    }
    Ok(Some(val))
}

fn validate_simple_ident(
    raw: Option<String>,
    code: &'static str,
) -> Result<Option<String>, PolicyError> {
    let Some(val) = raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if val.len() > 128
        || val
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
    {
        return Err(bad_req(code, "invalid identifier characters"));
    }
    Ok(Some(val))
}

fn validate_env_map(map: &BTreeMap<String, String>) -> Result<(), PolicyError> {
    if map.len() > 128 {
        return Err(bad_req(
            "TOO_MANY_ENV_VARS",
            "maximum 128 env variables per stack",
        ));
    }
    for (k, v) in map {
        let valid_key = !k.is_empty()
            && k.len() <= 128
            && k.bytes().enumerate().all(|(i, b)| {
                b.is_ascii_alphabetic() || b == b'_' || (i > 0 && b.is_ascii_digit())
            });
        if !valid_key {
            return Err(bad_req(
                "INVALID_ENV_KEY",
                format!("invalid env var key '{k}'"),
            ));
        }
        if v.len() > 16 * 1024 || v.contains('\0') {
            return Err(bad_req(
                "INVALID_ENV_VALUE",
                format!("env var value for '{k}' exceeds bounds or contains NUL"),
            ));
        }
    }
    Ok(())
}

fn validate_and_lint_compose(yaml: &str) -> Result<String, PolicyError> {
    let trimmed = yaml.trim();
    if trimmed.is_empty() || yaml.len() > MAX_COMPOSE_BYTES {
        return Err(bad_req(
            "INVALID_COMPOSE",
            "compose_inline must be non-empty and under 256 KB",
        ));
    }
    let report = lint_compose_yaml(yaml);
    if !report.passed {
        let first = report
            .findings
            .first()
            .map(|f| format!("{}: {} (line {})", f.rule, f.message, f.line))
            .unwrap_or_else(|| "compose failed security policy lint".into());
        return Err(bad_req(
            "UNSAFE_COMPOSE",
            format!("compose failed security linter ({first})"),
        ));
    }
    Ok(yaml.to_string())
}

fn validate_source_config(
    cfg: &mut StackSourceConfig,
    compose_inline: Option<&str>,
) -> Result<(), PolicyError> {
    cfg.approved_workspace = validate_abs_workspace(cfg.approved_workspace.take())?;
    cfg.compose_path = validate_compose_path(cfg.compose_path.take())?;
    cfg.git_repo_url = validate_https_url(cfg.git_repo_url.take(), "INVALID_GIT_URL")?;
    cfg.git_branch = validate_branch_name(cfg.git_branch.take())?;
    cfg.ghcr_owner = validate_simple_ident(cfg.ghcr_owner.take(), "INVALID_GHCR_OWNER")?;
    cfg.ghcr_package = validate_simple_ident(cfg.ghcr_package.take(), "INVALID_GHCR_PACKAGE")?;
    cfg.ghcr_tag = validate_simple_ident(cfg.ghcr_tag.take(), "INVALID_GHCR_TAG")?;
    cfg.healthcheck_url =
        validate_https_url(cfg.healthcheck_url.take(), "INVALID_HEALTHCHECK_URL")?;

    if let Some(repo_id) = cfg.git_repo_id
        && repo_id <= 0
    {
        return Err(bad_req(
            "INVALID_GIT_REPO_ID",
            "git_repo_id must be positive",
        ));
    }
    if let Some(owner_id) = cfg.ghcr_owner_id
        && owner_id <= 0
    {
        return Err(bad_req(
            "INVALID_GHCR_OWNER_ID",
            "ghcr_owner_id must be positive",
        ));
    }

    match cfg.source_type.as_str() {
        "compose_inline" => {
            if compose_inline.is_none_or(|s| s.trim().is_empty()) {
                return Err(bad_req(
                    "MISSING_COMPOSE",
                    "compose_inline YAML is required for compose_inline stacks",
                ));
            }
        }
        "git_repo" => {
            let Some(repo_url) = cfg.git_repo_url.as_deref() else {
                return Err(bad_req("MISSING_GIT_URL", "git_repo_url is required"));
            };
            if !repo_url.starts_with("https://") {
                return Err(bad_req(
                    "INSECURE_GIT_URL",
                    "git_repo_url must use https://",
                ));
            }
            if cfg.git_branch.is_none() {
                cfg.git_branch = Some("main".to_string());
            }
        }
        "ghcr_image" => {
            let Some(ref img) = cfg.image_ref else {
                return Err(bad_req("MISSING_IMAGE_REF", "image_ref is required"));
            };
            if !is_valid_image_ref(img) {
                return Err(bad_req("INVALID_IMAGE_REF", "invalid container image_ref"));
            }
            if cfg.ghcr_tag.is_none() {
                cfg.ghcr_tag = Some("latest".to_string());
            }
        }
        _ => {
            return Err(bad_req(
                "INVALID_SOURCE_TYPE",
                "source_type must be compose_inline, git_repo, or ghcr_image",
            ));
        }
    }
    Ok(())
}

fn compute_manifest_hash(
    cfg: &StackSourceConfig,
    compose_inline: Option<&str>,
    env_keys: &[String],
    env_version: i64,
    has_git_token: bool,
    has_registry_auth: bool,
) -> String {
    let compose_hash = compose_inline.map(|y| sha256_hex(y.as_bytes()));
    let manifest = json!({
        "source_type": cfg.source_type,
        "approved_workspace": cfg.approved_workspace,
        "compose_path": cfg.compose_path,
        "compose_sha256": compose_hash,
        "git_repo_id": cfg.git_repo_id,
        "git_repo_url": cfg.git_repo_url,
        "git_branch": cfg.git_branch,
        "image_ref": cfg.image_ref,
        "ghcr_owner_id": cfg.ghcr_owner_id,
        "ghcr_owner": cfg.ghcr_owner,
        "ghcr_package": cfg.ghcr_package,
        "ghcr_tag": cfg.ghcr_tag,
        "env_keys": env_keys,
        "env_version": env_version,
        "has_git_token": has_git_token,
        "has_registry_auth": has_registry_auth,
        "auto_deploy": cfg.auto_deploy,
        "healthcheck_url": cfg.healthcheck_url,
    });
    sha256_hex(manifest.to_string().as_bytes())
}

async fn check_session_step_up(
    tx: &mut SqliteConnection,
    ctx: &AuthContext,
    session_hash: Option<&str>,
    now: i64,
) -> Result<(), PolicyError> {
    if ctx.kind != AuthKind::Session {
        return Ok(());
    }
    let hash = session_hash.ok_or(AuthError::Unauthorized)?;
    let session = live_session(tx, hash).await?;
    require_step_up(&session, now).map_err(|_| {
        PolicyError::new(
            StatusCode::FORBIDDEN,
            "STEP_UP_REQUIRED",
            "recent reauthentication required (within 5 minutes)",
        )
    })
}

fn authorize_checked(
    ctx: &AuthContext,
    target: &Target,
    action: &Action,
) -> Result<(), PolicyError> {
    authorize(ctx, target, action)
        .map(|_| ())
        .map_err(PolicyError::from)
}

fn seal_field(
    key: &crypto::CryptoKey,
    stack_id: &str,
    field: &str,
    plaintext: &[u8],
) -> Result<String, PolicyError> {
    crypto::seal(key, "stacks", stack_id, field, plaintext).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            format!("failed to encrypt {field}"),
        )
    })
}

fn open_field(
    key: &crypto::CryptoKey,
    stack_id: &str,
    field: &str,
    envelope: &str,
) -> Result<Vec<u8>, PolicyError> {
    crypto::open(key, "stacks", stack_id, field, envelope).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            format!("failed to decrypt {field}"),
        )
    })
}

fn env_keys_from_enc(
    key: &crypto::CryptoKey,
    stack_id: &str,
    enc: Option<&str>,
) -> Result<BTreeMap<String, String>, PolicyError> {
    let Some(envelope) = enc else {
        return Ok(BTreeMap::new());
    };
    let bytes = open_field(key, stack_id, "env_vars", envelope)?;
    let map = serde_json::from_slice::<BTreeMap<String, String>>(&bytes).map_err(|_| {
        PolicyError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CRYPTO_ERROR",
            "corrupted encrypted env_vars payload",
        )
    })?;
    Ok(map)
}

fn stack_webhook_path(stack_id: &str) -> String {
    format!("/opsku/api/v1/webhooks/deploy/{stack_id}")
}

fn stack_summary_json(
    key: &crypto::CryptoKey,
    row: &sqlx::sqlite::SqliteRow,
    compose_visible: bool,
) -> Result<Value, PolicyError> {
    let id: String = row.get("id");
    let env_enc: Option<String> = row.get("env_vars_enc");
    let env_map = env_keys_from_enc(key, &id, env_enc.as_deref())?;
    let env_keys: Vec<String> = env_map.keys().cloned().collect();
    let compose_enc: Option<String> = row.get("compose_inline_enc");
    let compose_inline = if compose_visible {
        compose_enc
            .as_deref()
            .map(|e| open_field(key, &id, "compose_inline", e))
            .transpose()?
            .and_then(|b| String::from_utf8(b).ok())
    } else {
        None
    };
    let has_git_token = row.get::<Option<String>, _>("git_token_enc").is_some();
    let has_registry_auth = row.get::<Option<String>, _>("registry_auth_enc").is_some();

    Ok(json!({
        "id": id,
        "project_id": row.get::<String, _>("project_id"),
        "environment_id": row.get::<String, _>("environment_id"),
        "node_id": row.get::<String, _>("node_id"),
        "node_name": row.try_get::<Option<String>, _>("node_name").ok().flatten(),
        "project_name": row.try_get::<Option<String>, _>("project_name").ok().flatten(),
        "name": row.get::<String, _>("name"),
        "env": row.get::<String, _>("env"),
        "source_type": row.get::<String, _>("source_type"),
        "approved_workspace": row.get::<Option<String>, _>("approved_workspace"),
        "compose_path": row.get::<Option<String>, _>("compose_path"),
        "has_compose_inline": compose_enc.is_some(),
        "compose_inline": compose_inline,
        "git_repo_id": row.get::<Option<i64>, _>("git_repo_id"),
        "git_repo_url": row.get::<Option<String>, _>("git_repo_url"),
        "git_branch": row.get::<Option<String>, _>("git_branch"),
        "has_git_token": has_git_token,
        "image_ref": row.get::<Option<String>, _>("image_ref"),
        "ghcr_owner_id": row.get::<Option<i64>, _>("ghcr_owner_id"),
        "ghcr_owner": row.get::<Option<String>, _>("ghcr_owner"),
        "ghcr_package": row.get::<Option<String>, _>("ghcr_package"),
        "ghcr_tag": row.get::<Option<String>, _>("ghcr_tag"),
        "has_registry_auth": has_registry_auth,
        "env_keys": env_keys,
        "env_var_count": env_keys.len(),
        "env_version": row.get::<i64, _>("env_version"),
        "webhook_key_version": row.get::<i64, _>("webhook_key_version"),
        "webhook_url": stack_webhook_path(&id),
        "auto_deploy": row.get::<i64, _>("auto_deploy") != 0,
        "healthcheck_url": row.get::<Option<String>, _>("healthcheck_url"),
        "revision": row.get::<i64, _>("revision"),
        "last_good_revision_id": row.get::<Option<String>, _>("last_good_revision_id"),
        "last_good_commit_sha": row.get::<Option<String>, _>("last_good_commit_sha"),
        "last_good_digest": row.get::<Option<String>, _>("last_good_digest"),
        "status": row.get::<String, _>("status"),
        "created_by": row.get::<String, _>("created_by"),
        "created_at": row.get::<i64, _>("created_at"),
        "updated_at": row.get::<i64, _>("updated_at"),
    }))
}

async fn list_projects(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize_checked(
        &ctx,
        &Target {
            kind: TargetKind::Project,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadProjects,
    )?;

    let mut conn = state.db.acquire().await?;
    let project_rows = sqlx::query(
        "SELECT id, slug, name, description, created_by, created_at, updated_at
         FROM projects WHERE archived_at IS NULL ORDER BY created_at DESC",
    )
    .fetch_all(&mut *conn)
    .await?;

    let env_rows = sqlx::query(
        "SELECT e.id, e.project_id, e.name, e.created_at,
                (SELECT COUNT(*) FROM stacks s WHERE s.environment_id = e.id AND s.archived_at IS NULL) AS stack_count
         FROM environments e
         ORDER BY CASE e.name WHEN 'dev' THEN 1 WHEN 'staging' THEN 2 ELSE 3 END",
    )
    .fetch_all(&mut *conn)
    .await?;

    let mut env_by_proj: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for er in env_rows {
        let pid: String = er.get("project_id");
        env_by_proj.entry(pid).or_default().push(json!({
            "id": er.get::<String, _>("id"),
            "project_id": er.get::<String, _>("project_id"),
            "name": er.get::<String, _>("name"),
            "stack_count": er.get::<i64, _>("stack_count"),
            "created_at": er.get::<i64, _>("created_at"),
        }));
    }

    let projects: Vec<Value> = project_rows
        .into_iter()
        .map(|pr| {
            let pid: String = pr.get("id");
            json!({
                "id": pid,
                "slug": pr.get::<String, _>("slug"),
                "name": pr.get::<String, _>("name"),
                "description": pr.get::<String, _>("description"),
                "created_by": pr.get::<String, _>("created_by"),
                "created_at": pr.get::<i64, _>("created_at"),
                "updated_at": pr.get::<i64, _>("updated_at"),
                "environments": env_by_proj.remove(&pid).unwrap_or_default(),
            })
        })
        .collect();

    Ok(Json(json!({ "projects": projects })))
}

async fn create_project(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<CreateProjectReq>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    authorize_checked(
        &ctx,
        &Target {
            kind: TargetKind::Project,
            id: None,
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::WriteProject,
    )?;

    let name = body.name.trim().to_string();
    if name.is_empty() || name.len() > 80 {
        return Err(bad_req(
            "INVALID_NAME",
            "project name must be 1-80 characters",
        ));
    }
    let slug = match body.slug.as_deref() {
        Some(raw) if !raw.trim().is_empty() => sanitize_slug(raw)?,
        _ => sanitize_slug(&name)?,
    };
    let description = body.description.unwrap_or_default().trim().to_string();
    if description.len() > 512 {
        return Err(bad_req(
            "INVALID_DESCRIPTION",
            "project description exceeds 512 chars",
        ));
    }

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let dup: Option<String> = sqlx::query_scalar("SELECT id FROM projects WHERE slug = ?")
        .bind(&slug)
        .fetch_optional(&mut *tx)
        .await?;
    if dup.is_some() {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "PROJECT_SLUG_EXISTS",
            "a project with that slug already exists",
        ));
    }

    sqlx::query(
        "INSERT INTO projects (id, slug, name, description, created_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&slug)
    .bind(&name)
    .bind(&description)
    .bind(&ctx.actor)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        None,
        "project.create",
        sanitize_json_summary(&json!({ "project_id": id, "slug": slug, "name": name })),
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "slug": slug,
            "name": name,
            "description": description,
            "created_by": ctx.actor,
            "created_at": now,
            "updated_at": now,
            "environments": []
        })),
    ))
}

async fn list_environments(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize_checked(
        &ctx,
        &Target {
            kind: TargetKind::Project,
            id: Some(project_id.clone()),
            node_id: None,
            env: None,
            revision: 0,
        },
        &Action::ReadProjects,
    )?;

    let mut conn = state.db.acquire().await?;
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM projects WHERE id = ? AND archived_at IS NULL")
            .bind(&project_id)
            .fetch_optional(&mut *conn)
            .await?;
    if exists.is_none() {
        return Err(PolicyError::new(
            StatusCode::NOT_FOUND,
            "PROJECT_NOT_FOUND",
            "project not found",
        ));
    }

    let rows = sqlx::query(
        "SELECT id, project_id, name, created_at
         FROM environments
         WHERE project_id = ?
         ORDER BY CASE name WHEN 'dev' THEN 1 WHEN 'staging' THEN 2 ELSE 3 END",
    )
    .bind(&project_id)
    .fetch_all(&mut *conn)
    .await?;

    let envs: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "project_id": r.get::<String, _>("project_id"),
                "name": r.get::<String, _>("name"),
                "created_at": r.get::<i64, _>("created_at"),
            })
        })
        .collect();

    Ok(Json(
        json!({ "project_id": project_id, "environments": envs }),
    ))
}

async fn create_environment(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(body): Json<CreateEnvReq>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, session_hash) =
        resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let env_name = validate_env_name(&body.name)?;

    if let Err(e) = authorize_checked(
        &ctx,
        &Target {
            kind: TargetKind::Project,
            id: Some(project_id.clone()),
            node_id: None,
            env: Some(env_name.to_string()),
            revision: 0,
        },
        &Action::WriteProject,
    ) {
        audit_denial(
            &state,
            &ctx.actor,
            None,
            "project.env.create.denied",
            json!({ "project_id": project_id, "env": env_name }),
        )
        .await?;
        return Err(e);
    }

    let now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    if env_name == "prod" {
        check_session_step_up(&mut tx, &ctx, session_hash.as_deref(), now).await?;
    }

    let proj_exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM projects WHERE id = ? AND archived_at IS NULL")
            .bind(&project_id)
            .fetch_optional(&mut *tx)
            .await?;
    if proj_exists.is_none() {
        return Err(PolicyError::new(
            StatusCode::NOT_FOUND,
            "PROJECT_NOT_FOUND",
            "project not found",
        ));
    }

    let dup: Option<String> =
        sqlx::query_scalar("SELECT id FROM environments WHERE project_id = ? AND name = ?")
            .bind(&project_id)
            .bind(env_name)
            .fetch_optional(&mut *tx)
            .await?;
    if dup.is_some() {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "ENV_EXISTS",
            format!("environment '{env_name}' already exists for this project"),
        ));
    }

    let id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO environments (id, project_id, name, created_at) VALUES (?, ?, ?, ?)")
        .bind(&id)
        .bind(&project_id)
        .bind(env_name)
        .bind(now)
        .execute(&mut *tx)
        .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        None,
        "project.env.create",
        json!({ "project_id": project_id, "environment_id": id, "env": env_name }),
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "project_id": project_id,
            "name": env_name,
            "created_at": now,
        })),
    ))
}

async fn list_stacks(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Query(query): Query<ListStacksQuery>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    authorize_checked(
        &ctx,
        &Target {
            kind: TargetKind::Stack,
            id: None,
            node_id: query.node_id.clone(),
            env: query.env.clone(),
            revision: 0,
        },
        &Action::ReadStacks,
    )?;

    let key = state.crypto_key()?;
    let mut conn = state.db.acquire().await?;
    let rows = sqlx::query(
        "SELECT s.*, n.name AS node_name, p.name AS project_name
         FROM stacks s
         JOIN nodes n ON n.id = s.node_id
         JOIN projects p ON p.id = s.project_id
         WHERE s.archived_at IS NULL
           AND (? IS NULL OR s.project_id = ?)
           AND (? IS NULL OR s.environment_id = ?)
           AND (? IS NULL OR s.node_id = ?)
           AND (? IS NULL OR s.env = ?)
         ORDER BY s.updated_at DESC",
    )
    .bind(query.project_id.as_deref())
    .bind(query.project_id.as_deref())
    .bind(query.environment_id.as_deref())
    .bind(query.environment_id.as_deref())
    .bind(query.node_id.as_deref())
    .bind(query.node_id.as_deref())
    .bind(query.env.as_deref())
    .bind(query.env.as_deref())
    .fetch_all(&mut *conn)
    .await?;

    let mut stacks = Vec::with_capacity(rows.len());
    for r in &rows {
        stacks.push(stack_summary_json(key, r, false)?);
    }
    Ok(Json(json!({ "stacks": stacks })))
}

async fn create_stack(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<CreateStackReq>,
) -> Result<(StatusCode, Json<Value>), PolicyError> {
    let (ctx, session_hash) =
        resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let key = state.crypto_key()?;

    let stack_name = body.name.trim().to_string();
    if !is_valid_safe_name(&stack_name) {
        return Err(bad_req(
            "INVALID_STACK_NAME",
            "stack name must be alphanumeric/._- (1-64 chars)",
        ));
    }
    let node_uuid = Uuid::parse_str(body.node_id.trim())
        .map_err(|_| bad_req("INVALID_NODE_ID", "invalid node_id UUID"))?;
    let node_id_str = node_uuid.to_string();

    let mut cfg = StackSourceConfig {
        source_type: body.source_type.trim().to_string(),
        approved_workspace: body.approved_workspace,
        compose_path: body.compose_path,
        git_repo_id: body.git_repo_id,
        git_repo_url: body.git_repo_url,
        git_branch: body.git_branch,
        image_ref: body.image_ref,
        ghcr_owner_id: body.ghcr_owner_id,
        ghcr_owner: body.ghcr_owner,
        ghcr_package: body.ghcr_package,
        ghcr_tag: body.ghcr_tag,
        auto_deploy: body.auto_deploy,
        healthcheck_url: body.healthcheck_url,
    };

    let clean_compose = match body.compose_inline.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_and_lint_compose(raw)?),
        _ => None,
    };
    validate_source_config(&mut cfg, clean_compose.as_deref())?;

    let env_map = body.env_vars.unwrap_or_default();
    validate_env_map(&env_map)?;

    let now = Utc::now().timestamp();
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;

    let env_row: Option<(String, String)> =
        sqlx::query_as("SELECT id, name FROM environments WHERE id = ? AND project_id = ?")
            .bind(&body.environment_id)
            .bind(&body.project_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((_, env_name)) = env_row else {
        return Err(PolicyError::new(
            StatusCode::NOT_FOUND,
            "ENV_NOT_FOUND",
            "environment does not belong to project",
        ));
    };

    let (_, node_target) = load_node_target(&mut tx, node_uuid).await?;
    if node_target.env.as_deref() != Some(env_name.as_str()) {
        return Err(bad_req(
            "ENV_NODE_MISMATCH",
            format!(
                "stack environment '{}' does not match node environment '{}'",
                env_name,
                node_target.env.as_deref().unwrap_or("unknown")
            ),
        ));
    }

    if let Err(e) = authorize_checked(
        &ctx,
        &Target {
            kind: TargetKind::Stack,
            id: None,
            node_id: Some(node_id_str.clone()),
            env: Some(env_name.clone()),
            revision: 0,
        },
        &Action::WriteStack,
    ) {
        tx.rollback().await?;
        audit_denial(
            &state,
            &ctx.actor,
            Some(&node_id_str),
            "stack.create.denied",
            json!({ "env": env_name, "name": stack_name }),
        )
        .await?;
        return Err(e);
    }

    if env_name == "prod" {
        check_session_step_up(&mut tx, &ctx, session_hash.as_deref(), now).await?;
    }

    let dup: Option<String> = sqlx::query_scalar(
        "SELECT id FROM stacks WHERE node_id = ? AND name = ? AND archived_at IS NULL",
    )
    .bind(&node_id_str)
    .bind(&stack_name)
    .fetch_optional(&mut *tx)
    .await?;
    if dup.is_some() {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "STACK_EXISTS",
            "a stack with that name already exists on this node",
        ));
    }

    let stack_id = Uuid::new_v4().to_string();
    let rev_id = Uuid::new_v4().to_string();
    let webhook_secret = generate_webhook_secret();

    let webhook_secret_enc =
        seal_field(key, &stack_id, "webhook_secret", webhook_secret.as_bytes())?;
    let compose_enc = clean_compose
        .as_deref()
        .map(|y| seal_field(key, &stack_id, "compose_inline", y.as_bytes()))
        .transpose()?;
    let git_token_enc = body
        .git_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|t| seal_field(key, &stack_id, "git_token", t.as_bytes()))
        .transpose()?;
    let registry_auth_enc = body
        .registry_auth
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|t| seal_field(key, &stack_id, "registry_auth", t.as_bytes()))
        .transpose()?;
    let env_vars_enc = if env_map.is_empty() {
        None
    } else {
        let json_bytes = serde_json::to_vec(&env_map).map_err(|_| {
            PolicyError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "CRYPTO_ERROR",
                "serialize env",
            )
        })?;
        Some(seal_field(key, &stack_id, "env_vars", &json_bytes)?)
    };

    let env_keys: Vec<String> = env_map.keys().cloned().collect();
    let manifest_hash = compute_manifest_hash(
        &cfg,
        clean_compose.as_deref(),
        &env_keys,
        1,
        git_token_enc.is_some(),
        registry_auth_enc.is_some(),
    );

    sqlx::query(
        "INSERT INTO stacks (
            id, project_id, environment_id, node_id, name, env, source_type,
            approved_workspace, compose_path, compose_inline_enc,
            git_repo_id, git_repo_url, git_branch, image_ref,
            ghcr_owner_id, ghcr_owner, ghcr_package, ghcr_tag,
            git_token_enc, registry_auth_enc, env_vars_enc, env_version,
            webhook_secret_enc, webhook_key_version, auto_deploy, healthcheck_url,
            revision, status, created_by, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 1, ?, ?, 1, 'idle', ?, ?, ?)",
    )
    .bind(&stack_id)
    .bind(&body.project_id)
    .bind(&body.environment_id)
    .bind(&node_id_str)
    .bind(&stack_name)
    .bind(&env_name)
    .bind(&cfg.source_type)
    .bind(&cfg.approved_workspace)
    .bind(&cfg.compose_path)
    .bind(&compose_enc)
    .bind(cfg.git_repo_id)
    .bind(&cfg.git_repo_url)
    .bind(&cfg.git_branch)
    .bind(&cfg.image_ref)
    .bind(cfg.ghcr_owner_id)
    .bind(&cfg.ghcr_owner)
    .bind(&cfg.ghcr_package)
    .bind(&cfg.ghcr_tag)
    .bind(&git_token_enc)
    .bind(&registry_auth_enc)
    .bind(&env_vars_enc)
    .bind(&webhook_secret_enc)
    .bind(if cfg.auto_deploy { 1i64 } else { 0i64 })
    .bind(&cfg.healthcheck_url)
    .bind(&ctx.actor)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO deployment_revisions (
            id, stack_id, revision_no, source_type, commit_sha, image_digest,
            manifest_hash, compose_snapshot_enc, env_version, source_timestamp, created_by, created_at
         ) VALUES (?, ?, 1, ?, NULL, NULL, ?, ?, 1, NULL, ?, ?)",
    )
    .bind(&rev_id)
    .bind(&stack_id)
    .bind(&cfg.source_type)
    .bind(&manifest_hash)
    .bind(&compose_enc)
    .bind(&ctx.actor)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id_str),
        "stack.create",
        sanitize_json_summary(&json!({
            "stack_id": stack_id,
            "project_id": body.project_id,
            "env": env_name,
            "name": stack_name,
            "source_type": cfg.source_type,
            "manifest_hash": manifest_hash,
        })),
    )
    .await?;

    let row = sqlx::query(
        "SELECT s.*, n.name AS node_name, p.name AS project_name
         FROM stacks s
         JOIN nodes n ON n.id = s.node_id
         JOIN projects p ON p.id = s.project_id
         WHERE s.id = ?",
    )
    .bind(&stack_id)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    let mut out = stack_summary_json(key, &row, true)?;
    out["webhook_secret"] = json!(webhook_secret);
    Ok((StatusCode::CREATED, Json(out)))
}

async fn get_stack(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(stack_id): Path<String>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, _) = resolve_for_request(&state, &headers, orig_uri.path(), &Method::GET).await?;
    let key = state.crypto_key()?;
    let mut conn = state.db.acquire().await?;

    let row = sqlx::query(
        "SELECT s.*, n.name AS node_name, p.name AS project_name
         FROM stacks s
         JOIN nodes n ON n.id = s.node_id
         JOIN projects p ON p.id = s.project_id
         WHERE s.id = ? AND s.archived_at IS NULL",
    )
    .bind(&stack_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| PolicyError::new(StatusCode::NOT_FOUND, "STACK_NOT_FOUND", "stack not found"))?;

    let env_name: String = row.get("env");
    let node_id: String = row.get("node_id");
    authorize_checked(
        &ctx,
        &Target {
            kind: TargetKind::Stack,
            id: Some(stack_id.clone()),
            node_id: Some(node_id),
            env: Some(env_name.clone()),
            revision: row.get("revision"),
        },
        &Action::ReadStacks,
    )?;

    let compose_visible = match ctx.kind {
        AuthKind::System => true,
        AuthKind::Session => {
            ctx.role == "admin" || (role_rank(&ctx.role) >= 2 && env_name != "prod")
        }
        AuthKind::ApiKey => false,
    };
    let mut detail = stack_summary_json(key, &row, compose_visible)?;

    let rev_rows = sqlx::query(
        "SELECT id, revision_no, source_type, commit_sha, image_digest,
                manifest_hash, env_version, source_timestamp, created_by, created_at
         FROM deployment_revisions
         WHERE stack_id = ?
         ORDER BY revision_no DESC
         LIMIT 25",
    )
    .bind(&stack_id)
    .fetch_all(&mut *conn)
    .await?;

    let revisions: Vec<Value> = rev_rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "revision_no": r.get::<i64, _>("revision_no"),
                "source_type": r.get::<String, _>("source_type"),
                "commit_sha": r.get::<Option<String>, _>("commit_sha"),
                "image_digest": r.get::<Option<String>, _>("image_digest"),
                "manifest_hash": r.get::<String, _>("manifest_hash"),
                "env_version": r.get::<i64, _>("env_version"),
                "source_timestamp": r.get::<Option<i64>, _>("source_timestamp"),
                "created_by": r.get::<String, _>("created_by"),
                "created_at": r.get::<i64, _>("created_at"),
            })
        })
        .collect();

    let dep_rows = sqlx::query(
        "SELECT id, revision_id, job_id, request_id, trigger_type, actor, status, created_at, finished_at
         FROM deployments
         WHERE stack_id = ?
         ORDER BY created_at DESC
         LIMIT 20",
    )
    .bind(&stack_id)
    .fetch_all(&mut *conn)
    .await?;

    let deployments: Vec<Value> = dep_rows
        .into_iter()
        .map(|d| {
            json!({
                "id": d.get::<String, _>("id"),
                "revision_id": d.get::<String, _>("revision_id"),
                "job_id": d.get::<Option<String>, _>("job_id"),
                "request_id": d.get::<Option<String>, _>("request_id"),
                "trigger_type": d.get::<String, _>("trigger_type"),
                "actor": d.get::<String, _>("actor"),
                "status": d.get::<String, _>("status"),
                "created_at": d.get::<i64, _>("created_at"),
                "finished_at": d.get::<Option<i64>, _>("finished_at"),
            })
        })
        .collect();

    detail["revisions"] = json!(revisions);
    detail["deployments"] = json!(deployments);
    Ok(Json(detail))
}

async fn patch_stack(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(stack_id): Path<String>,
    Json(body): Json<PatchStackReq>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, session_hash) =
        resolve_for_request(&state, &headers, orig_uri.path(), &Method::PATCH).await?;
    let key = state.crypto_key()?;
    let now = Utc::now().timestamp();

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query("SELECT * FROM stacks WHERE id = ? AND archived_at IS NULL")
        .bind(&stack_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            PolicyError::new(StatusCode::NOT_FOUND, "STACK_NOT_FOUND", "stack not found")
        })?;

    let env_name: String = row.get("env");
    let node_id: String = row.get("node_id");
    let revision: i64 = row.get("revision");

    if let Err(e) = authorize_checked(
        &ctx,
        &Target {
            kind: TargetKind::Stack,
            id: Some(stack_id.clone()),
            node_id: Some(node_id.clone()),
            env: Some(env_name.clone()),
            revision,
        },
        &Action::WriteStack,
    ) {
        tx.rollback().await?;
        audit_denial(
            &state,
            &ctx.actor,
            Some(&node_id),
            "stack.update.denied",
            json!({ "stack_id": stack_id, "env": env_name }),
        )
        .await?;
        return Err(e);
    }

    if env_name == "prod" {
        check_session_step_up(&mut tx, &ctx, session_hash.as_deref(), now).await?;
    }

    let mut cfg = StackSourceConfig {
        source_type: body
            .source_type
            .unwrap_or_else(|| row.get::<String, _>("source_type"))
            .trim()
            .to_string(),
        approved_workspace: body
            .approved_workspace
            .unwrap_or_else(|| row.get::<Option<String>, _>("approved_workspace")),
        compose_path: body
            .compose_path
            .unwrap_or_else(|| row.get::<Option<String>, _>("compose_path")),
        git_repo_id: body
            .git_repo_id
            .unwrap_or_else(|| row.get::<Option<i64>, _>("git_repo_id")),
        git_repo_url: body
            .git_repo_url
            .unwrap_or_else(|| row.get::<Option<String>, _>("git_repo_url")),
        git_branch: body
            .git_branch
            .unwrap_or_else(|| row.get::<Option<String>, _>("git_branch")),
        image_ref: body
            .image_ref
            .unwrap_or_else(|| row.get::<Option<String>, _>("image_ref")),
        ghcr_owner_id: body
            .ghcr_owner_id
            .unwrap_or_else(|| row.get::<Option<i64>, _>("ghcr_owner_id")),
        ghcr_owner: body
            .ghcr_owner
            .unwrap_or_else(|| row.get::<Option<String>, _>("ghcr_owner")),
        ghcr_package: body
            .ghcr_package
            .unwrap_or_else(|| row.get::<Option<String>, _>("ghcr_package")),
        ghcr_tag: body
            .ghcr_tag
            .unwrap_or_else(|| row.get::<Option<String>, _>("ghcr_tag")),
        auto_deploy: body
            .auto_deploy
            .unwrap_or_else(|| row.get::<i64, _>("auto_deploy") != 0),
        healthcheck_url: body
            .healthcheck_url
            .unwrap_or_else(|| row.get::<Option<String>, _>("healthcheck_url")),
    };

    let existing_compose_enc: Option<String> = row.get("compose_inline_enc");
    let (new_compose_plain, new_compose_enc) = match body.compose_inline {
        Some(Some(raw)) if !raw.trim().is_empty() => {
            let clean = validate_and_lint_compose(&raw)?;
            let enc = seal_field(key, &stack_id, "compose_inline", clean.as_bytes())?;
            (Some(clean), Some(enc))
        }
        Some(_) => (None, None),
        None => {
            let existing = existing_compose_enc
                .as_deref()
                .map(|e| open_field(key, &stack_id, "compose_inline", e))
                .transpose()?
                .and_then(|b| String::from_utf8(b).ok());
            (existing, existing_compose_enc)
        }
    };

    validate_source_config(&mut cfg, new_compose_plain.as_deref())?;

    let new_git_token_enc = match body.git_token {
        Some(Some(tok)) if !tok.trim().is_empty() => Some(seal_field(
            key,
            &stack_id,
            "git_token",
            tok.trim().as_bytes(),
        )?),
        Some(_) => None,
        None => row.get::<Option<String>, _>("git_token_enc"),
    };
    let new_registry_auth_enc = match body.registry_auth {
        Some(Some(auth_s)) if !auth_s.trim().is_empty() => Some(seal_field(
            key,
            &stack_id,
            "registry_auth",
            auth_s.trim().as_bytes(),
        )?),
        Some(_) => None,
        None => row.get::<Option<String>, _>("registry_auth_enc"),
    };

    let old_env_enc: Option<String> = row.get("env_vars_enc");
    let mut env_version: i64 = row.get("env_version");
    let mut env_map = env_keys_from_enc(key, &stack_id, old_env_enc.as_deref())?;
    let new_env_enc = match body.env_vars {
        Some(EnvVarsInput::Replace(next)) => {
            validate_env_map(&next)?;
            env_map = next;
            env_version += 1;
            if env_map.is_empty() {
                None
            } else {
                let bytes = serde_json::to_vec(&env_map).map_err(|_| {
                    PolicyError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "CRYPTO_ERROR",
                        "serialize env",
                    )
                })?;
                Some(seal_field(key, &stack_id, "env_vars", &bytes)?)
            }
        }
        Some(EnvVarsInput::Patch { set, remove }) => {
            for r in remove {
                env_map.remove(r.trim());
            }
            for (k, v) in set {
                env_map.insert(k, v);
            }
            validate_env_map(&env_map)?;
            env_version += 1;
            if env_map.is_empty() {
                None
            } else {
                let bytes = serde_json::to_vec(&env_map).map_err(|_| {
                    PolicyError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "CRYPTO_ERROR",
                        "serialize env",
                    )
                })?;
                Some(seal_field(key, &stack_id, "env_vars", &bytes)?)
            }
        }
        None => old_env_enc,
    };

    let env_keys: Vec<String> = env_map.keys().cloned().collect();
    let manifest_hash = compute_manifest_hash(
        &cfg,
        new_compose_plain.as_deref(),
        &env_keys,
        env_version,
        new_git_token_enc.is_some(),
        new_registry_auth_enc.is_some(),
    );

    let next_rev = revision + 1;
    let rev_id = Uuid::new_v4().to_string();

    sqlx::query(
        "UPDATE stacks
         SET source_type = ?, approved_workspace = ?, compose_path = ?, compose_inline_enc = ?,
             git_repo_id = ?, git_repo_url = ?, git_branch = ?, image_ref = ?,
             ghcr_owner_id = ?, ghcr_owner = ?, ghcr_package = ?, ghcr_tag = ?,
             git_token_enc = ?, registry_auth_enc = ?, env_vars_enc = ?, env_version = ?,
             auto_deploy = ?, healthcheck_url = ?, revision = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(&cfg.source_type)
    .bind(&cfg.approved_workspace)
    .bind(&cfg.compose_path)
    .bind(&new_compose_enc)
    .bind(cfg.git_repo_id)
    .bind(&cfg.git_repo_url)
    .bind(&cfg.git_branch)
    .bind(&cfg.image_ref)
    .bind(cfg.ghcr_owner_id)
    .bind(&cfg.ghcr_owner)
    .bind(&cfg.ghcr_package)
    .bind(&cfg.ghcr_tag)
    .bind(&new_git_token_enc)
    .bind(&new_registry_auth_enc)
    .bind(&new_env_enc)
    .bind(env_version)
    .bind(if cfg.auto_deploy { 1i64 } else { 0i64 })
    .bind(&cfg.healthcheck_url)
    .bind(next_rev)
    .bind(now)
    .bind(&stack_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO deployment_revisions (
            id, stack_id, revision_no, source_type, commit_sha, image_digest,
            manifest_hash, compose_snapshot_enc, env_version, source_timestamp, created_by, created_at
         ) VALUES (?, ?, ?, ?, NULL, NULL, ?, ?, ?, NULL, ?, ?)",
    )
    .bind(&rev_id)
    .bind(&stack_id)
    .bind(next_rev)
    .bind(&cfg.source_type)
    .bind(&manifest_hash)
    .bind(&new_compose_enc)
    .bind(env_version)
    .bind(&ctx.actor)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id),
        "stack.update",
        sanitize_json_summary(&json!({
            "stack_id": stack_id,
            "revision": next_rev,
            "env_version": env_version,
            "manifest_hash": manifest_hash,
        })),
    )
    .await?;

    let updated = sqlx::query(
        "SELECT s.*, n.name AS node_name, p.name AS project_name
         FROM stacks s
         JOIN nodes n ON n.id = s.node_id
         JOIN projects p ON p.id = s.project_id
         WHERE s.id = ?",
    )
    .bind(&stack_id)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Json(stack_summary_json(key, &updated, true)?))
}

async fn delete_stack(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(stack_id): Path<String>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, session_hash) =
        resolve_for_request(&state, &headers, orig_uri.path(), &Method::DELETE).await?;
    let now = Utc::now().timestamp();

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query(
        "SELECT id, node_id, env, name, revision FROM stacks WHERE id = ? AND archived_at IS NULL",
    )
    .bind(&stack_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| PolicyError::new(StatusCode::NOT_FOUND, "STACK_NOT_FOUND", "stack not found"))?;

    let node_id: String = row.get("node_id");
    let env_name: String = row.get("env");
    let stack_name: String = row.get("name");
    let revision: i64 = row.get("revision");

    if let Err(e) = authorize_checked(
        &ctx,
        &Target {
            kind: TargetKind::Stack,
            id: Some(stack_id.clone()),
            node_id: Some(node_id.clone()),
            env: Some(env_name.clone()),
            revision,
        },
        &Action::WriteStack,
    ) {
        tx.rollback().await?;
        audit_denial(
            &state,
            &ctx.actor,
            Some(&node_id),
            "stack.delete.denied",
            json!({ "stack_id": stack_id, "env": env_name }),
        )
        .await?;
        return Err(e);
    }

    if env_name == "prod" {
        check_session_step_up(&mut tx, &ctx, session_hash.as_deref(), now).await?;
    }

    let active_jobs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs
         WHERE target_type = 'stack' AND target_id = ?
           AND status IN ('awaiting_approval', 'queued', 'dispatched', 'leased', 'running')",
    )
    .bind(&stack_id)
    .fetch_one(&mut *tx)
    .await?;
    if active_jobs > 0 {
        return Err(PolicyError::new(
            StatusCode::CONFLICT,
            "ACTIVE_JOBS_EXIST",
            "cannot delete stack with active or pending jobs",
        ));
    }

    sqlx::query("DELETE FROM stacks WHERE id = ?")
        .bind(&stack_id)
        .execute(&mut *tx)
        .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id),
        "stack.delete",
        json!({ "stack_id": stack_id, "name": stack_name, "env": env_name }),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "deleted": true, "id": stack_id })))
}

async fn rotate_webhook(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    Path(stack_id): Path<String>,
) -> Result<Json<Value>, PolicyError> {
    let (ctx, session_hash) =
        resolve_for_request(&state, &headers, orig_uri.path(), &Method::POST).await?;
    let key = state.crypto_key()?;
    let now = Utc::now().timestamp();

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query(
        "SELECT id, node_id, env, revision, webhook_key_version
         FROM stacks WHERE id = ? AND archived_at IS NULL",
    )
    .bind(&stack_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| PolicyError::new(StatusCode::NOT_FOUND, "STACK_NOT_FOUND", "stack not found"))?;

    let node_id: String = row.get("node_id");
    let env_name: String = row.get("env");
    let revision: i64 = row.get("revision");
    let next_ver: i64 = row.get::<i64, _>("webhook_key_version") + 1;

    if let Err(e) = authorize_checked(
        &ctx,
        &Target {
            kind: TargetKind::Stack,
            id: Some(stack_id.clone()),
            node_id: Some(node_id.clone()),
            env: Some(env_name.clone()),
            revision,
        },
        &Action::RotateWebhook,
    ) {
        tx.rollback().await?;
        audit_denial(
            &state,
            &ctx.actor,
            Some(&node_id),
            "stack.webhook.rotate.denied",
            json!({ "stack_id": stack_id, "env": env_name }),
        )
        .await?;
        return Err(e);
    }

    check_session_step_up(&mut tx, &ctx, session_hash.as_deref(), now).await?;

    let next_secret = generate_webhook_secret();
    let enc = seal_field(key, &stack_id, "webhook_secret", next_secret.as_bytes())?;

    sqlx::query(
        "UPDATE stacks
         SET webhook_secret_enc = ?, webhook_key_version = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(&enc)
    .bind(next_ver)
    .bind(now)
    .bind(&stack_id)
    .execute(&mut *tx)
    .await?;

    audit_event(
        &mut tx,
        &ctx.actor,
        Some(&node_id),
        "stack.webhook.rotate",
        json!({ "stack_id": stack_id, "webhook_key_version": next_ver }),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({
        "stack_id": stack_id,
        "webhook_key_version": next_ver,
        "webhook_secret": next_secret,
        "webhook_url": stack_webhook_path(&stack_id),
    })))
}
