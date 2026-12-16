use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use chrono::Utc;
use opsku_protocol::{
    DockerComposeDownParams, ErrorCode, LintSeverity, RpcRequest, RpcResponse, SafePullParams,
    StackDeployParams, is_valid_image_ref, is_valid_safe_name, lint_compose_yaml,
    redact_sensitive_text,
};
use reqwest::redirect::Policy as RedirectPolicy;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use uuid::Uuid;

use crate::{AgentConfig, Capability, safe_resolve_under};

pub type CmdFuture = Pin<Box<dyn Future<Output = Result<String, RpcResponse>> + Send>>;
pub type CmdRunnerFn = Arc<
    dyn Fn(String, Vec<String>, Option<PathBuf>, Vec<(String, String)>) -> CmdFuture + Send + Sync,
>;

pub type ProgressFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
pub type ProgressFn = Arc<dyn Fn(String, String) -> ProgressFuture + Send + Sync>;

struct EphemeralFileGuard(PathBuf);

impl Drop for EphemeralFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct DeployCtx<'a> {
    cfg: &'a AgentConfig,
    runner: Option<&'a CmdRunnerFn>,
    progress: Option<&'a ProgressFn>,
}

impl<'a> DeployCtx<'a> {
    async fn emit(&self, step: &str, summary: impl Into<String>) {
        if let Some(cb) = self.progress {
            let clean = redact_sensitive_text(&summary.into());
            cb(step.to_string(), clean).await;
        }
    }

    async fn run(
        &self,
        bin: &str,
        args: &[&str],
        cwd: Option<&Path>,
        extra_env: Vec<(String, String)>,
    ) -> Result<String, RpcResponse> {
        let arg_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        if let Some(custom) = self.runner {
            return custom(
                bin.to_string(),
                arg_vec,
                cwd.map(Path::to_path_buf),
                extra_env,
            )
            .await;
        }
        let mut cmd = Command::new(bin);
        cmd.args(&arg_vec);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let output = cmd.output().await.map_err(|e| {
            RpcResponse::failure(ErrorCode::ModuleUnavailable, e.to_string(), false)
        })?;
        if !output.status.success() {
            let stderr = redact_sensitive_text(&String::from_utf8_lossy(&output.stderr));
            let msg = if stderr.trim().is_empty() {
                format!("{bin} exited with {}", output.status)
            } else {
                stderr.trim().to_string()
            };
            return Err(RpcResponse::failure(ErrorCode::InternalError, msg, false));
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

struct RevisionSpec<'a> {
    project: &'a str,
    revision_id: &'a str,
    revision_no: i64,
    source_type: &'a str,
    ws_path: &'a Path,
    compose_rel: &'a str,
    compose_yaml: Option<&'a str>,
    git_repo_url: Option<&'a str>,
    git_branch: Option<&'a str>,
    git_commit_sha: Option<&'a str>,
    git_token: Option<&'a str>,
    image_ref: Option<&'a str>,
    image_digest: Option<&'a str>,
    registry_auth: Option<&'a str>,
    env_vars: &'a BTreeMap<String, String>,
    safe_pull: Option<&'a SafePullParams>,
    healthcheck_url: Option<&'a str>,
    healthcheck_timeout_secs: u64,
}

fn validate_relative_compose_path(raw: Option<&str>) -> Result<String, String> {
    let rel = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("docker-compose.yml");
    let path = Path::new(rel);
    if path.is_absolute()
        || rel.contains('\\')
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err("compose_path must be a normalized relative filename under workspace".into());
    }
    Ok(rel.to_string())
}

fn resolve_workspace_candidate(
    cfg: &AgentConfig,
    p: &StackDeployParams,
) -> Result<PathBuf, String> {
    let target = match p
        .approved_workspace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => PathBuf::from(raw),
        None => cfg
            .allowed_roots
            .first()
            .ok_or_else(|| "no allowed_roots configured on agent".to_string())?
            .join("opsku-stacks")
            .join(&p.stack_name),
    };
    ensure_future_under_roots(&target, &cfg.allowed_roots)?;
    Ok(target)
}

fn ensure_future_under_roots(target: &Path, allowed_roots: &[PathBuf]) -> Result<(), String> {
    if !target.is_absolute() {
        return Err("workspace path must be absolute".into());
    }
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("workspace path must not contain traversal segments".into());
    }
    for root in allowed_roots {
        let Ok(canon_root) = std::fs::canonicalize(root) else {
            continue;
        };
        let mut probe = target;
        let mut tail = Vec::new();
        while !probe.exists() {
            if let Ok(meta) = std::fs::symlink_metadata(probe)
                && meta.file_type().is_symlink()
            {
                return Err("workspace path contains an unexpected symlink".into());
            }
            let name = probe
                .file_name()
                .ok_or_else(|| "invalid workspace path".to_string())?;
            tail.push(name.to_os_string());
            probe = probe
                .parent()
                .ok_or_else(|| "invalid workspace path".to_string())?;
        }
        let canon_anc = std::fs::canonicalize(probe)
            .map_err(|e| format!("cannot canonicalize workspace ancestor: {e}"))?;
        if canon_anc.starts_with(&canon_root) {
            return Ok(());
        }
    }
    Err(format!(
        "workspace '{}' is outside agent allowed_roots",
        target.display()
    ))
}

fn ensure_not_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing symlink target '{}'", path.display()));
    }
    Ok(())
}

fn validate_healthcheck_url(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(u) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = reqwest::Url::parse(u).map_err(|_| "malformed healthcheck_url".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("healthcheck_url scheme must be http or https".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("healthcheck_url must not contain credentials".into());
    }
    if let Some(host) = parsed.host_str()
        && host.starts_with("169.254.")
    {
        return Err("healthcheck_url refuses link-local metadata IP".into());
    }
    Ok(Some(u.to_string()))
}

fn write_atomic_file(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "file missing parent directory".to_string())?;
    std::fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
    ensure_not_symlink(path)?;
    let tmp = parent.join(format!(".tmp-{}", Uuid::new_v4()));
    std::fs::write(&tmp, content).map_err(|e| format!("write temp file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod temp file: {e}"))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("atomic rename: {e}")
    })?;
    Ok(())
}

fn render_env_file(env_vars: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = String::new();
    for (k, v) in env_vars {
        if v.contains('\n') || v.contains('\r') || v.contains('\0') {
            return Err(format!(
                "env var '{k}' contains unsupported control characters"
            ));
        }
        let escaped = v.replace('\\', "\\\\").replace('"', "\\\"");
        out.push_str(&format!("{k}=\"{escaped}\"\n"));
    }
    Ok(out)
}

fn strict_lint_compose(yaml: &str) -> Result<(), RpcResponse> {
    let report = lint_compose_yaml(yaml);
    let rw_sock = report
        .findings
        .iter()
        .any(|f| f.severity == LintSeverity::Warn && f.rule == "DOCKER_SOCK_RW");
    if !report.passed || rw_sock {
        let first = report
            .findings
            .iter()
            .map(|f| format!("L{}:{}:{}", f.line, f.rule, f.message))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!("compose policy blocked deploy: {first}"),
            false,
        ));
    }
    Ok(())
}

async fn poll_healthcheck_no_redirect(url: &str, timeout_secs: u64) -> bool {
    let client = match reqwest::Client::builder()
        .redirect(RedirectPolicy::none())
        .timeout(std::time::Duration::from_secs(3))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    while tokio::time::Instant::now() < deadline {
        if let Ok(res) = client.get(url).send().await
            && res.status().is_success()
        {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    false
}

fn create_ephemeral_askpass(dir: &Path) -> Result<EphemeralFileGuard, String> {
    let p = dir.join(format!(".opsku-askpass-{}", Uuid::new_v4()));
    let script = "#!/bin/sh\ncase \"$1\" in\n  *Username*) printf '%s\\n' \"${OPSKU_GIT_USER:-x-access-token}\" ;;\n  *) printf '%s\\n' \"${OPSKU_GIT_TOKEN:-}\" ;;\nesac\n";
    write_atomic_file(&p, script.as_bytes(), 0o700)?;
    Ok(EphemeralFileGuard(p))
}

async fn run_safe_pull_gate(
    ctx: &DeployCtx<'_>,
    pull: &SafePullParams,
    registry_auth: Option<&str>,
) -> Result<Option<String>, RpcResponse> {
    if !is_valid_image_ref(&pull.image) {
        return Err(RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "invalid image ref for safe pull",
            false,
        ));
    }
    let severity = pull.fail_on_severity.to_ascii_uppercase();
    if !matches!(severity.as_str(), "CRITICAL" | "HIGH") {
        return Err(RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "fail_on_severity must be CRITICAL or HIGH",
            false,
        ));
    }
    let min_age_hours = pull.min_age_hours.min(720);

    if let Some(auth) = registry_auth.map(str::trim).filter(|s| !s.is_empty())
        && let Some(host) = pull.image.split('/').next()
        && host.contains('.')
        && ctx.runner.is_none()
    {
        let (user, pass) = auth.split_once(':').unwrap_or(("oauth2", auth));
        let mut child = Command::new("docker")
            .args(["login", host, "-u", user, "--password-stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| {
                RpcResponse::failure(ErrorCode::ModuleUnavailable, e.to_string(), false)
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(pass.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
        let out = child
            .wait_with_output()
            .await
            .map_err(|e| RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false))?;
        if !out.status.success() {
            return Err(RpcResponse::failure(
                ErrorCode::InternalError,
                "docker registry login failed",
                false,
            ));
        }
    }

    ctx.run("docker", &["pull", &pull.image], None, vec![])
        .await?;

    if ctx.runner.is_some() {
        if pull.require_trivy_scan {
            ctx.run(
                "trivy",
                &[
                    "image",
                    "--exit-code",
                    "1",
                    "--severity",
                    &severity,
                    "--quiet",
                    &pull.image,
                ],
                None,
                vec![],
            )
            .await?;
        }
        return Ok(None);
    }

    let created_raw = ctx
        .run(
            "docker",
            &["image", "inspect", "--format", "{{.Created}}", &pull.image],
            None,
            vec![],
        )
        .await?
        .trim()
        .to_string();
    if let Ok(created_dt) = chrono::DateTime::parse_from_rfc3339(&created_raw) {
        let age_hours = (Utc::now() - created_dt.with_timezone(&Utc)).num_hours();
        if age_hours < min_age_hours as i64 {
            return Err(RpcResponse::failure(
                ErrorCode::ValidationFailed,
                format!("image cooldown not met: {age_hours}h old < required {min_age_hours}h"),
                false,
            ));
        }
    }

    if pull.require_trivy_scan {
        if Path::new("/usr/bin/trivy").exists() || Path::new("/usr/local/bin/trivy").exists() {
            ctx.run(
                "trivy",
                &[
                    "image",
                    "--exit-code",
                    "1",
                    "--severity",
                    &severity,
                    "--quiet",
                    &pull.image,
                ],
                None,
                vec![],
            )
            .await?;
        } else {
            return Err(RpcResponse::failure(
                ErrorCode::ModuleUnavailable,
                "require_trivy_scan=true but trivy binary missing (fail-closed)",
                false,
            ));
        }
    }

    let digest = ctx
        .run(
            "docker",
            &[
                "image",
                "inspect",
                "--format",
                "{{index .RepoDigests 0}}",
                &pull.image,
            ],
            None,
            vec![],
        )
        .await
        .ok()
        .and_then(|s| s.split('@').nth(1).map(|d| d.trim().to_string()))
        .filter(|d| d.starts_with("sha256:"));
    Ok(digest)
}

async fn apply_revision(
    ctx: &DeployCtx<'_>,
    spec: &RevisionSpec<'_>,
) -> Result<(Option<String>, Option<String>), RpcResponse> {
    if let Err(msg) = ensure_future_under_roots(spec.ws_path, &ctx.cfg.allowed_roots) {
        return Err(RpcResponse::failure(
            ErrorCode::ValidationFailed,
            msg,
            false,
        ));
    }
    if let Err(e) = std::fs::create_dir_all(spec.ws_path) {
        return Err(RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!("cannot create stack workspace: {e}"),
            false,
        ));
    }
    let canon_ws = match safe_resolve_under(spec.ws_path, &ctx.cfg.allowed_roots) {
        Ok(p) => p,
        Err(msg) => {
            return Err(RpcResponse::failure(
                ErrorCode::ValidationFailed,
                msg,
                false,
            ));
        }
    };

    let mut resolved_commit = spec.git_commit_sha.map(str::to_string);
    let mut resolved_digest = spec.image_digest.map(str::to_string);

    match spec.source_type {
        "git_repo" => {
            ctx.emit(
                "building",
                format!("checking out git revision r{}", spec.revision_no),
            )
            .await;
            let Some(url) = spec.git_repo_url.filter(|u| u.starts_with("https://")) else {
                return Err(RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "git_repo deploy requires https:// git_repo_url",
                    false,
                ));
            };
            let _askpass = create_ephemeral_askpass(&canon_ws)
                .map_err(|e| RpcResponse::failure(ErrorCode::InternalError, e, false))?;
            let git_env = if let Some(tok) = spec.git_token.filter(|t| !t.trim().is_empty()) {
                vec![
                    ("GIT_TERMINAL_PROMPT".into(), "0".into()),
                    (
                        "GIT_ASKPASS".into(),
                        _askpass.0.to_string_lossy().to_string(),
                    ),
                    ("OPSKU_GIT_USER".into(), "x-access-token".into()),
                    ("OPSKU_GIT_TOKEN".into(), tok.to_string()),
                ]
            } else {
                vec![("GIT_TERMINAL_PROMPT".into(), "0".into())]
            };

            if !canon_ws.join(".git").exists() {
                let ws_str = canon_ws.to_string_lossy().to_string();
                ctx.run(
                    "git",
                    &[
                        "-c",
                        "core.hooksPath=/dev/null",
                        "-c",
                        "protocol.version=2",
                        "clone",
                        "--no-checkout",
                        "--filter=blob:none",
                        "--no-tags",
                        "--",
                        url,
                        &ws_str,
                    ],
                    None,
                    git_env.clone(),
                )
                .await?;
            } else {
                ctx.run(
                    "git",
                    &[
                        "-c",
                        "core.hooksPath=/dev/null",
                        "fetch",
                        "--prune",
                        "--no-tags",
                        "origin",
                    ],
                    Some(&canon_ws),
                    git_env.clone(),
                )
                .await?;
            }

            let target_ref = spec.git_commit_sha.or(spec.git_branch).ok_or_else(|| {
                RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "git_repo deploy requires git_commit_sha or git_branch",
                    false,
                )
            })?;
            ctx.run(
                "git",
                &[
                    "-c",
                    "core.hooksPath=/dev/null",
                    "checkout",
                    "--force",
                    target_ref,
                ],
                Some(&canon_ws),
                git_env,
            )
            .await?;
            if let Ok(head) = ctx
                .run("git", &["rev-parse", "HEAD"], Some(&canon_ws), vec![])
                .await
            {
                let sha = head.trim().to_string();
                if !sha.is_empty() {
                    resolved_commit = Some(sha);
                }
            }
        }
        "ghcr_image" => {
            ctx.emit(
                "pulling",
                format!("pulling pinned container image for r{}", spec.revision_no),
            )
            .await;
            let img = spec.image_ref.ok_or_else(|| {
                RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "ghcr_image deploy requires image_ref",
                    false,
                )
            })?;
            let pull_cfg = match spec.safe_pull {
                Some(sp) => sp.clone(),
                None => SafePullParams {
                    image: match resolved_digest.as_deref() {
                        Some(d) => format!("{}@{d}", img.split('@').next().unwrap_or(img)),
                        None => img.to_string(),
                    },
                    min_age_hours: 0,
                    require_trivy_scan: false,
                    fail_on_severity: "CRITICAL".to_string(),
                },
            };
            if let Some(d) = run_safe_pull_gate(ctx, &pull_cfg, spec.registry_auth).await? {
                resolved_digest = Some(d);
            }
            if let Some(yaml) = spec.compose_yaml {
                let target = canon_ws.join(spec.compose_rel);
                write_atomic_file(&target, yaml.as_bytes(), 0o640)
                    .map_err(|e| RpcResponse::failure(ErrorCode::ValidationFailed, e, false))?;
            }
        }
        "compose_inline" => {
            let Some(yaml) = spec.compose_yaml else {
                return Err(RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "compose_inline deploy missing compose_yaml",
                    false,
                ));
            };
            let target = canon_ws.join(spec.compose_rel);
            write_atomic_file(&target, yaml.as_bytes(), 0o640)
                .map_err(|e| RpcResponse::failure(ErrorCode::ValidationFailed, e, false))?;
        }
        _ => {
            return Err(RpcResponse::failure(
                ErrorCode::ValidationFailed,
                "unsupported source_type",
                false,
            ));
        }
    }

    let compose_abs = canon_ws.join(spec.compose_rel);
    ensure_not_symlink(&compose_abs)
        .map_err(|e| RpcResponse::failure(ErrorCode::ValidationFailed, e, false))?;
    let canon_compose = safe_resolve_under(&compose_abs, std::slice::from_ref(&canon_ws))
        .map_err(|e| RpcResponse::failure(ErrorCode::ValidationFailed, e, false))?;
    let resolved_yaml = std::fs::read_to_string(&canon_compose).map_err(|e| {
        RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!("cannot read resolved compose file: {e}"),
            false,
        )
    })?;
    strict_lint_compose(&resolved_yaml)?;

    let env_content = render_env_file(spec.env_vars)
        .map_err(|e| RpcResponse::failure(ErrorCode::ValidationFailed, e, false))?;
    write_atomic_file(&canon_ws.join(".env"), env_content.as_bytes(), 0o600)
        .map_err(|e| RpcResponse::failure(ErrorCode::InternalError, e, false))?;

    let compose_str = canon_compose.to_string_lossy().to_string();
    ctx.emit(
        "deploying",
        format!(
            "applying compose manifest r{} ({})",
            spec.revision_no, spec.revision_id
        ),
    )
    .await;

    ctx.run(
        "docker",
        &[
            "compose",
            "-p",
            spec.project,
            "-f",
            &compose_str,
            "config",
            "-q",
        ],
        Some(&canon_ws),
        vec![],
    )
    .await?;
    ctx.run(
        "docker",
        &[
            "compose",
            "-p",
            spec.project,
            "-f",
            &compose_str,
            "up",
            "-d",
        ],
        Some(&canon_ws),
        vec![],
    )
    .await?;

    if let Some(hc_url) = spec.healthcheck_url {
        ctx.emit(
            "verifying",
            format!("probing healthcheck r{}", spec.revision_no),
        )
        .await;
        let timeout = spec.healthcheck_timeout_secs.clamp(1, 120);
        if !poll_healthcheck_no_redirect(hc_url, timeout).await {
            return Err(RpcResponse::failure(
                ErrorCode::ExecutionTimeout,
                format!("healthcheck {hc_url} failed after {timeout}s"),
                false,
            ));
        }
    }

    Ok((resolved_commit, resolved_digest))
}

pub async fn execute_stack_job(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    req: RpcRequest,
    progress: Option<ProgressFn>,
) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Deploy) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<StackDeployParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected StackDeployParams",
            false,
        );
    };
    if !is_valid_safe_name(&p.project) || !is_valid_safe_name(&p.stack_name) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "invalid project or stack name",
            false,
        );
    }

    let ctx = DeployCtx {
        cfg,
        runner,
        progress: progress.as_ref(),
    };
    ctx.emit(
        "linting",
        format!("validating workspace and compose for r{}", p.revision_no),
    )
    .await;

    let compose_rel = match validate_relative_compose_path(p.compose_path.as_deref()) {
        Ok(r) => r,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let ws_path = match resolve_workspace_candidate(cfg, &p) {
        Ok(w) => w,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let healthcheck_url = match validate_healthcheck_url(p.healthcheck_url.as_deref()) {
        Ok(u) => u,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };

    if let Some(ref yaml) = p.compose_yaml
        && let Err(e) = strict_lint_compose(yaml)
    {
        return e;
    }

    let action = p.action.as_deref().unwrap_or("deploy");
    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "stack_id": p.stack_id,
            "project": p.project,
            "revision_id": p.revision_id,
            "revision_no": p.revision_no,
            "action": action,
            "source_type": p.source_type,
            "workspace": ws_path.to_string_lossy(),
            "env_keys": p.env_vars.keys().collect::<Vec<_>>(),
            "validated": true,
        }));
    }

    if runner.is_none() && !Path::new("/var/run/docker.sock").exists() {
        return RpcResponse::failure(
            ErrorCode::ModuleUnavailable,
            "docker socket not detected on this host",
            false,
        );
    }

    if matches!(action, "start" | "stop" | "restart" | "down") {
        let canon_ws = match safe_resolve_under(&ws_path, &cfg.allowed_roots) {
            Ok(w) => w,
            Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
        };
        let compose_abs = canon_ws.join(&compose_rel);
        let canon_compose = match safe_resolve_under(&compose_abs, std::slice::from_ref(&canon_ws))
        {
            Ok(c) => c,
            Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
        };
        let compose_str = canon_compose.to_string_lossy().to_string();
        ctx.emit("deploying", format!("running docker compose {action}"))
            .await;
        if let Err(e) = ctx
            .run(
                "docker",
                &["compose", "-p", &p.project, "-f", &compose_str, action],
                Some(&canon_ws),
                vec![],
            )
            .await
        {
            return e;
        }
        return RpcResponse::success(json!({
            "stack_id": p.stack_id,
            "revision_id": p.revision_id,
            "action": action,
            "status": if action == "stop" || action == "down" { "stopped" } else { "running" },
        }));
    }

    if action == "pull" {
        let Some(ref sp) = p.safe_pull else {
            return RpcResponse::failure(
                ErrorCode::ValidationFailed,
                "safe_pull parameters missing",
                false,
            );
        };
        ctx.emit(
            "pulling",
            format!("running safe pull policy on {}", sp.image),
        )
        .await;
        return match run_safe_pull_gate(&ctx, sp, p.registry_auth.as_deref()).await {
            Ok(digest) => RpcResponse::success(json!({
                "stack_id": p.stack_id,
                "action": "pull",
                "image": sp.image,
                "resolved_digest": digest,
            })),
            Err(e) => e,
        };
    }

    let spec = RevisionSpec {
        project: &p.project,
        revision_id: &p.revision_id,
        revision_no: p.revision_no,
        source_type: &p.source_type,
        ws_path: &ws_path,
        compose_rel: &compose_rel,
        compose_yaml: p.compose_yaml.as_deref(),
        git_repo_url: p.git_repo_url.as_deref(),
        git_branch: p.git_branch.as_deref(),
        git_commit_sha: p.git_commit_sha.as_deref(),
        git_token: p.git_token.as_deref(),
        image_ref: p.image_ref.as_deref(),
        image_digest: p.image_digest.as_deref(),
        registry_auth: p.registry_auth.as_deref(),
        env_vars: &p.env_vars,
        safe_pull: p.safe_pull.as_ref(),
        healthcheck_url: healthcheck_url.as_deref(),
        healthcheck_timeout_secs: p.healthcheck_timeout_secs,
    };

    match apply_revision(&ctx, &spec).await {
        Ok((resolved_commit, resolved_digest)) => RpcResponse::success(json!({
            "stack_id": p.stack_id,
            "revision_id": p.revision_id,
            "revision_no": p.revision_no,
            "resolved_commit_sha": resolved_commit,
            "resolved_digest": resolved_digest,
            "action": action,
            "healthy": true,
        })),
        Err(deploy_err) => {
            let err_msg = deploy_err
                .error
                .as_ref()
                .map(|e| redact_sensitive_text(&e.message))
                .unwrap_or_else(|| "deployment verification failed".to_string());
            let Some(ref rb) = p.rollback_snapshot else {
                return RpcResponse::failure(
                    ErrorCode::InternalError,
                    format!("{err_msg}; no verified previous revision available for rollback"),
                    false,
                );
            };

            let rb_rel =
                validate_relative_compose_path(rb.compose_path.as_deref().or(Some(&compose_rel)))
                    .unwrap_or_else(|_| compose_rel.clone());
            ctx.emit(
                "verifying",
                format!(
                    "deploy verification failed; restoring previous verified revision r{}",
                    rb.revision_no
                ),
            )
            .await;

            let rb_spec = RevisionSpec {
                project: &p.project,
                revision_id: &rb.revision_id,
                revision_no: rb.revision_no,
                source_type: &rb.source_type,
                ws_path: &ws_path,
                compose_rel: &rb_rel,
                compose_yaml: rb.compose_yaml.as_deref(),
                git_repo_url: p.git_repo_url.as_deref(),
                git_branch: p.git_branch.as_deref(),
                git_commit_sha: rb.commit_sha.as_deref(),
                git_token: p.git_token.as_deref(),
                image_ref: rb.image_ref.as_deref().or(p.image_ref.as_deref()),
                image_digest: rb.image_digest.as_deref(),
                registry_auth: p.registry_auth.as_deref(),
                env_vars: &rb.env_vars,
                safe_pull: None,
                healthcheck_url: healthcheck_url.as_deref(),
                healthcheck_timeout_secs: p.healthcheck_timeout_secs,
            };

            match apply_revision(&ctx, &rb_spec).await {
                Ok(_) => RpcResponse::failure(
                    ErrorCode::RollbackTriggered,
                    format!(
                        "{err_msg}; restored verified revision r{} ({})",
                        rb.revision_no, rb.revision_id
                    ),
                    false,
                ),
                Err(rb_err) => {
                    let rb_msg = rb_err
                        .error
                        .as_ref()
                        .map(|e| redact_sensitive_text(&e.message))
                        .unwrap_or_else(|| "rollback verification failed".into());
                    RpcResponse::failure(
                        ErrorCode::InternalError,
                        format!(
                            "deploy failed ({err_msg}) and rollback r{} verification failed ({rb_msg})",
                            rb.revision_no
                        ),
                        false,
                    )
                }
            }
        }
    }
}

pub async fn execute_compose_down_rpc(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    req: RpcRequest,
) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Deploy) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    if req.params.get("stack_id").is_some() {
        return execute_stack_job(cfg, runner, req, None).await;
    }
    let Ok(p) = serde_json::from_value::<DockerComposeDownParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected DockerComposeDownParams",
            false,
        );
    };
    if !is_valid_safe_name(&p.project) {
        return RpcResponse::failure(ErrorCode::ValidationFailed, "invalid project", false);
    }
    let canon_compose = match safe_resolve_under(Path::new(&p.compose_file), &cfg.allowed_roots) {
        Ok(c) => c,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let compose_str = canon_compose.to_string_lossy().to_string();
    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "would_run": ["docker", "compose", "-p", p.project, "-f", compose_str, "down"],
        }));
    }
    if runner.is_none() && !Path::new("/var/run/docker.sock").exists() {
        return RpcResponse::failure(
            ErrorCode::ModuleUnavailable,
            "docker socket not detected on this host",
            false,
        );
    }
    let ctx = DeployCtx {
        cfg,
        runner,
        progress: None,
    };
    let mut args = vec!["compose", "-p", &p.project, "-f", &compose_str, "down"];
    if p.remove_volumes {
        args.push("-v");
    }
    match ctx
        .run("docker", &args, canon_compose.parent(), vec![])
        .await
    {
        Ok(_) => RpcResponse::success(json!({ "project": p.project, "stopped": true })),
        Err(e) => e,
    }
}
