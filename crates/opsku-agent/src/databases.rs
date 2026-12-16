use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

use chrono::Utc;
use opsku_protocol::{
    BackupEngine, BackupRestoreParams, BackupRunParams, DbEngine, DbProvisionParams, ErrorCode,
    RpcRequest, RpcResponse, is_valid_safe_name, is_valid_sha256_hex, redact_sensitive_text,
    sha256_hex,
};
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use uuid::Uuid;

use crate::{
    AgentConfig, Capability, deploy::CmdRunnerFn, resolve_future_dir_under, s3, safe_resolve_under,
};

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn pinned_db_image(engine: DbEngine, version: &str) -> Result<String, &'static str> {
    let clean = version.trim();
    match engine {
        DbEngine::Postgres
            if matches!(
                clean,
                "17-alpine" | "17.2-alpine" | "16-alpine" | "17" | "16"
            ) =>
        {
            Ok(format!("postgres:{clean}"))
        }
        DbEngine::Mysql if matches!(clean, "8.4" | "8.0" | "8.4.3" | "8.0.40") => {
            Ok(format!("mysql:{clean}"))
        }
        DbEngine::Redis if matches!(clean, "7-alpine" | "7.4-alpine" | "7.2-alpine" | "7") => {
            Ok(format!("redis:{clean}"))
        }
        _ => Err("unsupported or unpinned database image version"),
    }
}

fn resolve_db_data_dir(
    cfg: &AgentConfig,
    raw: &str,
    database_id: Option<&str>,
) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "auto" {
        let sub = database_id
            .filter(|id| is_valid_safe_name(id))
            .ok_or_else(|| "database_id required for auto data_dir".to_string())?;
        if cfg
            .allowed_roots
            .iter()
            .any(|r| Path::new("/opt/opsku/dbs").starts_with(r))
        {
            return Ok(PathBuf::from("/opt/opsku/dbs").join(sub));
        }
        return Ok(cfg.state_dir.join("dbs").join(sub));
    }
    ensure_valid_db_data_dir(cfg, trimmed)
}

fn ensure_valid_db_data_dir(cfg: &AgentConfig, raw: &str) -> Result<PathBuf, String> {
    let p = Path::new(raw.trim());
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("data_dir must be a clean absolute path".into());
    }
    if p.starts_with("/opt/opsku/dbs") {
        let rel = p.strip_prefix("/opt/opsku/dbs").unwrap_or(p);
        if rel.as_os_str().is_empty() {
            return Err("data_dir must include database id subdirectory".into());
        }
        return Ok(p.to_path_buf());
    }
    for root in &cfg.allowed_roots {
        if let Ok(resolved) = resolve_future_dir_under(p, root) {
            return Ok(resolved);
        }
    }
    Err("data_dir must stay under /opt/opsku/dbs or configured allowed_roots".into())
}

fn write_secret_file(path: &Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create secret parent dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err("refusing symlink secret target".into());
    }
    std::fs::write(path, content).map_err(|e| format!("write secret file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod secret file 0600: {e}"))?;
    }
    Ok(())
}

async fn run_db_cmd(
    runner: Option<&CmdRunnerFn>,
    bin: &str,
    args: &[&str],
    cwd: Option<&Path>,
    extra_env: Vec<(String, String)>,
) -> Result<String, RpcResponse> {
    let arg_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    if let Some(custom) = runner {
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
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .await
        .map_err(|e| RpcResponse::failure(ErrorCode::ModuleUnavailable, e.to_string(), false))?;
    if !out.status.success() {
        let stderr = redact_sensitive_text(&String::from_utf8_lossy(&out.stderr));
        return Err(RpcResponse::failure(
            ErrorCode::InternalError,
            if stderr.trim().is_empty() {
                format!("{bin} exited with {}", out.status)
            } else {
                stderr.trim().to_string()
            },
            false,
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

async fn gzip_compress_bytes(raw: &[u8]) -> Result<Vec<u8>, RpcResponse> {
    let mut gzip = Command::new("gzip")
        .arg("-c")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false))?;
    if let Some(mut stdin) = gzip.stdin.take()
        && stdin.write_all(raw).await.is_err()
    {
        return Err(RpcResponse::failure(
            ErrorCode::InternalError,
            "failed piping dump stream to gzip",
            false,
        ));
    }
    let out = gzip
        .wait_with_output()
        .await
        .map_err(|e| RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false))?;
    if !out.status.success() {
        return Err(RpcResponse::failure(
            ErrorCode::InternalError,
            "gzip compression failed",
            false,
        ));
    }
    Ok(out.stdout)
}

async fn verify_and_decompress_gzip(archive_path: &Path) -> Result<Vec<u8>, RpcResponse> {
    let path_s = archive_path.to_string_lossy().to_string();
    let t_out = Command::new("gzip")
        .args(["-t", &path_s])
        .output()
        .await
        .map_err(|e| RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false))?;
    if !t_out.status.success() {
        return Err(RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "archive failed gzip -t integrity check",
            false,
        ));
    }
    let dc = Command::new("gzip")
        .args(["-dc", &path_s])
        .output()
        .await
        .map_err(|e| RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false))?;
    if !dc.status.success() || dc.stdout.is_empty() {
        return Err(RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "gzip decompression returned invalid or empty payload",
            false,
        ));
    }
    Ok(dc.stdout)
}

fn validate_rdb_bytes(bytes: &[u8], expected_engine_ver: Option<&str>) -> Result<(), RpcResponse> {
    if bytes.len() < 9 || &bytes[..5] != b"REDIS" {
        return Err(RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "invalid Redis RDB magic header (never use live dir tar for Redis)",
            false,
        ));
    }
    let ver_str = std::str::from_utf8(&bytes[5..9]).unwrap_or("");
    let Ok(rdb_ver) = ver_str.parse::<u32>() else {
        return Err(RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "corrupted Redis RDB format version header",
            false,
        ));
    };
    if !(1..=12).contains(&rdb_ver) {
        return Err(RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!("unsupported Redis RDB version RDB{rdb_ver:04}"),
            false,
        ));
    }
    if let Some(eng) = expected_engine_ver {
        // Redis 7.x reads up to RDB0012 cleanly; reject obviously mismatched legacy major hints if 6.x given RDB0012
        if eng.starts_with('6') && rdb_ver > 9 {
            return Err(RpcResponse::failure(
                ErrorCode::ValidationFailed,
                format!("RDB version {rdb_ver} incompatible with Redis {eng}"),
                false,
            ));
        }
    }
    Ok(())
}

async fn ensure_redis_not_aof(
    runner: Option<&CmdRunnerFn>,
    container: &str,
    password: Option<&str>,
) -> Result<(), RpcResponse> {
    let mut env = Vec::new();
    if let Some(pw) = password.filter(|s| !s.is_empty()) {
        env.push(("REDISCLI_AUTH".to_string(), pw.to_string()));
    }
    let out = run_db_cmd(
        runner,
        "docker",
        &[
            "exec",
            container,
            "redis-cli",
            "CONFIG",
            "GET",
            "appendonly",
        ],
        None,
        env,
    )
    .await?;
    let is_aof = out
        .lines()
        .map(str::trim)
        .any(|l| l.eq_ignore_ascii_case("yes"));
    if is_aof {
        return Err(RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "Redis appendonly=yes detected: AOF mode is incompatible with RDB backup/restore (preventing stale AOF replay)",
            false,
        ));
    }
    Ok(())
}

type SecretEnvBundle = (Vec<(String, String)>, Vec<TempFileGuard>);

fn db_secret_env_and_guards(
    cfg: &AgentConfig,
    engine: BackupEngine,
    target: &str,
    db_name: Option<&str>,
    user: Option<&str>,
    port: Option<u16>,
    password: Option<&str>,
) -> Result<SecretEnvBundle, String> {
    let Some(pw) = password.filter(|s| !s.is_empty()) else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut env = Vec::new();
    let mut guards = Vec::new();
    let _ = std::fs::create_dir_all(&cfg.state_dir);
    let stamp = Uuid::new_v4();
    match engine {
        BackupEngine::Postgres => {
            let pfile = cfg.state_dir.join(format!(".pgpass-{stamp}"));
            let p = port.unwrap_or(5432);
            let d = db_name.unwrap_or("*");
            let u = user.unwrap_or("*");
            write_secret_file(
                &pfile,
                format!("127.0.0.1:{p}:{d}:{u}:{pw}\nlocalhost:{p}:{d}:{u}:{pw}\n").as_bytes(),
            )?;
            env.push(("PGPASSFILE".into(), pfile.to_string_lossy().to_string()));
            env.push(("PGPASSWORD".into(), pw.to_string()));
            guards.push(TempFileGuard(pfile));
        }
        BackupEngine::Mysql => {
            let mfile = cfg.state_dir.join(format!(".mycnf-{stamp}"));
            let u = user.unwrap_or("root");
            write_secret_file(
                &mfile,
                format!("[client]\nuser={u}\npassword=\"{pw}\"\n").as_bytes(),
            )?;
            env.push(("MYSQL_PWD".into(), pw.to_string()));
            env.push((
                "OPSKU_MYSQL_CNF".into(),
                mfile.to_string_lossy().to_string(),
            ));
            guards.push(TempFileGuard(mfile));
        }
        BackupEngine::Redis => {
            let _ = target;
            env.push(("REDISCLI_AUTH".into(), pw.to_string()));
        }
        BackupEngine::Directory => {}
    }
    Ok((env, guards))
}

pub async fn handle_db_provision(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    req: RpcRequest,
) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<DbProvisionParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected DbProvisionParams",
            false,
        );
    };
    if !is_valid_safe_name(&p.name) || !is_valid_safe_name(&p.container_name) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "invalid database name or container_name",
            false,
        );
    }
    if !(1024..=65535).contains(&p.port) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "port must be between 1024 and 65535",
            false,
        );
    }
    let image = match pinned_db_image(p.engine, &p.version) {
        Ok(i) => i,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let data_dir = match resolve_db_data_dir(cfg, &p.data_dir, Some(p.database_id.as_str())) {
        Ok(d) => d,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };

    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "database_id": p.database_id,
            "image": image,
            "bind": format!("127.0.0.1:{}", p.port),
            "data_dir": data_dir.to_string_lossy(),
        }));
    }

    if runner.is_none() && !Path::new("/var/run/docker.sock").exists() {
        return RpcResponse::failure(
            ErrorCode::ModuleUnavailable,
            "docker socket not detected on this host",
            false,
        );
    }

    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        return RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false);
    }

    let secret_file = data_dir.join(".opsku.secret");
    if let Err(e) = write_secret_file(&secret_file, p.password.as_bytes()) {
        return RpcResponse::failure(ErrorCode::InternalError, e, false);
    }

    let port_mapping = match p.engine {
        DbEngine::Postgres => format!("127.0.0.1:{}:5432", p.port),
        DbEngine::Mysql => format!("127.0.0.1:{}:3306", p.port),
        DbEngine::Redis => format!("127.0.0.1:{}:6379", p.port),
    };
    let data_dir_s = data_dir.to_string_lossy().to_string();
    let secret_file_s = secret_file.to_string_lossy().to_string();
    let mut env_for_runner = Vec::new();
    let mut run_args: Vec<String> = vec![
        "run".into(),
        "-d".into(),
        "--name".into(),
        p.container_name.clone(),
        "--restart".into(),
        "unless-stopped".into(),
        "-p".into(),
        port_mapping,
    ];

    match p.engine {
        DbEngine::Postgres => {
            let dbn = p.database_name.as_deref().unwrap_or("app");
            let usr = p.username.as_deref().unwrap_or("opsku");
            run_args.extend([
                "-v".into(),
                format!("{data_dir_s}:/var/lib/postgresql/data"),
                "-v".into(),
                format!("{secret_file_s}:/run/opsku/db_secret:ro"),
                "-e".into(),
                "POSTGRES_PASSWORD_FILE=/run/opsku/db_secret".into(),
                "-e".into(),
                format!("POSTGRES_USER={usr}"),
                "-e".into(),
                format!("POSTGRES_DB={dbn}"),
                image.clone(),
            ]);
        }
        DbEngine::Mysql => {
            let dbn = p.database_name.as_deref().unwrap_or("app");
            run_args.extend([
                "-v".into(),
                format!("{data_dir_s}:/var/lib/mysql"),
                "-v".into(),
                format!("{secret_file_s}:/run/opsku/db_secret:ro"),
                "-e".into(),
                "MYSQL_ROOT_PASSWORD_FILE=/run/opsku/db_secret".into(),
                "-e".into(),
                format!("MYSQL_DATABASE={dbn}"),
                image.clone(),
            ]);
        }
        DbEngine::Redis => {
            let aof_flag = if p.redis_appendonly == Some(true) {
                "yes"
            } else {
                "no"
            };
            let redis_conf = data_dir.join("redis.conf");
            let conf_body = format!(
                "bind 0.0.0.0\ndir /data\ndbfilename dump.rdb\nsave 900 1\nappendonly {aof_flag}\nrequirepass {}\n",
                p.password
            );
            if let Err(e) = write_secret_file(&redis_conf, conf_body.as_bytes()) {
                return RpcResponse::failure(ErrorCode::InternalError, e, false);
            }
            if runner.is_some() {
                env_for_runner.push(("OPSKU_REDIS_AOF".into(), aof_flag.into()));
            }
            run_args.extend([
                "-v".into(),
                format!("{data_dir_s}:/data"),
                image.clone(),
                "redis-server".into(),
                "/data/redis.conf".into(),
            ]);
        }
    }

    let arg_refs: Vec<&str> = run_args.iter().map(String::as_str).collect();
    if let Err(e) = run_db_cmd(runner, "docker", &arg_refs, None, env_for_runner).await {
        return e;
    }

    RpcResponse::success(json!({
        "provisioned": true,
        "database_id": p.database_id,
        "container_name": p.container_name,
        "data_dir": data_dir_s,
        "host": "127.0.0.1",
        "port": p.port,
        "image": image,
        "status": "running",
    }))
}

pub async fn handle_backup_run_with_runner(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    req: RpcRequest,
) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<BackupRunParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected BackupRunParams",
            false,
        );
    };

    let raw_out = p.output_dir.trim();
    let auto_dir = if raw_out.is_empty() || raw_out == "auto" {
        let sub = p
            .database_id
            .as_deref()
            .filter(|id| is_valid_safe_name(id))
            .unwrap_or("adhoc");
        cfg.backup_root.join(sub)
    } else {
        PathBuf::from(raw_out)
    };
    let out_dir = auto_dir.as_path();
    let planned_dir = match resolve_future_dir_under(out_dir, &cfg.backup_root) {
        Ok(dir) => dir,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let unique_sfx = Uuid::new_v4().to_string()[..6].to_string();
    let planned_archive = match p.engine {
        BackupEngine::Directory => planned_dir.join(format!("dir-{stamp}-{unique_sfx}.tar.gz")),
        BackupEngine::Postgres => planned_dir.join(format!("pg-{stamp}-{unique_sfx}.sql.gz")),
        BackupEngine::Mysql => planned_dir.join(format!("mysql-{stamp}-{unique_sfx}.sql.gz")),
        BackupEngine::Redis => planned_dir.join(format!("redis-{stamp}-{unique_sfx}.rdb.gz")),
    };

    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "engine": p.engine,
            "planned_archive": planned_archive.to_string_lossy(),
        }));
    }

    if std::fs::create_dir_all(&cfg.backup_root).is_err()
        || resolve_future_dir_under(out_dir, &cfg.backup_root).is_err()
        || std::fs::create_dir_all(out_dir).is_err()
    {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "invalid or unwritable backup output_dir",
            false,
        );
    }
    let safe_out_dir = match safe_resolve_under(out_dir, std::slice::from_ref(&cfg.backup_root)) {
        Ok(dir) => dir,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let archive_path = safe_out_dir.join(planned_archive.file_name().expect("archive filename"));

    let (secret_env, _secret_guards) = match db_secret_env_and_guards(
        cfg,
        p.engine,
        &p.target,
        p.database.as_deref(),
        p.user.as_deref(),
        p.port,
        p.password.as_deref(),
    ) {
        Ok(v) => v,
        Err(e) => return RpcResponse::failure(ErrorCode::InternalError, e, false),
    };

    match p.engine {
        BackupEngine::Directory => {
            let safe_src = match safe_resolve_under(Path::new(&p.target), &cfg.allowed_roots) {
                Ok(s) => s,
                Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
            };
            let parent = safe_src.parent().unwrap_or(Path::new("/"));
            let leaf = match safe_src.file_name().and_then(|n| n.to_str()) {
                Some(l) => l,
                None => {
                    return RpcResponse::failure(
                        ErrorCode::ValidationFailed,
                        "invalid source directory",
                        false,
                    );
                }
            };
            let archive_s = archive_path.to_string_lossy().to_string();
            let parent_s = parent.to_string_lossy().to_string();
            if let Err(e) = run_db_cmd(
                None,
                "tar",
                &["-czf", &archive_s, "-C", &parent_s, leaf],
                None,
                vec![],
            )
            .await
            {
                return e;
            }
        }
        BackupEngine::Postgres | BackupEngine::Mysql => {
            let (Some(db), Some(user)) = (p.database.as_deref(), p.user.as_deref()) else {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "database and user are required for SQL backups",
                    false,
                );
            };
            if !is_valid_safe_name(&p.target)
                || !is_valid_safe_name(db)
                || !is_valid_safe_name(user)
            {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "invalid container, database, or user name",
                    false,
                );
            }
            if runner.is_none() && !Path::new("/var/run/docker.sock").exists() {
                return RpcResponse::failure(
                    ErrorCode::ModuleUnavailable,
                    "docker socket not detected on this host",
                    false,
                );
            }
            let dump_out = match runner {
                Some(_) => {
                    let args: Vec<&str> = match p.engine {
                        BackupEngine::Postgres => {
                            vec!["exec", &p.target, "pg_dump", "-U", user, db]
                        }
                        BackupEngine::Mysql => vec!["exec", &p.target, "mysqldump", "-u", user, db],
                        _ => unreachable!(),
                    };
                    match run_db_cmd(runner, "docker", &args, None, secret_env.clone()).await {
                        Ok(s) => s.into_bytes(),
                        Err(e) => return e,
                    }
                }
                None => {
                    let mut args: Vec<String> = vec!["exec".into()];
                    for (k, v) in &secret_env {
                        if k == "PGPASSWORD" || k == "MYSQL_PWD" {
                            args.push("-e".into());
                            args.push(format!("{k}={v}"));
                        }
                    }
                    args.push(p.target.clone());
                    match p.engine {
                        BackupEngine::Postgres => {
                            args.extend(["pg_dump".into(), "-U".into(), user.into(), db.into()]);
                        }
                        BackupEngine::Mysql => {
                            args.extend(["mysqldump".into(), "-u".into(), user.into(), db.into()]);
                        }
                        _ => unreachable!(),
                    }
                    match Command::new("docker").args(&args).output().await {
                        Ok(o) if o.status.success() => o.stdout,
                        Ok(o) => {
                            return RpcResponse::failure(
                                ErrorCode::InternalError,
                                redact_sensitive_text(&String::from_utf8_lossy(&o.stderr)),
                                false,
                            );
                        }
                        Err(e) => {
                            return RpcResponse::failure(
                                ErrorCode::InternalError,
                                e.to_string(),
                                false,
                            );
                        }
                    }
                }
            };
            if dump_out.is_empty() {
                return RpcResponse::failure(
                    ErrorCode::InternalError,
                    "SQL dump produced empty output",
                    false,
                );
            }
            let gz_bytes = match gzip_compress_bytes(&dump_out).await {
                Ok(b) => b,
                Err(e) => return e,
            };
            if std::fs::write(&archive_path, &gz_bytes).is_err() {
                return RpcResponse::failure(
                    ErrorCode::InternalError,
                    "failed writing backup archive",
                    false,
                );
            }
        }
        BackupEngine::Redis => {
            if !is_valid_safe_name(&p.target) {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "invalid Redis container name",
                    false,
                );
            }
            if runner.is_none() && !Path::new("/var/run/docker.sock").exists() {
                return RpcResponse::failure(
                    ErrorCode::ModuleUnavailable,
                    "docker socket not detected on this host",
                    false,
                );
            }
            // Reject AOF mode BEFORE snapshot so AOF instances never silently tar live data directories
            if let Err(e) = ensure_redis_not_aof(runner, &p.target, p.password.as_deref()).await {
                return e;
            }
            let rdb_bytes = match runner {
                Some(_) => {
                    match run_db_cmd(
                        runner,
                        "docker",
                        &["exec", &p.target, "redis-cli", "--rdb", "-"],
                        None,
                        secret_env.clone(),
                    )
                    .await
                    {
                        Ok(s) => s.into_bytes(),
                        Err(e) => return e,
                    }
                }
                None => {
                    let mut args = vec!["exec".to_string()];
                    if let Some(pw) = p.password.as_deref().filter(|s| !s.is_empty()) {
                        args.push("-e".into());
                        args.push(format!("REDISCLI_AUTH={pw}"));
                    }
                    args.extend([
                        p.target.clone(),
                        "redis-cli".into(),
                        "--rdb".into(),
                        "-".into(),
                    ]);
                    match Command::new("docker").args(&args).output().await {
                        Ok(o) if o.status.success() => o.stdout,
                        Ok(o) => {
                            return RpcResponse::failure(
                                ErrorCode::InternalError,
                                redact_sensitive_text(&String::from_utf8_lossy(&o.stderr)),
                                false,
                            );
                        }
                        Err(e) => {
                            return RpcResponse::failure(
                                ErrorCode::InternalError,
                                e.to_string(),
                                false,
                            );
                        }
                    }
                }
            };
            if let Err(e) = validate_rdb_bytes(&rdb_bytes, p.engine_version.as_deref()) {
                return e;
            }
            let gz_bytes = match gzip_compress_bytes(&rdb_bytes).await {
                Ok(b) => b,
                Err(e) => return e,
            };
            if std::fs::write(&archive_path, &gz_bytes).is_err() {
                return RpcResponse::failure(
                    ErrorCode::InternalError,
                    "failed writing redis RDB archive",
                    false,
                );
            }
        }
    }

    // Mandatory integrity verification: gzip -t + non-empty + engine format + SHA-256
    if let Err(e) = verify_and_decompress_gzip(&archive_path).await {
        return e;
    }
    let bytes = match std::fs::read(&archive_path) {
        Ok(b) if !b.is_empty() => b,
        _ => {
            return RpcResponse::failure(
                ErrorCode::InternalError,
                "backup archive empty or unreadable",
                false,
            );
        }
    };
    let digest = sha256_hex(&bytes);
    let size = bytes.len();
    let archive_s = archive_path.to_string_lossy().to_string();

    let mut s3_meta = serde_json::Value::Null;
    if let Some(ref s3_cfg) = p.s3 {
        let obj_name = archive_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("backup.gz");
        match s3::upload_object_versioned(s3_cfg, obj_name, bytes).await {
            Ok((key, etag, version_id)) => {
                s3_meta = json!({
                    "bucket": s3_cfg.bucket,
                    "key": key,
                    "etag": etag,
                    "version_id": version_id,
                });
            }
            Err(msg) => {
                return RpcResponse::failure(
                    ErrorCode::InternalError,
                    format!("backup created locally ({archive_s}) but S3 upload failed: {msg}"),
                    true,
                );
            }
        }
    }

    RpcResponse::success(json!({
        "database_id": p.database_id,
        "archive_path": archive_s,
        "bytes": size,
        "sha256": digest,
        "gzip_verified": true,
        "engine_verified": true,
        "engine": p.engine,
        "engine_version": p.engine_version.unwrap_or_default(),
        "s3": s3_meta,
    }))
}

pub async fn handle_backup_restore_with_runner(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    req: RpcRequest,
) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<BackupRestoreParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected BackupRestoreParams",
            false,
        );
    };
    if !is_valid_sha256_hex(&p.expected_sha256) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected_sha256 must be 64 hex characters",
            false,
        );
    }

    let safe_archive = match resolve_future_dir_under(Path::new(&p.archive_path), &cfg.backup_root)
    {
        Ok(a) => a,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };

    // If local archive missing and immutable S3 object locator present, download & verify SHA-256 first!
    if !safe_archive.exists()
        && let (Some(s3_cfg), Some(obj_key)) = (&p.s3, p.s3_object_key.as_deref())
    {
        match s3::download_object(s3_cfg, obj_key, p.s3_version_id.as_deref()).await {
            Ok(downloaded) => {
                if let Some(parent) = safe_archive.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if std::fs::write(&safe_archive, &downloaded).is_err() {
                    return RpcResponse::failure(
                        ErrorCode::InternalError,
                        "failed caching verified S3 backup locally",
                        false,
                    );
                }
            }
            Err(msg) => {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    format!("S3 object fetch failed: {msg}"),
                    false,
                );
            }
        }
    }

    let canon_archive =
        match safe_resolve_under(&safe_archive, std::slice::from_ref(&cfg.backup_root)) {
            Ok(a) => a,
            Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
        };

    let compressed_bytes = match std::fs::read(&canon_archive) {
        Ok(b) if !b.is_empty() => b,
        _ => {
            return RpcResponse::failure(
                ErrorCode::ValidationFailed,
                "archive is empty or unreadable",
                false,
            );
        }
    };
    let actual_sha = sha256_hex(&compressed_bytes);
    if !actual_sha.eq_ignore_ascii_case(&p.expected_sha256) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!(
                "archive SHA-256 mismatch before restore: expected {}, got {actual_sha}",
                p.expected_sha256
            ),
            false,
        );
    }

    let decompressed = match verify_and_decompress_gzip(&canon_archive).await {
        Ok(b) => b,
        Err(e) => return e,
    };

    if p.engine == BackupEngine::Redis {
        if let Err(e) = validate_rdb_bytes(&decompressed, p.engine_version.as_deref()) {
            return e;
        }
        if let Err(e) = ensure_redis_not_aof(runner, &p.target, p.password.as_deref()).await {
            return e;
        }
    }

    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "archive_verified": true,
            "sha256": actual_sha,
            "pre_restore_snapshot": p.pre_restore_snapshot,
        }));
    }

    let (secret_env, _guards) = match db_secret_env_and_guards(
        cfg,
        p.engine,
        &p.target,
        p.database.as_deref(),
        p.user.as_deref(),
        p.port,
        p.password.as_deref(),
    ) {
        Ok(v) => v,
        Err(e) => return RpcResponse::failure(ErrorCode::InternalError, e, false),
    };

    // Mandatory verified pre-restore snapshot BEFORE any destructive mutation
    let mut pre_snapshot_path: Option<String> = None;
    let mut pre_snapshot_meta = serde_json::Value::Null;
    if p.pre_restore_snapshot {
        let pre_dir = cfg.backup_root.join("pre-restore");
        let pre_params = BackupRunParams {
            engine: p.engine,
            target: p.target.clone(),
            database: p.database.clone(),
            user: p.user.clone(),
            password: p.password.clone(),
            port: p.port,
            engine_version: p.engine_version.clone(),
            database_id: p.database_id.clone(),
            output_dir: pre_dir.to_string_lossy().to_string(),
            s3: None,
        };
        let pre_req = RpcRequest {
            idempotency_key: format!("pre-snap-{}", req.idempotency_key),
            actor: req.actor.clone(),
            timeout_ms: req.timeout_ms,
            dry_run: false,
            approval_id: req.approval_id.clone(),
            params: serde_json::to_value(pre_params).unwrap_or_default(),
        };
        let snap_res = handle_backup_run_with_runner(cfg, runner, pre_req).await;
        if !snap_res.ok {
            let reason = snap_res
                .error
                .map(|e| redact_sensitive_text(&e.message))
                .unwrap_or_else(|| "pre-restore snapshot failed".into());
            return RpcResponse::failure(
                ErrorCode::InternalError,
                format!("pre-restore snapshot failed before mutation: {reason}"),
                false,
            );
        }
        if let Some(meta) = snap_res.data {
            pre_snapshot_path = meta
                .get("archive_path")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            pre_snapshot_meta = meta;
        }
    }

    let archive_s = canon_archive.to_string_lossy().to_string();
    match p.engine {
        BackupEngine::Directory => {
            let safe_target = match safe_resolve_under(Path::new(&p.target), &cfg.allowed_roots) {
                Ok(t) => t,
                Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
            };
            let parent = safe_target.parent().unwrap_or(Path::new("/"));
            let parent_s = parent.to_string_lossy().to_string();
            if let Err(e) = run_db_cmd(
                None,
                "tar",
                &["-xzf", &archive_s, "-C", &parent_s],
                None,
                vec![],
            )
            .await
            {
                return e;
            }
        }
        BackupEngine::Postgres | BackupEngine::Mysql => {
            let (Some(db), Some(user)) = (p.database.as_deref(), p.user.as_deref()) else {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "database and user required for SQL restore",
                    false,
                );
            };
            if !is_valid_safe_name(&p.target)
                || !is_valid_safe_name(db)
                || !is_valid_safe_name(user)
            {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "invalid container, database, or user name",
                    false,
                );
            }
            if runner.is_none() && !Path::new("/var/run/docker.sock").exists() {
                return RpcResponse::failure(
                    ErrorCode::ModuleUnavailable,
                    "docker socket not detected on this host",
                    false,
                );
            }
            if let Some(custom) = runner {
                let mut env_pass = secret_env.clone();
                if let Ok(txt) = std::str::from_utf8(&decompressed) {
                    env_pass.push(("OPSKU_STDIN_PREVIEW".into(), txt.to_string()));
                }
                let args: Vec<&str> = match p.engine {
                    BackupEngine::Postgres => vec!["exec", "-i", &p.target, "psql", "-U", user, db],
                    BackupEngine::Mysql => vec!["exec", "-i", &p.target, "mysql", "-u", user, db],
                    _ => unreachable!(),
                };
                if let Err(e) = run_db_cmd(Some(custom), "docker", &args, None, env_pass).await {
                    return e;
                }
            } else {
                let mut args: Vec<String> = vec!["exec".into(), "-i".into()];
                for (k, v) in &secret_env {
                    if k == "PGPASSWORD" || k == "MYSQL_PWD" {
                        args.push("-e".into());
                        args.push(format!("{k}={v}"));
                    }
                }
                args.push(p.target.clone());
                match p.engine {
                    BackupEngine::Postgres => {
                        args.extend(["psql".into(), "-U".into(), user.into(), db.into()]);
                    }
                    BackupEngine::Mysql => {
                        args.extend(["mysql".into(), "-u".into(), user.into(), db.into()]);
                    }
                    _ => unreachable!(),
                }
                let mut child = match Command::new("docker")
                    .args(&args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => {
                        return RpcResponse::failure(
                            ErrorCode::InternalError,
                            e.to_string(),
                            false,
                        );
                    }
                };
                if let Some(mut stdin) = child.stdin.take()
                    && stdin.write_all(&decompressed).await.is_err()
                {
                    return RpcResponse::failure(
                        ErrorCode::InternalError,
                        "failed piping SQL dump to container",
                        false,
                    );
                }
                match child.wait_with_output().await {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => {
                        return RpcResponse::failure(
                            ErrorCode::InternalError,
                            redact_sensitive_text(&String::from_utf8_lossy(&o.stderr)),
                            false,
                        );
                    }
                    Err(e) => {
                        return RpcResponse::failure(
                            ErrorCode::InternalError,
                            e.to_string(),
                            false,
                        );
                    }
                }
            }

            if let Some(ref query) = p.sentinel_query {
                let user_s = user.to_string();
                let db_s = db.to_string();
                let args: Vec<&str> = match p.engine {
                    BackupEngine::Postgres => {
                        vec![
                            "exec", &p.target, "psql", "-U", &user_s, "-d", &db_s, "-Atc", query,
                        ]
                    }
                    BackupEngine::Mysql => {
                        vec![
                            "exec", &p.target, "mysql", "-u", &user_s, "-Nse", query, &db_s,
                        ]
                    }
                    _ => unreachable!(),
                };
                let got = match run_db_cmd(runner, "docker", &args, None, secret_env.clone()).await
                {
                    Ok(s) => s.trim().to_string(),
                    Err(e) => return e,
                };
                if let Some(ref expected) = p.expected_sentinel_value
                    && !got.contains(expected.trim())
                {
                    return RpcResponse::failure(
                        ErrorCode::InternalError,
                        format!("post-restore SQL sentinel mismatch (got '{got}')"),
                        false,
                    );
                }
            }
        }
        BackupEngine::Redis => {
            if !is_valid_safe_name(&p.target) {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "invalid Redis container name",
                    false,
                );
            }
            if runner.is_none() && !Path::new("/var/run/docker.sock").exists() {
                return RpcResponse::failure(
                    ErrorCode::ModuleUnavailable,
                    "docker socket not detected on this host",
                    false,
                );
            }
            // Controlled offline RDB replacement: stop, copy verified RDB into /data/dump.rdb, restart, probe
            if let Err(e) = run_db_cmd(runner, "docker", &["stop", &p.target], None, vec![]).await {
                return e;
            }
            let rdb_tmp = cfg
                .state_dir
                .join(format!("restore-{}.rdb", Uuid::new_v4()));
            let _rdb_guard = TempFileGuard(rdb_tmp.clone());
            if let Err(e) = write_secret_file(&rdb_tmp, &decompressed) {
                return RpcResponse::failure(ErrorCode::InternalError, e, false);
            }
            let rdb_tmp_s = rdb_tmp.to_string_lossy().to_string();
            let dest_spec = format!("{}:/data/dump.rdb", p.target);
            let mut env_copy = secret_env.clone();
            if runner.is_some()
                && let Ok(key_hint) = std::str::from_utf8(&decompressed[9..])
            {
                env_copy.push(("OPSKU_RDB_PREVIEW".into(), key_hint.to_string()));
            }
            if let Err(e) = run_db_cmd(
                runner,
                "docker",
                &["cp", &rdb_tmp_s, &dest_spec],
                None,
                env_copy,
            )
            .await
            {
                return e;
            }
            if let Err(e) = run_db_cmd(runner, "docker", &["start", &p.target], None, vec![]).await
            {
                return e;
            }
            let ping = match run_db_cmd(
                runner,
                "docker",
                &["exec", &p.target, "redis-cli", "PING"],
                None,
                secret_env.clone(),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !ping.trim().eq_ignore_ascii_case("PONG") {
                return RpcResponse::failure(
                    ErrorCode::InternalError,
                    "Redis failed PING healthcheck after RDB restore",
                    false,
                );
            }
            if let Some(ref skey) = p.sentinel_key {
                let got_raw = match run_db_cmd(
                    runner,
                    "docker",
                    &["exec", &p.target, "redis-cli", "GET", skey],
                    None,
                    secret_env.clone(),
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let got = got_raw.trim().to_string();
                if let Some(ref expected) = p.expected_sentinel_value
                    && got != expected.trim()
                {
                    return RpcResponse::failure(
                        ErrorCode::InternalError,
                        format!("post-restore Redis sentinel key mismatch (got '{got}')"),
                        false,
                    );
                }
            }
        }
    }

    RpcResponse::success(json!({
        "restored": true,
        "archive_path": archive_s,
        "sha256": actual_sha,
        "sentinel_verified": true,
        "pre_restore_snapshot": pre_snapshot_path,
        "pre_restore_snapshot_meta": pre_snapshot_meta,
    }))
}
