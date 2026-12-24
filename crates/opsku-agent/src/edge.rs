use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

use chrono::Utc;
use opsku_protocol::{
    EdgeRouteEntry, EdgeRouteRemoveParams, EdgeRouteSyncParams, ErrorCode, FwAllowTempParams,
    FwObserveParams, FwRevokeParams, RpcRequest, RpcResponse, is_valid_safe_name,
    render_nft_whitelist_rules,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::process::Command;

use crate::{
    AgentConfig, Capability, deploy::CmdRunnerFn, resolve_future_dir_under, safe_resolve_under,
};

const PROTECTED_PORTS: &[u16] = &[22, 80, 443, 3000, 8090];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalFwLease {
    pub rule_name: String,
    pub iface: String,
    pub dest_ip: String,
    pub port: u16,
    pub source_ips: Vec<String>,
    pub ttl_secs: u64,
    pub expires_at_unix: i64,
    pub applied_at_unix: i64,
}

pub fn is_safe_edge_hostname(raw: &str) -> bool {
    let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 || !h.contains('.') {
        return false;
    }
    if h == "a3ntech.id"
        || h.ends_with(".a3ntech.id")
        || h == "busyratech.web.id"
        || h.ends_with(".busyratech.web.id")
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
    {
        return false;
    }
    h.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn write_mode_file(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create dir failed: {e}"))?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err("refusing symlink config/lease target".into());
    }
    std::fs::write(path, content).map_err(|e| format!("write file failed: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("set permissions failed: {e}"))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

async fn run_edge_cmd(
    runner: Option<&CmdRunnerFn>,
    bin: &str,
    args: &[&str],
) -> Result<String, RpcResponse> {
    let arg_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    if let Some(custom) = runner {
        return custom(bin.to_string(), arg_vec, None, Vec::new()).await;
    }
    let out = Command::new(bin)
        .args(&arg_vec)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let msg = if stderr.is_empty() { stdout } else { stderr };
        return Err(RpcResponse::failure(ErrorCode::InternalError, msg, false));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn find_binary(candidates: &[&str]) -> Option<&'static str> {
    for &c in candidates {
        if Path::new(c).exists() {
            return Some(match c {
                "/usr/sbin/nft" => "/usr/sbin/nft",
                "/sbin/nft" => "/sbin/nft",
                "/usr/bin/caddy" => "/usr/bin/caddy",
                "/usr/local/bin/caddy" => "/usr/local/bin/caddy",
                "/opt/homebrew/bin/caddy" => "/opt/homebrew/bin/caddy",
                "/usr/bin/cloudflared" => "/usr/bin/cloudflared",
                "/usr/local/bin/cloudflared" => "/usr/local/bin/cloudflared",
                "/opt/homebrew/bin/cloudflared" => "/opt/homebrew/bin/cloudflared",
                _ => unreachable!(),
            });
        }
    }
    None
}

fn nft_bin_or_err(runner: Option<&CmdRunnerFn>) -> Result<&'static str, RpcResponse> {
    if runner.is_some() {
        return Ok("nft");
    }
    find_binary(&["/usr/sbin/nft", "/sbin/nft"]).ok_or_else(|| {
        RpcResponse::failure(
            ErrorCode::ModuleUnavailable,
            "nftables binary not detected on this host",
            false,
        )
    })
}

fn caddy_bin_or_err(runner: Option<&CmdRunnerFn>) -> Result<&'static str, RpcResponse> {
    if runner.is_some() {
        return Ok("caddy");
    }
    find_binary(&[
        "/usr/bin/caddy",
        "/usr/local/bin/caddy",
        "/opt/homebrew/bin/caddy",
    ])
    .ok_or_else(|| {
        RpcResponse::failure(
            ErrorCode::ModuleUnavailable,
            "unsupported: caddy binary not installed on this node",
            false,
        )
    })
}

fn cloudflared_bin_or_err(runner: Option<&CmdRunnerFn>) -> Result<&'static str, RpcResponse> {
    if runner.is_some() {
        return Ok("cloudflared");
    }
    find_binary(&[
        "/usr/bin/cloudflared",
        "/usr/local/bin/cloudflared",
        "/opt/homebrew/bin/cloudflared",
    ])
    .ok_or_else(|| {
        RpcResponse::failure(
            ErrorCode::ModuleUnavailable,
            "unsupported: cloudflared binary not installed on this node",
            false,
        )
    })
}

fn resolve_managed_dir(
    cfg: &AgentConfig,
    explicit: Option<&str>,
    default_sys_dir: &str,
    state_sub: &str,
) -> Result<PathBuf, String> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = Path::new(raw);
        if p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err("managed edge path must not contain traversal".into());
        }
        return if p.exists() {
            safe_resolve_under(p, &cfg.allowed_roots)
        } else {
            let Some(root) = cfg.allowed_roots.iter().find(|r| p.starts_with(r)) else {
                return Err(format!(
                    "path '{}' is outside configured allowed roots",
                    raw
                ));
            };
            resolve_future_dir_under(p, root)
        };
    }
    let sys_path = Path::new(default_sys_dir);
    if cfg.allowed_roots.iter().any(|r| sys_path.starts_with(r)) {
        return Ok(sys_path.to_path_buf());
    }
    Ok(cfg.state_dir.join("edge").join(state_sub))
}

fn render_caddyfile(routes: &[EdgeRouteEntry]) -> String {
    let mut out = String::from("# Managed by OpsKu edge adapter — do not edit manually\n");
    for r in routes {
        let host = r.hostname.trim().to_ascii_lowercase();
        out.push_str(&format!(
            "{host} {{\n    reverse_proxy 127.0.0.1:{}\n}}\n\n",
            r.target_port
        ));
    }
    out
}

fn render_cloudflared_yaml(tunnel_id: Option<&str>, routes: &[EdgeRouteEntry]) -> String {
    let tid = tunnel_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("opsku-local");
    let mut out = format!("# Managed by OpsKu edge adapter\ntunnel: {tid}\ningress:\n");
    for r in routes {
        let host = r.hostname.trim().to_ascii_lowercase();
        out.push_str(&format!(
            "  - hostname: {host}\n    service: http://127.0.0.1:{}\n",
            r.target_port
        ));
    }
    out.push_str("  - service: http_status:404\n");
    out
}

fn collect_effective_routes(
    existing: &[EdgeRouteEntry],
    target_host: &str,
    add_port: Option<u16>,
) -> Vec<EdgeRouteEntry> {
    let norm = target_host.trim().to_ascii_lowercase();
    let mut list: Vec<EdgeRouteEntry> = existing
        .iter()
        .filter(|r| !r.hostname.trim().eq_ignore_ascii_case(&norm))
        .cloned()
        .collect();
    if let Some(port) = add_port {
        list.push(EdgeRouteEntry {
            hostname: norm,
            target_port: port,
            revision: 1,
        });
    }
    list.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    list
}

pub async fn handle_edge_route_sync(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    req: RpcRequest,
) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<EdgeRouteSyncParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected EdgeRouteSyncParams",
            false,
        );
    };
    let hostname = p.hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if !is_safe_edge_hostname(&hostname) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "hostname is reserved or invalid",
            false,
        );
    }
    if p.target_port == 0 || PROTECTED_PORTS.contains(&p.target_port) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "target_port cannot target reserved control/SSH ports",
            false,
        );
    }
    if p.provider == "cloudflare_remote" {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "cloudflare_remote must use isolated core provider adapter, never agent files",
            false,
        );
    }
    if !matches!(p.provider.as_str(), "caddy" | "cloudflare_local") {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "provider must be caddy or cloudflare_local",
            false,
        );
    }

    let eff_routes = collect_effective_routes(&p.routes, &hostname, Some(p.target_port));
    for r in &eff_routes {
        if !is_safe_edge_hostname(&r.hostname) {
            return RpcResponse::failure(
                ErrorCode::ValidationFailed,
                format!("invalid or reserved route hostname: {}", r.hostname),
                false,
            );
        }
    }

    if p.provider == "caddy" {
        let caddy_bin = match caddy_bin_or_err(runner) {
            Ok(b) => b,
            Err(e) => return e,
        };
        let dir =
            match resolve_managed_dir(cfg, p.caddy_dir.as_deref(), "/etc/caddy/conf.d", "caddy") {
                Ok(d) => d,
                Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
            };
        let target_path = dir.join("opsku-managed.caddy");
        let tmp_path = dir.join("opsku-managed.caddy.candidate");
        let rendered = render_caddyfile(&eff_routes);
        if req.dry_run {
            return RpcResponse::success(json!({
                "dry_run": true,
                "provider": "caddy",
                "config_path": target_path.to_string_lossy(),
                "candidate": rendered,
            }));
        }

        let prev_bytes = std::fs::read(&target_path).ok();
        if let Err(e) = write_mode_file(&tmp_path, rendered.as_bytes(), 0o644) {
            return RpcResponse::failure(ErrorCode::InternalError, e, false);
        }
        let tmp_s = tmp_path.to_string_lossy().to_string();
        if let Err(e) = run_edge_cmd(
            runner,
            caddy_bin,
            &["validate", "--config", &tmp_s, "--adapter", "caddyfile"],
        )
        .await
        {
            let _ = std::fs::remove_file(&tmp_path);
            return RpcResponse::failure(
                ErrorCode::ValidationFailed,
                format!(
                    "caddy candidate validation failed: {}",
                    e.error.map(|er| er.message).unwrap_or_default()
                ),
                false,
            );
        }
        if let Err(e) = std::fs::rename(&tmp_path, &target_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false);
        }
        let target_s = target_path.to_string_lossy().to_string();
        let reload_res = run_edge_cmd(
            runner,
            caddy_bin,
            &["reload", "--config", &target_s, "--adapter", "caddyfile"],
        )
        .await;
        let verify_res = if reload_res.is_ok() {
            run_edge_cmd(
                runner,
                caddy_bin,
                &["adapt", "--config", &target_s, "--adapter", "caddyfile"],
            )
            .await
        } else {
            Err(RpcResponse::failure(
                ErrorCode::InternalError,
                "reload failed",
                false,
            ))
        };

        let verified = matches!(&verify_res, Ok(adapted) if adapted.contains(&hostname));
        if reload_res.is_err() || !verified {
            // Atomic rollback on reload or state mismatch
            if let Some(prev) = prev_bytes {
                let _ = write_mode_file(&target_path, &prev, 0o644);
                let _ = run_edge_cmd(
                    runner,
                    caddy_bin,
                    &["reload", "--config", &target_s, "--adapter", "caddyfile"],
                )
                .await;
            } else {
                let _ = std::fs::remove_file(&target_path);
            }
            return RpcResponse::failure(
                ErrorCode::RollbackTriggered,
                "caddy reload or effective route verification failed; reverted to previous config",
                false,
            );
        }

        return RpcResponse::success(json!({
            "provider": "caddy",
            "hostname": hostname,
            "observed": "active",
            "config_path": target_s,
            "routes_count": eff_routes.len(),
        }));
    }

    // cloudflare_local
    let cf_bin = match cloudflared_bin_or_err(runner) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let dir = match resolve_managed_dir(
        cfg,
        p.cloudflared_config
            .as_deref()
            .and_then(|s| Path::new(s).parent().map(|p| p.to_str().unwrap_or(""))),
        "/etc/cloudflared",
        "cloudflared",
    ) {
        Ok(d) => d,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let target_path = if let Some(ref raw) = p.cloudflared_config {
        let name = Path::new(raw)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("opsku-tunnel.yml");
        dir.join(name)
    } else {
        dir.join("opsku-tunnel.yml")
    };
    let tmp_path = target_path.with_extension("yml.candidate");
    let rendered = render_cloudflared_yaml(p.tunnel_id.as_deref(), &eff_routes);
    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "provider": "cloudflare_local",
            "config_path": target_path.to_string_lossy(),
            "candidate": rendered,
        }));
    }

    let prev_bytes = std::fs::read(&target_path).ok();
    if let Err(e) = write_mode_file(&tmp_path, rendered.as_bytes(), 0o600) {
        return RpcResponse::failure(ErrorCode::InternalError, e, false);
    }
    let tmp_s = tmp_path.to_string_lossy().to_string();
    if let Err(e) = run_edge_cmd(
        runner,
        cf_bin,
        &["tunnel", "ingress", "validate", "--config", &tmp_s],
    )
    .await
    {
        let _ = std::fs::remove_file(&tmp_path);
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!(
                "cloudflared candidate validation failed: {}",
                e.error.map(|er| er.message).unwrap_or_default()
            ),
            false,
        );
    }
    if let Err(e) = std::fs::rename(&tmp_path, &target_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false);
    }
    let target_s = target_path.to_string_lossy().to_string();
    let url_probe = format!("https://{hostname}/");
    if run_edge_cmd(
        runner,
        cf_bin,
        &[
            "tunnel", "ingress", "rule", &url_probe, "--config", &target_s,
        ],
    )
    .await
    .is_err()
    {
        if let Some(prev) = prev_bytes {
            let _ = write_mode_file(&target_path, &prev, 0o600);
        } else {
            let _ = std::fs::remove_file(&target_path);
        }
        return RpcResponse::failure(
            ErrorCode::RollbackTriggered,
            "cloudflared route verification failed; reverted to previous tunnel config",
            false,
        );
    }

    RpcResponse::success(json!({
        "provider": "cloudflare_local",
        "hostname": hostname,
        "observed": "active",
        "config_path": target_s,
        "routes_count": eff_routes.len(),
    }))
}

pub async fn handle_edge_route_remove(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    req: RpcRequest,
) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<EdgeRouteRemoveParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected EdgeRouteRemoveParams",
            false,
        );
    };
    let hostname = p.hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.provider == "cloudflare_remote" {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "cloudflare_remote must use isolated core provider adapter",
            false,
        );
    }
    if !matches!(p.provider.as_str(), "caddy" | "cloudflare_local") {
        return RpcResponse::failure(ErrorCode::ValidationFailed, "invalid edge provider", false);
    }

    let remaining = collect_effective_routes(&p.remaining_routes, &hostname, None);
    if p.provider == "caddy" {
        let caddy_bin = match caddy_bin_or_err(runner) {
            Ok(b) => b,
            Err(e) => return e,
        };
        let dir =
            match resolve_managed_dir(cfg, p.caddy_dir.as_deref(), "/etc/caddy/conf.d", "caddy") {
                Ok(d) => d,
                Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
            };
        let target_path = dir.join("opsku-managed.caddy");
        let tmp_path = dir.join("opsku-managed.caddy.candidate");
        let rendered = render_caddyfile(&remaining);
        if req.dry_run {
            return RpcResponse::success(json!({
                "dry_run": true,
                "provider": "caddy",
                "removed_hostname": hostname,
            }));
        }
        let prev_bytes = std::fs::read(&target_path).ok();
        if let Err(e) = write_mode_file(&tmp_path, rendered.as_bytes(), 0o644) {
            return RpcResponse::failure(ErrorCode::InternalError, e, false);
        }
        let tmp_s = tmp_path.to_string_lossy().to_string();
        if let Err(e) = run_edge_cmd(
            runner,
            caddy_bin,
            &["validate", "--config", &tmp_s, "--adapter", "caddyfile"],
        )
        .await
        {
            let _ = std::fs::remove_file(&tmp_path);
            return e;
        }
        if let Err(e) = std::fs::rename(&tmp_path, &target_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false);
        }
        let target_s = target_path.to_string_lossy().to_string();
        let reload_res = run_edge_cmd(
            runner,
            caddy_bin,
            &["reload", "--config", &target_s, "--adapter", "caddyfile"],
        )
        .await;
        let verify_res = if reload_res.is_ok() {
            run_edge_cmd(
                runner,
                caddy_bin,
                &["adapt", "--config", &target_s, "--adapter", "caddyfile"],
            )
            .await
        } else {
            Err(RpcResponse::failure(
                ErrorCode::InternalError,
                "reload failed",
                false,
            ))
        };

        let cleanly_removed = matches!(&verify_res, Ok(adapted) if !adapted.contains(&hostname));
        if reload_res.is_err() || !cleanly_removed {
            if let Some(prev) = prev_bytes {
                let _ = write_mode_file(&target_path, &prev, 0o644);
            }
            return RpcResponse::failure(
                ErrorCode::InternalError,
                "caddy route removal failed confirmation; tombstone preserved",
                true,
            );
        }
        return RpcResponse::success(json!({
            "provider": "caddy",
            "hostname": hostname,
            "removed": true,
            "observed": "deleted",
        }));
    }

    // cloudflare_local removal
    let cf_bin = match cloudflared_bin_or_err(runner) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let dir = match resolve_managed_dir(
        cfg,
        p.cloudflared_config
            .as_deref()
            .and_then(|s| Path::new(s).parent().map(|p| p.to_str().unwrap_or(""))),
        "/etc/cloudflared",
        "cloudflared",
    ) {
        Ok(d) => d,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let target_path = if let Some(ref raw) = p.cloudflared_config {
        let name = Path::new(raw)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("opsku-tunnel.yml");
        dir.join(name)
    } else {
        dir.join("opsku-tunnel.yml")
    };
    let tmp_path = target_path.with_extension("yml.candidate");
    let rendered = render_cloudflared_yaml(p.tunnel_id.as_deref(), &remaining);
    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "provider": "cloudflare_local",
            "removed_hostname": hostname,
        }));
    }
    let prev_bytes = std::fs::read(&target_path).ok();
    if let Err(e) = write_mode_file(&tmp_path, rendered.as_bytes(), 0o600) {
        return RpcResponse::failure(ErrorCode::InternalError, e, false);
    }
    let tmp_s = tmp_path.to_string_lossy().to_string();
    if let Err(e) = run_edge_cmd(
        runner,
        cf_bin,
        &["tunnel", "ingress", "validate", "--config", &tmp_s],
    )
    .await
    {
        let _ = std::fs::remove_file(&tmp_path);
        return e;
    }
    if let Err(e) = std::fs::rename(&tmp_path, &target_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false);
    }
    let target_s = target_path.to_string_lossy().to_string();
    // Validate remaining ingress config does not match removed hostname
    if let Err(e) = run_edge_cmd(
        runner,
        cf_bin,
        &["tunnel", "ingress", "validate", "--config", &target_s],
    )
    .await
    {
        if let Some(prev) = prev_bytes {
            let _ = write_mode_file(&target_path, &prev, 0o600);
        }
        return e;
    }
    if rendered.contains(&format!("hostname: {hostname}\n")) {
        return RpcResponse::failure(
            ErrorCode::InternalError,
            "cloudflared removal verification failed",
            true,
        );
    }

    RpcResponse::success(json!({
        "provider": "cloudflare_local",
        "hostname": hostname,
        "removed": true,
        "observed": "deleted",
    }))
}

fn leases_dir(cfg: &AgentConfig) -> PathBuf {
    cfg.state_dir.join("fw-leases")
}

fn load_all_local_leases(cfg: &AgentConfig) -> Vec<LocalFwLease> {
    let dir = leases_dir(cfg);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in entries.flatten() {
        let path = ent.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(lease) = serde_json::from_str::<LocalFwLease>(&raw)
        {
            out.push(lease);
        }
    }
    out
}

fn render_managed_baseline_ruleset(leases: &[LocalFwLease]) -> String {
    let mut out = String::from(
        "table inet opsku_baseline {\n    chain ingress {\n        type filter hook prerouting priority -110; policy accept;\n",
    );
    for l in leases {
        let sources = l.source_ips.join(", ");
        out.push_str(&format!(
            "        iifname \"{}\" ip daddr {} tcp dport {} ip saddr {{ {sources} }} counter accept comment \"opsku permit:{}\"\n",
            l.iface, l.dest_ip, l.port, l.rule_name
        ));
    }
    // Always keep persistent baseline deny rules AFTER timed permits, NEVER delete them on lease expiry!
    let mut ports_seen = Vec::new();
    for l in leases {
        if ports_seen.contains(&l.port) {
            continue;
        }
        ports_seen.push(l.port);
        out.push_str(&format!(
            "        iifname \"{}\" ip daddr {} tcp dport {} counter drop comment \"opsku deny:{}\"\n",
            l.iface, l.dest_ip, l.port, l.port
        ));
        out.push_str(&format!(
            "        iifname \"{}\" meta nfproto ipv6 tcp dport {} counter drop comment \"opsku deny6:{}\"\n",
            l.iface, l.port, l.port
        ));
    }
    out.push_str("    }\n}\n");
    out
}

fn save_port_baseline_marker(cfg: &AgentConfig, lease: &LocalFwLease) {
    let p = leases_dir(cfg).join(format!("baseline-{}.meta", lease.port));
    let _ = write_mode_file(
        &p,
        serde_json::to_string(lease).unwrap_or_default().as_bytes(),
        0o600,
    );
}

fn load_baseline_ports(cfg: &AgentConfig) -> Vec<LocalFwLease> {
    let dir = leases_dir(cfg);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in entries.flatten() {
        let path = ent.path();
        if path.extension().and_then(|e| e.to_str()) != Some("meta") {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(l) = serde_json::from_str::<LocalFwLease>(&raw)
        {
            out.push(l);
        }
    }
    out
}

async fn apply_nft_ruleset_for_leases(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    nft_bin: &str,
) -> Result<(), RpcResponse> {
    let active_leases = load_all_local_leases(cfg);
    let baseline_ports = load_baseline_ports(cfg);
    let mut combined_for_deny: Vec<LocalFwLease> = active_leases.clone();
    for b in baseline_ports {
        if !combined_for_deny.iter().any(|l| l.port == b.port) {
            combined_for_deny.push(LocalFwLease {
                source_ips: Vec::new(),
                ..b
            });
        }
    }

    let mut script = String::from(
        "table inet opsku_baseline {\n    chain ingress {\n        type filter hook prerouting priority -110; policy accept;\n",
    );
    for l in &active_leases {
        let sources = l.source_ips.join(", ");
        script.push_str(&format!(
            "        iifname \"{}\" ip daddr {} tcp dport {} ip saddr {{ {sources} }} counter accept comment \"opsku permit:{}\"\n",
            l.iface, l.dest_ip, l.port, l.rule_name
        ));
    }
    let mut seen_ports = Vec::new();
    for b in &combined_for_deny {
        if seen_ports.contains(&b.port) {
            continue;
        }
        seen_ports.push(b.port);
        script.push_str(&format!(
            "        iifname \"{}\" ip daddr {} tcp dport {} counter drop comment \"opsku deny:{}\"\n",
            b.iface, b.dest_ip, b.port, b.port
        ));
        script.push_str(&format!(
            "        iifname \"{}\" meta nfproto ipv6 tcp dport {} counter drop comment \"opsku deny6:{}\"\n",
            b.iface, b.port, b.port
        ));
    }
    script.push_str("    }\n}\n");

    let script_path = cfg.state_dir.join("opsku_baseline.nft");
    if let Err(e) = write_mode_file(&script_path, script.as_bytes(), 0o600) {
        return Err(RpcResponse::failure(ErrorCode::InternalError, e, false));
    }
    let script_s = script_path.to_string_lossy().to_string();
    run_edge_cmd(runner, nft_bin, &["--check", "--file", &script_s]).await?;
    let _ = run_edge_cmd(
        runner,
        nft_bin,
        &["flush", "chain", "inet", "opsku_baseline", "ingress"],
    )
    .await;
    run_edge_cmd(runner, nft_bin, &["--file", &script_s]).await?;
    let _ = render_managed_baseline_ruleset;
    Ok(())
}

pub async fn handle_fw_allow_temp_with_runner(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    req: RpcRequest,
) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<FwAllowTempParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected FwAllowTempParams",
            false,
        );
    };
    let rules = match render_nft_whitelist_rules(&p) {
        Ok(r) => r,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    if PROTECTED_PORTS.contains(&p.port) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!("port {} is a protected node/edge port", p.port),
            false,
        );
    }
    let now_unix = Utc::now().timestamp();
    let ttl_secs = p.ttl_secs.clamp(60, 86_400);
    let expires_at_unix = p.expires_at_unix.unwrap_or(now_unix + ttl_secs as i64);
    let expires_at = chrono::DateTime::<Utc>::from_timestamp(expires_at_unix, 0)
        .unwrap_or_else(|| Utc::now() + chrono::Duration::seconds(ttl_secs as i64))
        .to_rfc3339();
    let table_name = format!("opsku_fw_{}", p.rule_name.replace('-', "_"));

    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "table": table_name,
            "ttl_secs": ttl_secs,
            "expires_at": expires_at,
            "expires_at_unix": expires_at_unix,
            "nft_rules": rules,
        }));
    }

    let nft_bin = match nft_bin_or_err(runner) {
        Ok(b) => b,
        Err(e) => return e,
    };

    let lease = LocalFwLease {
        rule_name: p.rule_name.clone(),
        iface: p.iface.clone(),
        dest_ip: p.dest_ip.clone(),
        port: p.port,
        source_ips: p.source_ips.clone(),
        ttl_secs,
        expires_at_unix,
        applied_at_unix: now_unix,
    };
    save_port_baseline_marker(cfg, &lease);
    let lease_file = leases_dir(cfg).join(format!("{}.json", p.rule_name));
    if let Err(e) = write_mode_file(
        &lease_file,
        serde_json::to_string(&lease).unwrap_or_default().as_bytes(),
        0o600,
    ) {
        return RpcResponse::failure(ErrorCode::InternalError, e, false);
    }

    if let Err(e) = apply_nft_ruleset_for_leases(cfg, runner, nft_bin).await {
        let _ = std::fs::remove_file(&lease_file);
        return e;
    }

    // Autonomous in-process expiry even if Core WS disconnects immediately
    let cfg_clone = cfg.clone();
    let runner_clone = runner.cloned();
    let rname = p.rule_name.clone();
    let wait_secs = u64::try_from((expires_at_unix - now_unix).max(1)).unwrap_or(ttl_secs);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(wait_secs)).await;
        let _ = expire_or_revoke_local_lease(&cfg_clone, runner_clone.as_ref(), &rname).await;
    });

    RpcResponse::success(json!({
        "table": "opsku_baseline",
        "rule_name": p.rule_name,
        "ttl_secs": ttl_secs,
        "expires_at": expires_at,
        "expires_at_unix": expires_at_unix,
        "applied": true,
    }))
}

async fn expire_or_revoke_local_lease(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    rule_name: &str,
) -> Result<(bool, bool), RpcResponse> {
    let nft_bin = nft_bin_or_err(runner)?;
    let lease_file = leases_dir(cfg).join(format!("{rule_name}.json"));
    let backup = std::fs::read(&lease_file).ok();
    let port_hint = backup
        .as_deref()
        .and_then(|b| serde_json::from_slice::<LocalFwLease>(b).ok())
        .map(|l| l.port);
    if lease_file.exists() {
        let _ = std::fs::remove_file(&lease_file);
    }
    if let Err(e) = apply_nft_ruleset_for_leases(cfg, runner, nft_bin).await {
        if let Some(prev) = backup {
            let _ = write_mode_file(&lease_file, &prev, 0o600);
        }
        return Err(e);
    }
    // Verify independently via `nft list table inet opsku_baseline` before declaring removed!
    let listed = run_edge_cmd(
        runner,
        nft_bin,
        &["list", "table", "inet", "opsku_baseline"],
    )
    .await?;
    let permit_exists = listed.contains(&format!("opsku permit:{rule_name}"));
    let baseline_denies = if let Some(p) = port_hint {
        listed.contains(&format!("opsku deny:{p}")) && listed.contains("counter drop")
    } else {
        listed.contains("opsku deny:") && listed.contains("counter drop")
    };
    Ok((!permit_exists, baseline_denies))
}

pub async fn handle_fw_revoke_with_runner(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    req: RpcRequest,
) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<FwRevokeParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected FwRevokeParams",
            false,
        );
    };
    if !is_valid_safe_name(&p.rule_name) || p.rule_name.contains('.') || p.rule_name.contains('@') {
        return RpcResponse::failure(ErrorCode::ValidationFailed, "invalid rule_name", false);
    }
    let table_name = format!("opsku_fw_{}", p.rule_name.replace('-', "_"));
    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "would_delete_table": table_name,
            "rule_name": p.rule_name,
        }));
    }

    match expire_or_revoke_local_lease(cfg, runner, &p.rule_name).await {
        Ok((removed, baseline_denies)) => {
            if !removed || !baseline_denies {
                return RpcResponse::failure(
                    ErrorCode::InternalError,
                    "firewall revoke confirmation failed: permit still present or baseline deny missing",
                    true,
                );
            }
            RpcResponse::success(json!({
                "table": "opsku_baseline",
                "rule_name": p.rule_name,
                "revoked": true,
                "permit_exists": false,
                "baseline_denies": true,
            }))
        }
        Err(e) => e,
    }
}

pub async fn handle_fw_observe_with_runner(
    cfg: &AgentConfig,
    runner: Option<&CmdRunnerFn>,
    req: RpcRequest,
) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Observe) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let p = serde_json::from_value::<FwObserveParams>(req.params).unwrap_or_default();
    let nft_bin = match nft_bin_or_err(runner) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let listed = match run_edge_cmd(
        runner,
        nft_bin,
        &["list", "table", "inet", "opsku_baseline"],
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return e,
    };
    let permit_exists = p
        .rule_name
        .as_deref()
        .map(|rn| listed.contains(&format!("opsku permit:{rn}")))
        .unwrap_or_else(|| listed.contains("opsku permit:"));
    let baseline_denies = if let Some(port) = p.port {
        listed.contains(&format!("opsku deny:{port}")) && listed.contains("counter drop")
    } else {
        listed.contains("opsku deny:") && listed.contains("counter drop")
    };
    let active_leases: Vec<String> = load_all_local_leases(cfg)
        .into_iter()
        .map(|l| l.rule_name)
        .collect();

    RpcResponse::success(json!({
        "observed": true,
        "rule_name": p.rule_name,
        "port": p.port,
        "permit_exists": permit_exists,
        "baseline_denies": baseline_denies,
        "active_leases": active_leases,
    }))
}

/// Autonomous local lease reaper invoked on agent startup and periodic ticks (works offline).
pub async fn reconcile_expired_leases(cfg: &AgentConfig, runner: Option<&CmdRunnerFn>) -> usize {
    let now_unix = Utc::now().timestamp();
    let leases = load_all_local_leases(cfg);
    let mut expired_count = 0usize;
    for l in leases {
        if now_unix >= l.expires_at_unix
            && expire_or_revoke_local_lease(cfg, runner, &l.rule_name)
                .await
                .is_ok_and(|(removed, baseline)| removed && baseline)
        {
            expired_count += 1;
        }
    }
    expired_count
}
