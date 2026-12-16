use crate::auth::{AuthContext, AuthError, AuthKind, role_rank};
use opsku_protocol::{is_destructive_rpc, sha256_hex};
use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetKind {
    Fleet,
    Node,
    BackupSchedule,
    Approval,
    Audit,
    Operations,
    Secret,
    UserManagement,
    Project,
    Stack,
    Database,
    EdgeDomain,
    FirewallRule,
    AlertRule,
}

#[derive(Debug, Clone)]
pub struct Target {
    pub kind: TargetKind,
    pub id: Option<String>,
    pub node_id: Option<String>,
    pub env: Option<String>,
    pub revision: i64,
}

#[derive(Debug, Clone)]
pub enum Action {
    ReadNodes,
    ReadMetrics,
    ComposeLint,
    ReadLogs,
    ReadBackups,
    CreateNode,
    RevokeNode,
    DispatchRpc {
        method: String,
        params: Value,
        dry_run: bool,
    },
    OpenTerminal,
    CreateBackupSchedule,
    ManageApprovals,
    ReadAudit,
    ReadOperations,
    RevealSecret,
    ManageUsers,
    ReadProjects,
    WriteProject,
    ReadStacks,
    WriteStack,
    RotateWebhook,
    ReadDeployments,
    DryRunStack,
    WriteDatabase,
    ReadEdge,
    WriteEdge,
    ReadFirewall,
    WriteFirewall,
    ReadAlerts,
    WriteAlerts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    RequireProdApproval,
}

pub fn is_read_rpc(method: &str) -> bool {
    matches!(
        method,
        "sys.snapshot"
            | "svc.list"
            | "docker.list"
            | "docker.ps"
            | "docker.compose_lint"
            | "fw.observe"
    )
}

pub fn is_log_rpc(method: &str) -> bool {
    method == "docker.logs"
}

/// RPCs whose agent handlers return side-effect-free previews when `dry_run=true`.
pub fn is_dry_run_safe_rpc(method: &str) -> bool {
    matches!(
        method,
        "docker.compose_apply"
            | "docker.compose_lint"
            | "docker.safe_pull"
            | "backup.restore"
            | "agent.self_update"
            | "fw.allow_temp"
            | "fw.revoke"
            | "svc.action"
            | "docker.action"
    )
}

fn is_admin_only_rpc(method: &str) -> bool {
    matches!(
        method,
        "fw.apply"
            | "fw.allow_temp"
            | "fw.revoke"
            | "edge.route_sync"
            | "edge.route_remove"
            | "agent.self_update"
    )
}

fn is_operator_or_admin_write_rpc(method: &str) -> bool {
    matches!(
        method,
        "svc.action"
            | "docker.action"
            | "docker.compose_apply"
            | "docker.compose_down"
            | "docker.safe_pull"
            | "backup.run"
            | "backup.restore"
            | "git.deploy_compose"
            | "db.provision"
    )
}

/// Validates RPC method and sub-action against the closed allowlist.
pub fn is_classified_rpc(method: &str, params: &Value) -> bool {
    if is_read_rpc(method) || is_log_rpc(method) {
        return true;
    }
    match method {
        "svc.action" => matches!(
            params.get("action").and_then(Value::as_str),
            Some("start" | "stop" | "restart" | "reload")
        ),
        "docker.action" => matches!(
            params.get("action").and_then(Value::as_str),
            Some("start" | "stop" | "restart" | "remove" | "kill")
        ),
        other => is_operator_or_admin_write_rpc(other) || is_admin_only_rpc(other),
    }
}

pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::with_capacity(map.len());
            for k in keys {
                out.insert(k.clone(), canonicalize_json(&map[k]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

pub fn backup_schedule_hash_payload(name: &str, interval_secs: i64, params: &Value) -> Value {
    serde_json::json!({
        "name": name.trim(),
        "interval_secs": interval_secs,
        "params": params,
    })
}

pub fn params_hash(params: &Value) -> String {
    let canonical = canonicalize_json(params);
    let encoded = serde_json::to_string(&canonical).unwrap_or_else(|_| "null".into());
    sha256_hex(encoded.as_bytes())
}

pub fn action_scope_for_rpc(method: &str, params: &Value) -> String {
    match method {
        "svc.action" | "docker.action" => {
            if let Some(sub) = params.get("action").and_then(Value::as_str) {
                format!("{method}:{sub}")
            } else {
                method.to_string()
            }
        }
        other => other.to_string(),
    }
}

pub fn resource_id_for_rpc(method: &str, params: &Value, node_name: &str) -> String {
    let candidate = match method {
        "docker.action" | "docker.logs" => params.get("container").and_then(Value::as_str),
        "svc.action" => params.get("unit").and_then(Value::as_str),
        "docker.compose_apply" | "docker.compose_down" | "git.deploy_compose" => {
            params.get("project").and_then(Value::as_str)
        }
        "fw.allow_temp" | "fw.revoke" | "fw.apply" => {
            params.get("rule_name").and_then(Value::as_str)
        }
        "edge.route_sync" | "edge.route_remove" => params.get("hostname").and_then(Value::as_str),
        "db.provision" => params.get("name").and_then(Value::as_str),
        "backup.run" | "backup.restore" => params.get("target").and_then(Value::as_str),
        _ => None,
    };
    candidate
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
        .unwrap_or(node_name)
        .to_string()
}

fn has_any_scope(ctx: &AuthContext, allowed: &[&str]) -> bool {
    ctx.scopes.iter().any(|s| allowed.contains(&s.as_str()))
}

fn resolve_env(target: &Target) -> Result<&str, AuthError> {
    match target.env.as_deref() {
        Some(env @ ("dev" | "staging" | "prod")) => Ok(env),
        _ => Err(AuthError::Forbidden),
    }
}

fn is_prod_env(env: &str) -> bool {
    env == "prod"
}

fn authorize_read(ctx: &AuthContext, scopes: &[&str]) -> Result<Decision, AuthError> {
    match ctx.kind {
        AuthKind::System => Ok(Decision::Allow),
        AuthKind::Session => {
            if role_rank(&ctx.role) >= 1 {
                Ok(Decision::Allow)
            } else {
                Err(AuthError::Forbidden)
            }
        }
        AuthKind::ApiKey => {
            if role_rank(&ctx.role) >= 1 && has_any_scope(ctx, scopes) {
                Ok(Decision::Allow)
            } else {
                Err(AuthError::Forbidden)
            }
        }
    }
}

fn authorize_logs(ctx: &AuthContext) -> Result<Decision, AuthError> {
    match ctx.kind {
        AuthKind::System => Ok(Decision::Allow),
        AuthKind::Session => {
            if role_rank(&ctx.role) >= 2 {
                Ok(Decision::Allow)
            } else {
                Err(AuthError::Forbidden)
            }
        }
        AuthKind::ApiKey => {
            if role_rank(&ctx.role) >= 2 && has_any_scope(ctx, &["read", "nodes:read"]) {
                Ok(Decision::Allow)
            } else {
                Err(AuthError::Forbidden)
            }
        }
    }
}

fn authorize_rpc(
    ctx: &AuthContext,
    target: &Target,
    method: &str,
    params: &Value,
    dry_run: bool,
) -> Result<Decision, AuthError> {
    if !is_classified_rpc(method, params) {
        return Err(AuthError::Forbidden);
    }

    if is_read_rpc(method) {
        let scopes: &[&str] = if method == "docker.compose_lint" {
            &["read", "nodes:read", "compose:lint"]
        } else {
            &["read", "nodes:read"]
        };
        return authorize_read(ctx, scopes);
    }

    if is_log_rpc(method) {
        return authorize_logs(ctx);
    }

    // Mutating RPC: require unambiguous target environment.
    let env = resolve_env(target)?;
    let prod = is_prod_env(env);
    let admin_only = is_admin_only_rpc(method);

    let role_ok = match ctx.kind {
        AuthKind::System => true,
        AuthKind::Session => {
            if admin_only {
                role_rank(&ctx.role) >= 3
            } else {
                role_rank(&ctx.role) >= 2
            }
        }
        AuthKind::ApiKey => {
            let need_rank = if admin_only { 3 } else { 2 };
            let scopes: &[&str] = if matches!(method, "backup.run" | "backup.restore") {
                &["write", "backups:write"]
            } else {
                &["write", "nodes:write"]
            };
            role_rank(&ctx.role) >= need_rank && has_any_scope(ctx, scopes)
        }
    };
    if !role_ok {
        return Err(AuthError::Forbidden);
    }

    // Safe dry_run previews are allowed without prod approval only on verified handlers.
    if dry_run && is_dry_run_safe_rpc(method) {
        return Ok(Decision::Allow);
    }

    if prod
        && (is_destructive_rpc(method, params)
            || admin_only
            || is_operator_or_admin_write_rpc(method))
    {
        return Ok(Decision::RequireProdApproval);
    }

    Ok(Decision::Allow)
}

pub fn authorize(
    ctx: &AuthContext,
    target: &Target,
    action: &Action,
) -> Result<Decision, AuthError> {
    match action {
        Action::ReadNodes => authorize_read(ctx, &["read", "nodes:read"]),
        Action::ReadMetrics => match ctx.kind {
            AuthKind::System => Ok(Decision::Allow),
            AuthKind::Session | AuthKind::ApiKey => authorize_read(ctx, &["read", "nodes:read"]),
        },
        Action::ComposeLint => authorize_read(ctx, &["read", "compose:lint"]),
        Action::ReadBackups => authorize_read(ctx, &["read", "backups:read"]),
        Action::ReadAudit | Action::ReadOperations => authorize_read(ctx, &["read"]),
        Action::ReadLogs => authorize_logs(ctx),
        Action::CreateNode => match ctx.kind {
            AuthKind::System => Ok(Decision::Allow),
            AuthKind::Session if ctx.role == "admin" => Ok(Decision::Allow),
            _ => Err(AuthError::Forbidden),
        },
        Action::RevokeNode => {
            let allowed = match ctx.kind {
                AuthKind::System => true,
                AuthKind::Session if ctx.role == "admin" => true,
                _ => false,
            };
            if !allowed {
                return Err(AuthError::Forbidden);
            }
            let env = resolve_env(target)?;
            if is_prod_env(env) {
                Ok(Decision::RequireProdApproval)
            } else {
                Ok(Decision::Allow)
            }
        }
        Action::DispatchRpc {
            method,
            params,
            dry_run,
        } => authorize_rpc(ctx, target, method, params, *dry_run),
        Action::OpenTerminal => {
            // PTY strictly requires a human session (caller also verifies allow_shell=1 in DB).
            if ctx.kind != AuthKind::Session {
                return Err(AuthError::Forbidden);
            }
            let env = resolve_env(target)?;
            match (ctx.role.as_str(), is_prod_env(env)) {
                ("admin", true) => Ok(Decision::RequireProdApproval),
                ("admin", false) | ("operator", false) => Ok(Decision::Allow),
                _ => Err(AuthError::Forbidden),
            }
        }
        Action::CreateBackupSchedule => {
            let env = resolve_env(target)?;
            let allowed = match ctx.kind {
                AuthKind::System => true,
                AuthKind::Session => role_rank(&ctx.role) >= 2,
                AuthKind::ApiKey => {
                    role_rank(&ctx.role) >= 2 && has_any_scope(ctx, &["write", "backups:write"])
                }
            };
            if !allowed {
                return Err(AuthError::Forbidden);
            }
            if is_prod_env(env) {
                Ok(Decision::RequireProdApproval)
            } else {
                Ok(Decision::Allow)
            }
        }
        Action::ManageApprovals | Action::RevealSecret | Action::ManageUsers => {
            // Strictly human admin sessions only; never System or ApiKey.
            if ctx.kind == AuthKind::Session && ctx.role == "admin" {
                Ok(Decision::Allow)
            } else {
                Err(AuthError::Forbidden)
            }
        }
        Action::ReadProjects | Action::ReadStacks | Action::ReadDeployments => {
            authorize_read(ctx, &["read"])
        }
        Action::DryRunStack => authorize_non_prod_write(ctx),
        Action::WriteProject => authorize_project_write(ctx, target),
        Action::WriteStack => authorize_stack_write(ctx, target),
        Action::RotateWebhook => authorize_webhook_rotate(ctx, target),
        Action::WriteDatabase => authorize_database_write(ctx, target),
        Action::ReadEdge | Action::ReadFirewall => authorize_read(ctx, &["read"]),
        Action::WriteEdge => authorize_admin_target(ctx, target),
        Action::WriteFirewall => authorize_admin_target(ctx, target),
        Action::ReadAlerts => authorize_read(ctx, &["read"]),
        Action::WriteAlerts => authorize_admin_only(ctx),
    }
}

fn authorize_admin_target(ctx: &AuthContext, target: &Target) -> Result<Decision, AuthError> {
    let env = resolve_env(target)?;
    let allowed = match ctx.kind {
        AuthKind::System => true,
        AuthKind::Session => ctx.role == "admin",
        AuthKind::ApiKey => {
            role_rank(&ctx.role) >= 3 && has_any_scope(ctx, &["write", "nodes:write"])
        }
    };
    if !allowed {
        return Err(AuthError::Forbidden);
    }
    if is_prod_env(env) {
        Ok(Decision::RequireProdApproval)
    } else {
        Ok(Decision::Allow)
    }
}

fn authorize_database_write(ctx: &AuthContext, target: &Target) -> Result<Decision, AuthError> {
    let env = resolve_env(target)?;
    let allowed = match ctx.kind {
        AuthKind::System => true,
        AuthKind::Session => role_rank(&ctx.role) >= 2,
        AuthKind::ApiKey => {
            role_rank(&ctx.role) >= 2 && has_any_scope(ctx, &["write", "backups:write"])
        }
    };
    if !allowed {
        return Err(AuthError::Forbidden);
    }
    if is_prod_env(env) {
        Ok(Decision::RequireProdApproval)
    } else {
        Ok(Decision::Allow)
    }
}

fn authorize_project_write(ctx: &AuthContext, target: &Target) -> Result<Decision, AuthError> {
    if target.env.as_deref() == Some("prod") {
        return authorize_admin_only(ctx);
    }
    authorize_non_prod_write(ctx)
}

fn authorize_stack_write(ctx: &AuthContext, target: &Target) -> Result<Decision, AuthError> {
    let env = resolve_env(target)?;
    if is_prod_env(env) {
        return authorize_admin_only(ctx);
    }
    authorize_non_prod_write(ctx)
}

fn authorize_webhook_rotate(ctx: &AuthContext, target: &Target) -> Result<Decision, AuthError> {
    let env = resolve_env(target)?;
    let allowed = match ctx.kind {
        AuthKind::System => true,
        AuthKind::Session if is_prod_env(env) => ctx.role == "admin",
        AuthKind::Session => role_rank(&ctx.role) >= 2,
        AuthKind::ApiKey => false,
    };
    if allowed {
        Ok(Decision::Allow)
    } else {
        Err(AuthError::Forbidden)
    }
}

fn authorize_admin_only(ctx: &AuthContext) -> Result<Decision, AuthError> {
    match ctx.kind {
        AuthKind::System => Ok(Decision::Allow),
        AuthKind::Session if ctx.role == "admin" => Ok(Decision::Allow),
        _ => Err(AuthError::Forbidden),
    }
}

fn authorize_non_prod_write(ctx: &AuthContext) -> Result<Decision, AuthError> {
    let allowed = match ctx.kind {
        AuthKind::System => true,
        AuthKind::Session => role_rank(&ctx.role) >= 2,
        AuthKind::ApiKey => role_rank(&ctx.role) >= 2 && has_any_scope(ctx, &["write"]),
    };
    if allowed {
        Ok(Decision::Allow)
    } else {
        Err(AuthError::Forbidden)
    }
}
