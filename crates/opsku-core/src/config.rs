use ipnet::IpNet;
use std::net::SocketAddr;
use thiserror::Error;
use url::Url;

pub const DEFAULT_ORIGIN: &str = "https://busyratech.web.id";
pub const SSO_CALLBACK_PATH: &str = "/opsku/api/v1/auth/busyra/callback";

const FORBIDDEN_PLACEHOLDERS: &[&str] = &[
    "changeme",
    "change-me",
    "default",
    "secret",
    "opsku-secret",
    "example",
    "test-secret",
    "00000000000000000000000000000000",
];

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("OPSKU_SIGNING_KEY is required (minimum 32 non-placeholder characters)")]
    MissingOrWeakSigningKey,
    #[error("OPSKU_ADMIN_TOKEN is required (minimum 24 non-placeholder characters)")]
    MissingOrWeakAdminToken,
    #[error("invalid OPSKU_BIND_ADDR: {0}")]
    InvalidBindAddr(String),
    #[error("refusing non-loopback bind {0} without OPSKU_ALLOW_PUBLIC_BIND=true")]
    PublicBindNotAllowed(SocketAddr),
    #[error("invalid OPSKU_BASE_PATH: {0}")]
    InvalidBasePath(String),
    #[error("invalid OPSKU_PUBLIC_ORIGIN (expected canonical HTTPS origin; HTTP only on loopback)")]
    InvalidOrigin,
    #[error("invalid OPSKU_TRUSTED_PROXY_CIDRS (expected exact proxy hosts as /32 or /128)")]
    InvalidProxy,
    #[error("invalid Busyra SSO configuration: {0}")]
    InvalidSsoConfig(&'static str),
    #[error("invalid OPSKU_WEB_UPSTREAM: {0}")]
    InvalidWebUpstream(&'static str),
}

#[derive(Debug, Clone)]
pub struct SsoConfig {
    pub issuer_url: Url,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: Url,
    pub auto_provision_domain: Option<String>,
}

fn is_valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    }
}

fn clean_url_base(raw: &str, allow_loopback_http: bool) -> Result<Url, ConfigError> {
    let url = Url::parse(raw.trim()).map_err(|_| ConfigError::InvalidSsoConfig("malformed URL"))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ConfigError::InvalidSsoConfig(
            "URL must not contain credentials, query, or fragment",
        ));
    }
    let scheme_ok = url.scheme() == "https"
        || (allow_loopback_http && url.scheme() == "http" && is_loopback_host(&url));
    if !scheme_ok {
        return Err(ConfigError::InvalidSsoConfig("URL must use HTTPS"));
    }
    Ok(url)
}

impl SsoConfig {
    pub fn from_lookup<F>(lookup: &F, public_origin: &str) -> Result<Option<Self>, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let opt = |k: &str| {
            lookup(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let issuer_raw = opt("OPSKU_BUSYRA_SSO_URL");
        let client_id = opt("OPSKU_BUSYRA_CLIENT_ID");
        let client_secret = opt("OPSKU_BUSYRA_CLIENT_SECRET");
        let redirect_raw = opt("OPSKU_BUSYRA_REDIRECT_URI");
        let domain_raw = opt("OPSKU_SSO_AUTO_PROVISION_DOMAIN");

        if issuer_raw.is_none()
            && client_id.is_none()
            && client_secret.is_none()
            && redirect_raw.is_none()
            && domain_raw.is_none()
        {
            return Ok(None);
        }

        let issuer_raw = issuer_raw.ok_or(ConfigError::InvalidSsoConfig(
            "all SSO vars required when enabled (missing OPSKU_BUSYRA_SSO_URL)",
        ))?;
        let client_id = client_id.ok_or(ConfigError::InvalidSsoConfig(
            "all SSO vars required when enabled (missing OPSKU_BUSYRA_CLIENT_ID)",
        ))?;
        let client_secret = client_secret.ok_or(ConfigError::InvalidSsoConfig(
            "all SSO vars required when enabled (missing OPSKU_BUSYRA_CLIENT_SECRET)",
        ))?;
        let redirect_raw = redirect_raw.ok_or(ConfigError::InvalidSsoConfig(
            "all SSO vars required when enabled (missing OPSKU_BUSYRA_REDIRECT_URI)",
        ))?;

        let issuer_url = clean_url_base(&issuer_raw, false)?;
        let redirect_uri = clean_url_base(&redirect_raw, false)?;
        if redirect_uri.origin().ascii_serialization() != public_origin
            || redirect_uri.path() != SSO_CALLBACK_PATH
        {
            return Err(ConfigError::InvalidSsoConfig(
                "redirect URI must match public origin and callback path",
            ));
        }

        let auto_provision_domain = match domain_raw {
            Some(raw) => {
                let d = raw.to_ascii_lowercase();
                if !is_valid_domain(&d) {
                    return Err(ConfigError::InvalidSsoConfig(
                        "invalid OPSKU_SSO_AUTO_PROVISION_DOMAIN",
                    ));
                }
                Some(d)
            }
            None => None,
        };

        Ok(Some(Self {
            issuer_url,
            client_id,
            client_secret,
            redirect_uri,
            auto_provision_domain,
        }))
    }

    pub fn new_for_loopback_test(
        issuer_url: &str,
        client_id: &str,
        client_secret: &str,
        redirect_uri: &str,
        auto_provision_domain: Option<&str>,
    ) -> Result<Self, ConfigError> {
        let issuer_url = clean_url_base(issuer_url, true)?;
        let redirect_uri = clean_url_base(redirect_uri, true)?;
        if !is_loopback_host(&issuer_url) || !is_loopback_host(&redirect_uri) {
            return Err(ConfigError::InvalidSsoConfig(
                "loopback test helper only accepts loopback hosts",
            ));
        }
        if redirect_uri.path() != SSO_CALLBACK_PATH {
            return Err(ConfigError::InvalidSsoConfig(
                "redirect URI must use callback path",
            ));
        }
        let auto_provision_domain = match auto_provision_domain {
            Some(raw) => {
                let d = raw.trim().to_ascii_lowercase();
                if !is_valid_domain(&d) {
                    return Err(ConfigError::InvalidSsoConfig("invalid domain"));
                }
                Some(d)
            }
            None => None,
        };
        Ok(Self {
            issuer_url,
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            redirect_uri,
            auto_provision_domain,
        })
    }

    pub fn normalized_issuer(&self) -> String {
        self.issuer_url.as_str().trim_end_matches('/').to_string()
    }
}

#[derive(Debug, Clone)]
pub struct CoreConfig {
    pub bind_addr: SocketAddr,
    pub database_url: String,
    pub signing_key: String,
    pub admin_token: String,
    pub base_path: String,
    pub public_origin: String,
    pub trusted_proxy_cidrs: Vec<IpNet>,
    pub sso: Option<SsoConfig>,
    pub web_upstream: Option<Url>,
}

fn validate_secret(raw: Option<String>, min_len: usize) -> Option<String> {
    let val = raw
        .map(|v| v.trim().to_string())
        .filter(|v| v.len() >= min_len)?;
    let lower = val.to_ascii_lowercase();
    if FORBIDDEN_PLACEHOLDERS.iter().any(|bad| lower.contains(bad)) {
        return None;
    }
    Some(val)
}

fn parse_web_upstream(raw: &str) -> Result<Url, ConfigError> {
    let url = Url::parse(raw).map_err(|_| ConfigError::InvalidWebUpstream("malformed URL"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ConfigError::InvalidWebUpstream(
            "scheme must be http or https",
        ));
    }
    if url.host_str().is_none() {
        return Err(ConfigError::InvalidWebUpstream("missing host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::InvalidWebUpstream("credentials not allowed"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ConfigError::InvalidWebUpstream(
            "query or fragment not allowed",
        ));
    }
    if !url.path().is_empty() && url.path() != "/" {
        return Err(ConfigError::InvalidWebUpstream("must not include a path"));
    }
    Ok(url)
}

impl CoreConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let signing_key = validate_secret(lookup("OPSKU_SIGNING_KEY"), 32)
            .ok_or(ConfigError::MissingOrWeakSigningKey)?;
        let admin_token = validate_secret(lookup("OPSKU_ADMIN_TOKEN"), 24)
            .ok_or(ConfigError::MissingOrWeakAdminToken)?;

        let bind_raw = lookup("OPSKU_BIND_ADDR").unwrap_or_else(|| "127.0.0.1:8090".to_string());
        let bind_addr: SocketAddr = bind_raw
            .parse()
            .map_err(|_| ConfigError::InvalidBindAddr(bind_raw))?;

        let allow_public = lookup("OPSKU_ALLOW_PUBLIC_BIND")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        if !bind_addr.ip().is_loopback() && !allow_public {
            return Err(ConfigError::PublicBindNotAllowed(bind_addr));
        }

        // ponytail: Phase 1 uses SQLite default; switch to an enum pool (SQLite | Postgres) in Phase 2 when multi-replica Core is needed.
        let database_url =
            lookup("DATABASE_URL").unwrap_or_else(|| "sqlite://opsku.db?mode=rwc".to_string());

        let base_raw = lookup("OPSKU_BASE_PATH").unwrap_or_default();
        let trimmed = base_raw.trim().trim_matches('/');
        let base_path = if trimmed.is_empty() {
            String::new()
        } else if trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_'))
        {
            format!("/{trimmed}")
        } else {
            return Err(ConfigError::InvalidBasePath(base_raw));
        };

        let proxies = lookup("OPSKU_TRUSTED_PROXY_CIDRS").unwrap_or_default();
        let mut trusted_proxy_cidrs = Vec::new();
        if !proxies.is_empty() {
            for raw in proxies.split(',') {
                let net = raw
                    .trim()
                    .parse::<IpNet>()
                    .map_err(|_| ConfigError::InvalidProxy)?;
                if net.prefix_len() != net.max_prefix_len()
                    || net.addr().is_unspecified()
                    || net.addr().is_multicast()
                {
                    return Err(ConfigError::InvalidProxy);
                }
                trusted_proxy_cidrs.push(net);
            }
        }
        let public_origin = lookup("OPSKU_PUBLIC_ORIGIN").unwrap_or_else(|| DEFAULT_ORIGIN.into());
        let url = Url::parse(&public_origin).map_err(|_| ConfigError::InvalidOrigin)?;
        let local_http = url.scheme() == "http"
            && bind_addr.ip().is_loopback()
            && trusted_proxy_cidrs.is_empty()
            && is_loopback_host(&url);
        if url.origin().ascii_serialization() != public_origin
            || public_origin.contains('*')
            || (url.scheme() != "https" && !local_http)
        {
            return Err(ConfigError::InvalidOrigin);
        }

        let sso = SsoConfig::from_lookup(&lookup, &public_origin)?;
        let web_upstream = lookup("OPSKU_WEB_UPSTREAM")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(|raw| parse_web_upstream(&raw))
            .transpose()?;

        Ok(Self {
            public_origin,
            trusted_proxy_cidrs,
            bind_addr,
            database_url,
            signing_key,
            admin_token,
            base_path,
            sso,
            web_upstream,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const STRONG_KEY: &str = "k9X2pQ7mW4vR8nL1zT6bF3yH5cJ0dS9uA2eM";
    const STRONG_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";

    fn load(pairs: &[(&str, &str)]) -> Result<CoreConfig, ConfigError> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        CoreConfig::from_lookup(|k| map.get(k).cloned())
    }

    #[test]
    fn refuses_missing_short_or_placeholder_secrets() {
        assert!(matches!(
            load(&[]),
            Err(ConfigError::MissingOrWeakSigningKey)
        ));
        assert!(matches!(
            load(&[(
                "OPSKU_SIGNING_KEY",
                "please-changeme-in-production-1234567890"
            )]),
            Err(ConfigError::MissingOrWeakSigningKey)
        ));
        assert!(matches!(
            load(&[("OPSKU_SIGNING_KEY", STRONG_KEY)]),
            Err(ConfigError::MissingOrWeakAdminToken)
        ));
    }

    #[test]
    fn defaults_to_loopback_and_blocks_public_bind_without_opt_in() {
        let cfg = load(&[
            ("OPSKU_SIGNING_KEY", STRONG_KEY),
            ("OPSKU_ADMIN_TOKEN", STRONG_TOKEN),
        ])
        .expect("loopback default");
        assert!(cfg.bind_addr.ip().is_loopback());
        assert!(cfg.sso.is_none());

        let err = load(&[
            ("OPSKU_SIGNING_KEY", STRONG_KEY),
            ("OPSKU_ADMIN_TOKEN", STRONG_TOKEN),
            ("OPSKU_BIND_ADDR", "0.0.0.0:8090"),
        ]);
        assert!(matches!(err, Err(ConfigError::PublicBindNotAllowed(_))));

        let ok = load(&[
            ("OPSKU_SIGNING_KEY", STRONG_KEY),
            ("OPSKU_ADMIN_TOKEN", STRONG_TOKEN),
            ("OPSKU_BIND_ADDR", "0.0.0.0:8090"),
            ("OPSKU_ALLOW_PUBLIC_BIND", "true"),
        ])
        .expect("explicit public opt-in");
        assert_eq!(ok.bind_addr.to_string(), "0.0.0.0:8090");
        assert_eq!(ok.base_path, "");

        let bp = load(&[
            ("OPSKU_SIGNING_KEY", STRONG_KEY),
            ("OPSKU_ADMIN_TOKEN", STRONG_TOKEN),
            ("OPSKU_BASE_PATH", "/opsku/"),
        ])
        .expect("normalized base path");
        assert_eq!(bp.base_path, "/opsku");
    }
}
