use axum::{
    Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{any, get},
};
use futures_util::stream;
use reqwest::redirect::Policy;
use std::{collections::HashSet, sync::Arc, time::Duration};
use url::Url;

use crate::{AppState, auth, config::CoreConfig};

const MAX_WEB_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
const PROXY_HOP_HEADER: &str = "x-opsku-proxy-hop";

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

const ALLOWED_REQUEST_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "content-type",
    "origin",
    "referer",
    "user-agent",
    "if-none-match",
    "if-modified-since",
    "cache-control",
    "x-sveltekit-invalidated",
    "x-sveltekit-action",
];

#[derive(Clone)]
struct WebProxy {
    client: reqwest::Client,
    upstream: Arc<Url>,
    forwarded_proto: Arc<str>,
    forwarded_host: Arc<str>,
}

impl WebProxy {
    fn new(upstream: Url, public_origin: &str) -> Result<Self, String> {
        let origin_url =
            Url::parse(public_origin).map_err(|e| format!("invalid public_origin: {e}"))?;
        let proto = origin_url.scheme().to_string();
        let host = match (origin_url.host_str(), origin_url.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            _ => return Err("public_origin missing host".into()),
        };
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .no_proxy()
            .build()
            .map_err(|e| format!("failed to build web proxy client: {e}"))?;
        Ok(Self {
            client,
            upstream: Arc::new(upstream),
            forwarded_proto: Arc::from(proto),
            forwarded_host: Arc::from(host),
        })
    }
}

pub fn routes(cfg: &CoreConfig) -> Router<AppState> {
    let Some(upstream) = cfg.web_upstream.clone() else {
        return Router::new()
            .route("/opsku", get(maintenance_ui))
            .route("/opsku/", get(maintenance_ui));
    };

    let proxy =
        WebProxy::new(upstream, &cfg.public_origin).expect("validated web proxy configuration");

    let handler = move |state: State<AppState>, req: Request<Body>| {
        let proxy = proxy.clone();
        async move { proxy_request(proxy, state, req).await }
    };

    Router::new()
        .route("/opsku", any(handler.clone()))
        .route("/opsku/", any(handler.clone()))
        .route("/opsku/{*rest}", any(handler))
}

pub(crate) async fn maintenance_ui() -> Html<&'static str> {
    Html(include_str!("ui.html"))
}

fn plain_error(status: StatusCode, msg: &'static str) -> Response {
    let mut res = (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        msg,
    )
        .into_response();
    let h = res.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    res
}

fn has_upgrade(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::UPGRADE) {
        return true;
    }
    headers.get_all(header::CONNECTION).iter().any(|v| {
        v.to_str().ok().is_some_and(|s| {
            s.split(',')
                .any(|p| p.trim().eq_ignore_ascii_case("upgrade"))
        })
    })
}

fn is_valid_opsku_path(raw_path: &str) -> bool {
    if raw_path != "/opsku" && !raw_path.starts_with("/opsku/") {
        return false;
    }
    // Defense in depth: API/metrics never leave Core.
    if raw_path == "/opsku/api"
        || raw_path.starts_with("/opsku/api/")
        || raw_path == "/opsku/metrics"
    {
        return false;
    }
    if raw_path.contains("//") {
        return false;
    }
    if raw_path
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\')
    {
        return false;
    }
    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00") {
        return false;
    }
    // Reject dot segments, raw or percent-encoded (%2e).
    for seg in raw_path.split('/') {
        let seg_lower = seg.to_ascii_lowercase();
        let decoded_dots = seg_lower.replace("%2e", ".");
        if decoded_dots == "." || decoded_dots == ".." {
            return false;
        }
    }
    true
}

fn is_valid_query(raw_query: &str) -> bool {
    if raw_query.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    !raw_query.to_ascii_lowercase().contains("%00")
}

fn connection_tokens(headers: &HeaderMap) -> HashSet<String> {
    let mut set = HashSet::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for item in s.split(',') {
                let t = item.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    set.insert(t);
                }
            }
        }
    }
    set
}

fn filtered_session_cookie(headers: &HeaderMap) -> Option<String> {
    match auth::session_token(headers) {
        Ok(Some(token))
            if !token.is_empty()
                && !token.contains(';')
                && !token.contains('\r')
                && !token.contains('\n') =>
        {
            Some(format!("opsku_session={token}"))
        }
        _ => None,
    }
}

fn build_target_url(upstream: &Url, path: &str, query: Option<&str>) -> Option<Url> {
    let base = upstream.as_str().trim_end_matches('/');
    let mut raw = String::with_capacity(base.len() + path.len() + query.map_or(0, |q| q.len() + 1));
    raw.push_str(base);
    raw.push_str(path);
    if let Some(q) = query {
        raw.push('?');
        raw.push_str(q);
    }
    let target = Url::parse(&raw).ok()?;
    if target.scheme() != upstream.scheme()
        || target.host_str() != upstream.host_str()
        || target.port_or_known_default() != upstream.port_or_known_default()
        || !target.username().is_empty()
        || target.password().is_some()
    {
        return None;
    }
    if target.path() != "/opsku" && !target.path().starts_with("/opsku/") {
        return None;
    }
    Some(target)
}

async fn proxy_request(proxy: WebProxy, _state: State<AppState>, req: Request<Body>) -> Response {
    if req.headers().contains_key(PROXY_HOP_HEADER) {
        return plain_error(StatusCode::LOOP_DETECTED, "proxy loop detected");
    }
    if has_upgrade(req.headers()) {
        return plain_error(StatusCode::NOT_FOUND, "not found");
    }
    let method = req.method().clone();
    if !matches!(
        method,
        Method::GET | Method::HEAD | Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return plain_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }

    let raw_path = req.uri().path().to_string();
    if !is_valid_opsku_path(&raw_path) {
        return plain_error(StatusCode::BAD_REQUEST, "invalid path");
    }
    let raw_query = req.uri().query().map(str::to_string);
    if let Some(ref q) = raw_query
        && !is_valid_query(q)
    {
        return plain_error(StatusCode::BAD_REQUEST, "invalid query");
    }
    let Some(target) = build_target_url(&proxy.upstream, &raw_path, raw_query.as_deref()) else {
        return plain_error(StatusCode::BAD_REQUEST, "invalid upstream target");
    };

    let (parts, body) = req.into_parts();
    let req_conn_tokens = connection_tokens(&parts.headers);
    let session_cookie = filtered_session_cookie(&parts.headers);

    let req_body = if matches!(method, Method::GET | Method::HEAD) {
        None
    } else {
        match to_bytes(body, MAX_WEB_REQUEST_BODY_BYTES).await {
            Ok(bytes) => Some(bytes),
            Err(_) => return plain_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
        }
    };

    let mut out_req = proxy.client.request(method.clone(), target);
    for name in ALLOWED_REQUEST_HEADERS {
        if req_conn_tokens.contains(*name) {
            continue;
        }
        if let Some(val) = parts.headers.get(*name) {
            out_req = out_req.header(*name, val.clone());
        }
    }
    if let Some(cookie) = session_cookie {
        out_req = out_req.header(header::COOKIE, cookie);
    }
    out_req = out_req
        .header("x-forwarded-proto", proxy.forwarded_proto.as_ref())
        .header("x-forwarded-host", proxy.forwarded_host.as_ref())
        .header(PROXY_HOP_HEADER, "1");
    if let Some(bytes) = req_body {
        out_req = out_req.body(bytes);
    }

    let upstream_res = match out_req.send().await {
        Ok(res) => res,
        Err(err) if err.is_connect() || err.is_timeout() => {
            return plain_error(StatusCode::SERVICE_UNAVAILABLE, "web console unavailable");
        }
        Err(_) => return plain_error(StatusCode::BAD_GATEWAY, "web upstream error"),
    };

    let status = upstream_res.status();
    let resp_conn_tokens = connection_tokens(upstream_res.headers());

    let mut builder = Response::builder().status(status);
    let Some(out_headers) = builder.headers_mut() else {
        return plain_error(StatusCode::BAD_GATEWAY, "failed to build response");
    };

    for (name, val) in upstream_res.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "set-cookie"
            || HOP_BY_HOP_HEADERS.contains(&lower.as_str())
            || resp_conn_tokens.contains(&lower)
        {
            continue;
        }
        if let Ok(hn) = HeaderName::from_bytes(name.as_str().as_bytes()) {
            out_headers.append(hn, val.clone());
        }
    }
    // Preserve every Set-Cookie header individually (never comma-joined).
    for cookie in upstream_res.headers().get_all(header::SET_COOKIE) {
        out_headers.append(header::SET_COOKIE, cookie.clone());
    }

    if !out_headers.contains_key(header::X_CONTENT_TYPE_OPTIONS) {
        out_headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
    }
    if !out_headers.contains_key(header::X_FRAME_OPTIONS) {
        out_headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    }
    if !out_headers.contains_key(header::REFERRER_POLICY) {
        out_headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        );
    }

    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        let byte_stream = stream::unfold(upstream_res, |mut r| async move {
            match r.chunk().await {
                Ok(Some(chunk)) => Some((Ok::<_, std::io::Error>(chunk), r)),
                Ok(None) => None,
                Err(e) => Some((Err(std::io::Error::other(e)), r)),
            }
        });
        Body::from_stream(byte_stream)
    };

    builder
        .body(body)
        .unwrap_or_else(|_| plain_error(StatusCode::BAD_GATEWAY, "failed to serialize response"))
}
