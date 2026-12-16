use chrono::Utc;
use hmac::{Hmac, Mac};
use opsku_protocol::{S3UploadConfig, sha256_hex};
use reqwest::redirect::Policy as RedirectPolicy;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[allow(clippy::too_many_arguments)]
pub fn sigv4_authorization_for_method(
    method: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    payload_sha256: &str,
    amz_date: &str,
) -> String {
    let date_stamp = &amz_date[..8];
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sigv4_authorization(
    access_key: &str,
    secret_key: &str,
    region: &str,
    host: &str,
    canonical_uri: &str,
    payload_sha256: &str,
    amz_date: &str,
) -> String {
    sigv4_authorization_for_method(
        "PUT",
        access_key,
        secret_key,
        region,
        host,
        canonical_uri,
        "",
        payload_sha256,
        amz_date,
    )
}

fn clean_s3_endpoint(cfg: &S3UploadConfig) -> Result<(String, String), String> {
    let endpoint = cfg.endpoint.trim_end_matches('/').to_string();
    let parsed = reqwest::Url::parse(&endpoint).map_err(|_| "malformed s3.endpoint".to_string())?;
    let host_only = parsed.host_str().unwrap_or("");
    let is_loopback = matches!(host_only, "127.0.0.1" | "::1" | "localhost");
    let scheme_ok = parsed.scheme() == "https" || (is_loopback && parsed.scheme() == "http");
    if !scheme_ok {
        return Err("s3.endpoint must use https:// (or loopback http://)".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("s3.endpoint must not embed credentials".into());
    }
    let host = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .unwrap_or(&endpoint)
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    Ok((endpoint, host))
}

pub async fn upload_object_versioned(
    cfg: &S3UploadConfig,
    object_name: &str,
    bytes: Vec<u8>,
) -> Result<(String, Option<String>, Option<String>), String> {
    let (endpoint, host) = clean_s3_endpoint(cfg)?;

    let key = match cfg
        .prefix
        .as_deref()
        .map(|p| p.trim_matches('/'))
        .filter(|p| !p.is_empty())
    {
        Some(prefix) => format!("{prefix}/{object_name}"),
        None => object_name.to_string(),
    };
    let canonical_uri = format!("/{}/{key}", cfg.bucket.trim_matches('/'));
    let url = format!("{endpoint}{canonical_uri}");

    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let payload_hash = sha256_hex(&bytes);
    let auth = sigv4_authorization(
        &cfg.access_key_id,
        &cfg.secret_access_key,
        &cfg.region,
        &host,
        &canonical_uri,
        &payload_hash,
        &amz_date,
    );

    let client = reqwest::Client::builder()
        .redirect(RedirectPolicy::none())
        .build()
        .map_err(|e| format!("build http client: {e}"))?;
    let res = client
        .put(&url)
        .header("Host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("Authorization", auth)
        .header("Content-Type", "application/gzip")
        .body(bytes)
        .send()
        .await
        .map_err(|e| format!("s3 upload request failed: {e}"))?;

    if !res.status().is_success() {
        let st = res.status();
        let body = res.text().await.unwrap_or_default();
        return Err(format!("s3 upload returned HTTP {st}: {body}"));
    }
    let etag = res
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim_matches('"').to_string());
    let version_id = res
        .headers()
        .get("x-amz-version-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Ok((key, etag, version_id))
}

pub async fn upload_object(
    cfg: &S3UploadConfig,
    object_name: &str,
    bytes: Vec<u8>,
) -> Result<(String, Option<String>), String> {
    let (key, etag, _vid) = upload_object_versioned(cfg, object_name, bytes).await?;
    Ok((key, etag))
}

pub async fn download_object(
    cfg: &S3UploadConfig,
    object_key: &str,
    version_id: Option<&str>,
) -> Result<Vec<u8>, String> {
    let (endpoint, host) = clean_s3_endpoint(cfg)?;
    let clean_key = object_key.trim_matches('/');
    if clean_key.is_empty() || clean_key.contains("..") {
        return Err("invalid s3 object_key".into());
    }
    let canonical_uri = format!("/{}/{clean_key}", cfg.bucket.trim_matches('/'));
    let canonical_query = version_id
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        .map(|v| format!("versionId={v}"))
        .unwrap_or_default();
    let url = if canonical_query.is_empty() {
        format!("{endpoint}{canonical_uri}")
    } else {
        format!("{endpoint}{canonical_uri}?{canonical_query}")
    };

    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let empty_hash = sha256_hex(&[]);
    let auth = sigv4_authorization_for_method(
        "GET",
        &cfg.access_key_id,
        &cfg.secret_access_key,
        &cfg.region,
        &host,
        &canonical_uri,
        &canonical_query,
        &empty_hash,
        &amz_date,
    );

    let client = reqwest::Client::builder()
        .redirect(RedirectPolicy::none())
        .build()
        .map_err(|e| format!("build http client: {e}"))?;
    let res = client
        .get(&url)
        .header("Host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &empty_hash)
        .header("Authorization", auth)
        .send()
        .await
        .map_err(|e| format!("s3 download request failed: {e}"))?;

    if !res.status().is_success() {
        let st = res.status();
        return Err(format!("s3 download returned HTTP {st}"));
    }
    res.bytes()
        .await
        .map(|b| b.to_vec())
        .map_err(|e| format!("s3 download body failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_authorization_produces_valid_64hex_signature() {
        let auth = sigv4_authorization(
            "AKIAEXAMPLE",
            "secret-key",
            "auto",
            "s3.example.com",
            "/opsku-backups/dir-1.tar.gz",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "20261214T100000Z",
        );
        assert!(
            auth.starts_with(
                "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261214/auto/s3/aws4_request"
            )
        );
        let sig = auth.split("Signature=").nth(1).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
