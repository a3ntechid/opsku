use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use std::collections::HashMap;
use thiserror::Error;

const ENVELOPE_VERSION: &str = "v1";
const NONCE_LEN: usize = 12;
const DEK_LEN: usize = 32;
const MIN_SECRET_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("encryption key is unconfigured or invalid")]
    Unconfigured,
    #[error("ciphertext envelope is invalid or tampered")]
    InvalidCiphertext,
}

#[derive(Clone)]
pub struct CryptoKey {
    active_id: String,
    keys: HashMap<String, Vec<u8>>,
}

fn validate_key_entry(key_id: &str, secret: &str) -> Result<(String, Vec<u8>), CryptoError> {
    let trimmed_id = key_id.trim();
    let trimmed_secret = secret.trim();
    if trimmed_id.is_empty()
        || !trimmed_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || trimmed_secret.len() < MIN_SECRET_LEN
    {
        return Err(CryptoError::Unconfigured);
    }
    Ok((trimmed_id.to_string(), trimmed_secret.as_bytes().to_vec()))
}

impl CryptoKey {
    pub fn from_secret(key_id: &str, secret: &str) -> Result<Self, CryptoError> {
        let (id, bytes) = validate_key_entry(key_id, secret)?;
        let mut keys = HashMap::new();
        keys.insert(id.clone(), bytes);
        Ok(Self {
            active_id: id,
            keys,
        })
    }

    pub fn with_retired_key(mut self, key_id: &str, secret: &str) -> Result<Self, CryptoError> {
        let (id, bytes) = validate_key_entry(key_id, secret)?;
        if id == self.active_id || self.keys.contains_key(&id) {
            return Err(CryptoError::Unconfigured);
        }
        self.keys.insert(id, bytes);
        Ok(self)
    }

    fn derive_dek(
        &self,
        key_id: &str,
        table: &str,
        field: &str,
    ) -> Result<[u8; DEK_LEN], CryptoError> {
        let root = self.keys.get(key_id).ok_or(CryptoError::Unconfigured)?;
        let salt = format!("opsku:dek:{key_id}");
        let info = format!("opsku-seal:{table}:{field}");
        let hk = Hkdf::<Sha256>::new(Some(salt.as_bytes()), root);
        let mut dek = [0u8; DEK_LEN];
        hk.expand(info.as_bytes(), &mut dek)
            .map_err(|_| CryptoError::Unconfigured)?;
        Ok(dek)
    }

    fn derive_lookup_mac(
        &self,
        key_id: &str,
        purpose: &str,
        context: &str,
        value: &[u8],
    ) -> Result<String, CryptoError> {
        let mac_key = self.derive_dek(key_id, "lookup", purpose)?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&mac_key)
            .map_err(|_| CryptoError::Unconfigured)?;
        mac.update(&(context.len() as u32).to_be_bytes());
        mac.update(context.as_bytes());
        mac.update(value);
        Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }
}

pub fn lookup_mac(
    key: &CryptoKey,
    purpose: &str,
    context: &str,
    value: &[u8],
) -> Result<String, CryptoError> {
    if purpose.is_empty() || context.is_empty() {
        return Err(CryptoError::Unconfigured);
    }
    key.derive_lookup_mac(&key.active_id, purpose, context, value)
}

pub fn lookup_mac_candidates(
    key: &CryptoKey,
    purpose: &str,
    context: &str,
    value: &[u8],
) -> Result<Vec<String>, CryptoError> {
    if purpose.is_empty() || context.is_empty() {
        return Err(CryptoError::Unconfigured);
    }
    let mut out = Vec::with_capacity(key.keys.len());
    for key_id in key.keys.keys() {
        out.push(key.derive_lookup_mac(key_id, purpose, context, value)?);
    }
    Ok(out)
}

fn build_aad(key_id: &str, table: &str, row_id: &str, field: &str) -> Vec<u8> {
    let parts = [key_id, table, row_id, field];
    let mut out = Vec::with_capacity(parts.iter().map(|p| 4 + p.len()).sum());
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p.as_bytes());
    }
    out
}

pub fn seal(
    key: &CryptoKey,
    table: &str,
    row_id: &str,
    field: &str,
    plaintext: &[u8],
) -> Result<String, CryptoError> {
    if table.is_empty() || row_id.is_empty() || field.is_empty() {
        return Err(CryptoError::Unconfigured);
    }
    let key_id = key.active_id.as_str();
    let dek = key.derive_dek(key_id, table, field)?;
    let cipher = Aes256Gcm::new_from_slice(&dek).map_err(|_| CryptoError::Unconfigured)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = build_aad(key_id, table, row_id, field);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::InvalidCiphertext)?;
    Ok(format!(
        "{ENVELOPE_VERSION}:{key_id}:{}:{}",
        URL_SAFE_NO_PAD.encode(nonce_bytes),
        URL_SAFE_NO_PAD.encode(ciphertext)
    ))
}

pub fn open(
    key: &CryptoKey,
    table: &str,
    row_id: &str,
    field: &str,
    envelope: &str,
) -> Result<Vec<u8>, CryptoError> {
    let mut parts = envelope.split(':');
    let (Some(ver), Some(key_id), Some(nonce_b64), Some(ct_b64), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(CryptoError::InvalidCiphertext);
    };
    if ver != ENVELOPE_VERSION || table.is_empty() || row_id.is_empty() || field.is_empty() {
        return Err(CryptoError::InvalidCiphertext);
    }
    let nonce_bytes = URL_SAFE_NO_PAD
        .decode(nonce_b64)
        .map_err(|_| CryptoError::InvalidCiphertext)?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(CryptoError::InvalidCiphertext);
    }
    let ciphertext = URL_SAFE_NO_PAD
        .decode(ct_b64)
        .map_err(|_| CryptoError::InvalidCiphertext)?;
    let dek = key.derive_dek(key_id, table, field)?;
    let cipher = Aes256Gcm::new_from_slice(&dek).map_err(|_| CryptoError::InvalidCiphertext)?;
    let aad = build_aad(key_id, table, row_id, field);
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::InvalidCiphertext)
}
