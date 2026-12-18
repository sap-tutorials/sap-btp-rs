//! Pure-Rust JWE compact serialization and decryption (`RSA-OAEP-256` + `A256GCM`)
//! for SAP BTP Credential Store, plus PEM / raw-base64-DER key normalization.

use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::TryRng;
use rand::rngs::SysRng;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::{Oaep, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{CredStoreError, Result};

/// Only permitted JWE key-management algorithm (`alg`).
pub const JWE_ALG_RSA_OAEP_256: &str = "RSA-OAEP-256";

/// Only permitted JWE content-encryption algorithm (`enc`).
pub const JWE_ENC_A256GCM: &str = "A256GCM";

const AES_256_KEY_LEN: usize = 32;
const AES_GCM_IV_LEN: usize = 12;
const AES_GCM_TAG_LEN: usize = 16;

/// Parsed JWE protected header.
#[derive(Debug, Clone, Deserialize)]
pub struct JweHeader {
    /// Key-management algorithm (must be `"RSA-OAEP-256"`).
    pub alg: String,
    /// Content-encryption algorithm (must be `"A256GCM"`).
    pub enc: String,
    /// Optional issued-at Unix timestamp in seconds.
    #[serde(default)]
    pub iat: Option<u64>,
    /// Optional compression algorithm (rejected when present).
    #[serde(default)]
    pub zip: Option<String>,
    /// Optional critical extension header names (rejected when non-empty).
    #[serde(default)]
    pub crit: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
struct OutgoingJweHeader {
    alg: &'static str,
    enc: &'static str,
    iat: u64,
}

/// Normalize a key or certificate that may be either already PEM-wrapped or raw base64 DER.
///
/// - If `raw` already begins with `-----BEGIN ` and contains `-----END `, line endings are
///   normalized (`\r\n` -> `\n`) and the PEM block is returned trimmed.
/// - Otherwise, all whitespace is stripped, the base64 body is wrapped at 64 characters per line,
///   and the result is enclosed in `-----BEGIN {label}-----` / `-----END {label}-----`.
#[must_use]
pub fn ensure_pem(raw: &str, label: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("-----BEGIN ") && trimmed.contains("-----END ") {
        return trimmed.replace("\r\n", "\n");
    }

    let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(cleaned.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    let mut col = 0usize;
    for ch in cleaned.chars() {
        if col == 64 {
            out.push('\n');
            col = 0;
        }
        out.push(ch);
        col += 1;
    }
    out.push_str("\n-----END ");
    out.push_str(label);
    out.push_str("-----");
    out
}

/// Parse an RSA private key from either PEM (`PRIVATE KEY` / `RSA PRIVATE KEY`) or raw base64 DER.
pub fn parse_private_key(raw: &str) -> Result<PrivateKey> {
    let pem = ensure_pem(raw, "PRIVATE KEY");
    if pem.is_empty() {
        return Err(CredStoreError::Jwe(
            "RSA private key material is empty".to_string(),
        ));
    }

    if pem.contains("BEGIN RSA PRIVATE KEY") {
        return PrivateKey::from_pkcs1_pem(&pem).map_err(|e| {
            CredStoreError::Jwe(format!("failed to parse PKCS#1 RSA private key: {e}"))
        });
    }

    match PrivateKey::from_pkcs8_pem(&pem) {
        Ok(key) => Ok(key),
        Err(pkcs8_err) => {
            if !raw.trim().starts_with("-----BEGIN ") {
                let pkcs1_pem = ensure_pem(raw, "RSA PRIVATE KEY");
                if let Ok(key) = PrivateKey::from_pkcs1_pem(&pkcs1_pem) {
                    return Ok(key);
                }
            }
            Err(CredStoreError::Jwe(format!(
                "failed to parse PKCS#8 RSA private key: {pkcs8_err}"
            )))
        }
    }
}

/// Parse an RSA public key from either PEM (`PUBLIC KEY` / `RSA PUBLIC KEY`) or raw base64 DER.
pub fn parse_public_key(raw: &str) -> Result<PublicKey> {
    let pem = ensure_pem(raw, "PUBLIC KEY");
    if pem.is_empty() {
        return Err(CredStoreError::Jwe(
            "RSA public key material is empty".to_string(),
        ));
    }

    if pem.contains("BEGIN RSA PUBLIC KEY") {
        return PublicKey::from_pkcs1_pem(&pem).map_err(|e| {
            CredStoreError::Jwe(format!("failed to parse PKCS#1 RSA public key: {e}"))
        });
    }

    match PublicKey::from_public_key_pem(&pem) {
        Ok(key) => Ok(key),
        Err(spki_err) => {
            if !raw.trim().starts_with("-----BEGIN ") {
                let pkcs1_pem = ensure_pem(raw, "RSA PUBLIC KEY");
                if let Ok(key) = PublicKey::from_pkcs1_pem(&pkcs1_pem) {
                    return Ok(key);
                }
            }
            Err(CredStoreError::Jwe(format!(
                "failed to parse SPKI RSA public key: {spki_err}"
            )))
        }
    }
}

/// Encrypt `plaintext` into RFC 7516 JWE Compact Serialization using `RSA-OAEP-256` + `A256GCM`.
///
/// The protected header is serialized as `{"alg":"RSA-OAEP-256","enc":"A256GCM","iat":<unix_secs>}`
/// and its base64url ASCII bytes are supplied as AES-256-GCM Additional Authenticated Data (AAD).
pub fn encrypt_jwe(public_key: &PublicKey, plaintext: &[u8]) -> Result<String> {
    let iat = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| CredStoreError::Jwe(format!("system clock is before UNIX epoch: {e}")))?
        .as_secs();
    encrypt_jwe_with_iat(public_key, plaintext, iat)
}

fn encrypt_jwe_with_iat(public_key: &PublicKey, plaintext: &[u8], iat: u64) -> Result<String> {
    let header = OutgoingJweHeader {
        alg: JWE_ALG_RSA_OAEP_256,
        enc: JWE_ENC_A256GCM,
        iat,
    };
    let protected_json = serde_json::to_vec(&header)?;
    let protected_b64 = URL_SAFE_NO_PAD.encode(protected_json);

    let mut cek = Zeroizing::new([0u8; AES_256_KEY_LEN]);
    SysRng
        .try_fill_bytes(&mut *cek)
        .map_err(|e| CredStoreError::Jwe(format!("OS CSPRNG failure generating CEK: {e}")))?;

    let mut iv = [0u8; AES_GCM_IV_LEN];
    SysRng
        .try_fill_bytes(&mut iv)
        .map_err(|e| CredStoreError::Jwe(format!("OS CSPRNG failure generating IV: {e}")))?;

    let encrypted_key = public_key
        .encrypt(&mut SysRng, Oaep::<Sha256>::new(), &cek[..])
        .map_err(|e| CredStoreError::Jwe(format!("RSA-OAEP-256 key encryption failed: {e}")))?;

    let cipher = Aes256Gcm::new_from_slice(&cek[..])
        .map_err(|_| CredStoreError::Jwe("invalid AES-256-GCM key length".to_string()))?;
    let nonce = Nonce::from(iv);
    let ciphertext_and_tag = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: protected_b64.as_bytes(),
            },
        )
        .map_err(|_| CredStoreError::Jwe("AES-256-GCM encryption failed".to_string()))?;

    if ciphertext_and_tag.len() < AES_GCM_TAG_LEN {
        return Err(CredStoreError::Jwe(
            "AES-256-GCM output shorter than authentication tag".to_string(),
        ));
    }
    let split_at = ciphertext_and_tag.len() - AES_GCM_TAG_LEN;
    let (ciphertext, tag) = ciphertext_and_tag.split_at(split_at);

    Ok(format!(
        "{}.{}.{}.{}.{}",
        protected_b64,
        URL_SAFE_NO_PAD.encode(encrypted_key),
        URL_SAFE_NO_PAD.encode(iv),
        URL_SAFE_NO_PAD.encode(ciphertext),
        URL_SAFE_NO_PAD.encode(tag),
    ))
}

/// Decrypt an RFC 7516 JWE Compact Serialization token with strict algorithm enforcement.
///
/// Only `alg == "RSA-OAEP-256"` AND `enc == "A256GCM"` are accepted; any other algorithm
/// returns [`CredStoreError::UnsupportedAlgorithm`] before any key unwrap or decryption runs.
pub fn decrypt_jwe(private_key: &PrivateKey, compact_jwe: &str) -> Result<Vec<u8>> {
    let trimmed = compact_jwe.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 5 {
        return Err(CredStoreError::Jwe(format!(
            "invalid JWE compact serialization: expected 5 dot-separated parts, got {}",
            parts.len()
        )));
    }
    let [
        protected_b64,
        encrypted_key_b64,
        iv_b64,
        ciphertext_b64,
        tag_b64,
    ] = [parts[0], parts[1], parts[2], parts[3], parts[4]];

    let protected_bytes = URL_SAFE_NO_PAD
        .decode(protected_b64)
        .map_err(|e| CredStoreError::Jwe(format!("invalid JWE protected header base64url: {e}")))?;
    let header: JweHeader = serde_json::from_slice(&protected_bytes)
        .map_err(|e| CredStoreError::Jwe(format!("invalid JWE protected header JSON: {e}")))?;

    // Algorithm-confusion defense: strictly allowlist RSA-OAEP-256 + A256GCM.
    if header.alg != JWE_ALG_RSA_OAEP_256 || header.enc != JWE_ENC_A256GCM {
        return Err(CredStoreError::UnsupportedAlgorithm {
            alg: header.alg,
            enc: header.enc,
        });
    }
    if header.zip.is_some() {
        return Err(CredStoreError::Jwe(
            "compressed JWE ('zip' header) is not supported".to_string(),
        ));
    }
    if let Some(crit) = &header.crit
        && !crit.is_empty()
    {
        return Err(CredStoreError::Jwe(
            "unsupported critical JWE header extensions ('crit')".to_string(),
        ));
    }

    let encrypted_key = URL_SAFE_NO_PAD
        .decode(encrypted_key_b64)
        .map_err(|e| CredStoreError::Jwe(format!("invalid JWE encrypted key base64url: {e}")))?;
    if encrypted_key.is_empty() {
        return Err(CredStoreError::Jwe(
            "JWE encrypted key must not be empty".to_string(),
        ));
    }

    let iv_bytes = URL_SAFE_NO_PAD
        .decode(iv_b64)
        .map_err(|e| CredStoreError::Jwe(format!("invalid JWE IV base64url: {e}")))?;
    let iv: [u8; AES_GCM_IV_LEN] = iv_bytes.try_into().map_err(|v: Vec<u8>| {
        CredStoreError::Jwe(format!(
            "invalid JWE IV length: expected {AES_GCM_IV_LEN} bytes, got {}",
            v.len()
        ))
    })?;

    let ciphertext = URL_SAFE_NO_PAD
        .decode(ciphertext_b64)
        .map_err(|e| CredStoreError::Jwe(format!("invalid JWE ciphertext base64url: {e}")))?;
    let tag = URL_SAFE_NO_PAD.decode(tag_b64).map_err(|e| {
        CredStoreError::Jwe(format!("invalid JWE authentication tag base64url: {e}"))
    })?;
    if tag.len() != AES_GCM_TAG_LEN {
        return Err(CredStoreError::Jwe(format!(
            "invalid JWE authentication tag length: expected {AES_GCM_TAG_LEN} bytes, got {}",
            tag.len()
        )));
    }

    let cek = Zeroizing::new(
        private_key
            .decrypt(Oaep::<Sha256>::new(), &encrypted_key)
            .map_err(|e| CredStoreError::Jwe(format!("RSA-OAEP-256 key decryption failed: {e}")))?,
    );
    if cek.len() != AES_256_KEY_LEN {
        return Err(CredStoreError::Jwe(format!(
            "unexpected unwrapped CEK length: expected {AES_256_KEY_LEN} bytes, got {}",
            cek.len()
        )));
    }

    let mut combined = Vec::with_capacity(ciphertext.len() + tag.len());
    combined.extend_from_slice(&ciphertext);
    combined.extend_from_slice(&tag);

    let cipher = Aes256Gcm::new_from_slice(&cek[..])
        .map_err(|_| CredStoreError::Jwe("invalid AES-256-GCM key length".to_string()))?;
    let nonce = Nonce::from(iv);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &combined,
                aad: protected_b64.as_bytes(),
            },
        )
        .map_err(|_| {
            CredStoreError::Jwe(
                "AES-256-GCM decryption or authentication tag verification failed".to_string(),
            )
        })?;

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

    fn generate_rsa2048_keypair() -> (PrivateKey, PublicKey) {
        let priv_key = PrivateKey::new(&mut SysRng, 2048).expect("generate RSA-2048 key");
        let pub_key = PublicKey::from(&priv_key);
        (priv_key, pub_key)
    }

    #[test]
    fn ensure_pem_handles_pem_and_raw_base64_der() {
        let raw = "A".repeat(130);
        let wrapped = ensure_pem(&raw, "PRIVATE KEY");
        let lines: Vec<&str> = wrapped.lines().collect();
        assert_eq!(lines[0], "-----BEGIN PRIVATE KEY-----");
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines[2].len(), 64);
        assert_eq!(lines[3].len(), 2);
        assert_eq!(lines[4], "-----END PRIVATE KEY-----");

        let existing = "  -----BEGIN PUBLIC KEY-----\r\nABCD\r\n-----END PUBLIC KEY-----  ";
        assert_eq!(
            ensure_pem(existing, "PUBLIC KEY"),
            "-----BEGIN PUBLIC KEY-----\nABCD\n-----END PUBLIC KEY-----"
        );
    }

    #[test]
    fn jwe_roundtrip_with_pem_and_raw_base64_der_keys() {
        let (priv_key, pub_key) = generate_rsa2048_keypair();

        // 1. PEM-wrapped keys
        let priv_pem = priv_key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let pub_pem = pub_key.to_public_key_pem(LineEnding::LF).unwrap();
        let parsed_priv_pem = parse_private_key(&priv_pem).unwrap();
        let parsed_pub_pem = parse_public_key(&pub_pem).unwrap();

        let payload = br#"{"name":"db-pass","value":"top-secret-value-123"}"#;
        let compact = encrypt_jwe(&parsed_pub_pem, payload).unwrap();

        // Verify compact JWE has 5 parts and expected protected header fields.
        let parts: Vec<&str> = compact.split('.').collect();
        assert_eq!(parts.len(), 5);
        let header: JweHeader =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header.alg, "RSA-OAEP-256");
        assert_eq!(header.enc, "A256GCM");
        assert!(header.iat.is_some_and(|ts| ts > 1_700_000_000));

        let decrypted = decrypt_jwe(&parsed_priv_pem, &compact).unwrap();
        assert_eq!(decrypted, payload);

        // 2. Raw base64 DER keys (no PEM headers)
        let priv_der_b64 = STANDARD.encode(priv_key.to_pkcs8_der().unwrap().as_bytes());
        let pub_der_b64 = STANDARD.encode(pub_key.to_public_key_der().unwrap().as_bytes());
        assert!(!priv_der_b64.contains("BEGIN"));
        assert!(!pub_der_b64.contains("BEGIN"));

        let parsed_priv_raw = parse_private_key(&priv_der_b64).unwrap();
        let parsed_pub_raw = parse_public_key(&pub_der_b64).unwrap();

        let compact2 = encrypt_jwe(&parsed_pub_raw, payload).unwrap();
        let decrypted2 = decrypt_jwe(&parsed_priv_raw, &compact2).unwrap();
        assert_eq!(decrypted2, payload);
    }

    #[test]
    fn rejects_algorithm_confusion_attacks() {
        let (priv_key, pub_key) = generate_rsa2048_keypair();
        let valid = encrypt_jwe(&pub_key, b"secret").unwrap();
        let parts: Vec<&str> = valid.split('.').collect();

        // alg: "none"
        let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","enc":"A256GCM"}"#);
        let forged_none = format!(
            "{}.{}.{}.{}.{}",
            none_header, parts[1], parts[2], parts[3], parts[4]
        );
        let err = decrypt_jwe(&priv_key, &forged_none).unwrap_err();
        assert!(
            matches!(
                err,
                CredStoreError::UnsupportedAlgorithm { ref alg, ref enc }
                    if alg == "none" && enc == "A256GCM"
            ),
            "unexpected error: {err:?}"
        );

        // enc: "A128CBC-HS256"
        let cbc_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RSA-OAEP-256","enc":"A128CBC-HS256"}"#);
        let forged_cbc = format!(
            "{}.{}.{}.{}.{}",
            cbc_header, parts[1], parts[2], parts[3], parts[4]
        );
        let err = decrypt_jwe(&priv_key, &forged_cbc).unwrap_err();
        assert!(
            matches!(
                err,
                CredStoreError::UnsupportedAlgorithm { ref alg, ref enc }
                    if alg == "RSA-OAEP-256" && enc == "A128CBC-HS256"
            ),
            "unexpected error: {err:?}"
        );

        // alg: "RSA1_5"
        let rsa15_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RSA1_5","enc":"A256GCM"}"#);
        let forged_rsa15 = format!(
            "{}.{}.{}.{}.{}",
            rsa15_header, parts[1], parts[2], parts[3], parts[4]
        );
        assert!(matches!(
            decrypt_jwe(&priv_key, &forged_rsa15),
            Err(CredStoreError::UnsupportedAlgorithm { .. })
        ));
    }

    #[test]
    fn protected_header_tampering_fails_aad_verification() {
        let (priv_key, pub_key) = generate_rsa2048_keypair();
        let compact = encrypt_jwe_with_iat(&pub_key, b"aad-protected", 1_700_000_000).unwrap();
        let parts: Vec<&str> = compact.split('.').collect();

        // Keep valid alg/enc, only tamper with `iat` in the protected header.
        let tampered_header =
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RSA-OAEP-256","enc":"A256GCM","iat":1700000001}"#);
        let tampered = format!(
            "{}.{}.{}.{}.{}",
            tampered_header, parts[1], parts[2], parts[3], parts[4]
        );

        let err = decrypt_jwe(&priv_key, &tampered).unwrap_err();
        assert!(matches!(err, CredStoreError::Jwe(_)));
    }

    #[test]
    fn rejects_malformed_compact_jwe() {
        let (priv_key, _) = generate_rsa2048_keypair();
        assert!(matches!(
            decrypt_jwe(&priv_key, "only.three.parts"),
            Err(CredStoreError::Jwe(_))
        ));
    }
}
