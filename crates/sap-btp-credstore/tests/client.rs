//! Mock HTTP integration tests for `sap-btp-credstore` covering all 3 SAP BTP Credential Store
//! binding variants, pure-Rust JWE round-trips, caching, invalidation, and error handling.

use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand::rngs::OsRng;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sap_btp_credstore::{
    CredStoreClient, CredStoreConfig, CredStoreCredentials, CredStoreEncryption, CredStoreError,
    JweHeader, NAMESPACE_HEADER, SecretRecord, SecretString, decrypt_jwe, encrypt_jwe, ensure_pem,
};
use sap_btp_env::bindings::{CredStoreAuthParam, CredStoreEncryptionParam, CredStoreParameters};
use sha2::{Digest, Sha256};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct TestKeyMaterial {
    client_priv: RsaPrivateKey,
    client_pub: RsaPublicKey,
    client_priv_pem: String,
    client_priv_raw_b64: String,
    server_priv: RsaPrivateKey,
    server_pub_pem: String,
    server_pub_raw_b64: String,
    mtls_cert_pem: String,
    mtls_key_pem: String,
}

fn test_keys() -> &'static TestKeyMaterial {
    static KEYS: OnceLock<TestKeyMaterial> = OnceLock::new();
    KEYS.get_or_init(|| {
        let client_priv = RsaPrivateKey::new(&mut OsRng, 2048).expect("client RSA-2048 key");
        let client_pub = RsaPublicKey::from(&client_priv);
        let client_priv_pem = client_priv
            .to_pkcs8_pem(LineEnding::LF)
            .expect("client priv PEM")
            .to_string();
        let client_priv_raw_b64 = STANDARD.encode(
            client_priv
                .to_pkcs8_der()
                .expect("client priv DER")
                .as_bytes(),
        );

        let server_priv = RsaPrivateKey::new(&mut OsRng, 2048).expect("server RSA-2048 key");
        let server_pub = RsaPublicKey::from(&server_priv);
        let server_pub_pem = server_pub
            .to_public_key_pem(LineEnding::LF)
            .expect("server pub PEM");
        let server_pub_raw_b64 = STANDARD.encode(
            server_pub
                .to_public_key_der()
                .expect("server pub DER")
                .as_bytes(),
        );

        let mtls_priv = RsaPrivateKey::new(&mut OsRng, 2048).expect("mTLS RSA-2048 key");
        let mtls_key_pem = mtls_priv
            .to_pkcs8_pem(LineEnding::LF)
            .expect("mTLS key PEM")
            .to_string();
        let mtls_cert_pem = generate_self_signed_cert_pem(&mtls_priv);

        TestKeyMaterial {
            client_priv,
            client_pub,
            client_priv_pem,
            client_priv_raw_b64,
            server_priv,
            server_pub_pem,
            server_pub_raw_b64,
            mtls_cert_pem,
            mtls_key_pem,
        }
    })
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Build a minimal valid self-signed X.509 v1 certificate PEM from a freshly generated RSA key
/// so tests never embed static private keys in source code.
fn generate_self_signed_cert_pem(priv_key: &RsaPrivateKey) -> String {
    let pub_key = RsaPublicKey::from(priv_key);
    let spki = pub_key.to_public_key_der().expect("SPKI DER");

    // sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL
    let alg_id = der_tlv(
        0x30,
        &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
        ],
    );

    // Name: CN=credstore-test
    let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    atv.extend_from_slice(&der_tlv(0x0c, b"credstore-test"));
    let name = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));

    // Validity: 2025-01-01 to 2035-01-01
    let mut validity_inner = der_tlv(0x17, b"250101000000Z");
    validity_inner.extend_from_slice(&der_tlv(0x17, b"350101000000Z"));
    let validity = der_tlv(0x30, &validity_inner);

    // X.509 v3 explicit version tag: [0] EXPLICIT INTEGER 2
    let mut tbs_inner = vec![0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01]; // v3 + serialNumber = 1
    tbs_inner.extend_from_slice(&alg_id);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(spki.as_bytes());
    let tbs = der_tlv(0x30, &tbs_inner);

    let digest = Sha256::digest(&tbs);
    let sig = priv_key
        .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
        .expect("sign test X.509 cert");
    let mut sig_bits = Vec::with_capacity(1 + sig.len());
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(&sig);
    let sig_bit_string = der_tlv(0x03, &sig_bits);

    let mut cert_inner = Vec::with_capacity(tbs.len() + alg_id.len() + sig_bit_string.len());
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&alg_id);
    cert_inner.extend_from_slice(&sig_bit_string);
    let cert_der = der_tlv(0x30, &cert_inner);

    ensure_pem(&STANDARD.encode(cert_der), "CERTIFICATE")
}

fn encrypt_record_for_client(record: &serde_json::Value) -> String {
    let bytes = serde_json::to_vec(record).expect("serialize record");
    encrypt_jwe(&test_keys().client_pub, &bytes).expect("encrypt JWE response")
}

fn basic_creds(url: String, with_server_pub: bool) -> CredStoreCredentials {
    let keys = test_keys();
    CredStoreCredentials {
        url,
        username: "basic-user".to_string(),
        password: Some(SecretString::new("basic-pass")),
        certificate: None,
        key: None,
        encryption: Some(CredStoreEncryption {
            client_private_key: Some(SecretString::new(keys.client_priv_pem.clone())),
            server_public_key: with_server_pub.then(|| keys.server_pub_pem.clone()),
        }),
        parameters: Some(CredStoreParameters {
            authentication: Some(CredStoreAuthParam {
                auth_type: Some("basic".to_string()),
            }),
            encryption: Some(CredStoreEncryptionParam {
                payload: Some(if with_server_pub {
                    "enabled".to_string()
                } else {
                    "disabled".to_string()
                }),
            }),
        }),
    }
}

fn mtls_creds(url: String, with_server_pub: bool) -> CredStoreCredentials {
    let keys = test_keys();
    CredStoreCredentials {
        url,
        username: "mtls-user".to_string(),
        password: None,
        certificate: Some(keys.mtls_cert_pem.clone()),
        key: Some(SecretString::new(keys.mtls_key_pem.clone())),
        encryption: Some(CredStoreEncryption {
            // Exercise raw base64 DER normalization in client constructor.
            client_private_key: Some(SecretString::new(keys.client_priv_raw_b64.clone())),
            server_public_key: with_server_pub.then(|| keys.server_pub_raw_b64.clone()),
        }),
        parameters: None,
    }
}

#[tokio::test]
async fn variant1_basic_auth_read_cache_write_delete_and_404() {
    let server = MockServer::start().await;
    let expected_auth = format!("Basic {}", STANDARD.encode("basic-user:basic-pass"));

    let initial_jwe = encrypt_record_for_client(&serde_json::json!({
        "name": "db-password",
        "value": "s3cr3t-v1",
        "username": "dbadmin",
        "metadata": "primary",
        "modifiedAt": "2026-01-01T00:00:00Z"
    }));

    Mock::given(method("GET"))
        .and(path("/password"))
        .and(query_param("name", "db-password"))
        .and(header("authorization", expected_auth.as_str()))
        .and(header(NAMESPACE_HEADER, "my-app.prod"))
        .and(header("accept", "application/jose"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/jose")
                .set_body_string(initial_jwe),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/password"))
        .and(query_param("name", "missing-secret"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/password"))
        .and(header("authorization", expected_auth.as_str()))
        .and(header(NAMESPACE_HEADER, "my-app.prod"))
        .and(header("content-type", "application/json"))
        .and(body_json(serde_json::json!({
            "name": "db-password",
            "value": "s3cr3t-v2"
        })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/password"))
        .and(query_param("name", "db-password"))
        .and(header("authorization", expected_auth.as_str()))
        .and(header(NAMESPACE_HEADER, "my-app.prod"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/password"))
        .and(query_param("name", "already-gone"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;

    let creds = basic_creds(server.uri(), false);
    let client = CredStoreClient::new(&creds, "my-app.prod").expect("build Basic client");
    assert!(!client.is_mtls());
    assert!(!client.is_payload_encryption_enabled());
    assert_eq!(client.namespace(), "my-app.prod");

    // Ensure Debug never leaks secrets or auth headers.
    let debug_str = format!("{client:?}");
    assert!(!debug_str.contains("basic-pass"));
    assert!(!debug_str.contains("BEGIN PRIVATE KEY"));

    // First read hits HTTP server; second read hits TTL cache (Mock expects exactly 1 GET).
    let rec = client
        .read_password("db-password")
        .await
        .expect("read password")
        .expect("record present");
    assert_eq!(rec.name, "db-password");
    assert_eq!(rec.value.expose(), "s3cr3t-v1");
    assert_eq!(rec.username.as_deref(), Some("dbadmin"));
    assert_eq!(rec.metadata.as_deref(), Some("primary"));
    assert!(!format!("{rec:?}").contains("s3cr3t-v1"));

    let cached_val = client
        .read_password_value("db-password")
        .await
        .expect("cached read")
        .expect("value present");
    assert_eq!(cached_val.expose(), "s3cr3t-v1");

    // 404 returns Ok(None).
    assert!(
        client
            .read_password("missing-secret")
            .await
            .expect("404 read")
            .is_none()
    );

    // Write sends plaintext JSON (payload encryption disabled) and invalidates cache.
    client
        .write_password("db-password", "s3cr3t-v2")
        .await
        .expect("write password");

    // Delete succeeds and 404 delete is idempotent Ok(()).
    client
        .delete_password("db-password")
        .await
        .expect("delete password");
    client
        .delete_password("already-gone")
        .await
        .expect("404 delete is idempotent");
}

#[tokio::test]
async fn variant2_mtls_basic_empty_password_header_and_raw_der_key() {
    let server = MockServer::start().await;
    // mTLS bindings send Basic <base64("username:")>.
    let expected_auth = format!("Basic {}", STANDARD.encode("mtls-user:"));

    let jwe_resp = encrypt_record_for_client(&serde_json::json!({
        "name": "signing-key",
        "value": "PEM-KEY-CONTENT",
        "format": "pem"
    }));

    Mock::given(method("GET"))
        .and(path("/key"))
        .and(query_param("name", "signing-key"))
        .and(header("authorization", expected_auth.as_str()))
        .and(header(NAMESPACE_HEADER, "ns-mtls"))
        .and(header("accept", "application/jose"))
        .respond_with(ResponseTemplate::new(200).set_body_string(jwe_resp))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/password"))
        .and(header("authorization", expected_auth.as_str()))
        .and(header("content-type", "application/json"))
        .and(body_json(serde_json::json!({
            "name": "api-token",
            "value": "tok-123"
        })))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/key"))
        .and(query_param("name", "signing-key"))
        .and(header("authorization", expected_auth.as_str()))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    let creds = mtls_creds(server.uri(), false);
    let client = CredStoreClient::new(&creds, "ns-mtls").expect("build mTLS client");
    assert!(client.is_mtls());
    assert!(!client.is_payload_encryption_enabled());

    let key_rec = client
        .read_key("signing-key")
        .await
        .expect("read key")
        .expect("key present");
    assert_eq!(key_rec.value.expose(), "PEM-KEY-CONTENT");
    assert_eq!(key_rec.format.as_deref(), Some("pem"));

    client
        .write_password("api-token", "tok-123")
        .await
        .expect("write password");
    client.delete_key("signing-key").await.expect("delete key");
}

#[tokio::test]
async fn variant3_mtls_bidirectional_jwe_encrypts_post_payload() {
    let server = MockServer::start().await;
    let expected_auth = format!("Basic {}", STANDARD.encode("mtls-user:"));

    Mock::given(method("POST"))
        .and(path("/password"))
        .and(header("authorization", expected_auth.as_str()))
        .and(header(NAMESPACE_HEADER, "ns-jwe"))
        .and(header("content-type", "application/jose"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    let creds = mtls_creds(server.uri(), true);
    let client = CredStoreClient::new(&creds, "ns-jwe").expect("build bidirectional JWE client");
    assert!(client.is_mtls());
    assert!(client.is_payload_encryption_enabled());

    client
        .write_password("jwe-secret", "ultra-secret-value")
        .await
        .expect("write encrypted password");

    let requests = server.received_requests().await.expect("received requests");
    assert_eq!(requests.len(), 1);
    let jwe_body = std::str::from_utf8(&requests[0].body).expect("UTF-8 JWE body");

    // Verify compact JWE protected header fields.
    let parts: Vec<&str> = jwe_body.split('.').collect();
    assert_eq!(parts.len(), 5);
    let header_bytes = URL_SAFE_NO_PAD.decode(parts[0]).expect("header base64url");
    let jwe_header: JweHeader = serde_json::from_slice(&header_bytes).expect("header JSON");
    assert_eq!(jwe_header.alg, "RSA-OAEP-256");
    assert_eq!(jwe_header.enc, "A256GCM");
    assert!(jwe_header.iat.is_some());

    // Decrypt using the mock server's private key and verify the JSON payload.
    let decrypted = decrypt_jwe(&test_keys().server_priv, jwe_body).expect("server decrypts JWE");
    let parsed: serde_json::Value = serde_json::from_slice(&decrypted).expect("decrypted JSON");
    assert_eq!(
        parsed,
        serde_json::json!({
            "name": "jwe-secret",
            "value": "ultra-secret-value"
        })
    );

    // Also verify Basic auth + bidirectional JWE (using PEM-wrapped server_public_key).
    let basic_server = MockServer::start().await;
    let basic_auth = format!("Basic {}", STANDARD.encode("basic-user:basic-pass"));
    Mock::given(method("POST"))
        .and(path("/password"))
        .and(header("authorization", basic_auth.as_str()))
        .and(header(NAMESPACE_HEADER, "ns-basic-jwe"))
        .and(header("content-type", "application/jose"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&basic_server)
        .await;

    let basic_jwe_client =
        CredStoreClient::new(&basic_creds(basic_server.uri(), true), "ns-basic-jwe")
            .expect("build Basic bidirectional JWE client");
    assert!(!basic_jwe_client.is_mtls());
    assert!(basic_jwe_client.is_payload_encryption_enabled());
    basic_jwe_client
        .write_password("basic-jwe-pw", "pw-encrypted")
        .await
        .expect("write Basic JWE password");

    let basic_reqs = basic_server
        .received_requests()
        .await
        .expect("received requests");
    let basic_jwe = std::str::from_utf8(&basic_reqs[0].body).expect("UTF-8 JWE");
    let basic_decrypted =
        decrypt_jwe(&test_keys().server_priv, basic_jwe).expect("decrypt Basic JWE");
    let basic_parsed: serde_json::Value = serde_json::from_slice(&basic_decrypted).unwrap();
    assert_eq!(
        basic_parsed,
        serde_json::json!({"name": "basic-jwe-pw", "value": "pw-encrypted"})
    );
}

#[tokio::test]
async fn cache_invalidation_clear_and_disable_work() {
    let server = MockServer::start().await;

    let jwe = encrypt_record_for_client(&serde_json::json!({
        "name": "cached-pw",
        "value": "val-1"
    }));

    // Expect 3 HTTP calls: initial read, post-invalidate read, post-clear_cache read.
    Mock::given(method("GET"))
        .and(path("/password"))
        .and(query_param("name", "cached-pw"))
        .respond_with(ResponseTemplate::new(200).set_body_string(jwe.clone()))
        .expect(3)
        .mount(&server)
        .await;

    let client = CredStoreClient::from_config(
        CredStoreConfig::new(basic_creds(server.uri(), false), "cache-ns")
            .with_cache_ttl(Some(Duration::from_secs(300))),
    )
    .expect("build caching client");

    let _ = client.read_password("cached-pw").await.unwrap();
    // Hits cache (no extra HTTP request).
    let _ = client.read_password("cached-pw").await.unwrap();

    client.invalidate("cached-pw").await;
    let _ = client.read_password("cached-pw").await.unwrap();

    client.clear_cache();
    let _ = client.read_password("cached-pw").await.unwrap();

    // Separate client with caching disabled hits server every time.
    let server2 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/password"))
        .and(query_param("name", "uncached"))
        .respond_with(ResponseTemplate::new(200).set_body_string(jwe))
        .expect(2)
        .mount(&server2)
        .await;

    let uncached = CredStoreClient::from_config(
        CredStoreConfig::new(basic_creds(server2.uri(), false), "cache-ns").with_cache_ttl(None),
    )
    .expect("build uncached client");
    let _ = uncached.read_password("uncached").await.unwrap();
    let _ = uncached.read_password("uncached").await.unwrap();
}

#[tokio::test]
async fn rejects_invalid_inputs_server_errors_and_algorithm_confusion() {
    let server = MockServer::start().await;

    // Invalid namespace rejected at construction.
    assert!(matches!(
        CredStoreClient::new(&basic_creds(server.uri(), false), "../escape"),
        Err(CredStoreError::Validation(_))
    ));

    // Malicious server returning `alg: "none"` JWE.
    let valid_jwe = encrypt_record_for_client(&serde_json::json!({"name": "a", "value": "b"}));
    let parts: Vec<&str> = valid_jwe.split('.').collect();
    let forged_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","enc":"A256GCM"}"#);
    let forged_jwe = format!(
        "{}.{}.{}.{}.{}",
        forged_header, parts[1], parts[2], parts[3], parts[4]
    );

    Mock::given(method("GET"))
        .and(path("/password"))
        .and(query_param("name", "forged"))
        .respond_with(ResponseTemplate::new(200).set_body_string(forged_jwe))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/password"))
        .and(query_param("name", "server-err"))
        .respond_with(ResponseTemplate::new(500).set_body_string("internal error"))
        .expect(1)
        .mount(&server)
        .await;

    let client = CredStoreClient::new(&basic_creds(server.uri(), false), "sec-ns").unwrap();

    // Validation errors happen before any HTTP call.
    assert!(matches!(
        client.read_password("../etc/passwd").await,
        Err(CredStoreError::Validation(_))
    ));
    assert!(matches!(
        client.write_password("valid-alias", "").await,
        Err(CredStoreError::Validation(_))
    ));
    assert!(matches!(
        client.delete_key("bad\r\nalias").await,
        Err(CredStoreError::Validation(_))
    ));

    // Algorithm confusion from server is rejected.
    assert!(matches!(
        client.read_password("forged").await,
        Err(CredStoreError::UnsupportedAlgorithm { .. })
    ));

    // HTTP 500 maps to CredStoreError::Api.
    assert!(matches!(
        client.read_password("server-err").await,
        Err(CredStoreError::Api { status: 500, .. })
    ));

    // Make sure SecretRecord can be deserialized cleanly from minimal JSON.
    let minimal: SecretRecord =
        serde_json::from_str(r#"{"name":"k","value":"v"}"#).expect("minimal SecretRecord");
    assert_eq!(minimal.value.expose(), "v");
    // Also verify `client_priv` roundtrip helper in TestKeyMaterial isn't dead code.
    let roundtrip = decrypt_jwe(&test_keys().client_priv, &valid_jwe).unwrap();
    assert!(!roundtrip.is_empty());
}
