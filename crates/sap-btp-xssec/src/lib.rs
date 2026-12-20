//! SAP BTP JWT authentication & authorization (`@sap/xssec` equivalent in pure Rust).
//!
//! Supports:
//! - **XSUAA** JWT validation with strict SSRF-protected `jku` validation and static
//!   `verificationkey` PEM fallback
//! - **IAS (SAP Cloud Identity Services)** JWT validation with trusted-domain OIDC discovery
//!   (`/.well-known/openid-configuration`) and `jwks_uri` domain verification
//! - **Hybrid XSUAA + IAS** validation (auto-detected via [`JwtValidator::from_env`])
//! - Asymmetric-only signature verification (`RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `PS256`;
//!   never `HS256` or `none`)
//! - `moka` JWKS & OIDC caching (15-minute TTL, automatic unknown-`kid` refresh with cooldown guard)
//! - First-class **Axum / Tower** integration ([`XssecLayer`], [`XssecMiddleware`],
//!   [`require_auth`], [`require_scope`], [`AuthenticatedPrincipal`], [`XssecAuth`])

pub mod axum_ext;
pub mod error;
pub mod jwks;
pub mod principal;
pub mod validator;

pub use axum_ext::{XssecAuth, XssecLayer, XssecMiddleware, require_auth, require_scope};
pub use error::{Result, XssecError};
pub use jwks::{DEFAULT_JWKS_TTL, DEFAULT_REFRESH_COOLDOWN};
pub use principal::{AuthProvider, AuthenticatedPrincipal, SecurityContext, XSAPPNAME_PREFIX};
pub use validator::{JwtValidator, extract_bearer_token};

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::middleware;
    use axum::routing::get;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use http_body_util::BodyExt as _;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use rand::rngs::SysRng;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use rsa::traits::PublicKeyParts as _;
    use rsa::{PrivateKey, PublicKey};
    use sap_btp_env::{BtpEnvironment, IasCredentials, XsuaaCredentials};
    use serde_json::{Value, json};
    use tower::ServiceExt as _;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    struct TestRsaKey {
        kid: String,
        encoding_key: EncodingKey,
        public_pem: String,
        jwk_json: Value,
    }

    impl TestRsaKey {
        fn generate(kid: &str) -> Self {
            let private = PrivateKey::new(&mut SysRng, 2048).expect("generate 2048-bit RSA key");
            let public = PublicKey::from(&private);

            let private_pem = private
                .to_pkcs8_pem(LineEnding::LF)
                .expect("encode PKCS#8 private PEM");
            let public_pem = public
                .to_public_key_pem(LineEnding::LF)
                .expect("encode SPKI public PEM");

            let n = URL_SAFE_NO_PAD.encode(public.n().to_be_bytes_trimmed_vartime());
            let e = URL_SAFE_NO_PAD.encode(public.e().to_be_bytes_trimmed_vartime());

            let jwk_json = json!({
                "kty": "RSA",
                "kid": kid,
                "alg": "RS256",
                "use": "sig",
                "n": n,
                "e": e,
                // Include XSUAA's extra `value` field to verify unknown fields are ignored cleanly.
                "value": public_pem,
            });

            let encoding_key =
                EncodingKey::from_rsa_pem(private_pem.as_bytes()).expect("parse RSA encoding key");

            Self {
                kid: kid.to_string(),
                encoding_key,
                public_pem,
                jwk_json,
            }
        }

        fn sign(&self, jku: Option<&str>, claims: &Value) -> String {
            let mut header = Header::new(Algorithm::RS256);
            header.kid = Some(self.kid.clone());
            header.jku = jku.map(ToString::to_string);
            encode(&header, claims, &self.encoding_key).expect("sign RS256 JWT")
        }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after UNIX_EPOCH")
            .as_secs()
    }

    fn xsuaa_creds(
        base_url: &str,
        uaadomain: &str,
        verificationkey: Option<String>,
    ) -> XsuaaCredentials {
        XsuaaCredentials {
            url: base_url.to_string(),
            certurl: None,
            uaadomain: uaadomain.to_string(),
            clientid: "sb-tutorials!t1".to_string(),
            clientsecret: None,
            certificate: None,
            key: None,
            xsappname: "tutorials!t1".to_string(),
            verificationkey,
            credential_type: None,
            tenantid: Some("zone-123".to_string()),
            subaccountid: None,
            trustedclientidsuffix: None,
        }
    }

    fn ias_creds(base_url: &str, domains: Vec<String>) -> IasCredentials {
        IasCredentials {
            url: base_url.to_string(),
            clientid: "ias-app-client-1".to_string(),
            clientsecret: None,
            certificate: None,
            key: None,
            domains,
            app_tid: Some("ias-zone-999".to_string()),
            credential_type: None,
        }
    }

    #[tokio::test]
    async fn validates_xsuaa_token_via_jku_and_caches_jwks_and_checks_scopes() {
        let server = MockServer::start().await;
        let key = TestRsaKey::generate("xsuaa-key-1");

        Mock::given(method("GET"))
            .and(path("/token_keys"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "keys": [key.jwk_json] })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let jku = format!("{}/token_keys", server.uri());
        let iss = format!("{}/oauth/token", server.uri());
        let exp = now_secs() + 3600;
        let token = key.sign(
            Some(&jku),
            &json!({
                "sub": "user-42",
                "iss": iss,
                "aud": ["tutorials!t1"],
                "cid": "sb-tutorials!t1",
                "user_uuid": "I809764",
                "user_name": "jdoe",
                "email": "jane.doe@sap.com",
                "given_name": "Jane",
                "family_name": "Doe",
                "origin": "sap.default",
                "zid": "zone-123",
                "scope": ["openid", "tutorials!t1.Admin", "tutorials!t1.Read"],
                "exp": exp,
                "nbf": now_secs() - 10,
            }),
        );

        let validator = JwtValidator::from_xsuaa(xsuaa_creds(&server.uri(), "127.0.0.1", None))
            .unwrap()
            .with_allow_insecure_http(true);

        let principal = validator.validate(&token).await.unwrap();
        assert_eq!(principal.provider, AuthProvider::Xsuaa);
        assert_eq!(principal.subject, "user-42");
        assert_eq!(principal.user_uuid.as_deref(), Some("I809764"));
        assert_eq!(principal.user_name.as_deref(), Some("jdoe"));
        assert_eq!(principal.email.as_deref(), Some("jane.doe@sap.com"));
        assert_eq!(principal.given_name.as_deref(), Some("Jane"));
        assert_eq!(principal.family_name.as_deref(), Some("Doe"));
        assert_eq!(principal.origin.as_deref(), Some("sap.default"));
        assert_eq!(principal.zone_uuid.as_deref(), Some("zone-123"));
        assert_eq!(principal.client_id.as_deref(), Some("sb-tutorials!t1"));
        assert_eq!(principal.xsappname.as_deref(), Some("tutorials!t1"));
        assert_eq!(principal.display_name(), "Jane Doe");

        assert!(principal.has_scope("$XSAPPNAME.Admin"));
        assert!(principal.has_scope("tutorials!t1.Admin"));
        assert!(principal.has_scope("openid"));
        assert!(principal.has_local_scope("Read"));
        assert!(!principal.has_scope("$XSAPPNAME.SuperAdmin"));
        assert!(principal.require_scope("$XSAPPNAME.Admin").is_ok());
        let missing = principal
            .require_scope("$XSAPPNAME.SuperAdmin")
            .unwrap_err();
        assert!(missing.is_forbidden());

        // Second validation must hit moka JWKS cache (wiremock expects exactly 1 request).
        let principal2 = validator.validate(&token).await.unwrap();
        assert_eq!(principal2.subject, "user-42");
    }

    #[tokio::test]
    async fn rejects_forged_jku_domain_traversal_and_insecure_scheme_before_any_http_call() {
        let server = MockServer::start().await;
        let key = TestRsaKey::generate("k1");

        // Mount catch-all expecting ZERO HTTP requests.
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let validator = JwtValidator::from_xsuaa(xsuaa_creds(
            "https://sub.authentication.eu10.hana.ondemand.com",
            "authentication.eu10.hana.ondemand.com",
            None,
        ))
        .unwrap();

        let base_claims = json!({
            "sub": "attacker",
            "iss": "https://sub.authentication.eu10.hana.ondemand.com/oauth/token",
            "aud": ["tutorials!t1"],
            "exp": now_secs() + 3600,
        });

        let evil_jkus = [
            "https://evil.example/token_keys",
            "https://evil-authentication.eu10.hana.ondemand.com/token_keys",
            "https://sub.authentication.eu10.hana.ondemand.com/foo/../token_keys",
            "https://sub.authentication.eu10.hana.ondemand.com/token_keys?redirect=evil",
            "https://sub.authentication.eu10.hana.ondemand.com/evil_keys",
            "https://user:pass@sub.authentication.eu10.hana.ondemand.com/token_keys",
            "http://sub.authentication.eu10.hana.ondemand.com/token_keys",
        ];

        for jku in evil_jkus {
            let token = key.sign(Some(jku), &base_claims);
            let err = validator.validate(&token).await.unwrap_err();
            assert!(
                err.is_unauthorized(),
                "expected Unauthorized for forged jku '{jku}', got: {err:?}"
            );
        }

        // Also test forged jku pointing at our running mock server with non-matching uaadomain:
        let mock_jku = format!("{}/token_keys", server.uri());
        let token = key.sign(Some(&mock_jku), &base_claims);
        let err = validator
            .with_allow_insecure_http(true)
            .validate(&token)
            .await
            .unwrap_err();
        assert!(err.is_unauthorized());
    }

    #[tokio::test]
    async fn validates_xsuaa_static_verificationkey_fallback_when_jku_absent() {
        let key = TestRsaKey::generate("static-key");
        let validator = JwtValidator::from_xsuaa(xsuaa_creds(
            "https://sub.authentication.eu10.hana.ondemand.com",
            "authentication.eu10.hana.ondemand.com",
            Some(key.public_pem.clone()),
        ))
        .unwrap();

        let token = key.sign(
            None,
            &json!({
                "sub": "static-user",
                "iss": "https://sub.authentication.eu10.hana.ondemand.com/oauth/token",
                "cid": "sb-tutorials!t1",
                "scope": ["tutorials!t1.Viewer"],
                "exp": now_secs() + 3600,
            }),
        );

        let principal = validator.validate(&token).await.unwrap();
        assert_eq!(principal.provider, AuthProvider::Xsuaa);
        assert_eq!(principal.subject, "static-user");
        assert!(principal.has_scope("$XSAPPNAME.Viewer"));
    }

    #[tokio::test]
    async fn validates_ias_token_via_oidc_discovery() {
        let server = MockServer::start().await;
        let key = TestRsaKey::generate("ias-key-1");

        let jwks_uri = format!("{}/oauth2/certs", server.uri());
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": server.uri(),
                "jwks_uri": jwks_uri,
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/oauth2/certs"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "keys": [key.jwk_json] })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let token = key.sign(
            None,
            &json!({
                "sub": "P000123",
                "iss": server.uri(),
                "aud": "ias-app-client-1",
                "azp": "ias-app-client-1",
                "preferred_username": "p000123",
                "email": "dev@example.com",
                "given_name": "Max",
                "family_name": "Mustermann",
                "app_tid": "ias-tenant-abc",
                "ias_iss": server.uri(),
                "scope": "openid email profile",
                "exp": now_secs() + 3600,
            }),
        );

        let validator = JwtValidator::from_ias(ias_creds(&server.uri(), vec!["127.0.0.1".into()]))
            .unwrap()
            .with_allow_insecure_http(true);

        let principal = validator.validate(&token).await.unwrap();
        assert_eq!(principal.provider, AuthProvider::Ias);
        assert_eq!(principal.subject, "P000123");
        assert_eq!(principal.user_name.as_deref(), Some("p000123"));
        assert_eq!(principal.zone_uuid.as_deref(), Some("ias-tenant-abc"));
        assert_eq!(principal.client_id.as_deref(), Some("ias-app-client-1"));
        assert_eq!(principal.origin.as_deref(), Some(server.uri().as_str()));
        assert_eq!(principal.display_name(), "Max Mustermann");
        assert!(principal.has_scope("openid"));
        assert!(principal.has_scope("email"));

        // Second call hits both OIDC discovery cache and JWKS cache (expect(1) on both mocks).
        let principal2 = validator.validate(&token).await.unwrap();
        assert_eq!(principal2.provider, AuthProvider::Ias);
    }

    #[tokio::test]
    async fn rejects_ias_discovery_returning_untrusted_jwks_uri() {
        let server = MockServer::start().await;
        let key = TestRsaKey::generate("ias-key-bad");

        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": server.uri(),
                "jwks_uri": "https://evil.attacker.example/certs",
            })))
            .expect(1)
            .mount(&server)
            .await;

        let token = key.sign(
            None,
            &json!({
                "sub": "P000999",
                "iss": server.uri(),
                "aud": "ias-app-client-1",
                "exp": now_secs() + 3600,
            }),
        );

        let validator = JwtValidator::from_ias(ias_creds(&server.uri(), vec![]))
            .unwrap()
            .with_allow_insecure_http(true);

        let err = validator.validate(&token).await.unwrap_err();
        assert!(err.is_unauthorized());
    }

    #[tokio::test]
    async fn hybrid_validator_accepts_both_xsuaa_and_ias_and_loads_from_env() {
        let xsuaa_server = MockServer::start().await;
        let ias_server = MockServer::start().await;

        let xsuaa_key = TestRsaKey::generate("hybrid-xsuaa");
        let ias_key = TestRsaKey::generate("hybrid-ias");

        Mock::given(method("GET"))
            .and(path("/token_keys"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "keys": [xsuaa_key.jwk_json] })),
            )
            .mount(&xsuaa_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": ias_server.uri(),
                "jwks_uri": format!("{}/oauth2/certs", ias_server.uri()),
            })))
            .mount(&ias_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/oauth2/certs"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "keys": [ias_key.jwk_json] })),
            )
            .mount(&ias_server)
            .await;

        let vcap = json!({
            "xsuaa": [{
                "name": "tutorials-xsuaa",
                "label": "xsuaa",
                "plan": "application",
                "tags": ["xsuaa"],
                "credentials": {
                    "url": xsuaa_server.uri(),
                    "uaadomain": "127.0.0.1",
                    "clientid": "sb-tutorials!t1",
                    "xsappname": "tutorials!t1"
                }
            }],
            "identity": [{
                "name": "tutorials-ias",
                "label": "identity",
                "plan": "application",
                "tags": ["identity"],
                "credentials": {
                    "url": ias_server.uri(),
                    "clientid": "ias-app-client-1",
                    "domains": ["127.0.0.1"]
                }
            }]
        });

        let env = BtpEnvironment::from_vcap_json(&vcap.to_string()).unwrap();
        let validator = JwtValidator::from_env(&env)
            .unwrap()
            .with_allow_insecure_http(true);

        let xsuaa_token = xsuaa_key.sign(
            Some(&format!("{}/token_keys", xsuaa_server.uri())),
            &json!({
                "sub": "xsuaa-user",
                "iss": format!("{}/oauth/token", xsuaa_server.uri()),
                "aud": ["tutorials!t1"],
                "scope": ["tutorials!t1.Admin"],
                "exp": now_secs() + 3600,
            }),
        );

        let ias_token = ias_key.sign(
            None,
            &json!({
                "sub": "ias-user",
                "iss": ias_server.uri(),
                "aud": ["ias-app-client-1"],
                "scope": "openid",
                "exp": now_secs() + 3600,
            }),
        );

        let p_xsuaa = validator.validate(&xsuaa_token).await.unwrap();
        assert_eq!(p_xsuaa.provider, AuthProvider::Xsuaa);
        assert_eq!(p_xsuaa.subject, "xsuaa-user");
        assert!(p_xsuaa.has_scope("$XSAPPNAME.Admin"));

        let p_ias = validator.validate(&ias_token).await.unwrap();
        assert_eq!(p_ias.provider, AuthProvider::Ias);
        assert_eq!(p_ias.subject, "ias-user");
        assert!(p_ias.has_scope("openid"));
    }

    #[tokio::test]
    async fn rejects_expired_wrong_signature_wrong_audience_and_hs256_tokens() {
        let server = MockServer::start().await;
        let good_key = TestRsaKey::generate("good-key");
        let wrong_key = TestRsaKey::generate("good-key"); // same kid, different RSA keypair!

        Mock::given(method("GET"))
            .and(path("/token_keys"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "keys": [good_key.jwk_json] })),
            )
            .mount(&server)
            .await;

        let jku = format!("{}/token_keys", server.uri());
        let iss = format!("{}/oauth/token", server.uri());
        let validator = JwtValidator::from_xsuaa(xsuaa_creds(&server.uri(), "127.0.0.1", None))
            .unwrap()
            .with_allow_insecure_http(true)
            .with_leeway(0);

        // 1. Expired token
        let expired = good_key.sign(
            Some(&jku),
            &json!({
                "sub": "u1",
                "iss": iss,
                "aud": ["tutorials!t1"],
                "exp": now_secs() - 300,
            }),
        );
        assert!(
            validator
                .validate(&expired)
                .await
                .unwrap_err()
                .is_unauthorized()
        );

        // 2. Wrong signature
        let bad_sig = wrong_key.sign(
            Some(&jku),
            &json!({
                "sub": "u1",
                "iss": iss,
                "aud": ["tutorials!t1"],
                "exp": now_secs() + 3600,
            }),
        );
        assert!(
            validator
                .validate(&bad_sig)
                .await
                .unwrap_err()
                .is_unauthorized()
        );

        // 3. Wrong audience / client_id
        let bad_aud = good_key.sign(
            Some(&jku),
            &json!({
                "sub": "u1",
                "iss": iss,
                "aud": ["other-app!t9"],
                "cid": "sb-other-app!t9",
                "exp": now_secs() + 3600,
            }),
        );
        assert!(
            validator
                .validate(&bad_aud)
                .await
                .unwrap_err()
                .is_unauthorized()
        );

        // 4. Symmetric HS256 algorithm (algorithm confusion attack)
        let mut hs_header = Header::new(Algorithm::HS256);
        hs_header.jku = Some(jku);
        let hs_token = encode(
            &hs_header,
            &json!({
                "sub": "u1",
                "iss": iss,
                "aud": ["tutorials!t1"],
                "exp": now_secs() + 3600,
            }),
            &EncodingKey::from_secret(b"not-a-secret").unwrap(),
        )
        .unwrap();
        assert!(
            validator
                .validate(&hs_token)
                .await
                .unwrap_err()
                .is_unauthorized()
        );
    }

    #[tokio::test]
    async fn refreshes_jwks_on_unknown_kid_after_cooldown() {
        let server = MockServer::start().await;
        let key1 = TestRsaKey::generate("kid-v1");
        let key2 = TestRsaKey::generate("kid-v2");

        // First call serves key1 only; second call serves key1 + key2 (key rotation).
        Mock::given(method("GET"))
            .and(path("/token_keys"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "keys": [key1.jwk_json] })),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/token_keys"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "keys": [key1.jwk_json, key2.jwk_json] })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let validator = JwtValidator::from_xsuaa(xsuaa_creds(&server.uri(), "127.0.0.1", None))
            .unwrap()
            .with_allow_insecure_http(true)
            .with_cache_timings(Duration::from_secs(600), Duration::ZERO)
            .unwrap();

        let jku = format!("{}/token_keys", server.uri());
        let iss = format!("{}/oauth/token", server.uri());

        let t1 = key1.sign(
            Some(&jku),
            &json!({ "sub": "u1", "iss": iss, "aud": ["tutorials!t1"], "exp": now_secs() + 3600 }),
        );
        assert_eq!(validator.validate(&t1).await.unwrap().subject, "u1");

        // Now validate a token signed by rotated key2 -> triggers JWKS refresh!
        let t2 = key2.sign(
            Some(&jku),
            &json!({ "sub": "u2", "iss": iss, "aud": ["tutorials!t1"], "exp": now_secs() + 3600 }),
        );
        assert_eq!(validator.validate(&t2).await.unwrap().subject, "u2");
    }

    #[tokio::test]
    async fn axum_layer_and_middleware_protect_routes_and_extract_principal() {
        let server = MockServer::start().await;
        let key = TestRsaKey::generate("axum-key");

        Mock::given(method("GET"))
            .and(path("/token_keys"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "keys": [key.jwk_json] })),
            )
            .mount(&server)
            .await;

        let validator = JwtValidator::from_xsuaa(xsuaa_creds(&server.uri(), "127.0.0.1", None))
            .unwrap()
            .with_allow_insecure_http(true);

        async fn whoami(principal: AuthenticatedPrincipal) -> String {
            principal.display_name()
        }

        async fn state_handler(XssecAuth(principal): XssecAuth) -> String {
            principal.subject
        }

        let admin_router = Router::new()
            .route("/admin", get(whoami))
            .layer(XssecLayer::new(validator.clone()).require_scope("$XSAPPNAME.Admin"));

        let mw_router = Router::new()
            .route("/mw", get(whoami))
            .layer(middleware::from_fn_with_state(
                "$XSAPPNAME.Admin".to_string(),
                require_scope,
            ))
            .layer(middleware::from_fn_with_state(
                validator.clone(),
                require_auth,
            ));

        let extractor_router = Router::new()
            .route("/direct", get(state_handler))
            .with_state(validator.clone());

        let app = admin_router.merge(mw_router).merge(extractor_router);

        let jku = format!("{}/token_keys", server.uri());
        let iss = format!("{}/oauth/token", server.uri());

        let admin_token = key.sign(
            Some(&jku),
            &json!({
                "sub": "admin-1",
                "iss": iss,
                "aud": ["tutorials!t1"],
                "given_name": "Ada",
                "family_name": "Lovelace",
                "scope": ["tutorials!t1.Admin"],
                "exp": now_secs() + 3600,
            }),
        );
        let viewer_token = key.sign(
            Some(&jku),
            &json!({
                "sub": "viewer-1",
                "iss": iss,
                "aud": ["tutorials!t1"],
                "scope": ["tutorials!t1.Viewer"],
                "exp": now_secs() + 3600,
            }),
        );

        // 1. Missing Authorization -> 401 + WWW-Authenticate: Bearer
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            res.headers()
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );

        // 2. Valid token without Admin scope -> 403 Forbidden
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin")
                    .header(header::AUTHORIZATION, format!("Bearer {viewer_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 3. Valid token with Admin scope -> 200 OK with display_name
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin")
                    .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"Ada Lovelace");

        // 4. `require_auth` + `require_scope` middleware helpers -> 200 OK / 403 Forbidden
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mw")
                    .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mw")
                    .header(header::AUTHORIZATION, format!("Bearer {viewer_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 5. Direct `XssecAuth` extractor via router State -> 200 OK
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/direct")
                    .header(header::AUTHORIZATION, format!("Bearer {viewer_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"viewer-1");
    }
}
