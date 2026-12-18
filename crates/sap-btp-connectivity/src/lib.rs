//! SAP BTP Connectivity Service client for Cloud Connector on-premise HTTP proxy
//! and SOCKS5 (`0x80`) TCP tunneling.
//!
//! Features:
//! - **On-Premise HTTP Proxy**: builds a pure-Rust `rustls` (`ring`) [`reqwest::Client`]
//!   configured with `http://{host}:{port}` and generates `Proxy-Authorization`,
//!   `SAP-Connectivity-Authentication` (Principal Propagation), and
//!   `SAP-Connectivity-SCC-Location_ID` headers.
//! - **On-Premise TCP / DB SOCKS5 Tunnel**: implements SAP Cloud Connector's custom
//!   SOCKS5 authentication method `0x80` over [`tokio::net::TcpStream`], returning a live
//!   stream usable for HANA SQL, RFC, Redis, or any other TCP protocol.

pub mod error;
pub mod socks5;

use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, PROXY_AUTHORIZATION};
use reqwest::{Client, Proxy};
use sap_btp_env::{BtpEnvironment, ConnectivityCredentials, ensure_rustls_ring_provider};
use sap_btp_oauth::{OAuthClient, OAuthConfig};
use tokio::net::TcpStream;
use tracing::debug;

pub use error::{ConnectivityError, Result};

/// Default timeout for HTTP proxy requests and SOCKS5 TCP tunneling.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// `Proxy-Authorization` HTTP header carrying the Connectivity Service OAuth2 token.
pub const HEADER_PROXY_AUTHORIZATION: HeaderName = PROXY_AUTHORIZATION;

/// `SAP-Connectivity-Authentication` HTTP header carrying the end-user JWT for Principal Propagation.
pub const HEADER_SAP_CONNECTIVITY_AUTH: HeaderName =
    HeaderName::from_static("sap-connectivity-authentication");

/// `SAP-Connectivity-SCC-Location_ID` HTTP header selecting a specific Cloud Connector instance.
pub const HEADER_SAP_CONNECTIVITY_LOCATION_ID: HeaderName =
    HeaderName::from_static("sap-connectivity-scc-location_id");

/// SAP BTP Connectivity Service client for Cloud Connector HTTP and SOCKS5 tunneling.
#[derive(Clone)]
pub struct ConnectivityClient {
    credentials: ConnectivityCredentials,
    oauth: OAuthClient,
    timeout: Duration,
}

impl ConnectivityClient {
    /// Resolve the `connectivity` binding from [`BtpEnvironment`] and construct a client.
    pub fn from_env(env: &BtpEnvironment) -> Result<Self> {
        let creds = env
            .connectivity()
            .map_err(|e| ConnectivityError::Config(e.to_string()))?;
        Self::new(creds)
    }

    /// Construct a [`ConnectivityClient`] from [`ConnectivityCredentials`].
    pub fn new(credentials: ConnectivityCredentials) -> Result<Self> {
        let oauth_cfg = OAuthConfig::from_connectivity(&credentials)?;
        let oauth = OAuthClient::new(oauth_cfg)?;
        Ok(Self {
            credentials,
            oauth,
            timeout: DEFAULT_TIMEOUT,
        })
    }

    /// Override the default request / tunnel timeout (default: 30 seconds).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Access the underlying [`ConnectivityCredentials`].
    #[must_use]
    pub fn credentials(&self) -> &ConnectivityCredentials {
        &self.credentials
    }

    /// Access the underlying [`OAuthClient`] used for Connectivity proxy tokens.
    #[must_use]
    pub fn oauth(&self) -> &OAuthClient {
        &self.oauth
    }

    /// Return the configured HTTP proxy URL (`http://{host}:{port}`).
    pub fn http_proxy_url(&self) -> Result<String> {
        let host = self.credentials.onpremise_proxy_host.trim();
        if host.is_empty() {
            return Err(ConnectivityError::Config(
                "connectivity binding missing `onpremise_proxy_host`".into(),
            ));
        }
        let port = self.credentials.http_proxy_port().ok_or_else(|| {
            ConnectivityError::Config(
                "connectivity binding missing `onpremise_proxy_http_port` / `onpremise_proxy_port`"
                    .into(),
            )
        })?;
        Ok(format!("http://{host}:{port}"))
    }

    /// Return the configured SOCKS5 proxy `(host, port)`.
    pub fn socks5_proxy_addr(&self) -> Result<(&str, u16)> {
        let host = self.credentials.onpremise_proxy_host.trim();
        if host.is_empty() {
            return Err(ConnectivityError::Config(
                "connectivity binding missing `onpremise_proxy_host`".into(),
            ));
        }
        let port = self
            .credentials
            .onpremise_socks5_proxy_port
            .ok_or_else(|| {
                ConnectivityError::Config(
                    "connectivity binding missing `onpremise_socks5_proxy_port`".into(),
                )
            })?;
        Ok((host, port))
    }

    /// Build a [`reqwest::Client`] configured with `rustls` (`ring`) and the Cloud Connector
    /// HTTP proxy (`http://{host}:{port}`).
    ///
    /// Attach per-request headers returned by [`Self::connectivity_headers`] (or
    /// [`Self::proxy_headers`]) so cached OAuth2 tokens refresh automatically.
    pub fn build_http_client(&self) -> Result<Client> {
        self.build_http_client_with_timeout(self.timeout)
    }

    /// Build a Cloud Connector HTTP proxy [`reqwest::Client`] with an explicit timeout.
    pub fn build_http_client_with_timeout(&self, timeout: Duration) -> Result<Client> {
        ensure_rustls_ring_provider();
        let proxy_url = self.http_proxy_url()?;
        let proxy = Proxy::all(&proxy_url)?;
        let client = Client::builder()
            .use_rustls_tls()
            .proxy(proxy)
            .timeout(timeout)
            .pool_idle_timeout(Duration::from_secs(30))
            .build()?;
        Ok(client)
    }

    /// Build a [`reqwest::Client`] pre-configured with Connectivity proxy authentication headers.
    ///
    /// For long-lived services, prefer reusing [`Self::build_http_client`] and attaching
    /// [`Self::connectivity_headers`] per request so OAuth2 tokens refresh automatically.
    pub async fn build_authenticated_http_client(
        &self,
        subdomain: Option<&str>,
        user_jwt: Option<&str>,
        location_id: Option<&str>,
    ) -> Result<Client> {
        ensure_rustls_ring_provider();
        let headers = self
            .connectivity_headers_for_tenant(subdomain, user_jwt, location_id)
            .await?;
        let proxy_url = self.http_proxy_url()?;
        let mut proxy = Proxy::all(&proxy_url)?;
        if let Some(proxy_auth) = headers.get(&HEADER_PROXY_AUTHORIZATION) {
            proxy = proxy.custom_http_auth(proxy_auth.clone());
        }
        let client = Client::builder()
            .use_rustls_tls()
            .proxy(proxy)
            .default_headers(headers)
            .timeout(self.timeout)
            .pool_idle_timeout(Duration::from_secs(30))
            .build()?;
        Ok(client)
    }

    /// Build the SAP Cloud Connector HTTP proxy headers:
    /// - `Proxy-Authorization: Bearer <conn_token>`
    /// - `SAP-Connectivity-Authentication: Bearer <user_jwt>` (when `user_jwt` is `Some`)
    /// - `SAP-Connectivity-SCC-Location_ID: <location_id>` (when `location_id` is `Some`)
    ///
    /// When `user_jwt` is supplied, the Connectivity OAuth2 token is obtained via
    /// `jwt_bearer_token` for Principal Propagation; otherwise `client_credentials_token` is used.
    pub async fn connectivity_headers(
        &self,
        user_jwt: Option<&str>,
        location_id: Option<&str>,
    ) -> Result<HeaderMap> {
        self.connectivity_headers_for_tenant(None, user_jwt, location_id)
            .await
    }

    /// Alias for [`Self::connectivity_headers`].
    pub async fn proxy_headers(
        &self,
        user_jwt: Option<&str>,
        location_id: Option<&str>,
    ) -> Result<HeaderMap> {
        self.connectivity_headers(user_jwt, location_id).await
    }

    /// Build SAP Cloud Connector HTTP proxy headers for a specific subscriber tenant `subdomain`.
    pub async fn connectivity_headers_for_tenant(
        &self,
        subdomain: Option<&str>,
        user_jwt: Option<&str>,
        location_id: Option<&str>,
    ) -> Result<HeaderMap> {
        let conn_token = self.fetch_connectivity_token(subdomain, user_jwt).await?;

        let mut headers = HeaderMap::new();
        let proxy_auth_val = HeaderValue::from_str(&format!("Bearer {}", conn_token.expose()))
            .map_err(|e| ConnectivityError::InvalidHeader(format!("Proxy-Authorization: {e}")))?;
        headers.insert(HEADER_PROXY_AUTHORIZATION, proxy_auth_val);

        if let Some(jwt) = user_jwt.filter(|j| !j.is_empty()) {
            let auth_val = HeaderValue::from_str(&format!("Bearer {jwt}")).map_err(|e| {
                ConnectivityError::InvalidHeader(format!("SAP-Connectivity-Authentication: {e}"))
            })?;
            headers.insert(HEADER_SAP_CONNECTIVITY_AUTH, auth_val);
        }

        if let Some(loc) = location_id.map(str::trim).filter(|s| !s.is_empty()) {
            let loc_val = HeaderValue::from_str(loc).map_err(|e| {
                ConnectivityError::InvalidHeader(format!("SAP-Connectivity-SCC-Location_ID: {e}"))
            })?;
            headers.insert(HEADER_SAP_CONNECTIVITY_LOCATION_ID, loc_val);
        }

        Ok(headers)
    }

    /// Open a tunneled TCP connection through SAP Cloud Connector's SOCKS5 (`0x80`) proxy
    /// to `target_host:target_port` (for HANA SQL, RFC, Redis, HTTP, or any TCP protocol).
    pub async fn connect_tcp(
        &self,
        target_host: &str,
        target_port: u16,
        location_id: Option<&str>,
    ) -> Result<TcpStream> {
        self.connect_tcp_with_user(target_host, target_port, None, None, location_id)
            .await
    }

    /// Open a tunneled TCP connection through SAP Cloud Connector's SOCKS5 (`0x80`) proxy
    /// for a specific subscriber tenant `subdomain`.
    pub async fn connect_tcp_for_tenant(
        &self,
        target_host: &str,
        target_port: u16,
        subdomain: Option<&str>,
        location_id: Option<&str>,
    ) -> Result<TcpStream> {
        self.connect_tcp_with_user(target_host, target_port, subdomain, None, location_id)
            .await
    }

    /// Open a tunneled TCP connection through SAP Cloud Connector's SOCKS5 (`0x80`) proxy,
    /// optionally specifying a subscriber `subdomain` and/or `user_jwt` for JWT-bearer exchange.
    pub async fn connect_tcp_with_user(
        &self,
        target_host: &str,
        target_port: u16,
        subdomain: Option<&str>,
        user_jwt: Option<&str>,
        location_id: Option<&str>,
    ) -> Result<TcpStream> {
        let (proxy_host, proxy_port) = self.socks5_proxy_addr()?;
        let proxy_host = proxy_host.to_string();
        let conn_token = self.fetch_connectivity_token(subdomain, user_jwt).await?;

        debug!(
            proxy_host = %proxy_host,
            proxy_port,
            target_host,
            target_port,
            location_id = location_id.unwrap_or(""),
            "opening SAP Cloud Connector SOCKS5 0x80 tunnel"
        );

        let timeout = self.timeout;
        let fut = async move {
            let mut stream = TcpStream::connect((proxy_host.as_str(), proxy_port)).await?;
            socks5::perform_handshake(
                &mut stream,
                target_host,
                target_port,
                conn_token.expose(),
                location_id,
            )
            .await?;
            Ok::<TcpStream, ConnectivityError>(stream)
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ConnectivityError::Timeout(timeout))?
    }

    async fn fetch_connectivity_token(
        &self,
        subdomain: Option<&str>,
        user_jwt: Option<&str>,
    ) -> Result<sap_btp_env::SecretString> {
        if let Some(jwt) = user_jwt.filter(|j| !j.is_empty()) {
            Ok(self.oauth.jwt_bearer_token(jwt, subdomain).await?)
        } else {
            Ok(self.oauth.client_credentials_token(subdomain).await?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sap_btp_env::SecretString;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_credentials(
        oauth_uri: &str,
        http_port: Option<u16>,
        socks5_port: Option<u16>,
    ) -> ConnectivityCredentials {
        ConnectivityCredentials {
            onpremise_proxy_host: "127.0.0.1".into(),
            onpremise_proxy_http_port: http_port,
            onpremise_proxy_port: None,
            onpremise_socks5_proxy_port: socks5_port,
            token_service_url: Some(oauth_uri.to_string()),
            url: oauth_uri.to_string(),
            certurl: None,
            clientid: "conn-client".into(),
            clientsecret: Some(SecretString::new("conn-secret")),
            certificate: None,
            key: None,
            credential_type: None,
        }
    }

    /// Spawn an in-process mock SAP Cloud Connector SOCKS5 `0x80` proxy that strictly
    /// asserts every wire byte of the handshake and then echoes bidirectional TCP data.
    async fn spawn_mock_sap_socks5_proxy(
        expected_jwt: String,
        expected_location_id: String,
        expected_host: String,
        expected_port: u16,
        connect_reply: Vec<u8>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();

            // 1. Verify exact SOCKS5 greeting: [0x05, 0x01, 0x80]
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x80]);

            // Reply selecting method 0x80
            socket.write_all(&[0x05, 0x80]).await.unwrap();

            // 2. Verify exact SAP 0x80 sub-negotiation wire format:
            // [0x01] + u32_be(jwt.len()) + jwt + u8(loc.len()) + loc
            let mut sub_hdr = [0u8; 5];
            socket.read_exact(&mut sub_hdr).await.unwrap();
            assert_eq!(sub_hdr[0], 0x01);
            let jwt_len =
                u32::from_be_bytes([sub_hdr[1], sub_hdr[2], sub_hdr[3], sub_hdr[4]]) as usize;
            assert_eq!(jwt_len, expected_jwt.len());

            let mut jwt_buf = vec![0u8; jwt_len];
            socket.read_exact(&mut jwt_buf).await.unwrap();
            assert_eq!(jwt_buf, expected_jwt.as_bytes());

            let mut loc_len_buf = [0u8; 1];
            socket.read_exact(&mut loc_len_buf).await.unwrap();
            let loc_len = usize::from(loc_len_buf[0]);
            assert_eq!(loc_len, expected_location_id.len());

            let mut loc_buf = vec![0u8; loc_len];
            socket.read_exact(&mut loc_buf).await.unwrap();
            assert_eq!(loc_buf, expected_location_id.as_bytes());

            // Auth succeeded: [0x01, 0x00]
            socket.write_all(&[0x01, 0x00]).await.unwrap();

            // 3. Verify exact SOCKS5 CONNECT request:
            // [0x05, 0x01, 0x00, 0x03, host_len, ...host_bytes, port_hi, port_lo]
            let mut req_hdr = [0u8; 5];
            socket.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(&req_hdr[..4], &[0x05, 0x01, 0x00, 0x03]);
            let host_len = usize::from(req_hdr[4]);
            assert_eq!(host_len, expected_host.len());

            let mut host_buf = vec![0u8; host_len];
            socket.read_exact(&mut host_buf).await.unwrap();
            assert_eq!(host_buf, expected_host.as_bytes());

            let mut port_buf = [0u8; 2];
            socket.read_exact(&mut port_buf).await.unwrap();
            assert_eq!(u16::from_be_bytes(port_buf), expected_port);

            // Send configured SOCKS5 CONNECT reply
            socket.write_all(&connect_reply).await.unwrap();
            socket.flush().await.unwrap();

            // 4. Bidirectional echo loop if reply was success (0x00)
            if connect_reply.get(1) == Some(&0x00) {
                let mut buf = [0u8; 1024];
                loop {
                    let n = socket.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    socket.write_all(&buf[..n]).await.unwrap();
                    socket.flush().await.unwrap();
                }
            }
        });

        (port, handle)
    }

    #[tokio::test]
    async fn socks5_tunnel_verifies_wire_bytes_and_echoes_bidirectional_data() {
        let oauth_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .and(body_string_contains("grant_type=client_credentials"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "scc-jwt-token-42",
                "token_type": "bearer",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&oauth_server)
            .await;

        // IPv4 bind reply: [VER=05, REP=00, RSV=00, ATYP=01, 10.0.0.1, port=30015]
        let ipv4_reply = vec![0x05, 0x00, 0x00, 0x01, 10, 0, 0, 1, 0x75, 0x3F];
        let (socks_port, server_task) = spawn_mock_sap_socks5_proxy(
            "scc-jwt-token-42".into(),
            "PLANT_WALLDORF".into(),
            "hana.onprem.internal".into(),
            30015,
            ipv4_reply,
        )
        .await;

        let creds = test_credentials(&oauth_server.uri(), None, Some(socks_port));
        let client = ConnectivityClient::new(creds).unwrap();

        let mut stream = client
            .connect_tcp("hana.onprem.internal", 30015, Some("PLANT_WALLDORF"))
            .await
            .unwrap();

        // Verify bidirectional echo over the live tunnel
        let payload1 = b"SELECT * FROM DUMMY;";
        stream.write_all(payload1).await.unwrap();
        let mut resp1 = vec![0u8; payload1.len()];
        stream.read_exact(&mut resp1).await.unwrap();
        assert_eq!(resp1, payload1);

        let payload2 = b"\x00\x01\x02binary-hana-frame\xff";
        stream.write_all(payload2).await.unwrap();
        let mut resp2 = vec![0u8; payload2.len()];
        stream.read_exact(&mut resp2).await.unwrap();
        assert_eq!(resp2, payload2);

        drop(stream);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_handles_domain_and_ipv6_bind_replies_and_empty_location_id() {
        // Test Domain ATYP (0x03) reply with no LocationId
        let mut domain_reply = vec![0x05, 0x00, 0x00, 0x03, 9];
        domain_reply.extend_from_slice(b"scc.local");
        domain_reply.extend_from_slice(&443u16.to_be_bytes());

        let (port_domain, task_domain) = spawn_mock_sap_socks5_proxy(
            "tok-domain".into(),
            "".into(),
            "redis.internal".into(),
            6379,
            domain_reply,
        )
        .await;

        let mut stream = TcpStream::connect(("127.0.0.1", port_domain))
            .await
            .unwrap();
        socks5::perform_handshake(&mut stream, "redis.internal", 6379, "tok-domain", None)
            .await
            .unwrap();
        stream.write_all(b"PING\r\n").await.unwrap();
        let mut pong = [0u8; 6];
        stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PING\r\n");
        drop(stream);
        task_domain.await.unwrap();

        // Test IPv6 ATYP (0x04) reply
        let mut ipv6_reply = vec![0x05, 0x00, 0x00, 0x04];
        ipv6_reply.extend_from_slice(&[0u8; 15]);
        ipv6_reply.push(1); // ::1
        ipv6_reply.extend_from_slice(&8080u16.to_be_bytes());

        let (port_v6, task_v6) = spawn_mock_sap_socks5_proxy(
            "tok-v6".into(),
            "LOC_V6".into(),
            "rfc.internal".into(),
            3300,
            ipv6_reply,
        )
        .await;

        let mut stream = TcpStream::connect(("127.0.0.1", port_v6)).await.unwrap();
        socks5::perform_handshake(&mut stream, "rfc.internal", 3300, "tok-v6", Some("LOC_V6"))
            .await
            .unwrap();
        stream.write_all(b"RFC_OK").await.unwrap();
        let mut echo = [0u8; 6];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"RFC_OK");
        drop(stream);
        task_v6.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_reports_auth_and_connect_failures() {
        // 1. Auth rejection: server replies [0x01, 0x01]
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let auth_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            sock.read_exact(&mut g).await.unwrap();
            sock.write_all(&[0x05, 0x80]).await.unwrap();

            let mut hdr = [0u8; 5];
            sock.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut rest = vec![0u8; len + 1];
            sock.read_exact(&mut rest).await.unwrap();
            sock.write_all(&[0x01, 0x01]).await.unwrap();
        });

        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let err = socks5::perform_handshake(&mut s, "db.local", 30015, "bad-jwt", None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ConnectivityError::Socks5AuthFailed { status: 0x01 }
        ));
        auth_task.await.unwrap();

        // 2. CONNECT refusal: REP = 0x05
        let refused_reply = vec![0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let (port2, connect_task) = spawn_mock_sap_socks5_proxy(
            "good-jwt".into(),
            "".into(),
            "unreachable.internal".into(),
            9999,
            refused_reply,
        )
        .await;

        let mut s2 = TcpStream::connect(("127.0.0.1", port2)).await.unwrap();
        let err2 =
            socks5::perform_handshake(&mut s2, "unreachable.internal", 9999, "good-jwt", None)
                .await
                .unwrap_err();
        assert!(matches!(
            err2,
            ConnectivityError::Socks5ConnectFailed { code: 0x05, .. }
        ));
        connect_task.await.unwrap();
    }

    #[tokio::test]
    async fn builds_http_proxy_headers_for_client_credentials_and_principal_propagation() {
        let oauth_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .and(body_string_contains("grant_type=client_credentials"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "cc-conn-token",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&oauth_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .and(body_string_contains(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer",
            ))
            .and(body_string_contains("assertion=end-user-jwt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "pp-conn-token",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&oauth_server)
            .await;

        let creds = test_credentials(&oauth_server.uri(), Some(20003), None);
        let client = ConnectivityClient::new(creds).unwrap();

        // Client credentials without user_jwt
        let cc_headers = client
            .connectivity_headers(None, Some("LOC_EU10"))
            .await
            .unwrap();
        assert_eq!(
            cc_headers.get(&HEADER_PROXY_AUTHORIZATION).unwrap(),
            "Bearer cc-conn-token"
        );
        assert!(cc_headers.get(&HEADER_SAP_CONNECTIVITY_AUTH).is_none());
        assert_eq!(
            cc_headers
                .get(&HEADER_SAP_CONNECTIVITY_LOCATION_ID)
                .unwrap(),
            "LOC_EU10"
        );

        // Principal Propagation with user_jwt via proxy_headers alias
        let pp_headers = client
            .proxy_headers(Some("end-user-jwt"), Some("LOC_US10"))
            .await
            .unwrap();
        assert_eq!(
            pp_headers.get(&HEADER_PROXY_AUTHORIZATION).unwrap(),
            "Bearer pp-conn-token"
        );
        assert_eq!(
            pp_headers.get(&HEADER_SAP_CONNECTIVITY_AUTH).unwrap(),
            "Bearer end-user-jwt"
        );
        assert_eq!(
            pp_headers
                .get(&HEADER_SAP_CONNECTIVITY_LOCATION_ID)
                .unwrap(),
            "LOC_US10"
        );
    }

    #[tokio::test]
    async fn http_client_routes_request_through_connectivity_proxy_with_headers() {
        let oauth_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "proxy-oauth-token",
                "expires_in": 3600
            })))
            .mount(&oauth_server)
            .await;

        // Spin up a minimal in-process HTTP proxy to inspect the forwarded request.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let proxy_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 1024];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            let req_text = String::from_utf8_lossy(&raw).to_string();
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();
            req_text
        });

        let creds = test_credentials(&oauth_server.uri(), Some(proxy_port), None);
        let client = ConnectivityClient::new(creds).unwrap();
        let http = client.build_http_client().unwrap();
        let headers = client
            .connectivity_headers(Some("user-jwt-77"), Some("LOC_MAIN"))
            .await
            .unwrap();

        let body = http
            .get("http://erp.virtual:8000/sap/bc/ping")
            .headers(headers)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "OK");

        let raw_proxy_req = proxy_task.await.unwrap().to_ascii_lowercase();
        assert!(raw_proxy_req.contains("get http://erp.virtual:8000/sap/bc/ping http/1.1"));
        assert!(raw_proxy_req.contains("proxy-authorization: bearer proxy-oauth-token"));
        assert!(raw_proxy_req.contains("sap-connectivity-authentication: bearer user-jwt-77"));
        assert!(raw_proxy_req.contains("sap-connectivity-scc-location_id: loc_main"));
    }
}
