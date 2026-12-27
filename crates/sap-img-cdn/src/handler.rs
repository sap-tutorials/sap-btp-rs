//! Axum HTTP handler and router for `/img-cdn`.

use axum::Router;
use axum::extract::{Query, State};
use axum::http::header::{
    ACCEPT, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, VARY,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use tracing::warn;

use crate::error::ImgCdnError;
use crate::service::ImgCdnService;

/// Custom response header reporting the processed format, width, and origin/cache source.
pub static X_IMG_CDN: HeaderName = HeaderName::from_static("x-img-cdn");

/// Hardened Content-Security-Policy applied to all proxied image responses (matches `tutorials-ims`).
pub const MEDIA_CSP: &str = "sandbox; default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; img-src data:; style-src 'unsafe-inline'";

/// Query parameters for `GET /img-cdn?u=<url>&w=<width>`.
#[derive(Debug, Deserialize)]
pub struct ImgCdnQuery {
    /// Target upstream image URL.
    pub u: Option<String>,
    /// Optional target width in pixels (non-numeric or negative values default to `0`).
    pub w: Option<String>,
}

/// Axum handler for `GET /img-cdn?u=<url>&w=<width>`.
///
/// Parses `?u=` and `?w=`, inspects `Accept: image/webp`, executes the [`ImgCdnService`]
/// pipeline (SSRF guard, store-first + fail-open origin fetch, single-flight byte cache,
/// SIMD resize & WebP encode), and returns the exact response headers:
/// - `Content-Type`
/// - `Cache-Control: public, max-age=86400, stale-while-revalidate=604800` (configurable)
/// - `X-Img-Cdn: <fmt>[/w=<n>];src=<store|origin|cache>`
/// - `Vary: Accept`
/// - `X-Content-Type-Options: nosniff`
/// - `Content-Security-Policy`
pub async fn img_cdn_handler(
    State(service): State<ImgCdnService>,
    uri: Uri,
    Query(query): Query<ImgCdnQuery>,
    headers: HeaderMap,
) -> Response {
    let raw_url = match query.u.as_deref().map(str::trim) {
        Some(u) if !u.is_empty() => u,
        _ => return plain_error(StatusCode::BAD_REQUEST, "Missing u parameter"),
    };

    let requested_width: u32 = query
        .w
        .as_deref()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&n| n > 0)
        .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
        .unwrap_or(0);

    let accepts_webp = headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.to_ascii_lowercase().contains("image/webp"));

    match service
        .get_image_with_headers(raw_url, requested_width, accepts_webp, Some(&headers))
        .await
    {
        Ok(outcome) => {
            let x_img_cdn_val = outcome.x_img_cdn_header();
            let mut resp_headers = HeaderMap::new();

            if let Ok(ct) = HeaderValue::from_str(&outcome.image.content_type) {
                resp_headers.insert(CONTENT_TYPE, ct);
            }
            if outcome.cacheable {
                if let Ok(cc) = HeaderValue::from_str(&service.config().cache_control) {
                    resp_headers.insert(CACHE_CONTROL, cc);
                }
            } else {
                resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
            }
            if let Ok(xh) = HeaderValue::from_str(&x_img_cdn_val) {
                resp_headers.insert(X_IMG_CDN.clone(), xh);
            }
            resp_headers.insert(VARY, HeaderValue::from_static("Accept"));
            resp_headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            resp_headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(MEDIA_CSP));

            (StatusCode::OK, resp_headers, outcome.image.bytes.clone()).into_response()
        }
        Err(ImgCdnError::PrivateChannelRedirect { prefix, .. }) => {
            let location = match uri.query() {
                Some(q) if !q.is_empty() => format!("{prefix}?{q}"),
                _ => prefix,
            };
            redirect_response(&location)
        }
        Err(err) => {
            let status = err.http_status();
            warn!(status = status.as_u16(), error = %err, "img-cdn request failed");
            plain_error(status, err.client_message())
        }
    }
}

/// Build a ready-to-mount Axum [`Router`] serving `GET /img-cdn` and `GET /img-cdn/`.
pub fn img_cdn_router(service: ImgCdnService) -> Router {
    Router::new()
        .route("/img-cdn", get(img_cdn_handler))
        .route("/img-cdn/", get(img_cdn_handler))
        .with_state(service)
}

fn redirect_response(location: &str) -> Response {
    let Ok(loc_val) = HeaderValue::from_str(location) else {
        return plain_error(StatusCode::FORBIDDEN, "Forbidden image source");
    };
    let mut headers = HeaderMap::new();
    headers.insert(LOCATION, loc_val);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::FOUND, headers).into_response()
}

fn plain_error(status: StatusCode, message: &'static str) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (status, headers, message).into_response()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
    use sap_btp_env::SecretString;
    use tower::ServiceExt;
    use wiremock::matchers::{header, header_exists, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::config::{DEFAULT_CACHE_CONTROL, ImgCdnConfig};

    fn make_png_bytes(width: u32, height: u32) -> Vec<u8> {
        let mut img = RgbaImage::new(width, height);
        for y in 0..height {
            for x in 0..width {
                img.put_pixel(x, y, Rgba([40, 120, 200, 255]));
            }
        }
        let mut out = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(img)
            .write_to(&mut out, ImageFormat::Png)
            .expect("encode PNG");
        out.into_inner()
    }

    fn test_config_for(origin: &MockServer, store: Option<&MockServer>) -> ImgCdnConfig {
        let origin_host = url::Url::parse(&origin.uri())
            .unwrap()
            .host_str()
            .unwrap()
            .to_string();
        ImgCdnConfig {
            allowed_hosts: vec![origin_host],
            store_origin_base_url: store.map(MockServer::uri),
            allow_private_ips: true,
            timeout: Duration::from_secs(5),
            ..ImgCdnConfig::default()
        }
    }

    fn encode_query_param(value: &str) -> String {
        let mut url = url::Url::parse("http://local/img-cdn").unwrap();
        url.query_pairs_mut().append_pair("u", value);
        url.query().unwrap().to_string()
    }

    #[tokio::test]
    async fn e2e_single_flight_and_cache_hit_hits_origin_only_once() {
        let origin = MockServer::start().await;
        let png = make_png_bytes(128, 64);

        Mock::given(method("GET"))
            .and(path("/org/repo/main/shot.png"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(png, "image/png")
                    .set_delay(Duration::from_millis(60)),
            )
            .expect(1)
            .mount(&origin)
            .await;

        let service = ImgCdnService::new(test_config_for(&origin, None)).unwrap();
        let app = img_cdn_router(service);
        let upstream_url = format!("{}/org/repo/main/shot.png", origin.uri());
        let uri = format!("/img-cdn?{}&w=32", encode_query_param(&upstream_url));

        let send_one = |app: Router, uri: String| async move {
            let req = Request::builder()
                .uri(uri)
                .header(ACCEPT, "image/webp,image/png,*/*")
                .body(Body::empty())
                .unwrap();
            app.oneshot(req).await.unwrap()
        };

        // Fire 4 concurrent requests against cold cache -> single-flight coalescing!
        let (r1, r2, r3, r4) = tokio::join!(
            send_one(app.clone(), uri.clone()),
            send_one(app.clone(), uri.clone()),
            send_one(app.clone(), uri.clone()),
            send_one(app.clone(), uri.clone()),
        );

        let mut saw_origin = false;
        for resp in [r1, r2, r3, r4] {
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap(),
                "image/webp"
            );
            assert_eq!(
                resp.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
                DEFAULT_CACHE_CONTROL
            );
            assert_eq!(
                resp.headers().get(VARY).unwrap().to_str().unwrap(),
                "Accept"
            );
            let x_hdr = resp.headers().get(&X_IMG_CDN).unwrap().to_str().unwrap();
            assert!(
                x_hdr == "webp/w=32;src=origin" || x_hdr == "webp/w=32;src=cache",
                "unexpected X-Img-Cdn header: {x_hdr}"
            );
            if x_hdr == "webp/w=32;src=origin" {
                saw_origin = true;
            }
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let decoded =
                image::load_from_memory_with_format(&body, ImageFormat::WebP).expect("valid WebP");
            assert_eq!(decoded.width(), 32);
            assert_eq!(decoded.height(), 16);
        }
        assert!(saw_origin, "at least one caller must report src=origin");

        // Follow-up sequential request must hit cache and report src=cache.
        let cached = send_one(app, uri).await;
        assert_eq!(cached.status(), StatusCode::OK);
        assert_eq!(
            cached.headers().get(&X_IMG_CDN).unwrap().to_str().unwrap(),
            "webp/w=32;src=cache"
        );
    }

    #[tokio::test]
    async fn e2e_store_first_hit_skips_upstream_origin() {
        let origin = MockServer::start().await;
        let store = MockServer::start().await;
        let png = make_png_bytes(64, 64);
        let upstream_url = format!("{}/org/repo/main/persisted.png", origin.uri());

        // Upstream MUST NOT be called when store has the image.
        Mock::given(method("GET"))
            .and(path("/org/repo/main/persisted.png"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&origin)
            .await;

        Mock::given(method("GET"))
            .and(path("/content/image-source"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_raw(png, "image/png"))
            .expect(1)
            .mount(&store)
            .await;

        let service = ImgCdnService::new(test_config_for(&origin, Some(&store))).unwrap();
        let app = img_cdn_router(service);
        let uri = format!("/img-cdn?{}&w=32", encode_query_param(&upstream_url));

        let req = Request::builder()
            .uri(uri)
            .header(ACCEPT, "image/webp")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(&X_IMG_CDN).unwrap().to_str().unwrap(),
            "webp/w=32;src=store"
        );
    }

    #[tokio::test]
    async fn e2e_store_miss_fails_open_to_origin_and_heals_store() {
        let origin = MockServer::start().await;
        let store = MockServer::start().await;
        let png = make_png_bytes(64, 64);
        let upstream_url = format!("{}/org/repo/main/miss.png", origin.uri());

        // Store misses with 404.
        Mock::given(method("GET"))
            .and(path("/content/image-source"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&store)
            .await;

        // Store receives async heal POST with original bytes and Bearer token.
        Mock::given(method("POST"))
            .and(path("/content/image"))
            .and(query_param("u", upstream_url.as_str()))
            .and(header("authorization", "Bearer heal-secret-token"))
            .and(header("content-type", "image/png"))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&store)
            .await;

        // Upstream serves the original PNG.
        Mock::given(method("GET"))
            .and(path("/org/repo/main/miss.png"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(png, "image/png"))
            .expect(1)
            .mount(&origin)
            .await;

        let mut cfg = test_config_for(&origin, Some(&store));
        cfg.heal_enabled = true;
        cfg.heal_api_key = Some(SecretString::new("heal-secret-token"));

        let service = ImgCdnService::new(cfg).unwrap();
        let app = img_cdn_router(service);
        let uri = format!("/img-cdn?{}", encode_query_param(&upstream_url));

        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(&X_IMG_CDN).unwrap().to_str().unwrap(),
            "passthrough;src=origin"
        );

        // Give the fire-and-forget heal task a brief window to complete before MockServer drops.
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    #[tokio::test]
    async fn e2e_blocks_upstream_redirect_to_imds() {
        let origin = MockServer::start().await;
        let upstream_url = format!("{}/redirect.png", origin.uri());

        Mock::given(method("GET"))
            .and(path("/redirect.png"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "http://169.254.169.254/latest/meta-data/"),
            )
            .expect(1)
            .mount(&origin)
            .await;

        let service = ImgCdnService::new(test_config_for(&origin, None)).unwrap();
        let app = img_cdn_router(service);
        let uri = format!("/img-cdn?{}", encode_query_param(&upstream_url));

        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn e2e_returns_clean_error_statuses() {
        let origin = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/page.html"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw("<html>not an image</html>", "text/html; charset=utf-8"),
            )
            .mount(&origin)
            .await;

        Mock::given(method("GET"))
            .and(path("/missing.png"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&origin)
            .await;

        Mock::given(method("GET"))
            .and(path("/broken.png"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&origin)
            .await;

        let mut cfg = test_config_for(&origin, None);
        cfg.max_retries = 0; // keep test fast
        let service = ImgCdnService::new(cfg).unwrap();
        let app = img_cdn_router(service);

        // 400: missing ?u
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/img-cdn")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        // 403: host not in allowlist
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/img-cdn?{}",
                        encode_query_param("https://evil.example.com/a.png")
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        // 415: HTML response
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/img-cdn?{}",
                        encode_query_param(&format!("{}/page.html", origin.uri()))
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // 404: missing upstream image
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/img-cdn?{}",
                        encode_query_param(&format!("{}/missing.png", origin.uri()))
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // 502: upstream 5xx
        let r = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/img-cdn?{}",
                        encode_query_param(&format!("{}/broken.png", origin.uri()))
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn e2e_retries_transient_429_and_succeeds() {
        let origin = MockServer::start().await;
        let png = make_png_bytes(48, 48);
        let upstream_url = format!("{}/org/repo/main/flaky.png", origin.uri());

        // First call returns 429, second call returns 200.
        Mock::given(method("GET"))
            .and(path("/org/repo/main/flaky.png"))
            .respond_with(ResponseTemplate::new(429))
            .up_to_n_times(1)
            .expect(1)
            .mount(&origin)
            .await;

        Mock::given(method("GET"))
            .and(path("/org/repo/main/flaky.png"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(png, "image/png"))
            .expect(1)
            .mount(&origin)
            .await;

        let service = ImgCdnService::new(test_config_for(&origin, None)).unwrap();
        let app = img_cdn_router(service);
        let uri = format!("/img-cdn?{}", encode_query_param(&upstream_url));

        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(&X_IMG_CDN).unwrap().to_str().unwrap(),
            "passthrough;src=origin"
        );
    }

    #[tokio::test]
    async fn e2e_authorize_public_cacheable_rechecks_auth_before_cache_hit() {
        let origin = MockServer::start().await;
        let auth = MockServer::start().await;
        let png = make_png_bytes(64, 32);
        let upstream_url = format!("{}/org/repo/main/public.png", origin.uri());

        // Origin must be fetched only once (second request served from Moka cache).
        Mock::given(method("GET"))
            .and(path("/org/repo/main/public.png"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(png, "image/png"))
            .expect(1)
            .mount(&origin)
            .await;

        // Authorization endpoint MUST be invoked on BOTH requests (pre-cache!).
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .and(header("cache-control", "no-store"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "allowed": true,
                "cacheable": true,
                "mayPersist": true
            })))
            .expect(2)
            .mount(&auth)
            .await;

        let mut cfg = test_config_for(&origin, None);
        cfg.authorize_url = Some(format!("{}/content/media-access", auth.uri()));
        let service = ImgCdnService::new(cfg).unwrap();
        let app = img_cdn_router(service);
        let uri = format!("/img-cdn?{}&w=32", encode_query_param(&upstream_url));

        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(ACCEPT, "image/webp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(
            r1.headers().get(&X_IMG_CDN).unwrap().to_str().unwrap(),
            "webp/w=32;src=origin"
        );
        assert_eq!(
            r1.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            DEFAULT_CACHE_CONTROL
        );

        let r2 = app
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header(ACCEPT, "image/webp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(
            r2.headers().get(&X_IMG_CDN).unwrap().to_str().unwrap(),
            "webp/w=32;src=cache"
        );
        assert_eq!(
            r2.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            DEFAULT_CACHE_CONTROL
        );
    }

    #[tokio::test]
    async fn e2e_authorize_denied_private_channel_redirects_even_when_previously_cached() {
        let origin = MockServer::start().await;
        let auth = MockServer::start().await;
        let png = make_png_bytes(64, 32);
        let upstream_url = format!("{}/org/repo/main/promoted.png", origin.uri());

        Mock::given(method("GET"))
            .and(path("/org/repo/main/promoted.png"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(png, "image/png"))
            .expect(1)
            .mount(&origin)
            .await;

        // First call allows and populates Moka cache.
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "allowed": true,
                "cacheable": true
            })))
            .up_to_n_times(1)
            .expect(1)
            .mount(&auth)
            .await;

        // Second call revokes public access and points to QA private channel.
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "allowed": false,
                "privateChannel": "qa"
            })))
            .expect(1)
            .mount(&auth)
            .await;

        let mut cfg = test_config_for(&origin, None);
        cfg.authorize_url = Some(format!("{}/content/media-access", auth.uri()));
        let service = ImgCdnService::new(cfg).unwrap();
        let app = img_cdn_router(service);
        let raw_query = format!("{}&w=32", encode_query_param(&upstream_url));
        let uri = format!("/img-cdn?{raw_query}");

        // Warm the cache.
        let r1 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);

        // Now visibility changed to QA: MUST return 302 redirect, NOT cached image!
        let r2 = app
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::FOUND);
        assert_eq!(
            r2.headers().get(LOCATION).unwrap().to_str().unwrap(),
            format!("/media-qa/img-cdn?{raw_query}")
        );
        assert_eq!(
            r2.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );
    }

    #[tokio::test]
    async fn e2e_authorize_denied_without_private_channel_returns_403_without_origin() {
        let origin = MockServer::start().await;
        let auth = MockServer::start().await;
        let upstream_url = format!("{}/org/repo/main/secret.png", origin.uri());

        Mock::given(method("GET"))
            .and(path("/org/repo/main/secret.png"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&origin)
            .await;

        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "allowed": false
            })))
            .expect(1)
            .mount(&auth)
            .await;

        let mut cfg = test_config_for(&origin, None);
        cfg.authorize_url = Some(format!("{}/content/media-access", auth.uri()));
        let service = ImgCdnService::new(cfg).unwrap();
        let app = img_cdn_router(service);
        let uri = format!("/img-cdn?{}", encode_query_param(&upstream_url));

        let resp = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );
    }

    #[tokio::test]
    async fn e2e_authorize_500_and_unreachable_fail_closed_never_leaking_cache() {
        let origin = MockServer::start().await;
        let auth = MockServer::start().await;
        let png = make_png_bytes(48, 48);
        let upstream_url = format!("{}/org/repo/main/failclosed.png", origin.uri());

        Mock::given(method("GET"))
            .and(path("/org/repo/main/failclosed.png"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(png, "image/png"))
            .expect(1)
            .mount(&origin)
            .await;

        // 1st call: allowed -> populates cache
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "allowed": true
            })))
            .up_to_n_times(1)
            .expect(1)
            .mount(&auth)
            .await;

        // 2nd call: authorize returns 500 -> must fail closed 502 (never serve cached image)
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(1)
            .expect(1)
            .mount(&auth)
            .await;

        // 3rd call: authorize returns 401 -> preserve 401
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(401))
            .up_to_n_times(1)
            .expect(1)
            .mount(&auth)
            .await;

        // 4th call: authorize returns 403 -> preserve 403
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(403))
            .up_to_n_times(1)
            .expect(1)
            .mount(&auth)
            .await;

        // 5th call: authorize returns 404 -> preserve 404
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(404))
            .up_to_n_times(1)
            .expect(1)
            .mount(&auth)
            .await;

        // 6th call: authorize times out -> fail closed 502 (never serve cached image)
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "allowed": true }))
                    .set_delay(Duration::from_millis(300)),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&auth)
            .await;

        let mut cfg = test_config_for(&origin, None);
        cfg.authorize_url = Some(format!("{}/content/media-access", auth.uri()));
        cfg.authorize_timeout = Duration::from_millis(100);
        let service = ImgCdnService::new(cfg).unwrap();
        let app = img_cdn_router(service);
        let uri = format!("/img-cdn?{}", encode_query_param(&upstream_url));

        // 1. Warm cache
        let r1 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);

        // 2. 500 -> 502 fail closed
        let r2 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            r2.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );

        // 3. 401 preserved
        let r3 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            r3.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );

        // 4. 403 preserved
        let r4 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r4.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            r4.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );

        // 5. 404 preserved
        let r5 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r5.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            r5.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );

        // 6. Authorize timeout -> fails closed 502, never leaks cached image
        let r6 = app
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r6.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            r6.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );

        // 7. Unreachable authorize endpoint (closed loopback port) -> fails closed 502, never hits origin
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);

        let mut dead_cfg = test_config_for(&origin, None);
        dead_cfg.authorize_url = Some(format!("http://127.0.0.1:{dead_port}/content/media-access"));
        let dead_app = img_cdn_router(ImgCdnService::new(dead_cfg).unwrap());
        let r7 = dead_app
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r7.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            r7.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );
    }

    #[tokio::test]
    async fn e2e_authorize_non_cacheable_and_no_persist_bypasses_cache_and_skips_heal() {
        let origin = MockServer::start().await;
        let store = MockServer::start().await;
        let auth = MockServer::start().await;
        let png = make_png_bytes(64, 64);
        let upstream_url = format!("{}/org/repo/main/ephemeral.png", origin.uri());

        // Store misses on both calls.
        Mock::given(method("GET"))
            .and(path("/content/image-source"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(404))
            .expect(2)
            .mount(&store)
            .await;

        // Heal POST MUST NOT be invoked when mayPersist is false!
        Mock::given(method("POST"))
            .and(path("/content/image"))
            .respond_with(ResponseTemplate::new(201))
            .expect(0)
            .mount(&store)
            .await;

        // Origin MUST be called twice because cacheable: false bypasses Moka cache!
        Mock::given(method("GET"))
            .and(path("/org/repo/main/ephemeral.png"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(png, "image/png"))
            .expect(2)
            .mount(&origin)
            .await;

        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "allowed": true,
                "cacheable": false,
                "mayPersist": false
            })))
            .expect(2)
            .mount(&auth)
            .await;

        let mut cfg = test_config_for(&origin, Some(&store));
        cfg.heal_enabled = true;
        cfg.heal_api_key = Some(SecretString::new("heal-secret"));
        cfg.authorize_url = Some(format!("{}/content/media-access", auth.uri()));

        let service = ImgCdnService::new(cfg).unwrap();
        let app = img_cdn_router(service);
        let uri = format!("/img-cdn?{}", encode_query_param(&upstream_url));

        for _ in 0..2 {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
                "private, no-store"
            );
            assert_eq!(
                resp.headers().get(&X_IMG_CDN).unwrap().to_str().unwrap(),
                "passthrough;src=origin"
            );
        }

        // Wait briefly to confirm no background heal POST fires.
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    #[tokio::test]
    async fn e2e_authorize_fallback_channel_redirects_on_origin_404() {
        let origin = MockServer::start().await;
        let auth = MockServer::start().await;
        let upstream_url = format!("{}/org/repo/main/prerelease-only.png", origin.uri());

        Mock::given(method("GET"))
            .and(path("/org/repo/main/prerelease-only.png"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&origin)
            .await;

        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "allowed": true,
                "fallbackChannel": "prerelease"
            })))
            .expect(1)
            .mount(&auth)
            .await;

        let mut cfg = test_config_for(&origin, None);
        cfg.authorize_url = Some(format!("{}/content/media-access", auth.uri()));
        let service = ImgCdnService::new(cfg).unwrap();
        let app = img_cdn_router(service);
        let raw_query = format!("{}&w=640", encode_query_param(&upstream_url));
        let uri = format!("/img-cdn?{raw_query}");

        let resp = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers().get(LOCATION).unwrap().to_str().unwrap(),
            format!("/media-prerelease/img-cdn?{raw_query}")
        );
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap(),
            "no-store"
        );
    }

    #[tokio::test]
    async fn e2e_authorize_ssrf_blocks_before_calling_authorize_endpoint() {
        let origin = MockServer::start().await;
        let auth = MockServer::start().await;

        // Authorization endpoint MUST NOT be invoked for invalid or disallowed URLs.
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&auth)
            .await;

        let mut cfg = test_config_for(&origin, None);
        cfg.authorize_url = Some(format!("{}/content/media-access", auth.uri()));
        let service = ImgCdnService::new(cfg).unwrap();
        let app = img_cdn_router(service);

        // Malformed URL -> 400
        let r_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/img-cdn?u=not-a-valid-url")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad.status(), StatusCode::BAD_REQUEST);

        // Disallowed host -> 403
        let r_ssrf = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/img-cdn?{}",
                        encode_query_param("https://evil.example.com/img.png")
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ssrf.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn e2e_authorize_auth_header_forwarding_respects_config_flag() {
        let origin = MockServer::start().await;
        let auth_anon = MockServer::start().await;
        let auth_fwd = MockServer::start().await;
        let png = make_png_bytes(32, 32);
        let upstream_url = format!("{}/org/repo/main/headers.png", origin.uri());

        Mock::given(method("GET"))
            .and(path("/org/repo/main/headers.png"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(png, "image/png"))
            .expect(2)
            .mount(&origin)
            .await;

        // Anonymous mode: MUST NOT receive Cookie or Authorization.
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "allowed": true
            })))
            .expect(1)
            .mount(&auth_anon)
            .await;

        // Forwarding mode: MUST receive both Cookie and Authorization.
        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", upstream_url.as_str()))
            .and(header("authorization", "Bearer user-jwt"))
            .and(header("cookie", "JSESSIONID=abc123"))
            .and(header_exists("cache-control"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "allowed": true
            })))
            .expect(1)
            .mount(&auth_fwd)
            .await;

        let uri = format!("/img-cdn?{}", encode_query_param(&upstream_url));

        // 1. Default forward_auth_headers_to_authorize = false
        let mut cfg_anon = test_config_for(&origin, None);
        cfg_anon.authorize_url = Some(format!("{}/content/media-access", auth_anon.uri()));
        let app_anon = img_cdn_router(ImgCdnService::new(cfg_anon).unwrap());
        let r_anon = app_anon
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header("authorization", "Bearer user-jwt")
                    .header("cookie", "JSESSIONID=abc123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_anon.status(), StatusCode::OK);
        let received = auth_anon.received_requests().await.unwrap();
        assert_eq!(received.len(), 1);
        assert!(received[0].headers.get("authorization").is_none());
        assert!(received[0].headers.get("cookie").is_none());

        // 2. forward_auth_headers_to_authorize = true
        let mut cfg_fwd = test_config_for(&origin, None);
        cfg_fwd.authorize_url = Some(format!("{}/content/media-access", auth_fwd.uri()));
        cfg_fwd.forward_auth_headers_to_authorize = true;
        let app_fwd = img_cdn_router(ImgCdnService::new(cfg_fwd).unwrap());
        let r_fwd = app_fwd
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header("authorization", "Bearer user-jwt")
                    .header("cookie", "JSESSIONID=abc123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_fwd.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn e2e_serves_trailing_slash_img_cdn_route() {
        let origin = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/sample.png"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/png")
                    .set_body_bytes(make_png_bytes(64, 48)),
            )
            .mount(&origin)
            .await;

        let cfg = test_config_for(&origin, None);
        let app = img_cdn_router(ImgCdnService::new(cfg).unwrap());
        let src = format!("{}/sample.png", origin.uri());
        let encoded = url::form_urlencoded::byte_serialize(src.as_bytes()).collect::<String>();

        let resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/img-cdn/?u={encoded}&w=32"))
                    .header(ACCEPT, "image/webp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), "image/webp");
    }

    #[tokio::test]
    async fn e2e_enforces_byte_limits_and_respects_authorize_and_store_413_without_origin_fetch() {
        let origin = MockServer::start().await;
        let store = MockServer::start().await;
        let auth = MockServer::start().await;

        let url_auth_413 = format!("{}/org/repo/main/oversized-auth.png", origin.uri());
        let url_store_413 = format!("{}/org/repo/main/oversized-store.png", origin.uri());
        let url_origin_big = format!("{}/org/repo/main/oversized-origin.png", origin.uri());

        // Origin MUST NOT be hit for authorize-413 or store-413; only hit once for url_origin_big.
        Mock::given(method("GET"))
            .and(path("/org/repo/main/oversized-auth.png"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/org/repo/main/oversized-store.png"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/org/repo/main/oversized-origin.png"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(vec![0u8; 4096], "image/png"))
            .expect(1)
            .mount(&origin)
            .await;

        Mock::given(method("GET"))
            .and(path("/content/media-access"))
            .and(query_param("u", url_auth_413.as_str()))
            .respond_with(ResponseTemplate::new(413).set_body_json(serde_json::json!({
                "allowed": false
            })))
            .expect(1)
            .mount(&auth)
            .await;
        for allowed_u in [&url_store_413, &url_origin_big] {
            Mock::given(method("GET"))
                .and(path("/content/media-access"))
                .and(query_param("u", allowed_u.as_str()))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "allowed": true
                })))
                .expect(1)
                .mount(&auth)
                .await;
        }

        Mock::given(method("GET"))
            .and(path("/content/image-source"))
            .and(query_param("u", url_store_413.as_str()))
            .respond_with(ResponseTemplate::new(413))
            .expect(1)
            .mount(&store)
            .await;
        Mock::given(method("GET"))
            .and(path("/content/image-source"))
            .and(query_param("u", url_origin_big.as_str()))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&store)
            .await;

        let mut cfg = test_config_for(&origin, Some(&store));
        cfg.authorize_url = Some(format!("{}/content/media-access", auth.uri()));
        cfg.max_body_bytes = 1024;
        let app = img_cdn_router(ImgCdnService::new(cfg).unwrap());

        for target in [&url_auth_413, &url_store_413, &url_origin_big] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/img-cdn?{}", encode_query_param(target)))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::PAYLOAD_TOO_LARGE,
                "expected 413 for {target}"
            );
        }
    }

    #[tokio::test]
    async fn e2e_acquires_download_and_byte_permits_before_upstream_cold_fetch() {
        let origin = MockServer::start().await;
        let png = make_png_bytes(32, 32);

        Mock::given(method("GET"))
            .and(path("/org/repo/main/slow1.png"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(png.clone(), "image/png")
                    .set_delay(Duration::from_millis(200)),
            )
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path("/org/repo/main/slow2.png"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(png, "image/png"))
            .expect(1)
            .mount(&origin)
            .await;

        let mut cfg = test_config_for(&origin, None);
        cfg.max_concurrent_processing = 1;
        cfg.max_body_bytes = 1024 * 1024;
        cfg.max_in_flight_bytes = 1024 * 1024;
        let service = ImgCdnService::new(cfg).unwrap();
        assert_eq!(service.available_permits(), 1);
        assert_eq!(service.available_in_flight_kib(), 1024);

        let app = img_cdn_router(service.clone());
        let u1 = format!("{}/org/repo/main/slow1.png", origin.uri());
        let u2 = format!("{}/org/repo/main/slow2.png", origin.uri());

        let app1 = app.clone();
        let t1 = tokio::spawn(async move {
            app1.oneshot(
                Request::builder()
                    .uri(format!("/img-cdn?{}", encode_query_param(&u1)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
        });

        // Wait until request 1 is in flight on the delayed origin response.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(service.available_permits(), 0);
        assert_eq!(service.available_in_flight_kib(), 0);

        let app2 = app.clone();
        let t2 = tokio::spawn(async move {
            app2.oneshot(
                Request::builder()
                    .uri(format!("/img-cdn?{}", encode_query_param(&u2)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
        });

        // Give task 2 a moment to queue on the permit BEFORE request 1 finishes:
        // origin MUST still have received only slow1.png, NOT slow2.png!
        tokio::time::sleep(Duration::from_millis(40)).await;
        let reqs_mid = origin.received_requests().await.unwrap();
        assert_eq!(
            reqs_mid.len(),
            1,
            "second cold request must wait on permit before issuing upstream HTTP fetch"
        );

        let (r1, r2) = tokio::join!(t1, t2);
        assert_eq!(r1.unwrap().status(), StatusCode::OK);
        assert_eq!(r2.unwrap().status(), StatusCode::OK);
        assert_eq!(service.available_permits(), 1);
        assert_eq!(service.available_in_flight_kib(), 1024);
    }
}
