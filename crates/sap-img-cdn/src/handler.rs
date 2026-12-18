//! Axum HTTP handler and router for `/img-cdn`.

use axum::Router;
use axum::extract::{Query, State};
use axum::http::header::{
    ACCEPT, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, VARY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use tracing::warn;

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
        .get_image(raw_url, requested_width, accepts_webp)
        .await
    {
        Ok(outcome) => {
            let x_img_cdn_val = outcome.x_img_cdn_header();
            let mut resp_headers = HeaderMap::new();

            if let Ok(ct) = HeaderValue::from_str(&outcome.image.content_type) {
                resp_headers.insert(CONTENT_TYPE, ct);
            }
            if let Ok(cc) = HeaderValue::from_str(&service.config().cache_control) {
                resp_headers.insert(CACHE_CONTROL, cc);
            }
            if let Ok(xh) = HeaderValue::from_str(&x_img_cdn_val) {
                resp_headers.insert(X_IMG_CDN.clone(), xh);
            }
            resp_headers.insert(VARY, HeaderValue::from_static("Accept"));
            resp_headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            resp_headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(MEDIA_CSP));

            (StatusCode::OK, resp_headers, outcome.image.bytes.clone()).into_response()
        }
        Err(err) => {
            let status = err.http_status();
            warn!(status = status.as_u16(), error = %err, "img-cdn request failed");
            plain_error(status, err.client_message())
        }
    }
}

/// Build a ready-to-mount Axum [`Router`] serving `GET /img-cdn`.
pub fn img_cdn_router(service: ImgCdnService) -> Router {
    Router::new()
        .route("/img-cdn", get(img_cdn_handler))
        .with_state(service)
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
    use wiremock::matchers::{header, method, path, query_param};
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
}
