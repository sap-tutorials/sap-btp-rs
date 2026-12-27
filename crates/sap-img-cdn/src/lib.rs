//! SSRF-hardened image optimization proxy (`/img-cdn`) for SAP BTP Rust services.
//!
//! Designed for behavioral and header parity with `sap-tutorials/tutorials-ims`'s `/img-cdn`
//! pipeline while remaining 100% reusable across any SAP BTP application:
//!
//! - **SSRF defense** (`ssrf`): HTTPS-only scheme enforcement, hostname allowlist, async DNS
//!   resolution via `tokio::net::lookup_host` rejecting all private/non-global IPv4/IPv6 ranges
//!   (loopback, RFC1918, link-local / IMDS `169.254.169.254`, CGNAT, ULA, IPv4-mapped IPv6),
//!   and `reqwest::redirect::Policy::none()` to prevent 3xx pivots.
//! - **Safe image processing** (`process`): strict image MIME allowlist (`415` on HTML/JS),
//!   animated GIF (multi-frame) and SVG passthrough without flattening, pixel-bomb guard
//!   (`width * height <= max_pixels`) before full decode, SIMD Lanczos3 resizing via
//!   `fast_image_resize` with `without_enlargement`, and WebP encoding (pure Rust by default,
//!   optional `lossy-webp` feature for `libwebp` near-lossless PNG & sharp-YUV JPEG).
//! - **Single-flight byte cache & store-first origin** (`service`): `moka::future::Cache`
//!   weighed by byte length with built-in single-flight coalescing (`try_get_with`), bounded
//!   `spawn_blocking` concurrency semaphore, store-first `/content/image-source` lookup with
//!   fail-open upstream fallback, jittered retry on `429`/`5xx`, and optional fire-and-forget
//!   store healing (`POST /content/image`).
//! - **Axum handler** (`handler`): drop-in [`img_cdn_handler`] and [`img_cdn_router`] emitting
//!   `Content-Type`, `Cache-Control`, `X-Img-Cdn`, `Vary: Accept`, `X-Content-Type-Options`,
//!   and `Content-Security-Policy`.

pub mod config;
pub mod error;
pub mod handler;
pub mod process;
pub mod service;
pub mod ssrf;

pub use config::{
    DEFAULT_AUTHORIZE_TIMEOUT, DEFAULT_CACHE_CONTROL, DEFAULT_CACHE_MAX_BYTES, DEFAULT_CACHE_TTL,
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_CONCURRENT_PROCESSING, DEFAULT_MAX_IN_FLIGHT_BYTES,
    DEFAULT_MAX_PIXELS, DEFAULT_MAX_RETRIES, DEFAULT_MAX_WIDTH, DEFAULT_TIMEOUT, ImgCdnConfig,
    default_private_channel_redirects,
};
pub use error::{ImgCdnError, Result};
pub use handler::{ImgCdnQuery, MEDIA_CSP, X_IMG_CDN, img_cdn_handler, img_cdn_router};
pub use process::{
    OriginSource, ProcessedImage, is_safe_image_mime, normalize_mime, process_image,
};
pub use service::{
    CacheKey, ImgCdnOutcome, ImgCdnService, MediaAccessDecision, is_retryable_status,
    parse_retry_after_ms,
};
pub use ssrf::{
    is_private_ip, is_private_ipv4, is_private_ipv6, validate_and_resolve_url, validate_url,
    verify_dns,
};
