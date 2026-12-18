//! Generic SAP CAP Data-Plane Edge Accelerator (`sap-cap-edge`).
//!
//! Provides a reusable, declarative Rust edge layer in front of any SAP CAP (`cds-serve`)
//! Node.js application:
//! - **Declarative configuration (`config`)**: `cap-edge.toml` BLOB fast-path routes,
//!   off-heap cache limits, concurrency ceilings, and per-IP rate limits.
//! - **Pluggable `BlobStore` + `HanaBlobStore` (`blob_store`)**: strict SQL identifier
//!   validation, two-query HANA LOB-locator reads, primary → fallback snapshot table resolution,
//!   and `InMemoryBlobStore` for offline testing.
//! - **Zero-gunzip BLOB fast-path & coherence cache (`edge`)**: caches compressed BLOBs
//!   off-heap in weighted `moka`, serves raw gzip directly when `Accept-Encoding: gzip` is
//!   present, auto-decompresses in `spawn_blocking` otherwise, short-circuits `If-None-Match`
//!   with `304`, enforces canonical lowercase `301` redirects, passes through SSR prefixes,
//!   and sheds excess concurrent DB reads with `503` + `Retry-After` + `Cache-Control: no-store`.
//! - **Pre-V8 rate limiter (`rate_limit`)**: `governor` keyed per `(rule_index, client_ip)`
//!   from leftmost `X-Forwarded-For` / peer IP returning `429` + `Retry-After`.
//! - **Streaming upstream proxy (`proxy`)**: HTTP/1.1 + WebSocket upgrade reverse proxy to
//!   CAP `cds-serve`.
//! - **Child process supervisor (`supervisor`)**: spawns `cds-serve` on `127.0.0.1:<internal_port>`,
//!   polls readiness, drains cleanly on `SIGTERM`/`SIGINT`, and supports `CAP_EDGE_RS_BYPASS=true`.

pub mod blob_store;
pub mod config;
pub mod edge;
pub mod error;
pub mod proxy;
pub mod rate_limit;
pub mod supervisor;

pub use blob_store::{
    BlobFuture, BlobStore, HanaBlobStore, InMemoryBlobStore, MAX_SQL_IDENTIFIER_LEN, StoredBlob,
    quote_sql_identifier, quote_table_identifier, validate_sql_identifier,
    validate_table_identifier,
};
pub use config::{
    BlobRouteConfig, CapEdgeConfig, DEFAULT_CACHE_CONTROL, DEFAULT_CACHE_MAX_BYTES,
    DEFAULT_CACHE_TTL_SECS, DEFAULT_LOAD_SHED_RETRY_AFTER_SECS, DEFAULT_MAX_CONCURRENT_DB_READS,
    RateLimitRule,
};
pub use edge::{
    CapEdge, EdgeStats, HEADER_CONTENT_SOURCE, SOURCE_EDGE_CACHE, accepts_gzip,
    if_none_match_matches,
};
pub use error::{CapEdgeError, Result};
pub use proxy::CapUpstreamProxy;
pub use rate_limit::{
    EdgeRateLimiter, RateLimitDecision, extract_client_ip, too_many_requests_response,
};
pub use supervisor::{
    CapSupervisor, DEFAULT_INTERNAL_PORT, ReadinessProbe, SupervisorConfig, run_bypass_passthrough,
};
