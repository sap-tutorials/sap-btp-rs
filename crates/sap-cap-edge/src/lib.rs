//! Generic SAP CAP Data-Plane Edge Accelerator (`sap-cap-edge`).
//!
//! Provides a reusable, declarative Rust edge layer in front of any SAP CAP (`cds-serve`)
//! Node.js application:
//! - **Declarative configuration (`config`)**: `cap-edge.toml` BLOB fast-path routes,
//!   visibility guards, cache coherence settings, off-heap cache limits, concurrency ceilings,
//!   and per-IP rate limits.
//! - **Pluggable `BlobStore` + `HanaBlobStore` (`blob_store`)**: strict SQL identifier
//!   validation, single-roundtrip HANA LOB reads with optional single-roundtrip `LEFT JOIN`
//!   visibility guard (`ROLE_GATED` bypass), primary → fallback snapshot table resolution,
//!   and `InMemoryBlobStore` for offline testing.
//! - **Cross-instance cache coherence (`coherence`)**: HANA `cds-caching` generation poller
//!   (`CoherencePoller` + `HanaGenerationSource`) and authenticated / loopback-restricted
//!   `POST /_edge/invalidate` webhook.
//! - **Zero-gunzip BLOB fast-path & coherence cache (`edge`)**: caches compressed BLOBs
//!   off-heap in weighted `moka`, serves raw gzip directly when `Accept-Encoding: gzip` is
//!   present, auto-decompresses in `spawn_blocking` otherwise, short-circuits `If-None-Match`
//!   with `304`, enforces canonical lowercase `301` redirects, passes through SSR prefixes,
//!   and sheds excess concurrent DB reads with `503` + `Retry-After` + `Cache-Control: no-store`.
//! - **Pre-V8 rate limiter (`rate_limit`)**: optional Redis distributed fixed-window backend
//!   (`RedisRateLimitBackend`, 150 ms timeout, fail-open) backed by local `governor` keyed per
//!   `(rule_index, client_ip)` from leftmost `X-Forwarded-For` / peer IP returning `429` + `Retry-After`.
//! - **Streaming upstream proxy (`proxy`)**: HTTP/1.1 + WebSocket upgrade reverse proxy to
//!   CAP `cds-serve`.
//! - **Child process supervisor (`supervisor`)**: spawns `cds-serve` on `127.0.0.1:<internal_port>`,
//!   polls readiness, drains cleanly on `SIGTERM`/`SIGINT`, and supports `CAP_EDGE_RS_BYPASS=true`.

pub mod blob_store;
pub mod coherence;
pub mod config;
pub mod edge;
pub mod error;
pub mod graphql_guard;
pub mod json_waf;
pub mod media_access;
pub mod proxy;
pub mod rate_limit;
pub mod supervisor;

pub use blob_store::{
    BlobFuture, BlobLookup, BlobStore, HanaBlobStore, InMemoryBlobStore, MAX_SQL_IDENTIFIER_LEN,
    StoredBlob, quote_sql_identifier, quote_table_identifier, validate_sql_identifier,
    validate_table_identifier,
};
pub use coherence::{CoherencePoller, GenerationFuture, GenerationSource, HanaGenerationSource};
pub use config::{
    BlobRouteConfig, CapEdgeConfig, CoherenceConfig, DEFAULT_CACHE_CONTROL,
    DEFAULT_CACHE_MAX_BYTES, DEFAULT_CACHE_TTL_SECS, DEFAULT_COHERENCE_GENERATION_KEY,
    DEFAULT_COHERENCE_KEY_COLUMN, DEFAULT_COHERENCE_POLL_INTERVAL_SECS, DEFAULT_COHERENCE_TABLE,
    DEFAULT_COHERENCE_VALUE_COLUMN, DEFAULT_INVALIDATE_ENDPOINT,
    DEFAULT_LOAD_SHED_RETRY_AFTER_SECS, DEFAULT_MAX_CONCURRENT_DB_READS,
    DEFAULT_PROXY_CACHE_MAX_BYTES, DEFAULT_PROXY_CACHE_MAX_ENTRY_BYTES,
    DEFAULT_PROXY_CACHE_TTL_SECS, ProxyCacheRule, RateLimitRule,
};
pub use edge::{
    CapEdge, EdgeStats, HEADER_CONTENT_SOURCE, SOURCE_EDGE_CACHE, SOURCE_PROXY_CACHE, accepts_gzip,
    accepts_media_type, if_none_match_matches,
};
pub use error::{CapEdgeError, Result};
pub use graphql_guard::{
    DEFAULT_GRAPHQL_MAX_BODY_BYTES, DEFAULT_GRAPHQL_MAX_COMPLEXITY, DEFAULT_GRAPHQL_MAX_DEPTH,
    GraphqlAnalysis, GraphqlEndpointKind, GraphqlGuardConfig, GraphqlGuardViolation,
    validate_graphql_query,
};
pub use json_waf::{
    DEFAULT_JSON_WAF_MAX_ARRAY_LEN, DEFAULT_JSON_WAF_MAX_BODY_BYTES, DEFAULT_JSON_WAF_MAX_DEPTH,
    DEFAULT_JSON_WAF_MAX_KEYS, JsonWafConfig, JsonWafViolation, is_json_content_type,
    validate_json_bytes,
};
pub use media_access::{
    DEFAULT_MEDIA_ACCESS_CACHE_MAX_ENTRIES, DEFAULT_MEDIA_ACCESS_CACHE_TTL_SECS,
    DEFAULT_MEDIA_ACCESS_PATH, HanaMediaAccessStore, ImageMetaRow, InMemoryMediaAccessStore,
    MAX_PUBLIC_MEDIA_BYTES, MediaAccessConfig, MediaAccessDecision, MediaAccessFacts,
    MediaAccessFuture, MediaAccessResponseBody, MediaAccessStore, ParsedMediaUrl, RepoCatalogRow,
    TutorialMetaRow, evaluate_public_media_access, parse_media_url,
};
pub use proxy::CapUpstreamProxy;
pub use rate_limit::{
    DEFAULT_REDIS_RATE_LIMIT_TIMEOUT, DistributedRateLimitBackend, DistributedWindowStatus,
    EdgeRateLimiter, RATE_LIMIT_LUA_SCRIPT, RateLimitBackendFuture, RateLimitDecision,
    RedisRateLimitBackend, TrustedProxyChain, extract_client_ip, extract_client_ip_with_chain,
    is_cluster_enabled_info, too_many_requests_response,
};
pub use supervisor::{
    CapSupervisor, DEFAULT_INTERNAL_PORT, ReadinessProbe, SupervisorConfig, run_bypass_passthrough,
};
