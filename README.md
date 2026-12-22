# sap-btp-rs

[![CI](https://github.com/sap-tutorials/sap-btp-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/sap-tutorials/sap-btp-rs/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/MSRV-1.88-orange.svg)](Cargo.toml)

Pure-Rust SDK crates, Cloud Foundry canary, and MTA deployment templates for **SAP Business Technology Platform (BTP)** — supporting Cloud Foundry (`VCAP_SERVICES` / `VCAP_APPLICATION`), Kyma / Kubernetes (`SERVICE_BINDING_ROOT`), and local development (`default-env.json`).

Built with `#![forbid(unsafe_code)]`, pure-Rust TLS/cryptography (`rustls` + `ring`, zero OpenSSL or CMake dependencies), and static `x86_64-unknown-linux-musl` binaries that run identically on `cflinuxfs4`, `cflinuxfs5`, and `FROM scratch` Kyma containers.

---

## Crate Map

| Crate | Path | Purpose |
| --- | --- | --- |
| **`sap-btp-env`** | `crates/sap-btp-env` | `VCAP_SERVICES`, `VCAP_APPLICATION`, Kyma `SERVICE_BINDING_ROOT`, `default-env.json`, MTA `destinations`, typed credentials with secret-redacting `SecretString` (`ZeroizeOnDrop`), and `rustls` `ring` initialization |
| **`sap-btp-oauth`** | `crates/sap-btp-oauth` | Shared SAP BTP OAuth2 token client supporting X.509 mTLS, client-secret, JWT-bearer exchange, and `moka`-cached token refresh |
| **`sap-btp-credstore`** | `crates/sap-btp-credstore` | SAP BTP Credential Store client supporting all three subaccount binding shapes (Basic, mTLS, and mTLS + RSA-OAEP/AES-GCM JWE payload encryption) |
| **`sap-btp-xssec`** | `crates/sap-btp-xssec` | XSUAA and SAP Cloud Identity Services (IAS) JWT verification, JWKS caching, `jku`/`iss` domain validation, `$XSAPPNAME` scope checks, and Axum extractors |
| **`sap-btp-destination`** | `crates/sap-btp-destination` | SAP BTP Destination Service client with token caching, auth-type resolution, and subscriber/provider tenant lookup |
| **`sap-btp-connectivity`** | `crates/sap-btp-connectivity` | SAP BTP Connectivity Service / Cloud Connector HTTP and SOCKS5 proxy client with `Proxy-Authorization` and `SAP-Connectivity-SCC-Location_ID` headers |
| **`sap-btp-observability`** | `crates/sap-btp-observability` | Structured JSON tracing + OpenTelemetry OTLP export for SAP BTP Cloud Logging (`cloud-logging` mTLS bindings) |
| **`sap-btp-services`** | `crates/sap-btp-services` | Higher-level BTP platform service clients (Audit Log, Malware Scanning Service, Redis helpers) |
| **`sap-hdbhelper-pool`** | `crates/sap-hdbhelper-pool` | Managed async `deadpool` connection pool built on [`sap-hdbhelper-rs`](https://crates.io/crates/sap-hdbhelper-rs) for SAP HANA Cloud / HDI containers |
| **`sap-img-cdn`** | `crates/sap-img-cdn` | SSRF-hardened `/img-cdn` proxy with DNS IP blocklist, SIMD Lanczos3 resize (`fast_image_resize`), pure-Rust WebP (+ optional `lossy-webp`), animated GIF/SVG passthrough, and `moka` single-flight LRU |
| **`sap-xs-router`** | `crates/sap-xs-router` | `xs-app.json` single-pass `RegexSet` router, ReDoS-safe redirects + open-redirect defense, route-scoped CSP splicing, static asset server (`ETag`/`304`), pooled HTTP/WebSocket proxy, and Node supervisor |
| **`sap-cap-edge`** | `crates/sap-cap-edge` | CAP data-plane front-door: zero-gunzip HANA BLOB fast-path via `sap-hdbhelper-pool`, off-heap `moka` cache, `governor` per-IP rate limiting, concurrency load shedding, and `cds-serve` supervisor |
| **`sap-cap-guardrails`** | `crates/sap-cap-guardrails` | Linear-time memory/prompt PII+secret+injection `RegexSet` guardrails (with Unicode `Cf` stripping & Jaccard dedup), `sqlparser` SELECT-only SQL AST guard, and `spargebra` SPARQL 1.1 read-only AST guard |
| **`approuter-rs`** *(binary)* | `bins/sap-approuter-rs` | Drop-in Rust AppRouter wrapper binary (`@sap-tutorials/approuter-rs`, `APPROUTER_RS_BYPASS=true` kill-switch) |
| **`cap-edge-rs`** *(binary)* | `bins/sap-cap-edge-rs` | Drop-in Rust CAP edge wrapper binary (`@sap-tutorials/cap-edge-rs`, `CAP_EDGE_RS_BYPASS=true` kill-switch) |
| **`btp-cf-canary`** *(example)* | `examples/btp-cf-canary` | Deployable Cloud Foundry canary binary (`binary_buildpack`, `64M` RAM) validating env resolution, `/health/ready`, secret-free `/diagnostics`, live `/probes/{hana,credstore,xssec}`, and graceful `SIGTERM` shutdown |

### Dependency & Publish Order

```text
Tier 0:  sap-btp-env
Tier 1:  sap-btp-oauth · sap-btp-credstore · sap-btp-observability · sap-hdbhelper-pool · sap-img-cdn · sap-cap-guardrails
Tier 2:  sap-btp-xssec · sap-btp-destination · sap-btp-connectivity · sap-btp-services · sap-xs-router · sap-cap-edge
```

---

## 3-Phase Architecture

### Phase 1 — Core Rust BTP SDK & CF Canary *(implemented)*
- Foundational pure-Rust BTP crates (`sap-btp-*` + `sap-hdbhelper-pool`) ready for crates.io.
- Cloud Foundry canary (`binary_buildpack`, static `musl` binary, `cflinuxfs5`, `64M` memory) via `examples/btp-cf-canary` with live HANA, CredStore, and XSUAA/IAS probes.
- Reusable standalone MTA template in [`mta-templates/standalone-rust-cf/`](mta-templates/standalone-rust-cf/).

### Phase 2a — Drop-In Rust AppRouter + `/img-cdn` Accelerator *(implemented)*
- `sap-xs-router`, `sap-img-cdn`, `bins/sap-approuter-rs`, and prebuilt npm platform package scaffolding in [`npm/approuter-rs/`](npm/approuter-rs/).
- MTA template: [`mta-templates/hybrid-approuter-cf/mta.yaml`](mta-templates/hybrid-approuter-cf/mta.yaml).
- Built-in instant kill-switch: `APPROUTER_RS_BYPASS=true` falls back directly to `@sap/approuter` with a simple `cf restart`.

### Phase 3 — CAP Edge Proxy & AST Guardrails *(implemented)*
- `sap-cap-edge`, `sap-cap-guardrails`, `bins/sap-cap-edge-rs`, and npm wrappers in [`npm/cap-edge-rs/`](npm/cap-edge-rs/) & [`npm/cap-native/`](npm/cap-native/).
- MTA template: [`mta-templates/hybrid-cap-cf/mta.yaml`](mta-templates/hybrid-cap-cf/mta.yaml).
- Built-in instant kill-switch: `CAP_EDGE_RS_BYPASS=true` routes 100% of traffic straight to `@sap/cds`.

---

## Design Principles

- **Pure Rust, zero native C toolchains:** TLS uses `rustls` + `ring` (`rustls-tls-webpki-roots-no-provider`). No OpenSSL, no `pkg-config`, no CMake.
- **No `unsafe` code:** Enforced workspace-wide via `[workspace.lints.rust] unsafe_code = "forbid"`.
- **Secret hygiene:** All credentials wrap sensitive fields in `SecretString` (`Debug` prints `[REDACTED]`, `ZeroizeOnDrop` scrubs memory on drop). Diagnostic endpoints never serialize credentials.
- **Single binary across runtimes:** Static `x86_64-unknown-linux-musl` binaries work on `cflinuxfs4`, `cflinuxfs5`, and Kyma distroless/scratch images.

---

## Quick Start

### Hands-On Tutorials

The [sap-tutorials/Tutorials](https://github.com/sap-tutorials/Tutorials) repository holds the developers.sap.com v2 tutorial sources and knowledge checks for this project:

| Tutorial | Outcome |
| --- | --- |
| [Resolve SAP BTP Service Bindings in Rust](https://github.com/sap-tutorials/Tutorials/blob/main/tutorials/btp-rust-service-bindings/btp-rust-service-bindings.md) | Discover local/runtime bindings, select instances, and protect secret values |
| [Deploy a Rust Service-Binding Canary on SAP BTP](https://github.com/sap-tutorials/Tutorials/blob/main/tutorials/btp-rust-cf-canary/btp-rust-cf-canary.md) | Check health and optional probes, then deploy an unrouted standalone CF binary |
| [Wrap an SAP Application Router with a Rust Accelerator](https://github.com/sap-tutorials/Tutorials/blob/main/tutorials/btp-rust-approuter/btp-rust-approuter.md) | Serve anonymous static assets, optimize public images, and verify Node.js bypass |
| [Add a Rust Rate-Limiting Edge to a CAP Node.js Application](https://github.com/sap-tutorials/Tutorials/blob/main/tutorials/btp-rust-cap-edge/btp-rust-cap-edge.md) | Verify CAP proxying, per-IP rate limits, and direct-CAP bypass without HANA |
| [Validate Memory Text and Read-Only Queries with Rust Guardrails](https://github.com/sap-tutorials/Tutorials/blob/main/tutorials/btp-rust-guardrails/btp-rust-guardrails.md) | Test memory, SQL, and SPARQL verdicts without executing queries |

Start with service bindings and the canary; the Application Router, CAP edge, and guardrail tutorials can then be followed independently. Local exercises use source dependencies/binary overrides, so they do not require published npm platform packages. Tutorial QA previews and production publication are managed by the Tutorials repository, not this SDK repository.

### Prerequisites

- Rust **1.88+** (Edition 2024)
- For Cloud Foundry static `musl` builds:
  ```sh
  rustup target add x86_64-unknown-linux-musl
  cargo install cargo-zigbuild   # recommended for macOS/Windows cross-compilation (requires Zig)
  ```

### Workspace Commands

```sh
# Format, lint, and run all unit tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Run the Cloud Foundry canary locally (reads ./default-env.json if present)
cargo run -p btp-cf-canary
# -> http://localhost:8080/health/live
# -> http://localhost:8080/health/ready
# -> http://localhost:8080/diagnostics

# Cross-compile static musl release binary for Cloud Foundry
cargo zigbuild --release --target x86_64-unknown-linux-musl -p btp-cf-canary
# (or on native Linux with musl-tools:)
cargo build --release --target x86_64-unknown-linux-musl -p btp-cf-canary
```

### Deploy the CF Canary via MTA

```sh
cd examples/btp-cf-canary
mbt build -t mta_archives
cf deploy mta_archives/sap-btp-rs-canary_0.1.0.mtar
```

---

## `tutorials-ims` Integration Notes

`sap-btp-rs` is designed to integrate incrementally into **`sap-tutorials/tutorials-ims`** (SAP Developer Portal on BTP Cloud Foundry):

1. **Shared service bindings:** `examples/btp-cf-canary/mta.yaml` adopts the existing `tutorials-ims` service instances as `org.cloudfoundry.existing-service` with `optional: true`:
   - `tutorials-hana` (SAP HANA Cloud / HDI)
   - `tutorials-credstore` (BTP Credential Store — mTLS + JWE payload encryption)
   - `tutorials-xsuaa` (XSUAA application auth)
   - `tutorials-identity` (SAP Cloud Identity Services / IAS)
   - `tutorials-destination` (BTP Destination Service)
   - `tutorials-cloud-logging` (BTP Cloud Logging OTLP ingest)
2. **Zero-risk rollout:**
   - **Phase 1:** Deploy `btp-cf-canary` alongside `tutorials-ims` in the `dev` / `qa` CF space (`64M` RAM) to verify all live bindings, mTLS handshakes, and OTLP telemetry without touching production traffic.
   - **Phase 2 & 3:** Introduce `@sap-tutorials/approuter-rs` and `@sap-tutorials/cap-edge-rs` via npm platform packages inside existing `nodejs_buildpack` modules, keeping `APPROUTER_RS_BYPASS=true` and `CAP_EDGE_RS_BYPASS=true` available for instant rollback via `cf set-env` + `cf restart`.
3. **Target outcomes:** Lower CF memory pressure (64M standalone / reduced AppRouter & CAP RSS), faster cold starts, predictable tail latency under tutorial traffic spikes, and zero OpenSSL/glibc stack-upgrade drift across `cflinuxfs4` → `cflinuxfs5`.

---

## Releases & CI/CD

- **`.github/workflows/ci.yml`** — Runs `cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace`, and verifies static linkage of the `x86_64-unknown-linux-musl` `btp-cf-canary` release binary.
- **`.github/workflows/release-crates.yml`** — Manual `workflow_dispatch` publishing all 9 crates in dependency order to crates.io via OIDC Trusted Publishing (`rust-lang/crates-io-auth-action@v1`), tagging `vX.Y.Z`, and opening a version-bump PR.
- **`.github/workflows/release-npm-binaries.yml`** — Manual `workflow_dispatch` cross-compiling 5 platform targets (`linux-x64-musl`, `linux-arm64-musl`, `win32-x64-msvc`, `darwin-arm64`, `darwin-x64`) and publishing Phase 2/3 prebuilt npm packages with `--provenance`.

---

## Licensing

Copyright 2026 SAP SE or an SAP affiliate company and sap-btp-rs contributors. Please see our [LICENSE](LICENSE) for copyright and license information. Detailed information including third-party components and their licensing/copyright information is available [via the REUSE tool](https://api.reuse.software/info/github.com/sap-tutorials/sap-btp-rs).
