# CLAUDE.md

This file provides guidance to AI coding agents (Claude Code, OpenCode, GitHub Copilot, Codex) working in `sap-btp-rs`.

## Repository Overview

`sap-btp-rs` is a pure-Rust Cargo workspace (Rust **1.88+**, **Edition 2024**, Resolver 3) providing SAP BTP runtime crates, a Cloud Foundry canary binary, and MTA deployment templates across three roadmap phases:

- **Phase 1 (implemented):** Core `sap-btp-*` & `sap-hdbhelper-pool` SDK crates + `examples/btp-cf-canary` + `mta-templates/standalone-rust-cf/`.
- **Phase 2a (implemented):** `sap-img-cdn`, `sap-xs-router`, `bins/sap-approuter-rs`, and `@sap-tutorials/approuter-rs` — drop-in Rust AppRouter + `/img-cdn` accelerator distributed via prebuilt npm platform packages (`APPROUTER_RS_BYPASS=true` kill-switch).
- **Phase 3 (implemented):** `sap-cap-edge`, `sap-cap-guardrails`, `bins/sap-cap-edge-rs`, `@sap-tutorials/cap-edge-rs`, and `@sap-tutorials/cap-native` — Rust CAP zero-gunzip HANA BLOB edge proxy, pre-V8 rate limiting & load shedding, and SQL/SPARQL/Memory AST guardrails (`CAP_EDGE_RS_BYPASS=true` kill-switch).

## Workspace Layout & Dependency Order

Publishable crates (exact topological publish order in `.github/workflows/release-crates.yml`):

1. `crates/sap-btp-env` — `VCAP_SERVICES`, `VCAP_APPLICATION`, Kyma `SERVICE_BINDING_ROOT`, `default-env.json`, MTA `destinations`, typed credentials (`SecretString`), `ensure_rustls_ring_provider()`
2. `crates/sap-btp-oauth` — Shared BTP OAuth2 client (X.509 mTLS, client-secret, JWT-bearer exchange, `moka` cache)
3. `crates/sap-btp-credstore` — BTP Credential Store client (Basic, mTLS, and bidirectional `RSA-OAEP-256`/`A256GCM` JWE payload encryption)
4. `crates/sap-btp-xssec` — XSUAA & IAS hybrid JWT verification, SSRF-hardened JWKS caching, `$XSAPPNAME` scope validation, Axum/Tower middleware
5. `crates/sap-btp-destination` — BTP Destination Service + MTA `destinations` client
6. `crates/sap-btp-connectivity` — BTP Connectivity Service / Cloud Connector HTTP proxy & SAP SOCKS5 `0x80` TCP tunnel
7. `crates/sap-btp-observability` — Structured BTP Cloud Logging JSON tracing, `x-correlationid` / `traceparent` middleware, OTLP binding helper
8. `crates/sap-btp-services` — BTP Audit Log v2 & Malware Scanner (ClamAV) clients
9. `crates/sap-hdbhelper-pool` — Async `deadpool` HANA pool wrapping `sap-hdbhelper-rs`
10. `crates/sap-img-cdn` — SSRF-hardened `/img-cdn` proxy (SIMD Lanczos3 resize, WebP, animated GIF/SVG passthrough, `moka` byte-weighted LRU + single-flight)
11. `crates/sap-xs-router` — `xs-app.json` single-pass `RegexSet` router, ReDoS-safe redirects, CSP splicing, static serving, HTTP proxy + WS splice, Node supervisor
12. `crates/sap-cap-edge` — CAP data-plane front-door: zero-gunzip HANA BLOB streaming, `304`, `governor` rate limiting, concurrency load shedding, `cds-serve` supervisor
13. `crates/sap-cap-guardrails` — Memory/Prompt PII+secret+injection `RegexSet` guardrails, `sqlparser` SELECT-only SQL AST guard, `spargebra` SPARQL 1.1 read-only AST guard

Binaries, npm wrappers, examples & templates:

- `bins/sap-approuter-rs/` — Drop-in `approuter-rs` CLI binary wrapping `@sap/approuter`
- `bins/sap-cap-edge-rs/` — Drop-in `cap-edge-rs` CLI binary wrapping `cds-serve`
- `npm/{approuter-rs,cap-edge-rs,cap-native}/` — Prebuilt npm platform package scaffolding & bypass launchers
- `examples/btp-cf-canary/` — Deployable CF canary (`publish = false`, `binary_buildpack`, `cflinuxfs5`, `64M` RAM) with live `/probes/{hana,credstore,xssec}`
- `mta-templates/{standalone-rust-cf,hybrid-approuter-cf,hybrid-cap-cf}/` — Reusable CF MTA templates

## Essential Commands

```sh
# Formatting, lints, and tests (must all pass cleanly before committing)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Targeted crate checks
cargo test -p sap-btp-env
cargo test -p btp-cf-canary

# Run CF canary locally (PORT defaults to 8080; reads ./default-env.json if present)
cargo run -p btp-cf-canary

# Build static musl release binary for Cloud Foundry (cflinuxfs4 / cflinuxfs5)
cargo zigbuild --release --target x86_64-unknown-linux-musl -p btp-cf-canary
# Native Linux alternative (requires musl-tools):
cargo build --release --target x86_64-unknown-linux-musl -p btp-cf-canary

# Package and deploy the canary MTA
cd examples/btp-cf-canary && mbt build -t mta_archives && cf deploy mta_archives/sap-btp-rs-canary_0.1.0.mtar
```

## Hard Engineering Rules

1. **No `unsafe` code:** `[workspace.lints.rust] unsafe_code = "forbid"` applies to every crate. Never weaken or bypass it.
2. **Pure-Rust TLS & crypto only:** Always use `rustls` (`ring` provider) and `reqwest` with `rustls-tls-webpki-roots-no-provider`. **Never** add `openssl`, `native-tls`, `ring`-conflicting `aws-lc-rs`, or CMake-dependent crates — static `x86_64-unknown-linux-musl` cross-compilation must remain zero-C-dependency.
3. **Initialize `rustls` provider early:** Call `sap_btp_env::ensure_rustls_ring_provider()` at binary/client entry points before creating TLS configs or HTTP clients.
4. **Never leak secrets:**
   - Wrap all passwords, private keys, tokens, and client secrets in `sap_btp_env::SecretString` (`ZeroizeOnDrop` + `[REDACTED]` `Debug`).
   - Never serialize `VcapService.credentials` or secret fields in HTTP responses (like `/diagnostics`) or tracing spans/logs.
   - `default-env.json`, `default-env-admin.json`, `.cdsrc-private.json`, and `.env` are git-ignored; never commit credentials.
5. **Workspace dependency hygiene:** Define shared dependencies in root `Cargo.toml` under `[workspace.dependencies]` and inherit via `*.workspace = true` and `[lints] workspace = true` in member crates.
6. **Testing conventions:**
   - Use `wiremock` for deterministic HTTP/OAuth/JWKS/service-API unit tests so `cargo test --workspace` always passes offline in CI.
   - Live BTP/HANA integration tests must auto-skip cleanly when bindings or endpoints are absent.
   - Keep `examples/btp-cf-canary` tests verifying that `/diagnostics` never leaks credential strings.

## `tutorials-ims` Integration Context

`examples/btp-cf-canary/mta.yaml` adopts the `sap-tutorials/tutorials-ims` CF service instances as `org.cloudfoundry.existing-service` with `optional: true`:

- `tutorials-hana`
- `tutorials-credstore`
- `tutorials-xsuaa`
- `tutorials-identity`
- `tutorials-destination`
- `tutorials-cloud-logging`

Because every binding is `optional: true`, the canary deploys cleanly to any CF space and reports whichever services are bound on `GET /diagnostics`.

When building Phase 2 (`approuter-rs`) and Phase 3 (`cap-edge-rs`) packages, preserve the instant Node.js fallback kill-switches (`APPROUTER_RS_BYPASS=true` and `CAP_EDGE_RS_BYPASS=true`) so `tutorials-ims` operators can revert via `cf set-env` + `cf restart` without rebuilding or redeploying.

## CI/CD Workflows (`.github/workflows/`)

- **`ci.yml`** — Runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and builds + static-linkage-verifies `btp-cf-canary` for `x86_64-unknown-linux-musl`.
- **`release-crates.yml`** — Manual `workflow_dispatch` (`version`, optional `dry_run`). Bumps `[workspace.package]` and internal `[workspace.dependencies]` versions, authenticates via OIDC Trusted Publishing (`rust-lang/crates-io-auth-action@v1`) or `CARGO_REGISTRY_TOKEN`, publishes all 9 crates in dependency order with index-propagation delays, tags `vX.Y.Z`, and opens a version-bump PR. Requires the `crates-io` GitHub Environment.
- **`release-npm-binaries.yml`** — Manual `workflow_dispatch` (`package`: `approuter-rs` | `cap-edge-rs`, `version`, `dry_run`). Builds all 5 targets (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `x86_64-pc-windows-msvc`, `aarch64-apple-darwin`, `x86_64-apple-darwin`), stages platform npm packages, publishes with `npm publish --provenance --access public`, and creates a GitHub Release with binaries and `SHA256SUMS.txt`. Requires the `npm` GitHub Environment.
