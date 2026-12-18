# Standalone Pure-Rust Cloud Foundry MTA Template

This template deploys any pure-Rust application built with `sap-btp-rs` to **SAP BTP Cloud Foundry** using `mbt build` and `cf deploy` with a statically linked `x86_64-unknown-linux-musl` binary on `binary_buildpack`.

## Why Static `musl` + `binary_buildpack`?

- **Zero stack/glibc coupling:** A static `x86_64-unknown-linux-musl` binary runs identically on **`cflinuxfs4`** and **`cflinuxfs5`** without recompiling when Cloud Foundry rotates stacks.
- **No OpenSSL or CMake:** All `sap-btp-rs` crates use pure-Rust `rustls` + `ring` TLS and cryptography (`unsafe_code = "forbid"`), so cross-compilation from macOS, Windows, or Linux requires no native OpenSSL headers.
- **Minimal footprint:** Typical CF deployment uses **`memory: 64M`**, **`disk-quota: 128M`**, a ~5–15 MB single binary, and sub-100 ms cold starts.
- **Kyma / Kubernetes portability:** The exact same static binary runs inside a `FROM scratch` or distroless container on SAP BTP, Kyma runtime — `sap-btp-env` automatically reads `SERVICE_BINDING_ROOT` when `VCAP_SERVICES` is absent.

## Prerequisites

1. **Rust toolchain (1.88+, Edition 2024)** with the `musl` target installed:
   ```sh
   rustup target add x86_64-unknown-linux-musl
   ```
2. **Cross-compilation linker:**
   - **macOS / Windows / Linux (recommended):** Install [Zig](https://ziglang.org/) and `cargo-zigbuild`:
     ```sh
     cargo install cargo-zigbuild
     ```
   - **Native Linux alternative:** Install `musl-tools` (`sudo apt-get install -y musl-tools`).
3. **SAP BTP MTA & CF tooling:**
   - [Cloud MTA Build Tool (`mbt`)](https://sap.github.io/cloud-mta-build-tool/)
   - [Cloud Foundry CLI (`cf`)](https://github.com/cloudfoundry/cli) with the `multiapps` plugin (`cf install-plugin multiapps`)

## Quick Start

1. Copy `mta.yaml` into the root of your Rust application repository.
2. Replace `my-rust-btp-app` / `my-rust-app` / `my_rust_app` with your MTA ID, binary name, and crate name.
3. Uncomment the BTP services your app binds to in `modules[].requires` and `resources`.
   - Use `type: org.cloudfoundry.existing-service` (with `optional: true` if desired) to adopt shared instances.
   - Use `type: org.cloudfoundry.managed-service` to provision new instances as part of the MTA.
4. Ensure your binary:
   - Reads `$PORT` via `sap_btp_env::BtpEnvironment::load()?.port()` and binds `0.0.0.0:<port>`.
   - Serves `200 OK` on `/health/ready` (configured as `health-check-http-endpoint`).
   - Handles `SIGTERM` gracefully so CF `cf restart` / blue-green deployments drain in-flight requests cleanly.
5. Build the `.mtar` archive and deploy:
   ```sh
   mbt build -t mta_archives
   cf deploy mta_archives/my-rust-btp-app_0.1.0.mtar
   ```

## Verifying the Deployment

```sh
cf apps
cf logs my-rust-app --recent
curl -sS "https://<your-app-route>/health/ready"
```

To verify your binary is statically linked before deploying:

```sh
file target/x86_64-unknown-linux-musl/release/my-rust-app
# Expected: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked
```

## Working Reference Example

See [`examples/btp-cf-canary/`](../../examples/btp-cf-canary/) for a complete, ready-to-deploy reference application using this exact pattern.
