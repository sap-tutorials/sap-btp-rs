# `@sap-tutorials/cap-edge-rs`

Drop-in Rust edge proxy, XSUAA/IAS JWT verifier, and HANA hot-path accelerator for SAP CAP Node.js services on SAP BTP Cloud Foundry (`nodejs_buildpack`).
npm automatically installs the matching prebuilt platform binary via `optionalDependencies` — zero Rust toolchain required at deploy time.

## 2-Line Adoption

Add `@sap-tutorials/cap-edge-rs` to your CAP `srv` module's `package.json` and wrap your start script:

```json
{
  "dependencies": {
    "@sap/cds": "^9.0.0",
    "@sap-tutorials/cap-edge-rs": "^0.1.0"
  },
  "scripts": {
    "start": "sap-cap-edge-rs -- npx cds-serve"
  }
}
```

## Instant Kill-Switch (Zero Rebuild / Zero Redeploy)

To revert immediately to serving 100% of traffic directly via `@sap/cds` in Cloud Foundry:

```sh
cf set-env srv CAP_EDGE_RS_BYPASS true
cf restart srv
```

When `CAP_EDGE_RS_BYPASS=true` is set, `sap-cap-edge-rs` extracts the command after `--` (defaulting to `npx cds-serve`) and spawns it directly with `stdio: 'inherit'` and full `SIGTERM`/`SIGINT` signal forwarding.

## Local Development Binary Override

To test a locally compiled Rust binary without publishing a platform package:

```sh
cargo build --release -p sap-cap-edge-rs
SAP_CAP_EDGE_RS_BIN=./target/release/sap-cap-edge-rs npx sap-cap-edge-rs -- npx cds-serve
```

## Supported Prebuilt Targets

| Platform Package | OS | CPU | Notes |
|---|---|---|---|
| `@sap-tutorials/cap-edge-rs-linux-x64-musl` | `linux` | `x64` | Static musl binary (runs on CF `cflinuxfs4`/`cflinuxfs5` and Alpine) |
| `@sap-tutorials/cap-edge-rs-linux-arm64-musl` | `linux` | `arm64` | Static musl binary |
| `@sap-tutorials/cap-edge-rs-win32-x64-msvc` | `win32` | `x64` | Windows MSVC binary |
| `@sap-tutorials/cap-edge-rs-darwin-arm64` | `darwin` | `arm64` | macOS Apple Silicon |
| `@sap-tutorials/cap-edge-rs-darwin-x64` | `darwin` | `x64` | macOS Intel |

> **Note:** Do not pass `--omit=optional` or `--no-optional` during `npm ci`, otherwise npm will skip installing the platform binary package.
