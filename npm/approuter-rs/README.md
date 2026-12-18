# `@sap-tutorials/approuter-rs`

Drop-in Rust AppRouter + `/img-cdn` accelerator for SAP BTP Cloud Foundry (`nodejs_buildpack`).
npm automatically installs the matching prebuilt platform binary via `optionalDependencies` — zero Rust toolchain required at deploy time.

## 2-Line Adoption

Add `@sap-tutorials/approuter-rs` to your AppRouter module's `package.json` and wrap your start script:

```json
{
  "dependencies": {
    "@sap/approuter": "^16.0.0",
    "@sap-tutorials/approuter-rs": "^0.1.0"
  },
  "scripts": {
    "start": "sap-approuter-rs -- node server.js"
  }
}
```

## Instant Kill-Switch (Zero Rebuild / Zero Redeploy)

If you ever need to revert immediately to pure Node.js `@sap/approuter` in Cloud Foundry:

```sh
cf set-env approuter APPROUTER_RS_BYPASS true
cf restart approuter
```

When `APPROUTER_RS_BYPASS=true` is set, `sap-approuter-rs` extracts the command after `--` (defaulting to `node server.js`) and spawns it directly with `stdio: 'inherit'` and full `SIGTERM`/`SIGINT` signal forwarding.

## Local Development Binary Override

To test a locally compiled Rust binary without publishing a platform package:

```sh
cargo build --release -p sap-approuter-rs
SAP_APPROUTER_RS_BIN=./target/release/sap-approuter-rs npx sap-approuter-rs -- node server.js
```

## Supported Prebuilt Targets

| Platform Package | OS | CPU | Notes |
|---|---|---|---|
| `@sap-tutorials/approuter-rs-linux-x64-musl` | `linux` | `x64` | Static musl binary (runs on CF `cflinuxfs4`/`cflinuxfs5` and Alpine) |
| `@sap-tutorials/approuter-rs-linux-arm64-musl` | `linux` | `arm64` | Static musl binary |
| `@sap-tutorials/approuter-rs-win32-x64-msvc` | `win32` | `x64` | Windows MSVC binary |
| `@sap-tutorials/approuter-rs-darwin-arm64` | `darwin` | `arm64` | macOS Apple Silicon |
| `@sap-tutorials/approuter-rs-darwin-x64` | `darwin` | `x64` | macOS Intel |

> **Note:** Do not pass `--omit=optional` or `--no-optional` during `npm ci`, otherwise npm will skip installing the platform binary package.
