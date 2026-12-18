//! TLS crypto provider initialization for pure-Rust `rustls` (`ring`).

/// Install `rustls`'s `ring` crypto provider once if no default provider is active yet.
///
/// Using `ring` avoids requiring `cmake`/`nasm` (unlike `aws-lc-rs`) and OpenSSL C libraries,
/// ensuring identical static builds on Windows, macOS, and Cloud Foundry `cflinuxfs4`/`cflinuxfs5`.
#[allow(deprecated)]
pub fn ensure_rustls_ring_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}
