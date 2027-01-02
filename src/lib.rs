/// Install the rustls crypto provider (ring) if not already installed.
///
/// Safe to call multiple times; subsequent calls are no-ops.
/// Library code that depends on a crypto provider (`MitmCa`, TLS config)
/// calls this internally, so callers rarely need to invoke it directly.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Check whether KVM is available and accessible.
///
/// Returns `Ok(())` if `/dev/kvm` can be opened, or an error describing
/// what went wrong (missing device vs. permission denied).
///
/// # Errors
///
/// Returns the `io::Error` from opening `/dev/kvm`: `NotFound` when the
/// device does not exist, `PermissionDenied` when the user lacks access.
pub fn check_kvm() -> std::io::Result<()> {
    std::fs::File::open("/dev/kvm")?;
    Ok(())
}

pub mod audit;
pub mod auto_detect;
pub mod body;
pub mod browser;
pub mod ca;
pub mod config;
pub mod dirs;
pub mod dns;
pub mod error;
#[cfg(any(test, feature = "test-support"))]
pub mod fake_upstream;
pub mod ffi;
pub mod filter;
pub mod git;
pub mod host;
pub mod http;
pub mod image;
pub mod image_meta;
pub mod links;
pub mod logfmt;
pub mod net;
pub mod policy;
pub mod project;
pub mod provider;
pub mod proxy;
pub mod rootfs;
pub mod secret;
pub mod session;
pub mod spec;
pub mod templates;
pub mod terminal;
pub mod tls;
pub mod trust;
pub mod vm;
