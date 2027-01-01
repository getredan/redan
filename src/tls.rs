/// TLS utilities: upstream TLS connection and SSRF address checks.
use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

/// How long an upstream server may take for each step of the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Shared TLS client config with system root certificates.
/// Built once, reused for all upstream connections.
static UPSTREAM_TLS_CONFIG: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(client_config(root_store))
});

pub(crate) fn client_config(roots: rustls::RootCertStore) -> rustls::ClientConfig {
    crate::ensure_crypto_provider();
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Force HTTP/1.1 only. HTTP/2 binary framing would bypass our
    // HTTP/1.1 header parsing in inject() and scrub().
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// Where the proxy connects for a guest's TLS connection.
///
/// The default resolves names on the host and trusts the webpki roots, and
/// that's the only one a release build ever uses.
#[derive(Clone)]
pub struct Upstream {
    /// Addresses that replace DNS for these hostnames (lowercase).
    addresses: HashMap<String, SocketAddr>,
    client_config: Arc<rustls::ClientConfig>,
}

impl Default for Upstream {
    fn default() -> Self {
        Self {
            addresses: HashMap::new(),
            client_config: Arc::clone(&UPSTREAM_TLS_CONFIG),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Upstream {
    /// Env var with `host=addr` pairs, comma-separated, for
    /// [`Upstream::from_test_env`].
    pub const TEST_SERVERS_VAR: &str = "REDAN_TEST_UPSTREAMS";
    /// Env var with the path of a PEM CA certificate, for
    /// [`Upstream::from_test_env`].
    pub const TEST_CA_VAR: &str = "REDAN_TEST_UPSTREAM_CA";

    /// Send connections for each host to its address instead of resolving
    /// it, and trust `ca_der` on top of the webpki roots, so tests can stand
    /// up fake HTTPS servers. The private-IP check still applies, so a test
    /// has to allow these hosts by name.
    ///
    /// Available only under `#[cfg(test)]` or the `test-support` feature.
    ///
    /// # Errors
    ///
    /// Returns a message if `ca_der` isn't a certificate rustls accepts as a
    /// root.
    pub fn with_test_servers(
        servers: &[(String, SocketAddr)],
        ca_der: rustls::pki_types::CertificateDer<'static>,
    ) -> Result<Self, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        roots
            .add(ca_der)
            .map_err(|e| format!("cannot trust the test CA: {e}"))?;
        Ok(Self {
            addresses: servers
                .iter()
                .map(|(host, addr)| (host.to_ascii_lowercase(), *addr))
                .collect(),
            client_config: Arc::new(client_config(roots)),
        })
    }

    /// The test servers from [`Self::TEST_SERVERS_VAR`] and
    /// [`Self::TEST_CA_VAR`], so the end-to-end tests can point the `redan`
    /// binary at them. `None` when the servers var isn't set.
    ///
    /// Available only under `#[cfg(test)]` or the `test-support` feature.
    ///
    /// # Errors
    ///
    /// Returns a message if either var is malformed or the CA can't be read.
    pub fn from_test_env(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        use rustls::pki_types::pem::PemObject as _;

        let Some(servers) = lookup(Self::TEST_SERVERS_VAR) else {
            return Ok(None);
        };
        let mut pairs = Vec::new();
        for pair in servers.split(',') {
            let Some((host, addr)) = pair.split_once('=') else {
                return Err(format!(
                    "{}: expected host=addr, got {pair:?}",
                    Self::TEST_SERVERS_VAR
                ));
            };
            let addr = addr
                .parse()
                .map_err(|e| format!("{}: {addr:?}: {e}", Self::TEST_SERVERS_VAR))?;
            pairs.push((host.to_string(), addr));
        }
        let ca_path = lookup(Self::TEST_CA_VAR).ok_or_else(|| {
            format!(
                "{} is set but {} isn't",
                Self::TEST_SERVERS_VAR,
                Self::TEST_CA_VAR
            )
        })?;
        let ca = rustls::pki_types::CertificateDer::from_pem_file(&ca_path)
            .map_err(|e| format!("{}: cannot read {ca_path}: {e}", Self::TEST_CA_VAR))?;
        Self::with_test_servers(&pairs, ca).map(Some)
    }
}

/// Connect to an upstream server over TLS and finish the handshake.
///
/// # Errors
///
/// Returns an I/O error if DNS resolution fails or yields no IPv4 address
/// ("DNS resolution failed"), if the TCP connect times out (10 seconds) or is
/// refused, or if `hostname` is not a valid TLS server name. Returns a
/// `PermissionDenied` I/O error ("blocked connection to private IP") if the
/// address is private or reserved and `allow_private` is false. A rustls
/// error is returned if the client connection cannot be set up, and an I/O
/// error if the handshake fails.
pub fn connect_upstream(
    hostname: &str,
    port: u16,
    allow_private: bool,
    upstream: &Upstream,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, crate::error::Error> {
    use std::net::ToSocketAddrs;

    let addr = match upstream.addresses.get(&hostname.to_ascii_lowercase()) {
        Some(addr) => *addr,
        None => format!("{hostname}:{port}")
            .to_socket_addrs()?
            .find(std::net::SocketAddr::is_ipv4)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "DNS resolution failed")
            })?,
    };

    // Block connections to private/reserved IP ranges unless the
    // host was explicitly in the allowlist. Prevents SSRF to cloud
    // metadata (169.254.169.254) and internal networks via DNS rebinding.
    // Hosts in the allowlist are trusted -- the user explicitly chose them.
    //
    // IPv4-only today: the .find(is_ipv4) above filters out AAAA records.
    // If IPv6 support is added, is_private_ipv6() must also be checked
    // to cover ::1, fe80::/10, fd00::/8, and ::ffff:169.254.169.254.
    if !allow_private
        && let std::net::SocketAddr::V4(v4) = &addr
        && is_private_ip(*v4.ip())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("blocked connection to private IP: {}", v4.ip()),
        )
        .into());
    }

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    // A request is several small writes, and each would wait for the server to
    // confirm the one before.
    stream.set_nodelay(true)?;

    let server_name = hostname
        .to_owned()
        .try_into()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut conn = rustls::ClientConnection::new(Arc::clone(&upstream.client_config), server_name)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut stream)?;
    }

    Ok(rustls::StreamOwned::new(conn, stream))
}

/// Returns true if the IP is in a private, loopback, or link-local range.
/// Used to block SSRF to cloud metadata endpoints and internal services.
#[must_use]
#[expect(
    clippy::unnested_or_patterns,
    reason = "nesting the or-patterns would destroy the per-range comments"
)]
pub const fn is_private_ip(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    matches!(
        octets,
        [10, ..]              // 10.0.0.0/8 (RFC 1918)
        | [172, 16..=31, ..]  // 172.16.0.0/12 (RFC 1918)
        | [192, 168, ..]      // 192.168.0.0/16 (RFC 1918)
        | [169, 254, ..]      // 169.254.0.0/16 (link-local, cloud metadata)
        | [127, ..]           // 127.0.0.0/8 (loopback)
        | [0, ..]             // 0.0.0.0/8 (this network)
        | [100, 64..=127, ..] // 100.64.0.0/10 (CGN, RFC 6598)
        | [192, 0, 0, ..]     // 192.0.0.0/24 (IETF protocol assignments)
        | [192, 88, 99, ..]   // 192.88.99.0/24 (6to4 relay anycast, RFC 7526)
        | [198, 18..=19, ..]  // 198.18.0.0/15 (benchmarking)
        | [224..=239, ..] // 224.0.0.0/4 (multicast)
        | [240..=255, ..] // 240.0.0.0/4 (reserved; includes 255.255.255.255 broadcast)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ip_blocked() {
        use std::net::Ipv4Addr;
        // Cloud metadata
        assert!(is_private_ip(Ipv4Addr::new(169, 254, 169, 254)));
        // RFC1918
        assert!(is_private_ip(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_private_ip(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_private_ip(Ipv4Addr::new(172, 31, 255, 255)));
        assert!(is_private_ip(Ipv4Addr::new(192, 168, 1, 1)));
        // Loopback
        assert!(is_private_ip(Ipv4Addr::LOCALHOST));
        // CGN
        assert!(is_private_ip(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_private_ip(Ipv4Addr::new(100, 127, 255, 255)));
        // Multicast
        assert!(is_private_ip(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(is_private_ip(Ipv4Addr::new(239, 255, 255, 255)));
        // Reserved 240.0.0.0/4 (includes limited broadcast 255.255.255.255)
        assert!(is_private_ip(Ipv4Addr::new(240, 0, 0, 1)));
        assert!(is_private_ip(Ipv4Addr::new(250, 1, 2, 3)));
        assert!(is_private_ip(Ipv4Addr::BROADCAST));
        // 6to4 relay anycast (RFC 7526)
        assert!(is_private_ip(Ipv4Addr::new(192, 88, 99, 1)));
    }

    #[test]
    fn public_ip_allowed() {
        use std::net::Ipv4Addr;
        assert!(!is_private_ip(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_private_ip(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_private_ip(Ipv4Addr::new(104, 18, 0, 1)));
        // Edge of RFC1918 ranges
        assert!(!is_private_ip(Ipv4Addr::new(172, 15, 255, 255)));
        assert!(!is_private_ip(Ipv4Addr::new(172, 32, 0, 0)));
        assert!(!is_private_ip(Ipv4Addr::new(100, 63, 255, 255)));
        assert!(!is_private_ip(Ipv4Addr::new(100, 128, 0, 0)));
        // Just outside 6to4 192.88.99.0/24
        assert!(!is_private_ip(Ipv4Addr::new(192, 88, 98, 255)));
        assert!(!is_private_ip(Ipv4Addr::new(192, 88, 100, 0)));
        // 223.0.0.0/8 is public unicast, just below the multicast block
        assert!(!is_private_ip(Ipv4Addr::new(223, 255, 255, 255)));
    }

    fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            vars.iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| (*value).to_string())
        }
    }

    #[test]
    fn test_upstream_is_off_without_its_env_var() {
        assert!(Upstream::from_test_env(lookup(&[])).unwrap().is_none());
    }

    #[test]
    fn test_upstream_env_errors_say_which_var_is_wrong() {
        for (vars, wanted) in [
            (
                &[(Upstream::TEST_SERVERS_VAR, "api.fake.test")][..],
                "REDAN_TEST_UPSTREAMS: expected host=addr",
            ),
            (
                &[(Upstream::TEST_SERVERS_VAR, "api.fake.test=nowhere")][..],
                "REDAN_TEST_UPSTREAMS: \"nowhere\"",
            ),
            (
                &[(Upstream::TEST_SERVERS_VAR, "api.fake.test=127.0.0.1:4443")][..],
                "REDAN_TEST_UPSTREAMS is set but REDAN_TEST_UPSTREAM_CA isn't",
            ),
            (
                &[
                    (Upstream::TEST_SERVERS_VAR, "api.fake.test=127.0.0.1:4443"),
                    (Upstream::TEST_CA_VAR, "/nonexistent/ca.pem"),
                ][..],
                "REDAN_TEST_UPSTREAM_CA: cannot read /nonexistent/ca.pem",
            ),
        ] {
            let Err(error) = Upstream::from_test_env(lookup(vars)) else {
                panic!("{vars:?} should fail");
            };
            assert!(error.starts_with(wanted), "{vars:?}: {error}");
        }
    }
}
