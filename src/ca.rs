/// Ephemeral CA for MITM TLS interception.
///
/// Generates a self-signed root CA on startup, then mints leaf certificates
/// on-the-fly for each SNI hostname the guest connects to. Leaf certs are
/// cached per hostname to avoid repeated key generation during burst
/// workloads (e.g., npm install hitting the same registry 30+ times).
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::error::Error;

/// How far back certificates start being valid. The guest's clock can trail
/// the host's a little, and a certificate minted this second would look like
/// it's from the future to the guest, which then refuses the handshake.
const CLOCK_SKEW: time::Duration = time::Duration::hours(1);

#[derive(Debug)]
pub struct MitmCa {
    ca_params: CertificateParams,
    ca_key: KeyPair,
    ca_cert_der: CertificateDer<'static>,
    ca_cert_pem: String,
    /// Cached leaf `CertifiedKey`s per hostname.
    key_cache: HashMap<String, Arc<CertifiedKey>>,
}

impl MitmCa {
    /// Generate a fresh self-signed CA with a one-year validity.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if the CA key pair cannot be generated or
    /// the CA certificate cannot be self-signed. Both only fail when the
    /// crypto provider is broken.
    pub fn generate() -> Result<Self, Error> {
        crate::ensure_crypto_provider();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "Redan MITM CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Redan");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = time::OffsetDateTime::now_utc();
        let one_year = now + time::Duration::days(365);
        params.not_before = now - CLOCK_SKEW;
        params.not_after = one_year;

        let key = KeyPair::generate().map_err(|e| format!("CA key generation failed: {e}"))?;
        let cert = params
            .self_signed(&key)
            .map_err(|e| format!("CA self-sign failed: {e}"))?;
        let ca_cert_der = CertificateDer::from(cert.der().to_vec());
        let ca_cert_pem = cert.pem();

        Ok(Self {
            ca_params: params,
            ca_key: key,
            ca_cert_der,
            ca_cert_pem,
            key_cache: HashMap::new(),
        })
    }

    /// PEM-encoded CA certificate (for installing in guest trust store).
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Mint (or return cached) leaf `CertifiedKey` for `hostname`.
    /// Returns None if the hostname is not a valid DNS name.
    /// Max cached leaf certs. Prevents memory exhaustion if guest
    /// connects to many unique hostnames.
    const MAX_CACHE_SIZE: usize = 1024;

    pub fn certified_key_for(&mut self, hostname: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(cached) = self.key_cache.get(hostname) {
            return Some(Arc::clone(cached));
        }

        // Evict all entries when cache is full. Clearing is rare and certs are
        // cheap to regenerate; LRU ordering would add complexity without benefit.
        if self.key_cache.len() >= Self::MAX_CACHE_SIZE {
            log::info!("cert cache full ({}), clearing", Self::MAX_CACHE_SIZE);
            self.key_cache.clear();
        }

        let san: SanType = hostname.try_into().map(SanType::DnsName).ok()?;
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, hostname);
        params.subject_alt_names = vec![san];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // OpenSSL's strict checks, on by default in Python 3.13+, refuse a
        // certificate a CA issued without an Authority Key Identifier.
        params.use_authority_key_identifier_extension = true;
        params.not_before = time::OffsetDateTime::now_utc() - CLOCK_SKEW;
        // Leaves stay in the cache for the whole session, so they last as
        // long as the session's CA.
        params.not_after = self.ca_params.not_after;

        let leaf_key = match KeyPair::generate() {
            Ok(k) => k,
            Err(e) => {
                log::error!("leaf key generation failed for {hostname}: {e}");
                return None;
            }
        };
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let leaf_cert = match params.signed_by(&leaf_key, &issuer) {
            Ok(c) => c,
            Err(e) => {
                log::error!("leaf cert signing failed for {hostname}: {e}");
                return None;
            }
        };

        let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let signing_key = match rustls::crypto::ring::sign::any_supported_type(&key_der) {
            Ok(k) => k,
            Err(e) => {
                log::error!("signing key creation failed for {hostname}: {e}");
                return None;
            }
        };
        let certified = Arc::new(CertifiedKey::new(
            vec![cert_der, self.ca_cert_der.clone()],
            signing_key,
        ));

        self.key_cache
            .insert(hostname.to_string(), Arc::clone(&certified));
        Some(certified)
    }
}

/// Dynamic cert resolver for rustls `ServerConfig`. Called during TLS
/// handshake with the client's SNI, generates a MITM leaf cert on
/// the fly. This lets rustls manage the entire handshake state machine.
#[derive(Debug)]
pub struct MitmCertResolver {
    pub ca: Arc<Mutex<MitmCa>>,
}

impl ResolvesServerCert for MitmCertResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        let mut ca = self.ca.lock().ok()?;
        ca.certified_key_for(sni)
    }
}

/// Build a shared `ServerConfig` with dynamic MITM cert resolution.
/// One config is shared across all connections.
#[must_use]
pub fn mitm_server_config(resolver: Arc<MitmCertResolver>) -> Arc<rustls::ServerConfig> {
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    // Force HTTP/1.1 via ALPN. Prevents HTTP/2 negotiation which
    // would bypass our header-level secret injection/scrubbing.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Disable session resumption. Each MITM connection does a full
    // handshake. Without this, clients cache tickets and attempt
    // resumption that fails because the cert resolver produces
    // per-hostname keys.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ca_generation() {
        let ca = MitmCa::generate().unwrap();
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn test_certified_key_generation() {
        let mut ca = MitmCa::generate().unwrap();
        let key1 = ca.certified_key_for("example.com").unwrap();
        let key2 = ca.certified_key_for("example.com").unwrap();
        // Same pointer (cached)
        assert!(Arc::ptr_eq(&key1, &key2));
    }

    /// Run `openssl verify` against `ca` with OpenSSL's strict X.509 checks,
    /// which Python 3.13+ turns on by default (`ssl.VERIFY_X509_STRICT`), as
    /// of `at` seconds since the epoch. Unlike rustls, OpenSSL also checks the
    /// CA's own dates.
    fn openssl_verify(ca: &MitmCa, leaf: &CertifiedKey, at: i64) -> std::process::Output {
        use base64::Engine as _;

        let dir = tempfile::tempdir().unwrap();
        let ca_pem = dir.path().join("ca.pem");
        let leaf_pem = dir.path().join("leaf.pem");
        std::fs::write(&ca_pem, ca.ca_cert_pem()).unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&leaf.cert[0]);
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        std::fs::write(
            &leaf_pem,
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                lines.join("\n")
            ),
        )
        .unwrap();
        std::process::Command::new("openssl")
            .args([
                "verify",
                "-x509_strict",
                "-attime",
                &at.to_string(),
                "-CAfile",
            ])
            .arg(&ca_pem)
            .arg(&leaf_pem)
            .output()
            .expect("the CA tests run the openssl command")
    }

    fn report(out: &std::process::Output) -> String {
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    /// A guest whose clock trails the host's, and that verifies strictly,
    /// accepts a leaf minted this very second, and the CA it chains to.
    #[test]
    fn leaf_passes_strict_verification_for_a_client_whose_clock_is_behind() {
        let mut ca = MitmCa::generate().unwrap();
        let leaf = ca.certified_key_for("example.com").unwrap();
        let five_seconds_ago = time::OffsetDateTime::now_utc().unix_timestamp() - 5;

        let out = openssl_verify(&ca, &leaf, five_seconds_ago);

        assert!(out.status.success(), "{}", report(&out));
    }

    /// Leaves are cached for the whole session, and a session can run for
    /// days (`--timeout 0`).
    #[test]
    fn leaf_stays_valid_for_as_long_as_the_ca() {
        let mut ca = MitmCa::generate().unwrap();
        let leaf = ca.certified_key_for("example.com").unwrap();
        let in_two_days = time::OffsetDateTime::now_utc().unix_timestamp() + 2 * 86_400;

        let out = openssl_verify(&ca, &leaf, in_two_days);

        assert!(out.status.success(), "{}", report(&out));
    }

    #[test]
    fn test_cert_resolver() {
        let ca = Arc::new(Mutex::new(MitmCa::generate().unwrap()));
        let resolver = MitmCertResolver { ca };
        // ResolvesServerCert requires a ClientHello, which is hard to
        // construct in tests. Just verify the type exists and compiles.
        let _: &dyn ResolvesServerCert = &resolver;
    }

    #[test]
    fn test_mitm_server_config() {
        let ca = Arc::new(Mutex::new(MitmCa::generate().unwrap()));
        let resolver = Arc::new(MitmCertResolver { ca });
        let config = mitm_server_config(resolver);
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }
}
