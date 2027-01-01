//! A fake HTTPS server the proxy can reach from VM tests, so they can check
//! what arrived upstream instead of trusting a public echo service.
//!
//! Point the proxy at it with [`FakeUpstream::upstream`] in-process, or with
//! [`FakeUpstream::env`] for the `redan` binary.
//!
//! Available only under `#[cfg(test)]` or the `test-support` feature.

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::body::BodyReader;
use crate::http::RequestHead;
use crate::proxy::read_request_head;
use crate::tls::Upstream;

/// One request as it arrived at the fake server, after the proxy injected
/// whatever it injects.
#[derive(Clone, Debug)]
pub struct Request {
    /// The TLS server name the proxy asked for.
    pub host: String,
    /// The request line and headers, as text.
    pub head: String,
    pub body: Vec<u8>,
}

/// An HTTPS server on localhost that answers every request with `200` and
/// the request's own head as the body, and keeps a record of each request.
///
/// It sends a `Cookie` back as `Set-Cookie`, like a server that renews a
/// session, and `100 Continue` with the same cookie first if the request
/// expects that.
///
/// Two paths are different: `/bytes/<n>` answers with `n` times an `x`, and
/// `/too-large` answers with `413` right after the headers and hangs up, so
/// the request never counts as a whole one.
pub struct FakeUpstream {
    addr: SocketAddr,
    hosts: Vec<String>,
    ca_der: CertificateDer<'static>,
    ca_pem: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl FakeUpstream {
    /// Start the server with a certificate for `hosts`, signed by a CA of its
    /// own. The server lives until the process exits.
    ///
    /// # Errors
    ///
    /// Returns a message if a host isn't a DNS name, a certificate can't be
    /// made, or no port on 127.0.0.1 is free.
    pub fn start(hosts: &[&str]) -> Result<Self, String> {
        crate::ensure_crypto_provider();
        let ca_key = KeyPair::generate().map_err(|e| e.to_string())?;
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "redan test upstream CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca_params.self_signed(&ca_key).map_err(|e| e.to_string())?;
        let ca_der = CertificateDer::from(ca_cert.der().to_vec());

        let leaf_key = KeyPair::generate().map_err(|e| e.to_string())?;
        let mut leaf_params = CertificateParams::default();
        for host in hosts {
            let name = (*host).try_into().map_err(|e| format!("{host:?}: {e}"))?;
            leaf_params.subject_alt_names.push(SanType::DnsName(name));
        }
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf = leaf_params
            .signed_by(&leaf_key, &Issuer::from_params(&ca_params, &ca_key))
            .map_err(|e| e.to_string())?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(leaf.der().to_vec()), ca_der.clone()],
                    key,
                )
                .map_err(|e| e.to_string())?,
        );

        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let config = Arc::clone(&config);
                let recorded = Arc::clone(&recorded);
                std::thread::spawn(move || serve(stream, config, &recorded));
            }
        });

        Ok(Self {
            addr,
            hosts: hosts.iter().map(ToString::to_string).collect(),
            ca_der,
            ca_pem: ca_cert.pem(),
            requests,
        })
    }

    /// Every request so far, in the order they arrived. One that has its
    /// answer is always in here.
    #[must_use]
    pub fn requests(&self) -> Vec<Request> {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every request so far for `host`.
    #[must_use]
    pub fn requests_for(&self, host: &str) -> Vec<Request> {
        self.requests()
            .into_iter()
            .filter(|request| request.host == host)
            .collect()
    }

    /// The upstream for an in-process `proxy::run`.
    ///
    /// # Errors
    ///
    /// Returns a message if rustls won't take the server's CA as a root.
    pub fn upstream(&self) -> Result<Upstream, String> {
        Upstream::with_test_servers(&self.servers(), self.ca_der.clone())
    }

    /// The environment that points the `redan` binary at this server. The
    /// CA certificate goes to a file in `dir`.
    ///
    /// # Errors
    ///
    /// Returns the I/O error if the CA certificate can't be written.
    pub fn env(&self, dir: &Path) -> std::io::Result<Vec<(&'static str, OsString)>> {
        let ca = dir.join("fake-upstream-ca.pem");
        std::fs::write(&ca, &self.ca_pem)?;
        let servers: Vec<String> = self
            .servers()
            .iter()
            .map(|(host, addr)| format!("{host}={addr}"))
            .collect();
        Ok(vec![
            (Upstream::TEST_SERVERS_VAR, servers.join(",").into()),
            (Upstream::TEST_CA_VAR, ca.into_os_string()),
        ])
    }

    fn servers(&self) -> Vec<(String, SocketAddr)> {
        self.hosts
            .iter()
            .map(|host| (host.clone(), self.addr))
            .collect()
    }
}

/// Record the request of one connection and answer it. `None` means that the
/// client went away or sent something that isn't a request.
fn serve(
    stream: TcpStream,
    config: Arc<rustls::ServerConfig>,
    recorded: &Mutex<Vec<Request>>,
) -> Option<()> {
    // Otherwise a small answer can still wait in the kernel when this hangs up,
    // and with unread data that throws the answer away.
    stream.set_nodelay(true).ok()?;
    let conn = rustls::ServerConnection::new(config).ok()?;
    let mut tls = rustls::StreamOwned::new(conn, stream);
    let data = read_request_head(&mut tls).ok()??;
    let request = RequestHead::parse(&data).ok()??;
    let framing = request.framing().ok()?;
    let (head, body_start) = data.split_at_checked(request.body_offset())?;
    let head = String::from_utf8_lossy(head).into_owned();
    let path = head.split(' ').nth(1)?;
    if path == "/too-large" {
        let response = "HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n";
        tls.write_all(response.as_bytes()).ok()?;
        return None;
    }
    let mut body = Vec::new();
    BodyReader::new(body_start.chain(&mut tls), framing)
        .read_to_end(&mut body)
        .ok()?;
    recorded
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(Request {
            host: tls.conn.server_name().unwrap_or_default().to_string(),
            head: head.clone(),
            body,
        });

    let cookie = match head.lines().find(|line| line.starts_with("Cookie: ")) {
        Some(line) => format!("Set-{line}\r\n"),
        None => String::new(),
    };
    let interim = if head.contains("Expect: 100-continue\r\n") {
        format!("HTTP/1.1 100 Continue\r\n{cookie}\r\n")
    } else {
        String::new()
    };
    let content = match path.strip_prefix("/bytes/") {
        Some(n) => vec![b'x'; n.parse().ok()?],
        None => head.as_bytes().to_vec(),
    };
    let response = format!(
        "{interim}HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
         Content-Length: {}\r\n{cookie}Connection: close\r\n\r\n",
        content.len()
    );
    tls.write_all(response.as_bytes()).ok()?;
    tls.write_all(&content).ok()?;
    tls.conn.send_close_notify();
    tls.flush().ok()
}
