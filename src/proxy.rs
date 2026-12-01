/// MITM proxy: smoltcp event loop with DNS, HTTP, and TLS interception.
///
/// Listens on the gateway side of a virtio-net link. Handles:
/// - UDP port 53: synthetic DNS (all names -> gateway IP)
/// - TCP port 80: HTTP interception (rejects with 421)
/// - TCP port 443: TLS MITM via per-connection threads
///
/// ## Architecture
///
/// The smoltcp poll loop handles L3/L4: IP routing, TCP state, DNS.
/// Each TLS connection spawns a thread that owns the full pipeline:
/// TLS handshake (via rustls `StreamOwned`) -> HTTP parsing -> upstream
/// relay -> secret injection/scrubbing -> response streaming.
///
/// The poll loop shuttles encrypted bytes between smoltcp TCP sockets
/// and per-connection channels. No manual TLS state machine.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, IpCidr, Ipv4Address};

use crate::audit::{AuditLog, audit};
use crate::ca::{self, MitmCa, MitmCertResolver};
use crate::dns;
use crate::net::VirtioNetDevice;
use crate::secret::SecretBinding;
use crate::tls;

pub const GATEWAY_IP: Ipv4Address = Ipv4Address::new(192, 168, 127, 1);
pub const GATEWAY_MAC: EthernetAddress = EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
pub const GUEST_IP: &str = "192.168.127.2";

// --- TCP port forwarding ---

/// Ports reserved by the proxy for internal services.
const RESERVED_PORTS: &[u16] = &[22, 53, 80, 443];

/// A TCP port forwarding specification.
///
/// Guest connects to `gateway:guest_port`, redan relays to
/// `127.0.0.1:host_port` on the host. Target is always localhost;
/// the guest cannot influence the destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardSpec {
    pub guest_port: u16,
    pub host_port: u16,
}

/// Parse a forward spec string.
///
/// Accepted formats:
/// - `"9222"` -- same port on both sides
/// - `"9222:3000"` -- `guest_port:host_port`
///
/// Rejects reserved ports (22, 53, 80, 443) and port 0.
///
/// # Errors
///
/// Returns a message if either port is not a valid `u16` ("invalid guest
/// port" or "invalid host port"), if either port is 0, or if the guest port
/// is reserved.
pub fn parse_forward_spec(spec: &str) -> Result<ForwardSpec, String> {
    let (guest_str, host_str) = spec.split_once(':').map_or((spec, spec), |(g, h)| (g, h));

    let guest_port: u16 = guest_str
        .parse()
        .map_err(|_| format!("invalid guest port: {guest_str}"))?;
    let host_port: u16 = host_str
        .parse()
        .map_err(|_| format!("invalid host port: {host_str}"))?;

    if guest_port == 0 {
        return Err("guest port cannot be 0".into());
    }
    if host_port == 0 {
        return Err("host port cannot be 0".into());
    }
    if RESERVED_PORTS.contains(&guest_port) {
        return Err(format!(
            "guest port {guest_port} is reserved (used by redan internally)"
        ));
    }

    if host_port < 1024 {
        log::warn!(
            "forwarding to privileged host port {host_port}; \
             make sure this is intentional"
        );
    }

    Ok(ForwardSpec {
        guest_port,
        host_port,
    })
}

/// IP assigned to DNS queries for "localhost".
const LOOPBACK_IP: Ipv4Address = Ipv4Address::LOCALHOST;

/// Subnet from which per-host IPs are allocated (.10 – .254).
/// Each hostname the guest resolves gets a unique IP, enabling
/// reverse lookup (IP → hostname) for non-SNI protocols like SSH.
const HOST_POOL_BASE: [u8; 3] = [192, 168, 127];
const HOST_POOL_START: u8 = 10;
const HOST_POOL_END: u8 = 254;

/// Maps hostnames to unique per-session IPs and back.
///
/// All hostnames in the /24 subnet resolve to distinct IPs so that
/// TCP connections on any port can be mapped back to a hostname without
/// needing SNI or other application-layer hints.
struct HostMap {
    forward: HashMap<String, Ipv4Address>,
    reverse: HashMap<[u8; 4], String>,
    next: u8,
}

impl HostMap {
    fn new() -> Self {
        Self {
            forward: HashMap::new(),
            reverse: HashMap::new(),
            next: HOST_POOL_START,
        }
    }

    /// Return the existing IP for `hostname`, or allocate a fresh one.
    ///
    /// Returns `(ip, true)` if a new IP was allocated, `(ip, false)` if
    /// the hostname was already known. Falls back to `GATEWAY_IP` and
    /// returns `false` if the pool is exhausted.
    fn alloc(&mut self, hostname: &str) -> (Ipv4Address, bool) {
        if let Some(&ip) = self.forward.get(hostname) {
            return (ip, false);
        }
        if self.next > HOST_POOL_END {
            log::warn!("host IP pool exhausted, falling back to gateway IP for {hostname}");
            return (GATEWAY_IP, false);
        }
        let ip = Ipv4Address::new(
            HOST_POOL_BASE[0],
            HOST_POOL_BASE[1],
            HOST_POOL_BASE[2],
            self.next,
        );
        self.next += 1;
        self.forward.insert(hostname.to_string(), ip);
        self.reverse.insert(ip.octets(), hostname.to_string());
        (ip, true)
    }

    /// Reverse-lookup: return the hostname for a given allocated IP.
    fn hostname_for_ip(&self, ip: Ipv4Address) -> Option<&str> {
        self.reverse.get(&ip.octets()).map(String::as_str)
    }
}

const TCP_SOCKET_BUF: usize = 256 * 1024;
const MAX_REQUEST_BODY: usize = 16 * 1024 * 1024;
const MAX_RESPONSE_SIZE: usize = 256 * 1024 * 1024;
/// Max active TLS connections. Each spawns a thread (~8MB stack).
/// 128 connections = ~1GB stack memory worst case.
const MAX_CONNECTIONS: usize = 128;

fn reap_done(connections: &mut HashMap<SocketHandle, ProxyConn>, sockets: &mut SocketSet) {
    connections.retain(|handle, conn| {
        if conn.state == ConnState::Done {
            sockets.remove(*handle);
            false
        } else {
            true
        }
    });
}

pub struct ProxyConfig<'a> {
    pub host_sock: UnixStream,
    pub ca: Arc<Mutex<MitmCa>>,
    pub secrets: &'a [SecretBinding],
    pub timeout: Duration,
    pub allowed_hosts: Option<Vec<String>>,
    pub audit_log_path: Option<&'a str>,
    /// Discover mode: allow all connections, collect hostnames.
    pub discover: bool,
    /// TCP port forwards: guest connects to `gateway:guest_port`,
    /// redan relays to `127.0.0.1:host_port`.
    pub forwards: &'a [ForwardSpec],
    /// Where HTTPS connections go upstream. Tests point it at fake servers.
    pub upstream: tls::Upstream,
    /// Relay SSH on port 22 to allowed hosts. Off, port 22 is closed.
    pub ssh: bool,
    /// Refuse git pushes over HTTPS (`git-receive-pack`) to every host.
    pub deny_git_push: bool,
}

/// What every intercepted HTTPS connection shares: the config the guest's
/// handshake meets, where the proxy connects upstream, and which requests it
/// refuses outright.
struct Intercept {
    guest: Arc<rustls::ServerConfig>,
    upstream: tls::Upstream,
    deny_git_push: bool,
}

/// Hosts observed during a discover-mode run.
type DiscoveredHosts = Arc<Mutex<std::collections::BTreeSet<String>>>;

/// Hosts discovered during a `--discover` run. Returned to the caller.
#[expect(
    clippy::too_many_lines,
    reason = "event loop, splitting would obscure control flow"
)]
pub fn run(cfg: ProxyConfig<'_>) -> Vec<String> {
    let ProxyConfig {
        host_sock,
        ca,
        secrets,
        timeout,
        allowed_hosts,
        audit_log_path,
        discover,
        forwards,
        upstream,
        ssh,
        deny_git_push,
    } = cfg;
    let resolver = Arc::new(MitmCertResolver {
        ca: Arc::clone(&ca),
    });
    let intercept = Arc::new(Intercept {
        guest: ca::mitm_server_config(resolver),
        upstream,
        deny_git_push,
    });
    let secrets: Arc<[SecretBinding]> = secrets.into();

    // In discover mode, allow all connections so we can observe what
    // the agent tries to reach.
    let allowed_hosts: Option<Arc<[String]>> = if discover {
        None
    } else {
        allowed_hosts.map(Into::into)
    };
    let discovered: DiscoveredHosts = Arc::new(Mutex::new(std::collections::BTreeSet::new()));

    let audit_log: AuditLog = audit_log_path.map(|path| {
        crate::audit::open(std::path::Path::new(path)).unwrap_or_else(|e| {
            eprintln!("cannot open audit log {path}: {e}");
            std::process::exit(1);
        })
    });

    let mut device = match VirtioNetDevice::new(host_sock) {
        Ok(device) => device,
        Err(e) => {
            log::error!("cannot set virtio-net socket to nonblocking mode: {e}");
            return Vec::new();
        }
    };
    let config = Config::new(GATEWAY_MAC.into());
    let mut iface = Interface::new(config, &mut device, SmolInstant::now());
    let mut gateway_addr_added = false;
    iface.update_ip_addrs(|addrs| {
        gateway_addr_added = addrs.push(IpCidr::new(GATEWAY_IP.into(), 24)).is_ok();
    });
    if !gateway_addr_added {
        log::error!("cannot assign the gateway address to the proxy interface");
        return Vec::new();
    }

    let mut sockets = SocketSet::new(vec![]);
    let mut connections: HashMap<SocketHandle, ProxyConn> = HashMap::new();
    let mut host_map = HostMap::new();

    let dns_handle = add_udp_listener(&mut sockets, 53);

    let mut backlogs: Vec<ListenBacklog> = vec![
        ListenBacklog {
            port: 80,
            kind: BacklogKind::Http,
            handles: (0..4).map(|_| add_tcp_listener(&mut sockets, 80)).collect(),
        },
        ListenBacklog {
            port: 443,
            kind: BacklogKind::Tls,
            handles: (0..LISTEN_BACKLOG)
                .map(|_| add_tcp_listener(&mut sockets, 443))
                .collect(),
        },
    ];
    if ssh {
        backlogs.push(ListenBacklog {
            port: 22,
            kind: BacklogKind::Ssh,
            handles: (0..LISTEN_BACKLOG)
                .map(|_| add_tcp_listener(&mut sockets, 22))
                .collect(),
        });
    }

    for fwd in forwards {
        backlogs.push(ListenBacklog {
            port: fwd.guest_port,
            kind: BacklogKind::TcpForward {
                host_port: fwd.host_port,
            },
            handles: (0..LISTEN_BACKLOG)
                .map(|_| add_tcp_listener(&mut sockets, fwd.guest_port))
                .collect(),
        });
        log::info!(
            "TCP forward: :{} -> 127.0.0.1:{}",
            fwd.guest_port,
            fwd.host_port,
        );
    }

    if ssh {
        log::info!("proxy listening on :22 (ssh), :53 (dns), :80, :443");
    } else {
        log::info!("proxy listening on :53 (dns), :80, :443");
    }
    let start = Instant::now();

    loop {
        if !timeout.is_zero() && start.elapsed() > timeout {
            log::info!("proxy timeout ({timeout:?}). Use --timeout 0 for no limit.");
            break;
        }
        // The guest VM is gone once its virtio-net socket closes. It dies
        // abruptly (libkrun _exit on guest shutdown), so its open TCP
        // connections never send FIN and their smoltcp sockets would sit
        // in Established forever -- waiting for `connections` to drain
        // would hang until the proxy timeout. There's no live peer left to
        // serve, so break now; dropping the connections on return signals
        // the relay threads to stop.
        if device.peer_closed {
            log::info!("guest exited (socket closed)");
            break;
        }

        let timestamp = SmolInstant::now();
        let result = iface.poll(timestamp, &mut device, &mut sockets);
        device.flush_tx();

        if matches!(result, PollResult::SocketStateChanged) {
            let new_ips = process_dns(&mut sockets, dns_handle, &audit_log, &mut host_map);
            for ip in new_ips {
                iface.update_ip_addrs(|addrs| {
                    // /32 host route: smoltcp responds to ARP only for this IP.
                    let cidr = IpCidr::new(ip.into(), 32);
                    if !addrs.contains(&cidr) && addrs.push(cidr).is_err() {
                        log::warn!(
                            "cannot add {ip} to interface: address table full \
                             (raise SMOLTCP_IFACE_MAX_ADDR_COUNT)"
                        );
                    }
                });
            }

            for backlog in &mut backlogs {
                let mut i = 0;
                while i < backlog.handles.len() {
                    let handle = backlog.handles[i];
                    let sock = sockets.get_mut::<tcp::Socket>(handle);
                    if sock.may_recv() && sock.state() != tcp::State::Listen {
                        if connections.len() >= MAX_CONNECTIONS {
                            log::warn!("connection limit ({MAX_CONNECTIONS}), rejecting");
                            sock.close();
                            backlog.handles[i] = add_tcp_listener(&mut sockets, backlog.port);
                            i += 1;
                            continue;
                        }
                        log::info!(
                            "connection on :{} from {:?}",
                            backlog.port,
                            sock.remote_endpoint()
                        );

                        // For SSH: resolve the destination IP to a hostname.
                        // The connection's local_endpoint is the IP the guest
                        // connected to, which the HostMap can reverse-lookup.
                        let conn_kind = match backlog.kind {
                            BacklogKind::Http => ConnKind::Http,
                            BacklogKind::Tls => ConnKind::TlsMitm,
                            BacklogKind::TcpForward { host_port } => {
                                ConnKind::TcpForward { host_port }
                            }
                            BacklogKind::Ssh => {
                                let dest_ip = sock.local_endpoint().and_then(|ep| {
                                    if let smoltcp::wire::IpAddress::Ipv4(ip) = ep.addr {
                                        Some(ip)
                                    } else {
                                        None
                                    }
                                });
                                let hostname = dest_ip.and_then(|ip| host_map.hostname_for_ip(ip));

                                if let Some(h) = hostname {
                                    // Allowlist check for SSH (no SNI available).
                                    let blocked = allowed_hosts.as_ref().is_some_and(|hosts| {
                                        !hosts.iter().any(|p| host_matches(p, h))
                                    });
                                    if blocked {
                                        log::warn!("blocking SSH to {h}: not in allowlist");
                                        audit(
                                            &audit_log,
                                            "reject",
                                            &[("host", h), ("reason", "not_allowed")],
                                        );
                                        sock.close();
                                        backlog.handles[i] = add_tcp_listener(&mut sockets, 22);
                                        i += 1;
                                        continue;
                                    }
                                    if discover && let Ok(mut d) = discovered.lock() {
                                        d.insert(h.to_string());
                                    }
                                    let allow_private =
                                        allowed_hosts.as_ref().is_some_and(|hosts| {
                                            hosts.iter().any(|p| host_matches(p, h))
                                        });
                                    ConnKind::SshRelay {
                                        hostname: h.to_string(),
                                        allow_private,
                                    }
                                } else {
                                    log::warn!("SSH connection to unknown IP, closing");
                                    sock.close();
                                    backlog.handles[i] = add_tcp_listener(&mut sockets, 22);
                                    i += 1;
                                    continue;
                                }
                            }
                        };

                        connections.insert(
                            handle,
                            ProxyConn::new(
                                handle,
                                conn_kind,
                                &intercept,
                                &secrets,
                                allowed_hosts.as_ref(),
                                &audit_log,
                                &discovered,
                            ),
                        );
                        backlog.handles[i] = add_tcp_listener(&mut sockets, backlog.port);
                    }
                    i += 1;
                }
            }
        }

        // Shuttle bytes for all active connections.
        for conn in connections.values_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(conn.handle);
            shuttle_bytes(sock, conn);
        }
        reap_done(&mut connections, &mut sockets);

        let has_pending = connections
            .values()
            .any(|conn| matches!(conn.state, ConnState::Shuttling | ConnState::Draining));

        if has_pending {
            std::thread::sleep(Duration::from_micros(100));
        } else {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    // Return discovered hosts (empty if not in discover mode)
    discovered
        .lock()
        .map(|hosts| hosts.iter().cloned().collect())
        .unwrap_or_default()
}

/// What kind of traffic a listener expects.
#[derive(Clone, Copy)]
enum BacklogKind {
    /// HTTP/80: reject with 421.
    Http,
    /// HTTPS/443: TLS MITM with secret injection.
    Tls,
    /// TCP/22: transparent relay, no inspection.
    Ssh,
    /// Forwarded port: transparent relay to host localhost.
    TcpForward { host_port: u16 },
}

struct ListenBacklog {
    port: u16,
    kind: BacklogKind,
    handles: Vec<SocketHandle>,
}

const LISTEN_BACKLOG: usize = 32;

// --- DNS (unchanged) ---

#[expect(
    clippy::expect_used,
    reason = "binding a fresh socket only fails for port 0, and the callers cannot propagate an error without restructuring the event loop"
)]
fn add_udp_listener(sockets: &mut SocketSet, port: u16) -> SocketHandle {
    let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 32 * 512]);
    let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 32 * 512]);
    let mut sock = udp::Socket::new(rx, tx);
    sock.bind(port)
        .expect("UDP bind on a fresh socket cannot fail");
    sockets.add(sock)
}

/// Process pending DNS queries. Allocates a unique IP for each new
/// hostname and returns the list of newly allocated IPs so the caller
/// can add them to the smoltcp interface (enabling ARP responses).
fn process_dns(
    sockets: &mut SocketSet,
    handle: SocketHandle,
    audit_log: &AuditLog,
    host_map: &mut HostMap,
) -> Vec<Ipv4Address> {
    let mut new_ips: Vec<Ipv4Address> = Vec::new();
    let sock = sockets.get_mut::<udp::Socket>(handle);
    while sock.can_recv() {
        let Ok((data, sender)) = sock.recv() else {
            continue;
        };
        // Parse hostname first so we can allocate the per-host IP.
        let Some(hostname) = dns::query_hostname(data) else {
            continue;
        };
        // localhost is handled inside dns::handle_query (always → 127.0.0.1).
        // For all other hostnames, allocate a unique IP from the host pool.
        let resolve_ip = if hostname.eq_ignore_ascii_case("localhost") {
            LOOPBACK_IP // passed to handle_query but overridden internally
        } else {
            let (ip, is_new) = host_map.alloc(&hostname);
            if is_new {
                new_ips.push(ip);
            }
            ip
        };
        let Some((hostname, response)) = dns::handle_query(data, resolve_ip) else {
            continue;
        };
        log::info!("DNS: {hostname} -> {resolve_ip}");
        audit(audit_log, "dns", &[("hostname", &hostname)]);
        sock.send_slice(&response, sender).ok();
    }
    new_ips
}

// --- TCP ---

#[expect(
    clippy::expect_used,
    reason = "listening on a fresh socket only fails for port 0, and the callers cannot propagate an error without restructuring the event loop"
)]
fn add_tcp_listener(sockets: &mut SocketSet, port: u16) -> SocketHandle {
    let rx_buf = tcp::SocketBuffer::new(vec![0; TCP_SOCKET_BUF]);
    let tx_buf = tcp::SocketBuffer::new(vec![0; TCP_SOCKET_BUF]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    sock.listen(port)
        .expect("TCP listen on a fresh socket cannot fail");
    sockets.add(sock)
}

// --- Connection handling ---

/// Per-connection kind, set once at accept time and never changed.
#[derive(Clone)]
enum ConnKind {
    /// HTTP/80: reject immediately.
    Http,
    /// HTTPS/443: TLS MITM with secret injection.
    TlsMitm,
    /// TCP/22: transparent relay, no inspection.
    SshRelay {
        hostname: String,
        /// True if the host was on the explicit allowlist. Passed to the relay
        /// thread for the private-IP check (same logic as TLS path).
        allow_private: bool,
    },
    /// Forwarded port: transparent relay to `127.0.0.1:host_port`.
    TcpForward { host_port: u16 },
}

struct ProxyConn {
    handle: SocketHandle,
    /// Channel: poll loop sends bytes from smoltcp to the thread.
    to_thread: Option<mpsc::Sender<Vec<u8>>>,
    /// Channel: thread sends bytes back to smoltcp.
    from_thread: Option<mpsc::Receiver<Vec<u8>>>,
    /// Buffered bytes from the thread waiting to be written to smoltcp.
    pending_send: Vec<u8>,
    send_offset: usize,

    state: ConnState,
}

#[derive(Debug, PartialEq)]
enum ConnState {
    /// Waiting for first data to determine protocol (TLS vs HTTP).
    WaitingForData,
    /// TLS: thread is running, shuttling bytes between smoltcp and channels.
    Shuttling,
    /// Thread finished, draining remaining response bytes to smoltcp.
    Draining,
    /// TCP close in progress.
    Closing,
    Done,
}

impl ProxyConn {
    fn new(
        handle: SocketHandle,
        kind: ConnKind,
        intercept: &Arc<Intercept>,
        secrets: &Arc<[SecretBinding]>,
        allowed_hosts: Option<&Arc<[String]>>,
        audit_log: &AuditLog,
        discovered: &DiscoveredHosts,
    ) -> Self {
        let mut conn = Self {
            handle,
            to_thread: None,
            from_thread: None,
            pending_send: Vec::new(),
            send_offset: 0,
            state: ConnState::WaitingForData,
        };

        match kind {
            ConnKind::Http => {
                // State stays WaitingForData; no thread needed.
                // The first bytes from the guest trigger the 421 rejection.
            }
            ConnKind::TlsMitm => {
                // Pre-create channels and spawn the handler thread.
                // The thread blocks on rx until the poll loop feeds it data.
                let (to_tx, to_rx) = mpsc::channel::<Vec<u8>>();
                // Bounded: backpressure when guest TCP window is full.
                // 64 * 16KB chunks = ~1MB buffered before thread blocks.
                let (from_tx, from_rx) = mpsc::sync_channel::<Vec<u8>>(64);
                conn.to_thread = Some(to_tx);
                conn.from_thread = Some(from_rx);
                conn.state = ConnState::Shuttling;

                let intercept = Arc::clone(intercept);
                let secrets = Arc::clone(secrets);
                let allowed = allowed_hosts.cloned();
                let alog = audit_log.clone();
                let disc = Arc::clone(discovered);
                std::thread::spawn(move || {
                    if let Err(e) = tls_connection_thread(
                        to_rx,
                        from_tx,
                        &intercept,
                        &secrets,
                        allowed.as_deref(),
                        &alog,
                        &disc,
                    ) {
                        log::warn!("TLS connection thread error: {e}");
                    }
                });
            }
            ConnKind::TcpForward { host_port } => {
                let (to_tx, to_rx) = mpsc::channel::<Vec<u8>>();
                let (from_tx, from_rx) = mpsc::sync_channel::<Vec<u8>>(64);
                conn.to_thread = Some(to_tx);
                conn.from_thread = Some(from_rx);
                conn.state = ConnState::Shuttling;

                let alog = audit_log.clone();
                std::thread::spawn(move || {
                    if let Err(e) = tcp_forward_thread(to_rx, from_tx, host_port, &alog) {
                        log::warn!("TCP forward thread error for port {host_port}: {e}");
                    }
                });
            }
            ConnKind::SshRelay {
                hostname,
                allow_private,
            } => {
                let (to_tx, to_rx) = mpsc::channel::<Vec<u8>>();
                let (from_tx, from_rx) = mpsc::sync_channel::<Vec<u8>>(64);
                conn.to_thread = Some(to_tx);
                conn.from_thread = Some(from_rx);
                conn.state = ConnState::Shuttling;

                let alog = audit_log.clone();
                std::thread::spawn(move || {
                    if let Err(e) =
                        ssh_relay_thread(to_rx, from_tx, &hostname, allow_private, &alog)
                    {
                        log::warn!("SSH relay thread error for {hostname}: {e}");
                    }
                });
            }
        }

        conn
    }
}

/// Shuttle bytes between smoltcp TCP socket and the per-connection thread.
fn shuttle_bytes(sock: &mut tcp::Socket<'_>, conn: &mut ProxyConn) {
    match conn.state {
        ConnState::WaitingForData => {
            // Only Http connections enter this state (TlsMitm and SshRelay
            // start in Shuttling). Read the first bytes and reject.
            if !sock.may_recv() {
                return;
            }
            let mut buf = vec![0u8; 4096];
            let Ok(n) = sock.recv_slice(&mut buf) else {
                return;
            };
            if n == 0 {
                return;
            }

            let request = String::from_utf8_lossy(&buf[..n]);
            log::info!(
                "HTTP request (plaintext): {}",
                request.lines().next().unwrap_or("")
            );
            let response = b"HTTP/1.1 421 Misdirected Request\r\n\
                Content-Type: text/plain\r\n\
                Connection: close\r\n\r\n\
                redan: use HTTPS. Plaintext HTTP is not proxied.\n";
            conn.pending_send = response.to_vec();
            conn.send_offset = 0;
            conn.state = ConnState::Draining;
        }

        ConnState::Shuttling => {
            // Guest -> Thread: read from smoltcp, send to thread
            let mut buf = vec![0u8; 65535];
            let n = sock.recv_slice(&mut buf).unwrap_or(0);
            if n > 0
                && let Some(tx) = &conn.to_thread
                && tx.send(buf[..n].to_vec()).is_err()
            {
                // Thread died
                conn.to_thread = None;
            }

            // Thread -> Guest: recv from thread, buffer for sending
            if let Some(rx) = &conn.from_thread {
                loop {
                    match rx.try_recv() {
                        Ok(data) => conn.pending_send.extend_from_slice(&data),
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            // Thread finished. Drain remaining data then close.
                            conn.from_thread = None;
                            conn.to_thread = None;
                            if conn.pending_send.is_empty() {
                                sock.close();
                                conn.state = ConnState::Closing;
                            } else {
                                conn.state = ConnState::Draining;
                            }
                            break;
                        }
                    }
                }
            }

            // Flush pending_send to smoltcp
            drain_to_socket(sock, conn);

            // Check if socket was closed by guest
            if !sock.is_active() && !sock.may_recv() {
                conn.to_thread = None; // drop sender, thread will see BrokenPipe
                conn.from_thread = None;
                conn.state = ConnState::Done;
            }
        }

        ConnState::Draining => {
            drain_to_socket(sock, conn);
            if conn.send_offset >= conn.pending_send.len() {
                sock.close();
                conn.state = ConnState::Closing;
            }
        }

        ConnState::Closing => {
            if !sock.is_active() {
                conn.state = ConnState::Done;
            }
        }

        ConnState::Done => {}
    }
}

/// Write buffered bytes to the smoltcp socket, respecting the TCP window.
fn drain_to_socket(sock: &mut tcp::Socket<'_>, conn: &mut ProxyConn) {
    loop {
        let remaining = &conn.pending_send[conn.send_offset..];
        if remaining.is_empty() {
            return;
        }
        let can_send = sock.send_capacity() - sock.send_queue();
        if can_send == 0 {
            break;
        }
        let n = remaining.len().min(can_send).min(65535);
        match sock.send_slice(&remaining[..n]) {
            Ok(sent) => conn.send_offset += sent,
            Err(_) => break,
        }
    }

    // Compact: reclaim already-sent bytes to bound memory
    if conn.send_offset > conn.pending_send.len() / 2 && conn.send_offset > 65536 {
        conn.pending_send.drain(..conn.send_offset);
        conn.send_offset = 0;
    }
}

// --- Per-connection TLS thread ---

/// Read/Write adapter over mpsc channels. Lets rustls `StreamOwned`
/// drive the TLS state machine over channel-transported bytes.
struct ChannelStream {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::SyncSender<Vec<u8>>,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl ChannelStream {
    const fn new(rx: mpsc::Receiver<Vec<u8>>, tx: mpsc::SyncSender<Vec<u8>>) -> Self {
        Self {
            rx,
            tx,
            read_buf: Vec::new(),
            read_pos: 0,
        }
    }
}

impl Read for ChannelStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // Drain current buffer first
        if self.read_pos < self.read_buf.len() {
            let available = &self.read_buf[self.read_pos..];
            let n = buf.len().min(available.len());
            buf[..n].copy_from_slice(&available[..n]);
            self.read_pos += n;
            return Ok(n);
        }

        // Block until more data arrives, with timeout to prevent
        // a malicious guest from holding threads indefinitely with
        // partial TLS handshakes.
        self.read_buf = self
            .rx
            .recv_timeout(Duration::from_secs(30))
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "channel read timeout")
                }
                mpsc::RecvTimeoutError::Disconnected => {
                    std::io::Error::new(std::io::ErrorKind::ConnectionReset, "channel closed")
                }
            })?;
        self.read_pos = 0;

        let n = buf.len().min(self.read_buf.len());
        buf[..n].copy_from_slice(&self.read_buf[..n]);
        self.read_pos = n;
        Ok(n)
    }
}

impl Write for ChannelStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tx
            .send(buf.to_vec())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "channel closed"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Per-connection thread: TLS handshake, HTTP parsing, upstream relay,
/// secret injection and response scrubbing. Rustls `StreamOwned` drives
/// the TLS state machine automatically.
#[expect(
    clippy::too_many_lines,
    reason = "TLS pipeline, splitting would obscure the flow"
)]
fn tls_connection_thread(
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::SyncSender<Vec<u8>>,
    intercept: &Intercept,
    secrets: &[SecretBinding],
    allowed_hosts: Option<&[String]>,
    audit_log: &AuditLog,
    discovered: &DiscoveredHosts,
) -> Result<(), crate::error::Error> {
    // Cap at 8KB: secrets longer than this won't be scrubbed from
    // response bodies (still injected into request headers). The overlap
    // buffer between chunks is max_secret_len - 1, so this bounds memory.
    const MAX_SCRUB_SECRET_LEN: usize = 8192;

    let stream = ChannelStream::new(rx, tx);
    let server_conn = rustls::ServerConnection::new(Arc::clone(&intercept.guest))?;
    let mut tls = rustls::StreamOwned::new(server_conn, stream);

    // Read the full HTTP request through TLS. The first read() drives
    // the handshake to completion automatically.
    let mut request = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = tls.read(&mut buf)?;
        if n == 0 {
            return Ok(()); // Client closed before sending a request
        }
        request.extend_from_slice(&buf[..n]);
        if http_request_complete(&request) {
            break;
        }
        if request.len() > MAX_REQUEST_BODY {
            return Err("request too large".to_string().into());
        }
    }

    // Get SNI from the completed handshake
    let sni = tls.conn.server_name().unwrap_or("").to_string();

    if sni.is_empty() {
        return Err("no SNI in ClientHello".to_string().into());
    }

    // Validate SNI is a reasonable hostname. Guest controls this value;
    // reject anything that isn't DNS-safe to prevent log injection
    // (ANSI escapes) or weird resolver behavior.
    if sni.len() > 253
        || !sni
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        log::warn!("rejected invalid SNI: {sni:?}");
        return Err("invalid SNI hostname".to_string().into());
    }

    // Enforce outbound host allowlist. When set, only SNI hostnames
    // matching the list may connect upstream. Supports wildcards:
    // "*.example.com" matches "api.example.com" but not "example.com".
    if let Some(hosts) = allowed_hosts
        && !hosts.iter().any(|pattern| host_matches(pattern, &sni))
    {
        log::warn!("blocked connection to {sni}: not in --allow-host list");
        audit(
            audit_log,
            "reject",
            &[("host", &sni), ("reason", "not_allowed")],
        );
        let body = format!(
            "redan: connection to {sni} blocked by network policy.\n\
             Host is not in the allowlist. Add it to redan.toml:\n\n\
             [network]\n\
             allow = [\"{sni}\"]\n"
        );
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\n\
             Content-Type: text/plain\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {body}",
            body.len()
        );
        let _ = tls.write_all(resp.as_bytes());
        return Ok(());
    }

    log::info!(
        "DECRYPTED from guest ({} bytes): {}",
        request.len(),
        String::from_utf8_lossy(&request)
            .lines()
            .next()
            .unwrap_or("")
    );

    // Reject CONNECT method. Currently non-exploitable (we're post-TLS
    // termination so CONNECT is nonsensical), but if the architecture
    // ever supports non-TLS upstream, CONNECT becomes a tunnel bypass.
    if request_is_connect(&request) {
        log::warn!("rejected CONNECT request to {sni}");
        let resp = b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n";
        tls.write_all(resp)?;
        return Ok(());
    }

    // Reject WebSocket upgrades (binary framing bypasses HTTP scrubbing)
    if request_has_upgrade(&request) {
        log::warn!("rejected WebSocket/Upgrade request");
        let resp = b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\n\r\n";
        tls.write_all(resp)?;
        return Ok(());
    }

    // Reject duplicate Content-Length headers (request smuggling vector)
    if has_duplicate_content_length(&request) {
        log::warn!("rejected request with conflicting Content-Length headers");
        let resp = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
        tls.write_all(resp)?;
        return Ok(());
    }

    // Reject chunked Transfer-Encoding. We read until Content-Length
    // is satisfied or headers are complete (for bodyless requests).
    // Chunked bodies have no Content-Length, so the body would be
    // truncated. Reject with 411 Length Required.
    if request_has_chunked_te(&request) {
        log::warn!("rejected chunked Transfer-Encoding request");
        let resp = b"HTTP/1.1 411 Length Required\r\nConnection: close\r\n\r\n";
        tls.write_all(resp)?;
        return Ok(());
    }

    // Secrets are injected for the SNI, so the request has to be one
    // request addressed to that host and nothing else (domain fronting).
    if let Err(reason) = check_request_is_for(&request, &sni) {
        log::warn!("rejected request for SNI={sni}: {reason}");
        audit(audit_log, "reject", &[("host", &sni), ("reason", reason)]);
        let resp: &[u8] = if reason == "domain_fronting" {
            b"HTTP/1.1 421 Misdirected Request\r\nConnection: close\r\n\r\n"
        } else {
            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"
        };
        tls.write_all(resp)?;
        return Ok(());
    }

    if intercept.deny_git_push && is_git_push(&request) {
        log::warn!("rejected a git push to {sni}");
        audit(
            audit_log,
            "reject",
            &[("host", &sni), ("reason", "git_push")],
        );
        tls.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")?;
        return Ok(());
    }

    // A real value on its way to a host its secret isn't bound to has leaked
    // into the guest. Don't forward it anywhere.
    if crate::secret::misdirected_secret(&request, &sni, secrets).is_some() {
        log::warn!("rejected a request to {sni} carrying a real secret bound to another host");
        audit(
            audit_log,
            "reject",
            &[("host", &sni), ("reason", "secret_for_other_host")],
        );
        tls.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")?;
        return Ok(());
    }

    // Rewrite headers and inject secrets
    let request = crate::secret::rewrite_request_headers(&request);
    let (request_data, inject_count) = crate::secret::inject(&request, &sni, secrets);
    if inject_count > 0 {
        log::info!("SECRET INJECTED: {inject_count} replacement(s) for {sni}");
        audit(
            audit_log,
            "inject",
            &[("host", &sni), ("count", &inject_count.to_string())],
        );
    }

    // Connect upstream
    log::info!("upstream connect for {sni}");
    audit(audit_log, "connect", &[("host", &sni)]);

    // Record host for discover mode
    if let Ok(mut hosts) = discovered.lock() {
        hosts.insert(sni.to_ascii_lowercase());
    }
    // Allow private IPs only for hosts explicitly in the allowlist.
    // Blocks DNS rebinding attacks to cloud metadata / internal services,
    // but lets users reach localhost or internal hosts they opted into.
    let explicitly_allowed = allowed_hosts
        .as_ref()
        .is_some_and(|hosts| hosts.iter().any(|pattern| host_matches(pattern, &sni)));
    let (mut upstream_tcp, mut upstream_tls) =
        tls::connect_upstream(&sni, 443, explicitly_allowed, &intercept.upstream)?;

    // Set timeouts before handshake to prevent slowloris-style stalls
    upstream_tcp.set_nonblocking(false)?;
    upstream_tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    upstream_tcp.set_write_timeout(Some(Duration::from_secs(30)))?;

    // Complete TLS handshake with upstream.
    // TCP socket has 30s read/write timeout so read_tls/write_tls
    // won't block indefinitely. Iteration cap as defense in depth.
    for _ in 0..1000 {
        if !upstream_tls.is_handshaking() {
            break;
        }
        if upstream_tls.wants_write() {
            upstream_tls.write_tls(&mut upstream_tcp)?;
        }
        if upstream_tls.wants_read() {
            upstream_tls.read_tls(&mut upstream_tcp)?;
            upstream_tls.process_new_packets()?;
        }
    }
    if upstream_tls.is_handshaking() {
        return Err("upstream TLS handshake did not complete".to_string().into());
    }

    // Relax timeout for data transfer (large responses may be slow)
    upstream_tcp.set_read_timeout(Some(Duration::from_secs(120)))?;

    // Send request
    for chunk in request_data.chunks(16384) {
        upstream_tls.writer().write_all(chunk)?;
        while upstream_tls.wants_write() {
            upstream_tls.write_tls(&mut upstream_tcp)?;
        }
        upstream_tcp.flush()?;
    }

    // Read response and stream back to guest
    let max_secret_len = secrets
        .iter()
        .map(|secret| secret.real_value().len())
        .max()
        .unwrap_or(0)
        .min(MAX_SCRUB_SECRET_LEN);
    // Not wrapped in Zeroizing: upstream response buffers (header_buf,
    // upstream_buf, etc.) aren't zeroized either. Scrubbing is a safety
    // net; primary defense is host allowlisting.
    let mut scrub_overlap: Vec<u8> = Vec::new();
    let mut header_buf = Vec::new();
    let mut headers_sent = false;
    let mut total_bytes: usize = 0;
    let mut upstream_buf = vec![0u8; 16384];

    loop {
        match upstream_tls.read_tls(&mut upstream_tcp) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e.into()),
        }

        let state = upstream_tls.process_new_packets()?;

        loop {
            match upstream_tls.reader().read(&mut upstream_buf) {
                Ok(0) => break,
                Ok(n) => {
                    total_bytes += n;
                    if total_bytes > MAX_RESPONSE_SIZE {
                        return Err("response too large".to_string().into());
                    }

                    if headers_sent {
                        write_scrubbed_chunk(
                            &mut tls,
                            &upstream_buf[..n],
                            &sni,
                            secrets,
                            max_secret_len,
                            &mut scrub_overlap,
                        )?;
                    } else {
                        header_buf.extend_from_slice(&upstream_buf[..n]);
                        if let Some(end) = header_end_offset(&header_buf) {
                            let headers = header_buf[..end].to_vec();
                            let body_remainder = header_buf[end..].to_vec();

                            log::info!(
                                "upstream headers ({} bytes): {}",
                                headers.len(),
                                String::from_utf8_lossy(&headers)
                                    .lines()
                                    .next()
                                    .unwrap_or("")
                            );

                            // Warn if upstream sent compressed despite
                            // Accept-Encoding being stripped. Some CDNs
                            // compress unconditionally.
                            if has_content_encoding(&headers) {
                                log::warn!(
                                    "upstream {sni} sent Content-Encoding despite \
                                     Accept-Encoding removal; scrubbing may miss \
                                     secrets in compressed body"
                                );
                                audit(
                                    audit_log,
                                    "warn",
                                    &[("host", &sni), ("reason", "compressed_response")],
                                );
                            }

                            let (scrubbed, scrub_count) =
                                crate::secret::scrub(&headers, &sni, secrets);
                            if scrub_count > 0 {
                                log::info!("HEADERS SCRUBBED: {scrub_count} value(s)");
                                audit(
                                    audit_log,
                                    "scrub",
                                    &[
                                        ("host", &sni),
                                        ("count", &scrub_count.to_string()),
                                        ("location", "headers"),
                                    ],
                                );
                            }
                            let rewritten = rewrite_connection_close(&scrubbed);
                            tls.write_all(&rewritten)?;
                            headers_sent = true;

                            if !body_remainder.is_empty() {
                                write_scrubbed_chunk(
                                    &mut tls,
                                    &body_remainder,
                                    &sni,
                                    secrets,
                                    max_secret_len,
                                    &mut scrub_overlap,
                                )?;
                            }
                            header_buf = Vec::new();
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        if state.peer_has_closed() {
            // Drain remaining plaintext
            loop {
                match upstream_tls.reader().read(&mut upstream_buf) {
                    Ok(n) if n > 0 => {
                        if headers_sent {
                            write_scrubbed_chunk(
                                &mut tls,
                                &upstream_buf[..n],
                                &sni,
                                secrets,
                                max_secret_len,
                                &mut scrub_overlap,
                            )?;
                        } else {
                            header_buf.extend_from_slice(&upstream_buf[..n]);
                        }
                    }
                    _ => break,
                }
            }
            if !headers_sent && !header_buf.is_empty() {
                let (scrubbed, _) = crate::secret::scrub(&header_buf, &sni, secrets);
                let rewritten = rewrite_connection_close(&scrubbed);
                tls.write_all(&rewritten)?;
            }
            break;
        }
    }

    // Flush remaining overlap bytes
    if !scrub_overlap.is_empty() {
        tls.write_all(&scrub_overlap)?;
    }

    // Close TLS cleanly
    tls.conn.send_close_notify();
    // StreamOwned::flush drives write_tls
    tls.flush().ok();

    Ok(())
}

/// Transparent TCP relay for SSH connections.
///
/// Forwards raw bytes in both directions between the guest (via smoltcp
/// channels) and the real upstream SSH server. No inspection, no injection,
/// no scrubbing -- SSH uses its own authentication and encryption.
///
/// The allowlist check happens in the poll loop before this thread is
/// spawned, so by the time we reach here the connection is permitted.
fn ssh_relay_thread(
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::SyncSender<Vec<u8>>,
    hostname: &str,
    allow_private: bool,
    audit_log: &AuditLog,
) -> Result<(), crate::error::Error> {
    use std::io::{Read, Write};
    use std::net::ToSocketAddrs;

    // Resolve the hostname and check for private IPs, matching the same
    // SSRF protection the TLS path applies via tls::connect_upstream.
    let addr = format!("{hostname}:22")
        .to_socket_addrs()?
        .find(std::net::SocketAddr::is_ipv4)
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "DNS resolution failed")
        })?;

    if !allow_private
        && let std::net::SocketAddr::V4(v4) = &addr
        && crate::tls::is_private_ip(*v4.ip())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("blocked SSH to private IP: {}", v4.ip()),
        )
        .into());
    }

    let upstream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|e| format!("SSH connect to {hostname}: {e}"))?;
    upstream.set_read_timeout(Some(Duration::from_secs(30)))?;
    upstream.set_write_timeout(Some(Duration::from_secs(30)))?;

    audit(audit_log, "ssh_connect", &[("host", hostname)]);
    log::info!("SSH relay: connected to {addr}");

    let mut upstream_r = upstream
        .try_clone()
        .map_err(|e| format!("SSH stream clone: {e}"))?;
    let mut upstream_w = upstream;

    // Upstream → guest: runs on a dedicated thread so reads don't
    // block the guest → upstream direction.
    // `tx` is moved (consumed) into this thread -- no clone needed.
    let host_copy = hostname.to_string();
    let read_thread = std::thread::spawn(move || {
        let mut buf = vec![0u8; 16384];
        loop {
            match upstream_r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
                Err(e) => {
                    log::debug!("SSH upstream read error for {host_copy}: {e}");
                    break;
                }
            }
        }
    });

    // Guest → upstream: consume `rx` via IntoIterator so the channel is
    // dropped when the loop exits (signals EOF to the read thread).
    for data in rx {
        if upstream_w.write_all(&data).is_err() {
            break;
        }
    }

    upstream_w.shutdown(std::net::Shutdown::Write).ok();
    read_thread.join().ok();

    audit(audit_log, "ssh_disconnect", &[("host", hostname)]);
    log::info!("SSH relay: disconnected from {addr}");

    Ok(())
}

/// Transparent TCP relay for port-forwarded connections.
///
/// Forwards raw bytes between the guest (via smoltcp channels) and
/// `127.0.0.1:host_port` on the host. No inspection, no injection,
/// no scrubbing. Target is always localhost; the guest cannot
/// influence the destination.
fn tcp_forward_thread(
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::SyncSender<Vec<u8>>,
    host_port: u16,
    audit_log: &AuditLog,
) -> Result<(), crate::error::Error> {
    use std::net::{Shutdown, SocketAddr, TcpStream};

    let addr = SocketAddr::from(([127, 0, 0, 1], host_port));
    let upstream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("TCP forward connect to 127.0.0.1:{host_port}: {e}"))?;

    audit(
        audit_log,
        "forward_connect",
        &[("host_port", &host_port.to_string())],
    );
    log::info!("TCP forward: connected to 127.0.0.1:{host_port}");

    let mut upstream_r = upstream
        .try_clone()
        .map_err(|e| format!("TCP forward stream clone: {e}"))?;
    let mut upstream_w = upstream;

    // Upstream -> guest
    let port_copy = host_port;
    let read_thread = std::thread::spawn(move || {
        let mut buf = vec![0u8; 16384];
        loop {
            match upstream_r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
                Err(e) => {
                    log::debug!("TCP forward upstream read error for port {port_copy}: {e}");
                    break;
                }
            }
        }
    });

    // Guest -> upstream
    for data in rx {
        if upstream_w.write_all(&data).is_err() {
            break;
        }
    }

    upstream_w.shutdown(Shutdown::Write).ok();
    read_thread.join().ok();

    audit(
        audit_log,
        "forward_disconnect",
        &[("host_port", &host_port.to_string())],
    );
    log::info!("TCP forward: disconnected from 127.0.0.1:{host_port}");

    Ok(())
}

/// Write a body chunk with secret scrubbing. Maintains an overlap
/// buffer to catch secrets spanning chunk boundaries.
fn write_scrubbed_chunk(
    out: &mut impl Write,
    chunk: &[u8],
    hostname: &str,
    secrets: &[SecretBinding],
    max_secret_len: usize,
    scrub_overlap: &mut Vec<u8>,
) -> Result<(), crate::error::Error> {
    if max_secret_len == 0 || secrets.is_empty() {
        out.write_all(chunk)?;
        return Ok(());
    }

    let mut window = std::mem::take(scrub_overlap);
    window.extend_from_slice(chunk);

    let (scrubbed, scrub_count) = crate::secret::scrub(&window, hostname, secrets);
    if scrub_count > 0 {
        log::info!("BODY SCRUBBED: {scrub_count} value(s)");
    }

    let overlap_size = max_secret_len.saturating_sub(1);
    if scrubbed.len() > overlap_size {
        let safe_end = scrubbed.len() - overlap_size;
        out.write_all(&scrubbed[..safe_end])?;
        *scrub_overlap = scrubbed[safe_end..].to_vec();
    } else {
        *scrub_overlap = scrubbed;
    }

    Ok(())
}

// --- HTTP helpers ---

fn http_request_complete(data: &[u8]) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(body_offset)) = req.parse(data) else {
        return false;
    };

    for header in req.headers.iter() {
        if header.name.eq_ignore_ascii_case("content-length")
            && let Ok(cl) = std::str::from_utf8(header.value)
                .unwrap_or("0")
                .trim()
                .parse::<usize>()
        {
            if cl > MAX_REQUEST_BODY {
                return false;
            }
            return data.len() - body_offset >= cl;
        }
    }

    true
}

/// Reject requests with multiple Content-Length headers whose values disagree.
/// Per RFC 7230 3.3.3, a recipient MUST reject such messages.
fn has_duplicate_content_length(data: &[u8]) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(data).is_err() {
        return false;
    }
    let mut seen: Option<&[u8]> = None;
    for header in req.headers.iter() {
        if header.name.eq_ignore_ascii_case("content-length") {
            let val = header.value;
            match seen {
                None => seen = Some(val),
                Some(prev) if prev == val => {} // identical, OK
                Some(_) => return true,         // conflicting
            }
        }
    }
    false
}

fn request_has_chunked_te(data: &[u8]) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(data).is_err() {
        return false;
    }
    req.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("transfer-encoding")
            && std::str::from_utf8(header.value)
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("chunked")
    })
}

/// Returns true if the response has a Content-Encoding header other
/// than "identity". Indicates scrubbing may not catch secrets in the body.
fn has_content_encoding(data: &[u8]) -> bool {
    let mut parsed_headers = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut parsed_headers);
    if resp.parse(data).is_err() {
        return false;
    }
    resp.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("content-encoding")
            && !std::str::from_utf8(header.value)
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("identity")
    })
}

fn request_is_connect(data: &[u8]) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(data).is_err() {
        return false;
    }
    req.method
        .is_some_and(|method| method.eq_ignore_ascii_case("CONNECT"))
}

fn request_has_upgrade(data: &[u8]) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(data).is_err() {
        return false;
    }
    req.headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("upgrade"))
}

/// Whether `request` is part of a git push over HTTPS. Both the ref
/// advertisement (`info/refs?service=git-receive-pack`) and the push itself
/// (a POST to `git-receive-pack` with `Content-Type:
/// application/x-git-receive-pack-request`) name the service, so the request
/// line and headers are matched after percent-decoding and lowercasing,
/// which a server may do before it routes.
fn is_git_push(request: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"git-receive-pack";
    let head_end = request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(request.len());
    let head = request.get(..head_end).unwrap_or(request);
    let decoded = percent_decode_lowercase(head);
    decoded.windows(NEEDLE.len()).any(|w| w == NEEDLE)
}

/// `bytes` with every `%XX` escape decoded and ASCII letters lowercased.
/// A `%` without two hex digits after it stays as it is.
fn percent_decode_lowercase(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let hex = |offset: usize| {
            bytes
                .get(i.saturating_add(offset))
                .and_then(|d| char::from(*d).to_digit(16))
        };
        if b == b'%'
            && let (Some(high), Some(low)) = (hex(1), hex(2))
            && let Ok(decoded) = u8::try_from(high * 16 + low)
        {
            out.push(decoded.to_ascii_lowercase());
            i = i.saturating_add(3);
        } else {
            out.push(b.to_ascii_lowercase());
            i = i.saturating_add(1);
        }
    }
    out
}

/// Whether `name` is a DNS hostname without a trailing dot.
///
/// Labels are letters, digits, hyphens and underscores, and none is empty. TLS
/// names never have an underscore, but the SSH relay resolves names like
/// `git_box.lan`. The last label can't be all digits, since no top-level
/// domain is, and that's what an IPv4 address like `10.0.0.5` looks like.
#[must_use]
pub fn is_hostname(name: &str) -> bool {
    let is_label = |label: &str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    name.len() <= 253
        && name.split('.').all(is_label)
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `entry` is a hostname or a `*.example.com` pattern, the two forms
/// [`host_matches`] takes.
#[must_use]
pub fn is_host_pattern(entry: &str) -> bool {
    is_hostname(entry.strip_prefix("*.").unwrap_or(entry))
}

/// Check if a hostname matches an allowlist pattern.
/// Supports exact match (case-insensitive) and wildcard prefix:
/// - `"api.example.com"` matches `"api.example.com"` and `"API.EXAMPLE.COM"`
/// - `"*.example.com"` matches `"api.example.com"` and `"foo.bar.example.com"`
/// - `"*.example.com"` does NOT match `"example.com"` (must have a subdomain)
#[must_use]
pub fn host_matches(pattern: &str, hostname: &str) -> bool {
    pattern.strip_prefix("*.").map_or_else(
        || pattern.eq_ignore_ascii_case(hostname),
        |suffix| {
            // Wildcard: hostname must end with .suffix and have something
            // before it. An empty suffix would match every name ending in a dot.
            let hostname_lower = hostname.to_ascii_lowercase();
            let suffix_lower = suffix.to_ascii_lowercase();
            !suffix.is_empty() && hostname_lower.ends_with(&format!(".{suffix_lower}"))
        },
    )
}

/// Check that `data` is a single request for `sni`, the host secrets are
/// injected for. It needs an origin-form target (`/path`), since a full URL
/// there can name another host, exactly one Host header naming `sni`, alone
/// or with `:443`, and nothing after its body. Only this request is checked
/// and injected into, so a second one behind it is refused, not forwarded.
///
/// Returns the audit reason when the request is refused.
fn check_request_is_for(data: &[u8], sni: &str) -> Result<(), &'static str> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(body_offset)) = req.parse(data) else {
        return Err("malformed_request");
    };
    if !req.path.is_some_and(|path| path.starts_with('/')) {
        return Err("domain_fronting");
    }
    let mut hosts = req
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("host"));
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return Err("domain_fronting");
    };
    let names_sni = |name: &[u8]| name.eq_ignore_ascii_case(sni.as_bytes());
    if !names_sni(host.value) && !host.value.strip_suffix(b":443").is_some_and(names_sni) {
        return Err("domain_fronting");
    }
    let body_len = req
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("content-length"))
        .and_then(|header| std::str::from_utf8(header.value).ok())
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if data.len() > body_offset.saturating_add(body_len) {
        return Err("pipelined_request");
    }
    Ok(())
}

use crate::secret::find_header_end as header_end_offset;

fn rewrite_connection_close(data: &[u8]) -> Vec<u8> {
    let mut parsed_headers = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut parsed_headers);
    let Ok(httparse::Status::Complete(body_offset)) = resp.parse(data) else {
        return data.to_vec();
    };

    let mut result = Vec::with_capacity(data.len());
    let version = resp.version.unwrap_or(1);
    let code = resp.code.unwrap_or(200);
    let reason = resp.reason.unwrap_or("OK");
    result.extend_from_slice(format!("HTTP/1.{version} {code} {reason}\r\n").as_bytes());

    let mut has_connection = false;
    for header in resp.headers.iter() {
        if header.name.eq_ignore_ascii_case("connection") {
            result.extend_from_slice(b"Connection: close\r\n");
            has_connection = true;
        } else {
            result.extend_from_slice(header.name.as_bytes());
            result.extend_from_slice(b": ");
            result.extend_from_slice(header.value);
            result.extend_from_slice(b"\r\n");
        }
    }
    if !has_connection {
        result.extend_from_slice(b"Connection: close\r\n");
    }
    result.extend_from_slice(b"\r\n");
    result.extend_from_slice(&data[body_offset..]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_git_push_sees_every_spelling_of_receive_pack() {
        for request in [
            "GET /g/r.git/info/refs?service=git-receive-pack HTTP/1.1\r\nHost: h\r\n\r\n",
            "POST /g/r.git/git-receive-pack HTTP/1.1\r\nHost: h\r\n\r\n",
            "POST /g/r.git/git-receive%2Dpack HTTP/1.1\r\nHost: h\r\n\r\n",
            "POST /g/r.git/GIT-RECEIVE-PACK HTTP/1.1\r\nHost: h\r\n\r\n",
            "POST /g/r.git/x HTTP/1.1\r\nContent-Type: application/x-git-receive-pack-request\r\n\r\n",
        ] {
            assert!(is_git_push(request.as_bytes()), "{request}");
        }
    }

    #[test]
    fn is_git_push_lets_fetches_and_bodies_through() {
        for request in [
            "GET /g/r.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: h\r\n\r\n",
            "POST /g/r.git/git-upload-pack HTTP/1.1\r\nHost: h\r\n\r\n",
            "POST /api HTTP/1.1\r\nHost: h\r\n\r\nthe body mentions git-receive-pack",
            "GET /100%25 HTTP/1.1\r\nHost: h\r\n\r\n%",
        ] {
            assert!(!is_git_push(request.as_bytes()), "{request}");
        }
    }

    #[test]
    fn percent_decode_lowercase_leaves_broken_escapes_alone() {
        assert_eq!(percent_decode_lowercase(b"A%2Db%zz%4"), b"a-b%zz%4");
        assert_eq!(percent_decode_lowercase(b"%"), b"%");
    }

    // --- audit ---

    #[test]
    fn audit_flushes_each_event() {
        use std::io::BufWriter;
        use std::sync::{Arc, Mutex};

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(tmp.path())
            .unwrap();
        let log: AuditLog = Some(Arc::new(Mutex::new(BufWriter::new(file))));

        audit(&log, "connect", &[("host", "example.com")]);

        // The writer is still alive (never dropped or flushed here), so the
        // event reaches disk only if audit() flushes after each write.
        let contents = std::fs::read_to_string(tmp.path()).unwrap();
        assert!(
            contents.contains(r#""event":"connect""#) && contents.contains("example.com"),
            "audit event must be flushed to disk immediately, got: {contents:?}"
        );
    }

    #[test]
    fn audit_event_carries_severity() {
        use std::io::BufWriter;
        use std::sync::{Arc, Mutex};

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let file = std::fs::OpenOptions::new()
            .append(true)
            .open(tmp.path())
            .unwrap();
        let log: AuditLog = Some(Arc::new(Mutex::new(BufWriter::new(file))));

        // OWASP: each entry carries a severity. Denied access is a warning,
        // normal activity is info.
        audit(
            &log,
            "reject",
            &[("host", "evil.com"), ("reason", "not_allowed")],
        );
        audit(&log, "connect", &[("host", "api.example.com")]);

        let contents = std::fs::read_to_string(tmp.path()).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert!(
            lines[0].contains(r#""event":"reject""#)
                && lines[0].contains(r#""severity":"warning""#),
            "reject must be severity=warning, got: {:?}",
            lines.first()
        );
        assert!(
            lines[1].contains(r#""event":"connect""#) && lines[1].contains(r#""severity":"info""#),
            "connect must be severity=info, got: {:?}",
            lines.get(1)
        );
    }

    // --- HostMap ---

    #[test]
    fn host_map_alloc_new_hostname() {
        let mut map = HostMap::new();
        let (ip, is_new) = map.alloc("api.github.com");
        assert!(is_new);
        assert_eq!(ip.octets()[3], HOST_POOL_START);
    }

    #[test]
    fn host_map_alloc_same_hostname_returns_existing() {
        let mut map = HostMap::new();
        let (ip1, _) = map.alloc("api.github.com");
        let (ip2, is_new) = map.alloc("api.github.com");
        assert!(!is_new);
        assert_eq!(ip1, ip2);
    }

    #[test]
    fn host_map_different_hostnames_get_different_ips() {
        let mut map = HostMap::new();
        let (ip1, _) = map.alloc("api.github.com");
        let (ip2, _) = map.alloc("registry.npmjs.org");
        assert_ne!(ip1, ip2);
    }

    #[test]
    fn host_map_reverse_lookup() {
        let mut map = HostMap::new();
        let (ip, _) = map.alloc("api.github.com");
        assert_eq!(map.hostname_for_ip(ip), Some("api.github.com"));
    }

    #[test]
    fn host_map_reverse_lookup_unknown_ip() {
        let map = HostMap::new();
        let unknown = Ipv4Address::new(1, 2, 3, 4);
        assert!(map.hostname_for_ip(unknown).is_none());
    }

    #[test]
    fn host_map_pool_exhaustion_falls_back_to_gateway() {
        let mut map = HostMap::new();
        // Fill the pool
        for i in HOST_POOL_START..=HOST_POOL_END {
            let hostname = format!("host{i}.example.com");
            map.alloc(&hostname);
        }
        // Next alloc should fall back to GATEWAY_IP
        let (ip, is_new) = map.alloc("overflow.example.com");
        assert!(!is_new);
        assert_eq!(ip, GATEWAY_IP);
    }

    #[test]
    fn http_request_complete_get() {
        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(http_request_complete(req));
    }

    #[test]
    fn http_request_complete_post_with_body() {
        let req = b"POST /api HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
        assert!(http_request_complete(req));
    }

    #[test]
    fn http_request_incomplete_post() {
        let req = b"POST /api HTTP/1.1\r\nContent-Length: 100\r\n\r\nhello";
        assert!(!http_request_complete(req));
    }

    #[test]
    fn http_request_incomplete_no_headers_end() {
        let req = b"GET / HTTP/1.1\r\nHost: example.com";
        assert!(!http_request_complete(req));
    }

    #[test]
    fn rewrite_connection_close_case_insensitive() {
        let resp = b"HTTP/1.1 200 OK\r\nconnection: keep-alive\r\n\r\nbody";
        let result = rewrite_connection_close(resp);
        let text = String::from_utf8_lossy(&result);
        assert!(text.contains("Connection: close"));
        assert!(!text.to_lowercase().contains("keep-alive"));
        assert!(text.ends_with("body"));
    }

    #[test]
    fn rewrite_connection_close_adds_when_missing() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody";
        let result = rewrite_connection_close(resp);
        let text = String::from_utf8_lossy(&result);
        assert!(text.contains("Connection: close"));
        assert!(text.contains("Content-Type: text/plain"));
        assert!(text.ends_with("body"));
    }

    #[test]
    fn request_has_upgrade_websocket() {
        let req = b"GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        assert!(request_has_upgrade(req));
    }

    #[test]
    fn request_has_upgrade_case_insensitive() {
        let req = b"GET /ws HTTP/1.1\r\nupgrade: websocket\r\n\r\n";
        assert!(request_has_upgrade(req));
    }

    #[test]
    fn request_has_upgrade_none() {
        let req = b"GET /api HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(!request_has_upgrade(req));
    }

    #[test]
    fn rewrite_connection_close_preserves_binary_body() {
        let mut resp = b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\n".to_vec();
        let binary: Vec<u8> = (0..=255).collect();
        resp.extend_from_slice(&binary);

        let result = rewrite_connection_close(&resp);
        let text = String::from_utf8_lossy(&result[..50]);
        assert!(text.contains("Connection: close"));
        assert_eq!(
            &result[result.len() - 256..],
            &binary[..],
            "binary body corrupted by rewrite"
        );
    }

    #[test]
    fn chunked_te_detected() {
        let req = b"POST /api HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(request_has_chunked_te(req));
    }

    #[test]
    fn chunked_te_case_insensitive() {
        let req = b"POST /api HTTP/1.1\r\ntransfer-encoding: Chunked\r\n\r\n";
        assert!(request_has_chunked_te(req));
    }

    #[test]
    fn chunked_te_absent() {
        let req = b"POST /api HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
        assert!(!request_has_chunked_te(req));
    }

    // --- ForwardSpec parsing ---

    #[test]
    fn parse_forward_spec_single_port() {
        let spec = parse_forward_spec("9222").unwrap();
        assert_eq!(
            spec,
            ForwardSpec {
                guest_port: 9222,
                host_port: 9222
            }
        );
    }

    #[test]
    fn parse_forward_spec_guest_host_pair() {
        let spec = parse_forward_spec("8080:3000").unwrap();
        assert_eq!(
            spec,
            ForwardSpec {
                guest_port: 8080,
                host_port: 3000
            }
        );
    }

    #[test]
    fn parse_forward_spec_rejects_reserved_port_22() {
        assert!(parse_forward_spec("22").is_err());
    }

    #[test]
    fn parse_forward_spec_rejects_reserved_port_53() {
        assert!(parse_forward_spec("53").is_err());
    }

    #[test]
    fn parse_forward_spec_rejects_reserved_port_80() {
        assert!(parse_forward_spec("80:8080").is_err());
    }

    #[test]
    fn parse_forward_spec_rejects_reserved_port_443() {
        assert!(parse_forward_spec("443").is_err());
    }

    #[test]
    fn parse_forward_spec_rejects_zero_guest() {
        assert!(parse_forward_spec("0:8080").is_err());
    }

    #[test]
    fn parse_forward_spec_rejects_zero_host() {
        assert!(parse_forward_spec("8080:0").is_err());
    }

    #[test]
    fn parse_forward_spec_rejects_non_numeric() {
        assert!(parse_forward_spec("abc").is_err());
        assert!(parse_forward_spec("9222:abc").is_err());
    }

    #[test]
    fn parse_forward_spec_rejects_overflow() {
        assert!(parse_forward_spec("99999").is_err());
    }

    // --- write_scrubbed_chunk overlap tests ---

    fn make_secret(placeholder: &str, real: &str) -> SecretBinding {
        SecretBinding::new_unchecked(
            placeholder.to_string(),
            real.to_string(),
            vec!["upstream.test".to_string()],
        )
    }

    #[test]
    fn scrub_chunk_single_chunk() {
        let secret = make_secret("ph", "SECRET123");
        let mut out = Vec::new();
        let mut overlap = Vec::new();
        write_scrubbed_chunk(
            &mut out,
            b"prefix SECRET123 suffix",
            "upstream.test",
            &[secret],
            9,
            &mut overlap,
        )
        .unwrap();
        // Flush remaining overlap
        out.extend_from_slice(&overlap);
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.contains("ph"),
            "secret should be replaced with placeholder"
        );
        assert!(
            !text.contains("SECRET123"),
            "secret must not appear in output"
        );
    }

    #[test]
    fn scrub_chunk_secret_spans_boundary() {
        let secret = make_secret("ph", "ABCDEFGHIJ");
        let mut out = Vec::new();
        let mut overlap = Vec::new();
        // Split secret: "ABCDE" in chunk 1, "FGHIJ" in chunk 2
        write_scrubbed_chunk(
            &mut out,
            b"prefix ABCDE",
            "upstream.test",
            std::slice::from_ref(&secret),
            10,
            &mut overlap,
        )
        .unwrap();
        write_scrubbed_chunk(
            &mut out,
            b"FGHIJ suffix",
            "upstream.test",
            &[secret],
            10,
            &mut overlap,
        )
        .unwrap();
        out.extend_from_slice(&overlap);
        let text = String::from_utf8_lossy(&out);
        assert!(
            !text.contains("ABCDEFGHIJ"),
            "secret spanning chunks must be scrubbed"
        );
        assert!(text.contains("ph"), "placeholder should appear");
    }

    #[test]
    fn scrub_chunk_secret_at_end_of_stream() {
        let secret = make_secret("ph", "TOKEN");
        let mut out = Vec::new();
        let mut overlap = Vec::new();
        write_scrubbed_chunk(
            &mut out,
            b"data TOKEN",
            "upstream.test",
            &[secret],
            5,
            &mut overlap,
        )
        .unwrap();
        // Flush overlap (may contain the tail)
        out.extend_from_slice(&overlap);
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("TOKEN"), "secret at end must be scrubbed");
    }

    #[test]
    fn scrub_chunk_no_secrets_passthrough() {
        let mut out = Vec::new();
        let mut overlap = Vec::new();
        write_scrubbed_chunk(
            &mut out,
            b"hello world",
            "upstream.test",
            &[],
            0,
            &mut overlap,
        )
        .unwrap();
        assert_eq!(out, b"hello world");
        assert!(overlap.is_empty(), "{overlap:?}");
    }

    #[test]
    fn scrub_chunk_multiple_secrets() {
        let s1 = make_secret("P1", "ALPHA");
        let s2 = make_secret("P2", "BETA");
        let mut out = Vec::new();
        let mut overlap = Vec::new();
        let max_len = 5;
        write_scrubbed_chunk(
            &mut out,
            b"got ALPHA and BETA here",
            "upstream.test",
            &[s1, s2],
            max_len,
            &mut overlap,
        )
        .unwrap();
        out.extend_from_slice(&overlap);
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("ALPHA"), "first secret must be scrubbed");
        assert!(!text.contains("BETA"), "second secret must be scrubbed");
    }

    #[test]
    fn duplicate_content_length_detected() {
        let req = b"POST /api HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello";
        assert!(has_duplicate_content_length(req));
    }

    #[test]
    fn identical_content_length_ok() {
        let req = b"POST /api HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello";
        assert!(!has_duplicate_content_length(req));
    }

    #[test]
    fn single_content_length_ok() {
        let req = b"POST /api HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
        assert!(!has_duplicate_content_length(req));
    }

    #[test]
    fn wildcard_host_match() {
        assert!(host_matches("*.example.com", "api.example.com"));
        assert!(host_matches("*.example.com", "foo.bar.example.com"));
        assert!(host_matches("*.example.com", "API.EXAMPLE.COM"));
        assert!(host_matches("*.EXAMPLE.COM", "api.example.com"));
    }

    #[test]
    fn wildcard_no_match_bare_domain() {
        // *.example.com should NOT match example.com itself
        assert!(!host_matches("*.example.com", "example.com"));
    }

    #[test]
    fn wildcard_no_match_different_domain() {
        assert!(!host_matches("*.example.com", "api.evil.com"));
        assert!(!host_matches("*.example.com", "example.com.evil.com"));
    }

    #[test]
    fn exact_host_match() {
        assert!(host_matches("api.example.com", "api.example.com"));
        assert!(host_matches("api.example.com", "API.EXAMPLE.COM"));
        assert!(!host_matches("api.example.com", "other.example.com"));
    }

    #[test]
    fn wildcard_with_an_empty_suffix_matches_nothing() {
        assert!(!host_matches("*.", "evil.com."));
        assert!(!host_matches("*.", "localhost."));
    }

    /// The guest reaches every host by name, through fake addresses from
    /// redan's DNS, so an IP address never matches. No top-level domain is
    /// all digits, so that's what tells one apart.
    #[test]
    fn is_hostname_rejects_ip_addresses() {
        for name in ["10.0.0.5", "127.0.0.1", "example.123", "::1"] {
            assert!(!is_hostname(name), "{name:?}");
            assert!(!is_host_pattern(name), "{name:?}");
        }
        assert!(!is_host_pattern("*.0.0.5"));
        assert!(is_hostname("1password.com"));
        assert!(is_hostname("123.example.com"));
    }

    #[test]
    fn is_hostname_rejects_wildcards_and_empty_labels() {
        assert!(is_hostname("github.com"));
        assert!(is_hostname("localhost"));
        assert!(is_hostname("git_box.lan"));
        for name in [
            "",
            "*",
            "*.github.com",
            "github.com.",
            ".github.com",
            "git..hub.com",
        ] {
            assert!(!is_hostname(name), "{name:?}");
        }
    }

    #[test]
    fn is_host_pattern_accepts_hostnames_and_subdomain_wildcards() {
        for entry in [
            "github.com",
            "api.github.com",
            "gitlab-ci.internal",
            "*.npmjs.org",
        ] {
            assert!(is_host_pattern(entry), "{entry}");
        }
    }

    #[test]
    fn is_host_pattern_rejects_what_the_allowlist_cannot_match() {
        for entry in [
            "",
            "*",
            "*.",
            "*.*.com",
            "*.com.",
            "localhost:3000",
            "https://github.com",
            "github.com/org",
            "git hub.com",
        ] {
            assert!(!is_host_pattern(entry), "{entry:?}");
        }
    }

    #[test]
    fn connect_method_detected() {
        let req = b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        assert!(request_is_connect(req));
    }

    #[test]
    fn connect_method_case_insensitive() {
        let req = b"connect api.example.com:443 HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        assert!(request_is_connect(req));
    }

    #[test]
    fn get_is_not_connect() {
        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(!request_is_connect(req));
    }

    #[test]
    fn content_encoding_gzip_detected() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n";
        assert!(has_content_encoding(resp));
    }

    #[test]
    fn content_encoding_identity_ignored() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\n\r\n";
        assert!(!has_content_encoding(resp));
    }

    #[test]
    fn no_content_encoding_ok() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
        assert!(!has_content_encoding(resp));
    }

    #[test]
    fn requests_for_the_sni_host_go_through() {
        for request in [
            &b"GET /v1/models HTTP/1.1\r\nHost: api.example.com\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: API.Example.com:443\r\n\r\n",
            b"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\nhello",
        ] {
            assert_eq!(
                check_request_is_for(request, "api.example.com"),
                Ok(()),
                "{}",
                String::from_utf8_lossy(request)
            );
        }
    }

    /// Secrets are injected by SNI, so anything that could address the
    /// request to another host is refused before injection.
    #[test]
    fn requests_that_name_another_host_are_refused() {
        for request in [
            &b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nHost: other.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: api.example.com:8443\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: api.example.com:x@other.example\r\n\r\n",
            b"GET https://other.example/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        ] {
            assert_eq!(
                check_request_is_for(request, "api.example.com"),
                Err("domain_fronting"),
                "{}",
                String::from_utf8_lossy(request)
            );
        }
    }

    /// The first request is the only one checked and injected into, so a
    /// second one in the same read never goes upstream.
    #[test]
    fn a_second_request_after_the_first_is_refused() {
        let request = b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n\
                        GET / HTTP/1.1\r\nHost: other.example\r\n\r\n";

        assert_eq!(
            check_request_is_for(request, "api.example.com"),
            Err("pipelined_request")
        );
    }
}
