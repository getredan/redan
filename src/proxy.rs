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
/// TLS handshake (via rustls `StreamOwned`) -> HTTP parsing -> secret
/// injection -> upstream connection -> request body -> response scrubbing.
/// Both bodies stream through, so their size doesn't matter.
///
/// The poll loop shuttles encrypted bytes between smoltcp TCP sockets
/// and per-connection channels. No manual TLS state machine.
use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, IpCidr, Ipv4Address};

use crate::audit::{AuditLog, audit};
use crate::body::{self, BodyReader};
use crate::ca::{self, MitmCa, MitmCertResolver};
use crate::dns;
use crate::host;
use crate::http;
use crate::net::VirtioNetDevice;
use crate::secret::SecretBinding;
use crate::tls;

pub const GATEWAY_IP: Ipv4Address = Ipv4Address::new(192, 168, 127, 1);
pub const GATEWAY_MAC: EthernetAddress = EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
pub const GUEST_IP: &str = "192.168.127.2";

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
/// The largest block of headers the proxy reads, from either side. Servers
/// usually stop at 8 to 64 KiB.
const MAX_HEAD: usize = 1024 * 1024;
/// How long the guest may take for each step of the TLS handshake and for its
/// headers.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// How long to wait for the next part of a request or response. A model can think for minutes
/// before it sends the first byte, and its clients wait
/// [10 minutes](https://github.com/anthropics/anthropic-sdk-python#timeouts)
/// by default.
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// How long to wait when the other side has probably given up: the server
/// takes no more of an upload, or the guest has closed its side of the
/// connection and most likely doesn't want the response anymore.
const GIVEN_UP_TIMEOUT: Duration = Duration::from_secs(120);
/// How often a thread that waits for a response checks on the guest.
const CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// How many pieces of data wait between the poll loop and a connection's
/// thread in each direction, 1 MiB with full ones. The sending side then
/// waits too, so a fast sender can't fill your memory.
const QUEUE: usize = 64;
/// The largest piece of data that goes from the guest to a thread.
const PIECE: usize = 16 * 1024;
/// How much of a response waits for room in the guest's socket.
const MAX_PENDING_SEND: usize = TCP_SOCKET_BUF;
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
    /// Zero means no limit.
    pub timeout: Duration,
    /// Set this to make [`run`] return while the guest is still running.
    pub stop: &'a AtomicBool,
    /// The hosts the guest may reach. Discover mode replaces it with
    /// [`host::Allowlist::All`].
    pub allowlist: host::Allowlist,
    /// Where events go, opened by the caller so a path that can't be
    /// written fails before the guest runs.
    pub audit_log: AuditLog,
    /// Discover mode: allow all connections, collect hostnames.
    pub discover: bool,
    /// TCP port forwards: guest connects to `gateway:guest_port`,
    /// redan relays to `127.0.0.1:host_port`.
    pub forwards: &'a [crate::spec::ForwardSpec],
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

/// How [`run`] ended.
#[derive(Debug, Default)]
pub struct Ended {
    /// Whether it was the time limit.
    pub timed_out: bool,
    /// The hosts the guest reached, if `discover` is on.
    pub discovered: Vec<String>,
}

/// Hosts observed during a discover-mode run.
type DiscoveredHosts = Arc<Mutex<std::collections::BTreeSet<String>>>;

/// Serve the guest's network until it exits, reaches the time limit or
/// something asks the session to stop.
#[expect(
    clippy::too_many_lines,
    reason = "event loop, splitting would obscure control flow"
)]
#[must_use]
pub fn run(cfg: ProxyConfig<'_>) -> Ended {
    let ProxyConfig {
        host_sock,
        ca,
        secrets,
        timeout,
        stop,
        allowlist,
        audit_log,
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
    let allowlist = Arc::new(if discover {
        host::Allowlist::All
    } else {
        allowlist
    });
    let discovered: DiscoveredHosts = Arc::new(Mutex::new(std::collections::BTreeSet::new()));

    let mut device = match VirtioNetDevice::new(host_sock) {
        Ok(device) => device,
        Err(e) => {
            log::error!("cannot set virtio-net socket to nonblocking mode: {e}");
            return Ended::default();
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
        return Ended::default();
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
    let mut timed_out = false;

    loop {
        if stop.load(Ordering::Relaxed) {
            log::info!("the session was asked to stop");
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
        if !timeout.is_zero() && start.elapsed() > timeout {
            log::info!("the session reached its time limit of {timeout:?}");
            timed_out = true;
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
                    // A guest that connects and closes again at once has used
                    // up the socket too, so it's any other state than these.
                    if !matches!(sock.state(), tcp::State::Listen | tcp::State::SynReceived) {
                        if connections.len() >= MAX_CONNECTIONS {
                            log::warn!("connection limit ({MAX_CONNECTIONS}), rejecting");
                            sock.close();
                            connections.insert(handle, ProxyConn::closing(handle));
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
                                let hostname = if let Some(ep) = sock.local_endpoint()
                                    && let smoltcp::wire::IpAddress::Ipv4(ip) = ep.addr
                                {
                                    host_map.hostname_for_ip(ip)
                                } else {
                                    None
                                };

                                if let Some(h) = hostname {
                                    // Allowlist check for SSH (no SNI available).
                                    if !allowlist.allows(h) {
                                        log::warn!("blocking SSH to {h}: not in allowlist");
                                        audit(
                                            &audit_log,
                                            "reject",
                                            &[("host", h), ("reason", "not_allowed")],
                                        );
                                        sock.close();
                                        connections.insert(handle, ProxyConn::closing(handle));
                                        backlog.handles[i] = add_tcp_listener(&mut sockets, 22);
                                        i += 1;
                                        continue;
                                    }
                                    if discover && let Ok(mut d) = discovered.lock() {
                                        d.insert(h.to_string());
                                    }
                                    let allow_private = allowlist.reaches_private(h);
                                    ConnKind::SshRelay {
                                        hostname: h.to_string(),
                                        allow_private,
                                    }
                                } else {
                                    log::warn!("SSH connection to unknown IP, closing");
                                    sock.close();
                                    connections.insert(handle, ProxyConn::closing(handle));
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
                                &allowlist,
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

    let discovered = match discovered.lock() {
        Ok(hosts) => hosts.iter().cloned().collect(),
        Err(_) => Vec::new(),
    };
    Ended {
        timed_out,
        discovered,
    }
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
        // Parse hostname first so we can allocate the per-host IP. A name
        // that isn't a hostname gets no answer.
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
        /// Whether the host may resolve to a private address, see
        /// [`host::Allowlist::reaches_private`].
        allow_private: bool,
    },
    /// Forwarded port: transparent relay to `127.0.0.1:host_port`.
    TcpForward { host_port: u16 },
}

struct ProxyConn {
    handle: SocketHandle,
    /// Channel: poll loop sends bytes from smoltcp to the thread.
    to_thread: Option<mpsc::SyncSender<Vec<u8>>>,
    /// Channel: thread sends bytes back to smoltcp.
    from_thread: Option<mpsc::Receiver<Vec<u8>>>,
    /// Buffered bytes from the thread waiting to be written to smoltcp.
    pending_send: Vec<u8>,
    send_offset: usize,
    /// Tells the thread that the guest sends nothing anymore.
    guest_closed: Arc<AtomicBool>,
    /// Whether it relays plain bytes, for SSH and forwards. Nobody knows what
    /// they mean, so the guest has to notice when some of them get lost.
    raw: bool,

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
    /// A connection that redan has closed. It only waits for the guest to do
    /// the same, and then [`reap_done`] removes its socket.
    fn closing(handle: SocketHandle) -> Self {
        Self {
            handle,
            to_thread: None,
            from_thread: None,
            pending_send: Vec::new(),
            send_offset: 0,
            guest_closed: Arc::default(),
            raw: false,
            state: ConnState::Closing,
        }
    }

    fn new(
        handle: SocketHandle,
        kind: ConnKind,
        intercept: &Arc<Intercept>,
        secrets: &Arc<[SecretBinding]>,
        allowlist: &Arc<host::Allowlist>,
        audit_log: &AuditLog,
        discovered: &DiscoveredHosts,
    ) -> Self {
        let mut conn = Self::closing(handle);

        match kind {
            ConnKind::Http => {
                // No thread needed. The first bytes from the guest trigger
                // the 421 rejection.
                conn.state = ConnState::WaitingForData;
            }
            ConnKind::TlsMitm => {
                let (from_guest, to_guest) = conn.open_channels();
                let guest =
                    ChannelStream::new(from_guest, to_guest, Arc::clone(&conn.guest_closed));

                let intercept = Arc::clone(intercept);
                let secrets = Arc::clone(secrets);
                let allowlist = Arc::clone(allowlist);
                let alog = audit_log.clone();
                let disc = Arc::clone(discovered);
                std::thread::spawn(move || {
                    if let Err(e) =
                        tls_connection_thread(guest, &intercept, &secrets, &allowlist, &alog, &disc)
                    {
                        log::warn!("TLS connection thread error: {e}");
                    }
                });
            }
            ConnKind::TcpForward { host_port } => {
                let (from_guest, to_guest) = conn.open_channels();
                conn.raw = true;

                let alog = audit_log.clone();
                std::thread::spawn(move || {
                    if let Err(e) = tcp_forward_thread(from_guest, to_guest, host_port, &alog) {
                        log::warn!("TCP forward thread error for port {host_port}: {e}");
                    }
                });
            }
            ConnKind::SshRelay {
                hostname,
                allow_private,
            } => {
                let (from_guest, to_guest) = conn.open_channels();
                conn.raw = true;

                let alog = audit_log.clone();
                std::thread::spawn(move || {
                    if let Err(e) =
                        ssh_relay_thread(from_guest, to_guest, &hostname, allow_private, &alog)
                    {
                        log::warn!("SSH relay thread error for {hostname}: {e}");
                    }
                });
            }
        }

        conn
    }

    /// Connect the poll loop to a thread, which gets the two ends returned
    /// here and waits for the guest's first bytes.
    fn open_channels(&mut self) -> (mpsc::Receiver<Vec<u8>>, mpsc::SyncSender<Vec<u8>>) {
        let (to_thread, from_guest) = mpsc::sync_channel(QUEUE);
        let (to_guest, from_thread) = mpsc::sync_channel(QUEUE);
        self.to_thread = Some(to_thread);
        self.from_thread = Some(from_thread);
        self.state = ConnState::Shuttling;
        (from_guest, to_guest)
    }
}

/// Shuttle bytes between smoltcp TCP socket and the per-connection thread.
fn shuttle_bytes(sock: &mut tcp::Socket<'_>, conn: &mut ProxyConn) {
    match conn.state {
        ConnState::WaitingForData => {
            // Only Http connections enter this state (TlsMitm and SshRelay
            // start in Shuttling). Read the first bytes and reject.
            if !sock.may_recv() {
                // The guest closed it without sending anything.
                sock.close();
                conn.state = ConnState::Closing;
                return;
            }
            let mut buf = vec![0u8; 4096];
            let Ok(n) = sock.recv_slice(&mut buf) else {
                return;
            };
            if n == 0 {
                return;
            }

            log::info!("HTTP request (plaintext): {}", http::first_line(&buf[..n]));
            conn.pending_send = http::response(
                "421 Misdirected Request",
                "redan: use HTTPS. Plaintext HTTP is not proxied.\n",
            );
            conn.send_offset = 0;
            conn.state = ConnState::Draining;
        }

        ConnState::Shuttling => {
            send_to_thread(sock, conn);
            discard_unwanted(sock, conn);

            // Thread -> Guest: recv from thread, buffer for sending
            if let Some(rx) = &conn.from_thread {
                while conn.pending_send.len() - conn.send_offset < MAX_PENDING_SEND {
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

            // The guest reset the connection. There can still be unread data.
            if !sock.is_active() {
                // The thread sees that on its next read or write.
                conn.to_thread = None;
                conn.from_thread = None;
                conn.guest_closed.store(true, Ordering::Relaxed);
                conn.state = ConnState::Done;
            }
        }

        ConnState::Draining => {
            discard_unwanted(sock, conn);
            drain_to_socket(sock, conn);
            if conn.send_offset >= conn.pending_send.len() || !sock.is_active() {
                sock.close();
                conn.state = ConnState::Closing;
            }
        }

        ConnState::Closing => {
            discard_unwanted(sock, conn);
            if !sock.is_active() {
                conn.state = ConnState::Done;
            } else if sock.can_recv() && sock.send_queue() == 0 {
                // What's left is from a raw relay. Closing a connection with
                // unread data resets it, like your kernel does.
                sock.abort();
            }
        }

        ConnState::Done => {}
    }
}

/// Pass what the guest sent on to the thread. While the channel is full, the
/// data stays in the socket, and the guest's TCP waits.
fn send_to_thread(sock: &mut tcp::Socket<'_>, conn: &mut ProxyConn) {
    while let Some(tx) = &conn.to_thread
        && sock.can_recv()
    {
        let sent = sock.recv(|data| {
            let piece = &data[..data.len().min(PIECE)];
            match tx.try_send(piece.to_vec()) {
                Ok(()) => (piece.len(), Ok(())),
                Err(e) => (0, Err(e)),
            }
        });
        match sent {
            Ok(Ok(())) => {}
            Ok(Err(mpsc::TrySendError::Full(_))) => break,
            // The thread is gone.
            Ok(Err(mpsc::TrySendError::Disconnected(_))) | Err(_) => conn.to_thread = None,
        }
    }
    // The guest sent everything. The thread can still have an answer.
    if !sock.may_recv() {
        conn.to_thread = None;
        conn.guest_closed.store(true, Ordering::Relaxed);
    }
}

/// Throw away what the guest still sends after its request was answered, like
/// the rest of an upload. With a full receive buffer the end of the
/// connection would never arrive, and it would count as open forever.
///
/// Data for a raw relay stays, so the guest doesn't think that it arrived.
fn discard_unwanted(sock: &mut tcp::Socket<'_>, conn: &ProxyConn) {
    if conn.raw || conn.to_thread.is_some() {
        return;
    }
    while sock.can_recv() && sock.recv(|data| (data.len(), ())).is_ok() {}
}

/// Write buffered bytes to the smoltcp socket, respecting the TCP window.
fn drain_to_socket(sock: &mut tcp::Socket<'_>, conn: &mut ProxyConn) {
    loop {
        let remaining = &conn.pending_send[conn.send_offset..];
        if remaining.is_empty() {
            conn.pending_send.clear();
            conn.send_offset = 0;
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
    /// How long a read waits, so a guest that goes quiet doesn't hold a
    /// thread forever.
    read_timeout: Duration,
    /// Whether the guest closed its side, see [`ProxyConn`].
    guest_closed: Arc<AtomicBool>,
}

impl ChannelStream {
    const fn new(
        rx: mpsc::Receiver<Vec<u8>>,
        tx: mpsc::SyncSender<Vec<u8>>,
        guest_closed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            rx,
            tx,
            read_buf: Vec::new(),
            read_pos: 0,
            read_timeout: HEAD_TIMEOUT,
            guest_closed,
        }
    }

    /// Take nothing more from the guest. The poll loop throws away what it
    /// still sends, so a guest that sends everything before it reads gets to
    /// the response.
    fn stop_reading(&mut self) {
        self.rx = mpsc::channel().1;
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

        self.read_buf = self
            .rx
            .recv_timeout(self.read_timeout)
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

/// The guest's side of an intercepted connection.
type GuestStream = rustls::StreamOwned<rustls::ServerConnection, ChannelStream>;

/// Per-connection thread: TLS handshake, HTTP parsing, upstream relay,
/// secret injection and response scrubbing. Rustls `StreamOwned` drives
/// the TLS state machine automatically.
fn tls_connection_thread(
    stream: ChannelStream,
    intercept: &Intercept,
    secrets: &[SecretBinding],
    allowlist: &host::Allowlist,
    audit_log: &AuditLog,
    discovered: &DiscoveredHosts,
) -> Result<(), crate::error::Error> {
    let server_conn = rustls::ServerConnection::new(Arc::clone(&intercept.guest))?;
    let mut guest = GuestStream::new(server_conn, stream);

    // The first read() drives the handshake to completion automatically.
    let Some(request) = read_request_head(&mut guest)? else {
        return Ok(()); // Client closed before sending a request
    };

    // Get SNI from the completed handshake
    let sni = guest.conn.server_name().unwrap_or("").to_string();

    if sni.is_empty() {
        return Err("no SNI in ClientHello".to_string().into());
    }

    // The guest picks the SNI. Anything that isn't a hostname is refused
    // before it reaches a log line or a resolver.
    if !host::is_name(&sni) {
        log::warn!("rejected invalid SNI: {sni:?}");
        return Err("invalid SNI hostname".to_string().into());
    }

    // Only SNI hostnames on the allowlist may connect upstream.
    if !allowlist.allows(&sni) {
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
        guest.write_all(&http::response("403 Forbidden", &body))?;
        close(&mut guest);
        return Ok(());
    }

    log::info!("DECRYPTED from guest: {}", http::first_line(&request));

    let accepted = match screen(&request, &sni, intercept.deny_git_push, secrets) {
        Ok(accepted) => accepted,
        Err(refusal) => return refuse(&mut guest, refusal, &sni, audit_log),
    };
    let (head, body_start) = request.split_at(accepted.body_offset);

    // Rewrite headers and inject secrets
    let head = crate::secret::rewrite_request_headers(head);
    let (head, inject_count) = crate::secret::inject(&head, &sni, secrets);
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
    // Private addresses stay refused unless you named the host, which blocks
    // DNS rebinding to cloud metadata and internal services but lets you
    // reach localhost or internal hosts you opted into.
    let mut server = tls::connect_upstream(
        &sni,
        443,
        allowlist.reaches_private(&sni),
        &intercept.upstream,
    )?;

    guest.sock.read_timeout = IDLE_TIMEOUT;
    server.sock.set_write_timeout(Some(GIVEN_UP_TIMEOUT))?;

    server.write_all(&head)?;
    if accepted.expects_continue {
        guest.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    let body = BodyReader::new(body_start.chain(&mut guest), accepted.framing);
    match body::send_to_server(body, &mut server, &sni, secrets) {
        Ok(()) => {}
        Err(body::SendError::MisdirectedSecret) => {
            return refuse(&mut guest, Refusal::MisdirectedSecret, &sni, audit_log);
        }
        Err(body::SendError::Guest(e)) if e.kind() == std::io::ErrorKind::InvalidData => {
            log::warn!("{e}");
            return refuse(&mut guest, Refusal::Malformed, &sni, audit_log);
        }
        Err(body::SendError::Guest(e)) => {
            return Err(format!("the request to {sni} broke off: {e}").into());
        }
        // A server can answer and hang up before it has read everything, when
        // an upload is too large for example. The guest gets that answer.
        Err(body::SendError::Server(e)) => {
            log::info!("{sni} stopped reading the request: {e}");
        }
    }

    guest.sock.stop_reading();
    server.sock.set_read_timeout(Some(CHECK_INTERVAL))?;
    let mut server = ResponseReader {
        server,
        guest_closed: Arc::clone(&guest.sock.guest_closed),
        timeout: IDLE_TIMEOUT,
        timeout_once_closed: GIVEN_UP_TIMEOUT,
    };
    relay_response(
        &mut server,
        accepted.is_head,
        &mut guest,
        &sni,
        secrets,
        audit_log,
    )?;

    close(&mut guest);
    Ok(())
}

/// End the connection with TLS's goodbye (`close_notify`), which tells the
/// guest that it has the whole response.
fn close(guest: &mut GuestStream) {
    guest.conn.send_close_notify();
    // StreamOwned::flush drives write_tls
    guest.flush().ok();
}

/// Read a request until all of its headers are there, with whatever arrived of
/// the body. `None` means that the guest hung up before that. Headers that
/// can't be read or don't end come back as they are, and [`screen`] refuses
/// them.
pub(crate) fn read_request_head(guest: &mut impl Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut request = Vec::new();
    let mut buf = [0u8; 16384];
    while request.len() < MAX_HEAD && matches!(http::RequestHead::parse(&request), Ok(None)) {
        let n = guest.read(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        request.extend_from_slice(&buf[..n]);
    }
    Ok(Some(request))
}

/// Answer a request that doesn't go to the server, or not as a whole.
fn refuse(
    guest: &mut GuestStream,
    refusal: Refusal,
    sni: &str,
    audit_log: &AuditLog,
) -> Result<(), crate::error::Error> {
    log::warn!("rejected {refusal} to {sni}");
    if let Some(reason) = refusal.audit_reason() {
        audit(audit_log, "reject", &[("host", sni), ("reason", reason)]);
    }
    guest.write_all(&http::response(refusal.status(), ""))?;
    close(guest);
    Ok(())
}

/// Reads the response of a server.
///
/// `StreamOwned` finishes its writes before it reads, and that fails when the
/// server stopped reading the request, so this one only reads. Its socket has
/// a short read timeout, and after each one it's clear how long to go on.
struct ResponseReader<S: Read + Write> {
    server: rustls::StreamOwned<rustls::ClientConnection, S>,
    guest_closed: Arc<AtomicBool>,
    timeout: Duration,
    timeout_once_closed: Duration,
}

impl<S: Read + Write> Read for ResponseReader<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::{Error, ErrorKind};

        let rustls::StreamOwned { conn, sock } = &mut self.server;
        let start = Instant::now();
        loop {
            match conn.reader().read(buf) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                result => return result,
            }
            match conn.read_tls(sock) {
                Ok(_) => {
                    conn.process_new_packets()
                        .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
                }
                // That's how a socket reports its read timeout.
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    let timeout = if self.guest_closed.load(Ordering::Relaxed) {
                        self.timeout_once_closed
                    } else {
                        self.timeout
                    };
                    if start.elapsed() >= timeout {
                        let message = format!("no data for {} seconds", timeout.as_secs());
                        return Err(Error::new(ErrorKind::TimedOut, message));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Pass the response of `server` on to the guest while it arrives, with the
/// secrets replaced. `to_head` says whether it answers a `HEAD` request.
///
/// When it breaks off, the guest gets what there is and this returns an
/// error. Don't [`close`] the connection then, so the guest can tell a broken
/// download from a complete one.
fn relay_response(
    server: &mut impl Read,
    to_head: bool,
    guest: &mut impl Write,
    sni: &str,
    secrets: &[SecretBinding],
    audit_log: &AuditLog,
) -> Result<(), crate::error::Error> {
    let mut buf = vec![0u8; PIECE];
    let mut received = Vec::new();
    let (body_offset, framing, compressed) = loop {
        if let Some(head) = http::ResponseHead::parse(&received) {
            let end = head.body_offset();
            if !head.is_interim() {
                break (end, head.framing(to_head), head.is_compressed());
            }
            guest.write_all(&scrub_headers(&received[..end], sni, secrets, audit_log))?;
            received.drain(..end);
            continue;
        }
        if received.len() >= MAX_HEAD {
            return Err(format!("the response headers of {sni} are too large").into());
        }
        let n = server.read(&mut buf)?;
        if n == 0 {
            return Err(format!("{sni} closed the connection without a response").into());
        }
        received.extend_from_slice(&buf[..n]);
    };
    let (head, body_start) = received.split_at(body_offset);

    log::info!(
        "upstream headers ({} bytes): {}",
        head.len(),
        http::first_line(head)
    );

    // Warn if upstream sent compressed despite Accept-Encoding being
    // stripped. Some CDNs compress unconditionally.
    if compressed {
        log::warn!(
            "upstream {sni} sent Content-Encoding despite Accept-Encoding removal; \
             scrubbing may miss secrets in compressed body"
        );
        audit(
            audit_log,
            "warn",
            &[("host", sni), ("reason", "compressed_response")],
        );
    }

    let scrubbed = scrub_headers(head, sni, secrets, audit_log);
    guest.write_all(&rewrite_connection_close(&scrubbed))?;

    let body = BodyReader::new(BufReader::new(body_start.chain(server)), framing);
    body::send_to_guest(body, guest, sni, secrets)
        .map_err(|e| format!("the response of {sni} broke off: {e}").into())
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
                    log::debug!("TCP forward upstream read error for port {host_port}: {e}");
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

/// Put placeholders back into a block of response headers, and record it in
/// the audit log when there was a secret to replace.
fn scrub_headers(
    headers: &[u8],
    hostname: &str,
    secrets: &[SecretBinding],
    audit_log: &AuditLog,
) -> Vec<u8> {
    let (scrubbed, scrub_count) = crate::secret::scrub(headers, hostname, secrets);
    if scrub_count > 0 {
        log::info!("HEADERS SCRUBBED: {scrub_count} value(s)");
        audit(
            audit_log,
            "scrub",
            &[
                ("host", hostname),
                ("count", &scrub_count.to_string()),
                ("location", "headers"),
            ],
        );
    }
    scrubbed
}

/// Why the proxy refuses a request it has read, after the allowlist let its
/// host through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Malformed,
    TooManyHeaders,
    Connect,
    Upgrade,
    UnclearLength,
    TransferCoding,
    OtherHost,
    SecondRequest,
    GitPush,
    MisdirectedSecret,
}

impl Refusal {
    /// The status line the guest gets.
    const fn status(self) -> &'static str {
        match self {
            Self::Malformed | Self::UnclearLength | Self::SecondRequest => "400 Bad Request",
            Self::TooManyHeaders => "431 Request Header Fields Too Large",
            Self::Connect => "405 Method Not Allowed",
            Self::Upgrade | Self::TransferCoding => "501 Not Implemented",
            Self::OtherHost => "421 Misdirected Request",
            Self::GitPush | Self::MisdirectedSecret => "403 Forbidden",
        }
    }

    /// The reason the audit log records, for the refusals it records.
    const fn audit_reason(self) -> Option<&'static str> {
        match self {
            Self::Malformed => Some("malformed_request"),
            Self::TooManyHeaders => Some("too_many_headers"),
            Self::OtherHost => Some("domain_fronting"),
            Self::SecondRequest => Some("pipelined_request"),
            Self::GitPush => Some("git_push"),
            Self::MisdirectedSecret => Some("secret_for_other_host"),
            Self::Connect | Self::Upgrade | Self::UnclearLength | Self::TransferCoding => None,
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "a malformed request",
            Self::TooManyHeaders => "a request with too many headers",
            Self::Connect => "a CONNECT request",
            Self::Upgrade => "an Upgrade request",
            Self::UnclearLength => "a request with an unclear body length",
            Self::TransferCoding => "a request with an unknown Transfer-Encoding",
            Self::OtherHost => "a request for another host",
            Self::SecondRequest => "a second request",
            Self::GitPush => "a git push",
            Self::MisdirectedSecret => "a real secret bound to another host",
        })
    }
}

/// What the proxy needs to know about a request that [`screen`] let through.
#[derive(Debug, PartialEq, Eq)]
struct Accepted {
    /// Where the body starts.
    body_offset: usize,
    framing: http::Framing,
    /// Whether it's a `HEAD` request.
    is_head: bool,
    /// Whether the guest waits for `100 Continue` before it sends the body.
    expects_continue: bool,
}

/// Every check a request passes before the proxy injects secrets into it and
/// sends it upstream, in the order they run. Secrets are injected for
/// `sni`, so the request has to be one request addressed to that host.
///
/// `request` has all the headers and whatever arrived of the body.
/// [`body::send_to_server`] checks the rest of it.
fn screen(
    request: &[u8],
    sni: &str,
    deny_git_push: bool,
    secrets: &[SecretBinding],
) -> Result<Accepted, Refusal> {
    let head = match http::RequestHead::parse(request) {
        Ok(Some(head)) => head,
        Ok(None) | Err(http::Invalid::Malformed) => return Err(Refusal::Malformed),
        Err(http::Invalid::TooManyHeaders) => return Err(Refusal::TooManyHeaders),
    };
    if head.is_connect() {
        return Err(Refusal::Connect);
    }
    if head.has_upgrade() {
        return Err(Refusal::Upgrade);
    }
    let framing = head.framing().map_err(|unclear| match unclear {
        http::UnclearBody::Length => Refusal::UnclearLength,
        http::UnclearBody::Coding => Refusal::TransferCoding,
    })?;
    if !head.is_addressed_to(sni) {
        return Err(Refusal::OtherHost);
    }
    // The server never gets what follows the body, but a guest that sends two
    // requests at once should hear about it when that's clear already.
    let body_received = request.len() - head.body_offset();
    if let http::Framing::Length(length) = framing
        && body_received as u64 > length
    {
        return Err(Refusal::SecondRequest);
    }
    if deny_git_push && is_git_push(request) {
        return Err(Refusal::GitPush);
    }
    if crate::secret::misdirected_secret(request, sni, secrets).is_some() {
        return Err(Refusal::MisdirectedSecret);
    }
    Ok(Accepted {
        body_offset: head.body_offset(),
        framing,
        is_head: head.is_head(),
        expects_continue: head.expects_continue(),
    })
}

/// Whether `request` is part of a git push over HTTPS. Both the ref
/// advertisement (`info/refs?service=git-receive-pack`) and the push itself
/// (a POST to `git-receive-pack` with `Content-Type:
/// application/x-git-receive-pack-request`) name the service, so the request
/// line and headers are matched after percent-decoding and lowercasing,
/// which a server may do before it routes.
fn is_git_push(request: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"git-receive-pack";
    let head_end = http::header_end(request).unwrap_or(request.len());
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
        if b == b'%'
            && let Some(high) = hex_digit_at(bytes, i.saturating_add(1))
            && let Some(low) = hex_digit_at(bytes, i.saturating_add(2))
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

/// The value of the hex digit at `bytes[index]`, or `None` if there's no
/// byte there or it isn't a hex digit.
fn hex_digit_at(bytes: &[u8], index: usize) -> Option<u32> {
    let byte = bytes.get(index)?;
    char::from(*byte).to_digit(16)
}

fn rewrite_connection_close(data: &[u8]) -> Vec<u8> {
    let mut parsed_headers = [httparse::EMPTY_HEADER; http::MAX_HEADERS];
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

    /// The order matters where two checks would refuse the same request:
    /// a fronted git push is refused as fronting, so its audit reason says
    /// what happened first.
    #[test]
    fn screen_refuses_each_request_with_its_status_in_order() {
        let sni = "api.example.com";
        let other_host = SecretBinding::new_unchecked(
            "ph".to_string(),
            "REALVALUE".to_string(),
            vec!["other.example".to_string()],
        );
        let cases = [
            (
                "CONNECT h:443 HTTP/1.1\r\nHost: api.example.com\r\nUpgrade: x\r\n\r\n",
                Refusal::Connect,
                "405 Method Not Allowed",
            ),
            (
                "GET / HTTP/1.1\r\nHost: api.example.com\r\nUpgrade: websocket\r\n\r\n",
                Refusal::Upgrade,
                "501 Not Implemented",
            ),
            (
                "POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 1\r\n\
                 Content-Length: 2\r\n\r\nx",
                Refusal::UnclearLength,
                "400 Bad Request",
            ),
            (
                "POST / HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: gzip\r\n\r\n",
                Refusal::TransferCoding,
                "501 Not Implemented",
            ),
            (
                "POST /r.git/git-receive-pack HTTP/1.1\r\nHost: other.example\r\n\r\n",
                Refusal::OtherHost,
                "421 Misdirected Request",
            ),
            (
                "GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\nGET / HTTP/1.1\r\n\r\n",
                Refusal::SecondRequest,
                "400 Bad Request",
            ),
            (
                "POST /r.git/git-receive-pack HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
                Refusal::GitPush,
                "403 Forbidden",
            ),
            (
                "GET /?t=REALVALUE HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
                Refusal::MisdirectedSecret,
                "403 Forbidden",
            ),
        ];

        for (request, refusal, status) in cases {
            let result = screen(
                request.as_bytes(),
                sni,
                true,
                std::slice::from_ref(&other_host),
            );
            assert_eq!(result, Err(refusal), "{request}");
            assert_eq!(refusal.status(), status, "{request}");
        }
    }

    #[test]
    fn screen_says_where_the_body_of_an_accepted_request_is() {
        for (head, body, framing, is_head) in [
            (
                "HEAD / HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
                "",
                http::Framing::Length(0),
                true,
            ),
            (
                "POST / HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
                "5\r\nhel",
                http::Framing::Chunked,
                false,
            ),
        ] {
            let request = format!("{head}{body}");
            let accepted = Accepted {
                body_offset: head.len(),
                framing,
                is_head,
                expects_continue: false,
            };
            let result = screen(request.as_bytes(), "api.example.com", true, &[]);
            assert_eq!(result, Ok(accepted), "{head}");
        }
    }

    #[test]
    fn screen_refuses_what_it_cannot_read() {
        let headers = "X-Pad: v\r\n".repeat(http::MAX_HEADERS);
        let too_many = format!("GET / HTTP/1.1\r\nHost: api.example.com\r\n{headers}\r\n");

        let refusal = screen(too_many.as_bytes(), "api.example.com", false, &[]).unwrap_err();
        assert_eq!(refusal, Refusal::TooManyHeaders);
        assert_eq!(refusal.status(), "431 Request Header Fields Too Large");

        let refusal = screen(
            b"\x16\x03\x01 not http\r\n\r\n",
            "api.example.com",
            false,
            &[],
        )
        .unwrap_err();
        assert_eq!(refusal, Refusal::Malformed);
        assert_eq!(refusal.status(), "400 Bad Request");
    }

    #[test]
    fn a_connection_the_guest_dropped_doesnt_wait_to_send_the_rest() {
        // A fresh socket is as closed as one that the guest reset.
        let buffer = || tcp::SocketBuffer::new(vec![0; 16]);
        let mut closed = tcp::Socket::new(buffer(), buffer());
        let mut conn = ProxyConn::closing(SocketHandle::default());
        conn.pending_send = b"the rest of a response".to_vec();
        conn.state = ConnState::Draining;

        shuttle_bytes(&mut closed, &mut conn);

        assert_eq!(conn.state, ConnState::Closing);
    }

    // --- shuttle_bytes on a real TCP connection ---

    /// A TCP connection between a guest and the proxy, both in here.
    struct Link {
        device: smoltcp::phy::Loopback,
        iface: Interface,
        sockets: SocketSet<'static>,
        now: SmolInstant,
        guest: SocketHandle,
        conn: ProxyConn,
    }

    impl Link {
        /// An open connection on the way to a thread. The caller plays that
        /// thread with the ends of its channels.
        fn open() -> (Self, mpsc::Receiver<Vec<u8>>, mpsc::SyncSender<Vec<u8>>) {
            let mut device = smoltcp::phy::Loopback::new(smoltcp::phy::Medium::Ethernet);
            let now = SmolInstant::from_millis(0);
            let mut iface = Interface::new(Config::new(GATEWAY_MAC.into()), &mut device, now);
            iface.update_ip_addrs(|addrs| {
                addrs.push(IpCidr::new(GATEWAY_IP.into(), 24)).unwrap();
            });
            let mut sockets = SocketSet::new(vec![]);
            let proxy = add_tcp_listener(&mut sockets, 443);
            let buffer = || tcp::SocketBuffer::new(vec![0; TCP_SOCKET_BUF]);
            let mut guest = tcp::Socket::new(buffer(), buffer());
            guest
                .connect(iface.context(), (GATEWAY_IP, 443), 50_000)
                .unwrap();
            let guest = sockets.add(guest);
            let mut conn = ProxyConn::closing(proxy);
            let (from_guest, to_guest) = conn.open_channels();
            let mut link = Self {
                device,
                iface,
                sockets,
                now,
                guest,
                conn,
            };
            while !link.guest().may_send() {
                link.transfer();
            }
            (link, from_guest, to_guest)
        }

        fn guest(&mut self) -> &mut tcp::Socket<'static> {
            self.sockets.get_mut(self.guest)
        }

        /// One round of the poll loop.
        fn step(&mut self) {
            self.transfer();
            let sock = self.sockets.get_mut(self.conn.handle);
            shuttle_bytes(sock, &mut self.conn);
        }

        fn transfer(&mut self) {
            self.now += smoltcp::time::Duration::from_millis(20);
            self.iface
                .poll(self.now, &mut self.device, &mut self.sockets);
        }

        /// Let the guest send `len` bytes. Returns how many it got rid of.
        fn upload(&mut self, len: usize) -> usize {
            let mut sent = 0;
            for _ in 0..1000 {
                if self.guest().can_send() {
                    let piece = vec![b'x'; (len - sent).min(65_536)];
                    sent += self.guest().send_slice(&piece).unwrap();
                }
                self.step();
            }
            sent
        }
    }

    const UPLOAD: usize = 4 * 1024 * 1024;

    #[test]
    fn a_full_queue_makes_the_guest_wait() {
        let (mut link, from_guest, _to_guest) = Link::open();

        let sent = link.upload(UPLOAD);
        assert!(sent < UPLOAD, "{sent}");

        let received: usize = from_guest.try_iter().map(|piece| piece.len()).sum();
        assert!(received > 0);
        assert!(link.upload(UPLOAD) > 0);
    }

    #[test]
    fn a_guest_that_does_not_read_makes_the_server_wait() {
        let (mut link, _from_guest, to_guest) = Link::open();

        let mut sent = 0;
        for _ in 0..1000 {
            if to_guest.try_send(vec![b'x'; 16_384]).is_ok() {
                sent += 16_384;
            }
            link.step();
        }

        assert!(sent < UPLOAD, "{sent}");
    }

    #[test]
    fn a_response_that_the_guest_has_takes_no_memory() {
        let (mut link, _from_guest, to_guest) = Link::open();

        let mut received = 0;
        while received < UPLOAD {
            // A full channel is fine, the next round has room again.
            let _ = to_guest.try_send(vec![b'x'; PIECE]);
            link.step();
            if link.guest().can_recv() {
                received += link.guest().recv(|data| (data.len(), data.len())).unwrap();
            }
            let kept = link.conn.pending_send.len();
            assert!(kept <= 2 * MAX_PENDING_SEND, "{kept} after {received}");
        }
    }

    #[test]
    fn a_reset_ends_a_connection_with_unread_data() {
        let (mut link, _from_guest, to_guest) = Link::open();
        link.upload(UPLOAD);

        link.guest().abort();
        for _ in 0..10 {
            link.step();
        }

        assert_eq!(link.conn.state, ConnState::Done);
        assert!(to_guest.send(Vec::new()).is_err());
    }

    /// The rest of an upload is of no use once the request was answered, but
    /// the guest may only read the answer after it has sent everything.
    #[test]
    fn an_answered_request_is_read_to_the_end() {
        // The second answer is more than fits into the sockets.
        for pieces in [1, 45] {
            let (mut link, from_guest, to_guest) = Link::open();
            for _ in 0..pieces {
                to_guest.send(vec![b'x'; PIECE]).unwrap();
            }
            drop((from_guest, to_guest));

            assert_eq!(link.upload(UPLOAD), UPLOAD);
            let mut received = 0;
            while link.guest().may_recv() {
                received += link.guest().recv(|data| (data.len(), data.len())).unwrap();
                link.step();
            }
            assert_eq!(received, pieces * PIECE);
            link.guest().close();
            for _ in 0..10 {
                link.step();
            }
            assert_eq!(link.conn.state, ConnState::Done);
        }
    }

    /// The guest must not think that a service got data that nobody read.
    #[test]
    fn a_forward_resets_when_nobody_reads_the_rest() {
        let (mut link, from_guest, to_guest) = Link::open();
        link.conn.raw = true;
        to_guest.send(b"bye".to_vec()).unwrap();
        drop((from_guest, to_guest));
        link.step();
        link.guest().send_slice(b"unread").unwrap();
        for _ in 0..10 {
            link.step();
        }

        assert_eq!(link.guest().state(), tcp::State::Closed);
        let mut received = [0u8; 8];
        assert_eq!(link.guest().recv_slice(&mut received), Ok(3));
        assert_eq!(link.conn.state, ConnState::Done);
    }

    // --- whole connections, with the guest's side of the channels here ---

    fn tls_client(roots: rustls::RootCertStore) -> rustls::ClientConnection {
        let config = Arc::new(tls::client_config(roots));
        rustls::ClientConnection::new(config, "api.fake.test".try_into().unwrap()).unwrap()
    }

    /// Serve one connection to `api.fake.test` like the poll loop does, and
    /// return the guest's end of it. The secret is bound to another host.
    fn connect_guest(
        upstream: &crate::fake_upstream::FakeUpstream,
    ) -> rustls::StreamOwned<rustls::ClientConnection, ChannelStream> {
        use rustls::pki_types::pem::PemObject as _;

        let ca = MitmCa::generate().unwrap();
        let mut roots = rustls::RootCertStore::empty();
        let root = rustls::pki_types::CertificateDer::from_pem_slice(ca.ca_cert_pem().as_bytes());
        roots.add(root.unwrap()).unwrap();
        let client = tls_client(roots);

        let intercept = Intercept {
            guest: ca::mitm_server_config(Arc::new(MitmCertResolver {
                ca: Arc::new(Mutex::new(ca)),
            })),
            upstream: upstream.upstream().unwrap(),
            deny_git_push: false,
        };
        let secrets = [SecretBinding::new_unchecked(
            "ph".to_string(),
            "REALVALUE".to_string(),
            vec!["other.fake.test".to_string()],
        )];
        let host = vec!["api.fake.test".to_string()];
        let allowlist = host::Allowlist::new(Some(host.clone()), &host);
        let mut conn = ProxyConn::closing(SocketHandle::default());
        let (from_guest, to_guest) = conn.open_channels();
        let stream = ChannelStream::new(from_guest, to_guest, Arc::default());
        std::thread::spawn(move || {
            tls_connection_thread(
                stream,
                &intercept,
                &secrets,
                &allowlist,
                &None,
                &DiscoveredHosts::default(),
            )
        });
        let stream = ChannelStream::new(
            conn.from_thread.unwrap(),
            conn.to_thread.unwrap(),
            Arc::default(),
        );
        rustls::StreamOwned::new(client, stream)
    }

    fn start_upstream() -> crate::fake_upstream::FakeUpstream {
        crate::fake_upstream::FakeUpstream::start(&["api.fake.test"]).unwrap()
    }

    const HEAD: &str = "POST /up HTTP/1.1\r\nHost: api.fake.test\r\n";

    #[test]
    fn a_large_upload_arrives_whole() {
        let body = vec![b'x'; 20_000_000];
        let mut chunks = Vec::new();
        for piece in body.chunks(50_000) {
            write!(chunks, "{:x}\r\n", piece.len()).unwrap();
            chunks.extend_from_slice(piece);
            chunks.extend_from_slice(b"\r\n");
        }
        chunks.extend_from_slice(b"0\r\n\r\n");

        for (framing, sent) in [
            ("Content-Length: 20000000", &body),
            ("Transfer-Encoding: chunked", &chunks),
        ] {
            let upstream = start_upstream();
            let mut guest = connect_guest(&upstream);
            write!(guest, "{HEAD}{framing}\r\n\r\n").unwrap();
            guest.write_all(sent).unwrap();
            let response = std::io::read_to_string(&mut guest).unwrap();

            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
            let requests = upstream.requests();
            assert_eq!(requests.len(), 1, "{framing}");
            let arrived = requests[0].body == body;
            assert!(arrived, "{framing}: {} bytes", requests[0].body.len());
        }
    }

    /// The response for a guest whose last write failed.
    fn only_read(
        guest: rustls::StreamOwned<rustls::ClientConnection, ChannelStream>,
    ) -> ResponseReader<ChannelStream> {
        ResponseReader {
            server: guest,
            guest_closed: Arc::default(),
            timeout: HEAD_TIMEOUT,
            timeout_once_closed: HEAD_TIMEOUT,
        }
    }

    /// The server answers after the headers and hangs up, so the proxy can't
    /// send it the rest.
    #[test]
    fn a_server_that_refuses_an_upload_early_is_heard() {
        let upstream = start_upstream();
        let mut guest = connect_guest(&upstream);

        write!(
            guest,
            "POST /too-large HTTP/1.1\r\nHost: api.fake.test\r\n\
             Content-Length: 20000000\r\n\r\n"
        )
        .unwrap();
        // This fails when the answer is there before the upload is through.
        let _ = guest.write_all(&vec![b'x'; 20_000_000]);
        let mut response = [0u8; 16];
        only_read(guest).read_exact(&mut response).unwrap();

        assert_eq!(String::from_utf8_lossy(&response), "HTTP/1.1 413 Con");
    }

    /// The guest here only reads once it got rid of everything, and both the
    /// answer and what it still sends are more than the channels hold.
    #[test]
    fn data_after_the_request_does_not_hold_up_the_response() {
        let upstream = start_upstream();
        let mut guest = connect_guest(&upstream);
        let (done, response) = mpsc::channel();
        std::thread::spawn(move || {
            guest
                .write_all(b"GET /bytes/5000000 HTTP/1.1\r\nHost: api.fake.test\r\n\r\n")
                .unwrap();
            // This fails once nobody listens anymore.
            let _ = guest.write_all(&vec![b'x'; 5_000_000]);
            done.send(std::io::read_to_string(only_read(guest)))
                .unwrap();
        });

        let response = response.recv_timeout(Duration::from_secs(20)).unwrap();
        let response = response.unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        assert_eq!(body.len(), 5_000_000);
    }

    #[test]
    fn a_guest_that_asks_first_may_send_its_body() {
        let upstream = start_upstream();
        let mut guest = connect_guest(&upstream);

        write!(
            guest,
            "{HEAD}Expect: 100-continue\r\nContent-Length: 5\r\n\r\n"
        )
        .unwrap();
        let mut interim = [0u8; 25];
        guest.read_exact(&mut interim).unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");

        guest.write_all(b"hello").unwrap();
        let response = std::io::read_to_string(&mut guest).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let requests = upstream.requests();
        assert_eq!(requests[0].body, b"hello");
        // The server would answer it a second time.
        assert!(!requests[0].head.contains("Expect"), "{requests:?}");
    }

    #[test]
    fn a_real_secret_late_in_an_upload_stops_it() {
        let upstream = start_upstream();
        let mut guest = connect_guest(&upstream);

        write!(guest, "{HEAD}Content-Length: 3000000\r\n\r\n").unwrap();
        guest.write_all(&vec![b'x'; 2_000_000]).unwrap();
        guest.write_all(b"REALVALUE").unwrap();
        let response = std::io::read_to_string(&mut guest).unwrap();

        assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{response}");
        assert!(upstream.requests().is_empty());
    }

    // --- relay_response ---

    /// Relay what `server` sends, without any secrets. Returns what the guest
    /// got.
    fn relay(mut server: impl Read) -> (Vec<u8>, Result<(), String>) {
        let mut guest = Vec::new();
        let result = relay_response(&mut server, false, &mut guest, "api.fake.test", &[], &None);
        (guest, result.map_err(|e| e.to_string()))
    }

    /// A server that goes quiet, as a socket with a read timeout reports it.
    struct Quiet;

    impl Read for Quiet {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::TimedOut.into())
        }
    }

    #[test]
    fn a_response_that_breaks_off_is_an_error() {
        let head = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";

        let (guest, result) = relay(head.chain(&b"first half"[..]).chain(Quiet));
        assert_eq!(
            String::from_utf8_lossy(&guest),
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nfirst half"
        );
        let error = result.unwrap_err();
        assert!(
            error.contains("the response of api.fake.test broke off"),
            "{error}"
        );

        let (guest, result) = relay(&b"HTTP/1.1 200 OK\r\nX-Half: "[..]);
        assert!(guest.is_empty(), "{guest:?}");
        let error = result.unwrap_err();
        assert!(error.contains("without a response"), "{error}");
    }

    /// Some servers keep the connection open whatever the request says. The
    /// guest doesn't wait for them, and the last bytes aren't held back in
    /// case they start a secret.
    #[test]
    fn a_response_ends_where_its_headers_say() {
        for (headers, body, relayed) in [
            ("Content-Length: 5\r\n", "hello", "hello"),
            (
                "Transfer-Encoding: chunked\r\n",
                "5\r\nhello\r\n0\r\n\r\n",
                "5\r\nhello\r\n0\r\n\r\n",
            ),
        ] {
            let response = format!("HTTP/1.1 200 OK\r\n{headers}\r\n{body}");
            let (guest, result) = relay(response.as_bytes().chain(Quiet));

            assert_eq!(result, Ok(()), "{headers}");
            let guest = String::from_utf8(guest).unwrap();
            assert!(guest.ends_with(&format!("\r\n\r\n{relayed}")), "{guest}");
        }
    }

    #[test]
    fn a_response_with_bare_line_feeds_gets_through() {
        let (guest, result) = relay(&b"HTTP/1.0 200 OK\nServer: old\n\n<html>"[..]);

        assert_eq!(result, Ok(()));
        let guest = String::from_utf8(guest).unwrap();
        assert!(guest.ends_with("\r\n\r\n<html>"), "{guest}");
    }

    /// Without this, polling a server that never answers would use up the
    /// connections.
    #[test]
    fn a_response_has_less_time_once_the_guest_closed_its_side() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sock = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(1)))
            .unwrap();
        let conn = tls_client(rustls::RootCertStore::empty());
        let mut response = ResponseReader {
            server: rustls::StreamOwned::new(conn, sock),
            guest_closed: Arc::new(AtomicBool::new(true)),
            timeout: Duration::from_secs(3600),
            timeout_once_closed: Duration::ZERO,
        };

        let error = response.read(&mut [0u8; 16]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn response_headers_have_a_limit() {
        let (guest, result) = relay(b"HTTP/1.1 200 OK\r\nX: ".chain(std::io::repeat(b'x')));

        assert!(guest.is_empty(), "{guest:?}");
        let error = result.unwrap_err();
        assert!(error.contains("are too large"), "{error}");
    }
}
