//! Stateless, zero-database, zero-decryption P2P hole-punching coordinator and
//! blind QUIC packet relay server (`nya-relay`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use nya_relay_proto::{
    decode_relay_data, encode_direct_frame, encode_signal_msg, is_relay_data_packet,
    is_signal_packet, parse_wire_frame, unix_now_secs, verify_and_decode_auth,
    verify_registration, DirectFrame, DiscoveryPayload, NatHint, OnlineGroupRecord, ReplayWindow,
    SignalMsg, WireFrame, DEFAULT_PROBE_PORT_OFFSET, HOST_TTL_SECS, MAX_LAN_ADDRS,
    TCP_SIGNAL_PREAMBLE,
};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

/// Maximum queued bytes per TCP relay leg before dropping blind `0x1A` packets
/// (matches `tcptunnel::QUEUE_LIMIT` so TCP never buffer-bloats QUIC while absorbing keyframe bursts).
pub const TCP_QUEUE_LIMIT: usize = 512 * 1024;
/// Idle timeout for allocated `0x1A` relay sessions.
pub const SESSION_TTL_SECS: u64 = 60;

#[derive(Debug, Clone)]
pub struct ServerOptions {
    /// Primary UDP + TCP bind address (e.g. `0.0.0.0:47110` or `[::]:47110`).
    pub listen: SocketAddr,
    /// Optional secondary UDP probe port for single-node Symmetric NAT fast detection.
    /// `None` = bind `listen.port() + 1` best-effort; `Some(0)` = disabled; `Some(p)` = bind `p` best-effort.
    pub probe_port: Option<u16>,
    /// Allowed pre-shared `relay_token` secrets (at least one non-empty token required).
    pub tokens: Vec<String>,
    /// Per-session bandwidth cap in kbit/s (`0` = unlimited).
    pub max_session_kbps: u32,
}

#[derive(Clone)]
struct TcpOut {
    id: u64,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    queued: Arc<AtomicUsize>,
}

impl TcpOut {
    fn send_control(&self, frame: Vec<u8>) -> bool {
        self.queued.fetch_add(frame.len(), Ordering::Relaxed);
        self.tx.send(frame).is_ok()
    }

    fn send_relay_data_slice(&self, pkt: &[u8]) -> bool {
        if self.queued.load(Ordering::Relaxed) + pkt.len() > TCP_QUEUE_LIMIT {
            return true; // actively drop like UDP when congested
        }
        self.queued.fetch_add(pkt.len(), Ordering::Relaxed);
        self.tx.send(pkt.to_vec()).is_ok()
    }

    fn send_relay_data(&self, frame: Vec<u8>) -> bool {
        if self.queued.load(Ordering::Relaxed) + frame.len() > TCP_QUEUE_LIMIT {
            return true; // actively drop like UDP when congested
        }
        self.queued.fetch_add(frame.len(), Ordering::Relaxed);
        self.tx.send(frame).is_ok()
    }
}

#[derive(Clone)]
enum PeerLeg {
    Udp(SocketAddr),
    Tcp(TcpOut),
}

impl PeerLeg {
    fn matches_sender(&self, udp_peer: Option<SocketAddr>, tcp_id: Option<u64>) -> bool {
        match (self, udp_peer, tcp_id) {
            (PeerLeg::Udp(a), Some(b), None) => *a == b,
            (PeerLeg::Tcp(t), None, Some(id)) => t.id == id,
            _ => false,
        }
    }
}

struct TokenBucket {
    rate_bytes_per_sec: f64,
    burst_bytes: f64,
    available: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(kbps: u32) -> Option<Self> {
        if kbps == 0 {
            return None;
        }
        let rate = (kbps as f64) * 1000.0 / 8.0;
        // Allow at least 1 MB (or 1.0s of rate) burst so 2K/4K IDR keyframes never tail-drop.
        let burst = (rate * 1.0).max(1_048_576.0);
        Some(Self {
            rate_bytes_per_sec: rate,
            burst_bytes: burst,
            available: burst,
            last: Instant::now(),
        })
    }

    fn allow(&mut self, bytes: usize, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.available = (self.available + dt * self.rate_bytes_per_sec).min(self.burst_bytes);
        let cost = bytes as f64;
        if self.available >= cost {
            self.available -= cost;
            true
        } else {
            false
        }
    }
}

struct HostRecord {
    host_session_id: u64,
    token_idx: usize,
    udp_addr: Option<SocketAddr>,
    tcp: Option<TcpOut>,
    lan_addrs: Vec<SocketAddr>,
    nat_hint: NatHint,
    discovery: Option<DiscoveryPayload>,
    registered_at: Instant,
    last_seen: Instant,
}

struct RelaySession {
    client_leg: Option<PeerLeg>,
    host_leg: Option<PeerLeg>,
    /// Deferred `RelayReady` held briefly while a UDP-registered host establishes its TCP leg.
    pending_ready: Option<OutboundAction>,
    limiter: Option<TokenBucket>,
    last_active: Instant,
}

struct RelayState {
    tokens: Vec<String>,
    max_session_kbps: u32,
    probe_port: u16,
    replay: ReplayWindow,
    hosts: HashMap<[u8; 32], HostRecord>,
    sessions: HashMap<u64, RelaySession>,
}

pub struct RunningRelay {
    pub listen_addr: SocketAddr,
    pub probe_port: u16,
    shutdown_tx: watch::Sender<bool>,
}

impl RunningRelay {
    pub fn stop(self) {
        let _ = self.shutdown_tx.send(true);
    }
}

static NEXT_TCP_ID: AtomicU64 = AtomicU64::new(1);

fn rand_u64_nonzero() -> u64 {
    loop {
        let v = rand::thread_rng().next_u64();
        if v != 0 {
            return v;
        }
    }
}

/// Unwrap IPv4-mapped IPv6 addresses (`[::ffff:a.b.c.d]:p` -> `a.b.c.d:p`) when `nya-relay`
/// listens on dual-stack `[::]:47110`, so peers never receive mapped V6 addresses as `observed_addr`.
fn canonical_udp_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(mut v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => {
                if (v6.ip().segments()[0] & 0xffc0) != 0xfe80 {
                    v6.set_scope_id(0);
                }
                SocketAddr::V6(v6)
            }
        },
    }
}

/// Convert a canonical peer `SocketAddr` back into the wire format required by `sock`
/// (`a.b.c.d:p` -> `[::ffff:a.b.c.d]:p` when `sock_is_v6` is true).
fn wire_udp_addr(sock_is_v6: bool, target: SocketAddr) -> SocketAddr {
    if sock_is_v6 {
        if let SocketAddr::V4(v4) = target {
            return SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port());
        }
    }
    target
}

fn bind_relay_udp_socket(bind: SocketAddr) -> Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP))?;
    if bind.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    // Linux default SO_RCVBUF is ~208 KB, which drops 2K/4K IDR keyframe bursts from a 4 MB host socket.
    for size in [4 << 20, 2 << 20, 1 << 20] {
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in [4 << 20, 2 << 20, 1 << 20] {
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
    sock.set_nonblocking(true)?;
    sock.bind(&bind.into())
        .with_context(|| format!("bind primary UDP {bind}"))?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

fn bind_relay_tcp_listener(bind: SocketAddr) -> Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::for_address(bind), Type::STREAM, Some(Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    if bind.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&bind.into())
        .with_context(|| format!("bind primary TCP {bind}"))?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

pub async fn spawn_server(mut opts: ServerOptions) -> Result<RunningRelay> {
    opts.tokens.retain(|t| !t.trim().is_empty());
    if opts.tokens.is_empty() {
        bail!("at least one non-empty relay token (--token / NYA_RELAY_TOKENS) is required");
    }

    let udp_main = Arc::new(bind_relay_udp_socket(opts.listen)?);
    let actual_addr = udp_main.local_addr()?;

    let tcp_listener = bind_relay_tcp_listener(actual_addr)?;

    // Best-effort secondary UDP probe port for single-node Symmetric NAT fast detection.
    let desired_probe = match opts.probe_port {
        Some(0) => None,
        Some(p) => Some(p),
        None => actual_addr.port().checked_add(DEFAULT_PROBE_PORT_OFFSET),
    };
    let mut active_probe_port = 0u16;
    let mut udp_probe_sock = None;
    if let Some(p) = desired_probe {
        let probe_bind = SocketAddr::new(actual_addr.ip(), p);
        match bind_relay_udp_socket(probe_bind) {
            Ok(s) => {
                active_probe_port = s.local_addr().map(|a| a.port()).unwrap_or(p);
                udp_probe_sock = Some(Arc::new(s));
            }
            Err(e) => {
                tracing::warn!(
                    "secondary NAT probe UDP port {probe_bind} unavailable ({e}); continuing with primary port only"
                );
            }
        }
    }

    let state = Arc::new(Mutex::new(RelayState {
        tokens: opts.tokens,
        max_session_kbps: opts.max_session_kbps,
        probe_port: active_probe_port,
        replay: ReplayWindow::new(8192),
        hosts: HashMap::new(),
        sessions: HashMap::new(),
    }));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 1. Secondary NAT probe UDP loop (only answers `DirectFrame::NatProbe`).
    if let Some(probe_sock) = udp_probe_sock {
        let probe_is_v6 = actual_addr.is_ipv6();
        let mut sh = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                tokio::select! {
                    _ = sh.changed() => break,
                    res = probe_sock.recv_from(&mut buf) => {
                        let Ok((n, raw_peer)) = res else { continue };
                        let obs = canonical_udp_addr(raw_peer);
                        if let Ok(WireFrame::Direct(DirectFrame::NatProbe { nonce })) = parse_wire_frame(&buf[..n]) {
                            let reply = encode_direct_frame(&DirectFrame::NatProbeReply { nonce, observed: obs });
                            let _ = probe_sock.send_to(&reply, wire_udp_addr(probe_is_v6, obs)).await;
                        }
                    }
                }
            }
        });
    }

    // 2. Periodic in-memory GC (90s host TTL, 60s idle relay session TTL).
    {
        let st = state.clone();
        let mut sh = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(15));
            loop {
                tokio::select! {
                    _ = sh.changed() => break,
                    _ = tick.tick() => {
                        let now = Instant::now();
                        let mut guard = st.lock().unwrap();
                        guard.hosts.retain(|_, h| now.saturating_duration_since(h.last_seen).as_secs() <= HOST_TTL_SECS);
                        guard.sessions.retain(|_, s| now.saturating_duration_since(s.last_active).as_secs() <= SESSION_TTL_SECS);
                    }
                }
            }
        });
    }

    // 3. Primary UDP loop (handles `0x1A` blind relay packets & `0x19` signaling packets).
    {
        let st = state.clone();
        let udp = udp_main.clone();
        let mut sh = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    _ = sh.changed() => break,
                    res = udp.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { continue };
                        let pkt = &buf[..n];
                        handle_incoming_packet(&st, &udp, pkt, Some(canonical_udp_addr(peer)), None).await;
                    }
                }
            }
        });
    }

    // 4. Primary TCP accept loop (`NYARLY1\0` preamble + `[u16 BE len][frame]`).
    {
        let st = state.clone();
        let udp = udp_main.clone();
        let mut sh = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sh.changed() => break,
                    res = tcp_listener.accept() => {
                        let Ok((tcp, peer)) = res else { continue };
                        let st_c = st.clone();
                        let udp_c = udp.clone();
                        let sh_c = sh.clone();
                        tokio::spawn(async move {
                            handle_tcp_client(tcp, peer, st_c, udp_c, sh_c).await;
                        });
                    }
                }
            }
        });
    }

    tracing::info!(
        "nya-relay listening on UDP/TCP {} (probe UDP port: {}, cap: {} kbps)",
        actual_addr,
        if active_probe_port > 0 { active_probe_port.to_string() } else { "off".into() },
        opts.max_session_kbps
    );

    Ok(RunningRelay {
        listen_addr: actual_addr,
        probe_port: active_probe_port,
        shutdown_tx,
    })
}

async fn handle_tcp_client(
    tcp: TcpStream,
    _peer: SocketAddr,
    state: Arc<Mutex<RelayState>>,
    udp_main: Arc<UdpSocket>,
    mut shutdown: watch::Receiver<bool>,
) {
    let _ = tcp.set_nodelay(true);
    let (r_raw, w) = tcp.into_split();
    let mut r = BufReader::with_capacity(64 * 1024, r_raw);
    let mut preamble = [0u8; 8];
    if tokio::time::timeout(Duration::from_secs(5), r.read_exact(&mut preamble))
        .await
        .is_err()
        || preamble != TCP_SIGNAL_PREAMBLE
    {
        return;
    }

    let tcp_id = NEXT_TCP_ID.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let queued = Arc::new(AtomicUsize::new(0));
    let tcp_out = TcpOut {
        id: tcp_id,
        tx,
        queued: queued.clone(),
    };

    let writer = tokio::spawn(async move {
        let mut w = BufWriter::with_capacity(64 * 1024, w);
        while let Some(frame) = rx.recv().await {
            let mut batch = vec![frame];
            while let Ok(more) = rx.try_recv() {
                batch.push(more);
            }
            let mut ok = true;
            for f in &batch {
                queued.fetch_sub(f.len(), Ordering::Relaxed);
                if f.len() > u16::MAX as usize {
                    continue;
                }
                if w.write_all(&(f.len() as u16).to_be_bytes()).await.is_err()
                    || w.write_all(f).await.is_err()
                {
                    ok = false;
                    break;
                }
            }
            if !ok || w.flush().await.is_err() {
                break;
            }
        }
        let _ = w.shutdown().await;
    });

    let mut len_buf = [0u8; 2];
    loop {
        let read_len = tokio::select! {
            _ = shutdown.changed() => break,
            res = r.read_exact(&mut len_buf) => res,
        };
        if read_len.is_err() {
            break;
        }
        let flen = u16::from_be_bytes(len_buf) as usize;
        if flen == 0 {
            continue;
        }
        let mut frame = vec![0u8; flen];
        if r.read_exact(&mut frame).await.is_err() {
            break;
        }
        handle_incoming_packet(&state, &udp_main, &frame, None, Some(&tcp_out)).await;
    }

    writer.abort();
    // Clean up any TCP handle pointing to this disconnected TCP stream.
    let mut guard = state.lock().unwrap();
    for h in guard.hosts.values_mut() {
        if h.tcp.as_ref().is_some_and(|t| t.id == tcp_id) {
            h.tcp = None;
        }
    }
}

struct OutboundAction {
    target: PeerLeg,
    bytes: Vec<u8>,
    is_relay_data: bool,
}

async fn dispatch_actions(udp_main: &UdpSocket, actions: Vec<OutboundAction>) {
    let sock_is_v6 = udp_main.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    for act in actions {
        match act.target {
            PeerLeg::Udp(addr) => {
                let _ = udp_main.send_to(&act.bytes, wire_udp_addr(sock_is_v6, addr)).await;
            }
            PeerLeg::Tcp(tcp) => {
                if act.is_relay_data {
                    let _ = tcp.send_relay_data(act.bytes);
                } else {
                    let _ = tcp.send_control(act.bytes);
                }
            }
        }
    }
}

async fn handle_incoming_packet(
    state: &Arc<Mutex<RelayState>>,
    udp_main: &Arc<UdpSocket>,
    pkt: &[u8],
    udp_peer: Option<SocketAddr>,
    tcp_peer: Option<&TcpOut>,
) {
    let sender_leg = match (udp_peer, tcp_peer) {
        (Some(a), None) => PeerLeg::Udp(a),
        (None, Some(t)) => PeerLeg::Tcp(t.clone()),
        _ => return,
    };
    let tcp_id = tcp_peer.map(|t| t.id);

    // Fast path 1: `0x1A` blind relay QUIC packet forwarding (zero-alloc for UDP->UDP).
    if is_relay_data_packet(pkt) {
        let Some((sid, _)) = decode_relay_data(pkt) else {
            return;
        };
        let forward_to = {
            let now = Instant::now();
            let mut guard = state.lock().unwrap();
            let Some(sess) = guard.sessions.get_mut(&sid) else {
                return;
            };
            let dst = if sess
                .client_leg
                .as_ref()
                .is_some_and(|l| l.matches_sender(udp_peer, tcp_id))
            {
                sess.host_leg.clone()
            } else if sess
                .host_leg
                .as_ref()
                .is_some_and(|l| l.matches_sender(udp_peer, tcp_id))
            {
                sess.client_leg.clone()
            } else {
                None
            };
            let Some(dst) = dst else {
                return;
            };
            sess.last_active = now;
            if let Some(lim) = sess.limiter.as_mut() {
                if !lim.allow(pkt.len(), now) {
                    return; // rate limit exceeded: drop packet so QUIC congestion control adapts
                }
            }
            dst
        };
        match forward_to {
            PeerLeg::Udp(addr) => {
                let sock_is_v6 = udp_main.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
                let dst = wire_udp_addr(sock_is_v6, addr);
                if let Err(e) = udp_main.try_send_to(pkt, dst) {
                    if e.kind() == std::io::ErrorKind::WouldBlock {
                        let _ = udp_main.send_to(pkt, dst).await;
                    }
                }
            }
            PeerLeg::Tcp(tcp) => {
                let _ = tcp.send_relay_data_slice(pkt);
            }
        }
        return;
    }

    // Path 2: `0x19 'NYA'` signaling or STUN probe.
    if !is_signal_packet(pkt) {
        return;
    }
    let Ok(wire) = parse_wire_frame(pkt) else {
        return;
    };

    match wire {
        WireFrame::Direct(DirectFrame::NatProbe { nonce }) => {
            if let Some(obs) = udp_peer {
                let sock_is_v6 = udp_main.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
                let reply = encode_direct_frame(&DirectFrame::NatProbeReply { nonce, observed: obs });
                let _ = udp_main.send_to(&reply, wire_udp_addr(sock_is_v6, obs)).await;
            }
        }
        WireFrame::Direct(_) => {}
        WireFrame::AuthRaw {
            unix_sec,
            nonce,
            mac,
            body,
        } => {
            let (actions, deferred) = process_auth_message(
                state,
                sender_leg,
                udp_peer,
                tcp_peer,
                unix_sec,
                nonce,
                mac,
                body,
            );
            if !actions.is_empty() {
                dispatch_actions(udp_main, actions).await;
            }
            if let Some((sid, retry_incoming)) = deferred {
                let st_c = state.clone();
                let udp_c = udp_main.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(220)).await;
                    let still_pending = {
                        let guard = st_c.lock().unwrap();
                        guard
                            .sessions
                            .get(&sid)
                            .is_some_and(|s| s.pending_ready.is_some())
                    };
                    if !still_pending {
                        return;
                    }
                    dispatch_actions(&udp_c, vec![retry_incoming]).await;
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let fallback_ready = {
                        let mut guard = st_c.lock().unwrap();
                        guard.sessions.get_mut(&sid).and_then(|s| s.pending_ready.take())
                    };
                    if let Some(ready_act) = fallback_ready {
                        dispatch_actions(&udp_c, vec![ready_act]).await;
                    }
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_auth_message(
    state: &Arc<Mutex<RelayState>>,
    sender_leg: PeerLeg,
    udp_peer: Option<SocketAddr>,
    tcp_peer: Option<&TcpOut>,
    unix_sec: u64,
    nonce: [u8; 12],
    mac: [u8; 32],
    body: &[u8],
) -> (Vec<OutboundAction>, Option<(u64, OutboundAction)>) {
    let now_sec = unix_now_secs();
    let now_inst = Instant::now();
    let mut guard = state.lock().unwrap();

    let Ok((tok_idx, msg)) = verify_and_decode_auth(
        guard.tokens.iter().map(String::as_str),
        now_sec,
        unix_sec,
        &nonce,
        &mac,
        body,
    ) else {
        // Silently drop unauthenticated packets to prevent amplification/scanning.
        return (Vec::new(), None);
    };

    if !guard.replay.check_and_insert(nonce, unix_sec, now_sec) {
        return (Vec::new(), None);
    }

    let caller_token = guard.tokens[tok_idx].clone();
    let cap_kbps = guard.max_session_kbps;
    let probe_port = guard.probe_port;
    let mut out = Vec::new();
    let mut deferred = None;

    match msg {
        SignalMsg::Ping { nonce: ping_nonce } => {
            let reply = SignalMsg::Pong {
                nonce: ping_nonce,
                observed_addr: udp_peer,
                probe_port,
                relay_cap_kbps: cap_kbps,
            };
            out.push(OutboundAction {
                target: sender_leg,
                bytes: encode_signal_msg(&caller_token, &reply),
                is_relay_data: false,
            });
        }

        SignalMsg::Register {
            cert_der,
            sig,
            mut lan_addrs,
            nat_hint,
            discovery,
        } => {
            match verify_registration(&cert_der, &sig, unix_sec, &nonce) {
                Ok(fp) => {
                    lan_addrs.truncate(MAX_LAN_ADDRS);
                    let session_id = rand_u64_nonzero();
                    let effective_nat = if udp_peer.is_none() {
                        NatHint::TcpOnly
                    } else {
                        nat_hint
                    };
                    let rec = HostRecord {
                        host_session_id: session_id,
                        token_idx: tok_idx,
                        udp_addr: udp_peer,
                        tcp: tcp_peer.cloned(),
                        lan_addrs,
                        nat_hint: effective_nat,
                        discovery,
                        registered_at: now_inst,
                        last_seen: now_inst,
                    };
                    guard.hosts.insert(fp, rec);

                    let ack = SignalMsg::RegisterAck {
                        ok: true,
                        host_session_id: session_id,
                        observed_addr: udp_peer,
                        relay_cap_kbps: cap_kbps,
                        probe_port,
                        message: String::new(),
                    };
                    out.push(OutboundAction {
                        target: sender_leg,
                        bytes: encode_signal_msg(&caller_token, &ack),
                        is_relay_data: false,
                    });
                }
                Err(e) => {
                    let ack = SignalMsg::RegisterAck {
                        ok: false,
                        host_session_id: 0,
                        observed_addr: udp_peer,
                        relay_cap_kbps: cap_kbps,
                        probe_port,
                        message: format!("certificate verification failed: {e}"),
                    };
                    out.push(OutboundAction {
                        target: sender_leg,
                        bytes: encode_signal_msg(&caller_token, &ack),
                        is_relay_data: false,
                    });
                }
            }
        }

        SignalMsg::Heartbeat {
            fingerprint,
            host_session_id,
            mut lan_addrs,
            nat_hint,
            discovery,
        } => {
            let valid = if let Some(h) = guard.hosts.get_mut(&fingerprint) {
                if h.host_session_id == host_session_id && host_session_id != 0 {
                    lan_addrs.truncate(MAX_LAN_ADDRS);
                    h.token_idx = tok_idx;
                    if let Some(u) = udp_peer {
                        h.udp_addr = Some(u);
                    }
                    if let Some(t) = tcp_peer {
                        h.tcp = Some(t.clone());
                    }
                    h.lan_addrs = lan_addrs;
                    h.nat_hint = if h.udp_addr.is_none() {
                        NatHint::TcpOnly
                    } else {
                        nat_hint
                    };
                    h.discovery = discovery;
                    h.last_seen = now_inst;
                    true
                } else {
                    false
                }
            } else {
                false
            };

            let ack = SignalMsg::HeartbeatAck {
                ok: valid,
                observed_addr: udp_peer,
                relay_cap_kbps: cap_kbps,
            };
            out.push(OutboundAction {
                target: sender_leg,
                bytes: encode_signal_msg(&caller_token, &ack),
                is_relay_data: false,
            });
        }

        SignalMsg::PunchRequest {
            req_id,
            target_fp,
            client_fp,
            mut client_lan_addrs,
            client_nat_hint,
        } => {
            client_lan_addrs.truncate(MAX_LAN_ADDRS);
            let live_host = guard
                .hosts
                .get(&target_fp)
                .filter(|h| now_inst.saturating_duration_since(h.last_seen).as_secs() <= HOST_TTL_SECS);

            if let Some(h) = live_host {
                let host_tok = guard.tokens[h.token_idx].clone();
                let host_target = h
                    .udp_addr
                    .map(PeerLeg::Udp)
                    .or_else(|| h.tcp.clone().map(PeerLeg::Tcp));

                let reply = SignalMsg::PunchReply {
                    req_id,
                    found: true,
                    host_pub_addr: h.udp_addr,
                    host_lan_addrs: h.lan_addrs.clone(),
                    host_nat_hint: h.nat_hint,
                    client_observed_addr: udp_peer,
                    relay_cap_kbps: cap_kbps,
                };
                out.push(OutboundAction {
                    target: sender_leg,
                    bytes: encode_signal_msg(&caller_token, &reply),
                    is_relay_data: false,
                });

                if let Some(ht) = host_target {
                    let notify = SignalMsg::PunchNotify {
                        req_id,
                        client_fp,
                        client_pub_addr: udp_peer,
                        client_lan_addrs,
                        client_nat_hint,
                    };
                    out.push(OutboundAction {
                        target: ht,
                        bytes: encode_signal_msg(&host_tok, &notify),
                        is_relay_data: false,
                    });
                }
            } else {
                let reply = SignalMsg::PunchReply {
                    req_id,
                    found: false,
                    host_pub_addr: None,
                    host_lan_addrs: Vec::new(),
                    host_nat_hint: NatHint::Unknown,
                    client_observed_addr: udp_peer,
                    relay_cap_kbps: cap_kbps,
                };
                out.push(OutboundAction {
                    target: sender_leg,
                    bytes: encode_signal_msg(&caller_token, &reply),
                    is_relay_data: false,
                });
            }
        }

        SignalMsg::RelayAllocate {
            req_id,
            target_fp,
            client_fp,
            prefer_tcp,
        } => {
            let want_tcp = prefer_tcp || matches!(sender_leg, PeerLeg::Tcp(_));
            let host_info = guard
                .hosts
                .get(&target_fp)
                .filter(|h| now_inst.saturating_duration_since(h.last_seen).as_secs() <= HOST_TTL_SECS)
                .and_then(|h| {
                    let leg = if want_tcp {
                        h.tcp
                            .clone()
                            .map(PeerLeg::Tcp)
                            .or_else(|| h.udp_addr.map(PeerLeg::Udp))?
                    } else {
                        h.udp_addr
                            .map(PeerLeg::Udp)
                            .or_else(|| h.tcp.clone().map(PeerLeg::Tcp))?
                    };
                    Some((guard.tokens[h.token_idx].clone(), leg))
                });

            if let Some((host_tok, host_leg)) = host_info {
                let session_id = loop {
                    let cand = rand_u64_nonzero();
                    if !guard.sessions.contains_key(&cand) {
                        break cand;
                    }
                };

                let incoming = SignalMsg::RelayIncoming {
                    session_id,
                    client_fp,
                    relay_cap_kbps: cap_kbps,
                    prefer_tcp: want_tcp,
                };
                let incoming_bytes = encode_signal_msg(&host_tok, &incoming);

                let ready = SignalMsg::RelayReady {
                    req_id,
                    ok: true,
                    session_id,
                    relay_cap_kbps: cap_kbps,
                    message: String::new(),
                };
                let ready_act = OutboundAction {
                    target: sender_leg.clone(),
                    bytes: encode_signal_msg(&caller_token, &ready),
                    is_relay_data: false,
                };

                // When TCP is requested (`want_tcp`) and the host is currently only registered on UDP,
                // hold `RelayReady` briefly until the host binds its new TCP leg via `RelayBind` so
                // even the very first QUIC packet travels end-to-end over TCP.
                let wait_for_host_tcp = want_tcp && matches!(host_leg, PeerLeg::Udp(_));
                let pending_ready = if wait_for_host_tcp {
                    deferred = Some((
                        session_id,
                        OutboundAction {
                            target: host_leg.clone(),
                            bytes: incoming_bytes.clone(),
                            is_relay_data: false,
                        },
                    ));
                    Some(ready_act)
                } else {
                    out.push(ready_act);
                    None
                };

                guard.sessions.insert(
                    session_id,
                    RelaySession {
                        client_leg: Some(sender_leg),
                        host_leg: Some(host_leg.clone()),
                        pending_ready,
                        limiter: TokenBucket::new(cap_kbps),
                        last_active: now_inst,
                    },
                );

                out.push(OutboundAction {
                    target: host_leg,
                    bytes: incoming_bytes,
                    is_relay_data: false,
                });
            } else {
                let ready = SignalMsg::RelayReady {
                    req_id,
                    ok: false,
                    session_id: 0,
                    relay_cap_kbps: cap_kbps,
                    message: "目标被控端当前未在此中继节点在线".into(),
                };
                out.push(OutboundAction {
                    target: sender_leg,
                    bytes: encode_signal_msg(&caller_token, &ready),
                    is_relay_data: false,
                });
            }
        }

        SignalMsg::RelayBind {
            session_id,
            is_host,
        } => {
            let mut flushed_ready = None;
            let ok = if let Some(sess) = guard.sessions.get_mut(&session_id) {
                if is_host {
                    sess.host_leg = Some(sender_leg.clone());
                    flushed_ready = sess.pending_ready.take();
                } else {
                    sess.client_leg = Some(sender_leg.clone());
                }
                sess.last_active = now_inst;
                true
            } else {
                false
            };
            let ack = SignalMsg::RelayBindAck { session_id, ok };
            out.push(OutboundAction {
                target: sender_leg,
                bytes: encode_signal_msg(&caller_token, &ack),
                is_relay_data: false,
            });
            if let Some(ready_act) = flushed_ready {
                out.push(ready_act);
            }
        }

        SignalMsg::ListGroup { group_id } => {
            let mut entries = Vec::new();
            for (fp, h) in &guard.hosts {
                if now_inst.saturating_duration_since(h.last_seen).as_secs() > HOST_TTL_SECS {
                    continue;
                }
                if let Some(disc) = &h.discovery {
                    if disc.group_id == group_id {
                        let age = now_inst
                            .saturating_duration_since(h.registered_at)
                            .as_secs()
                            .min(u16::MAX as u64) as u16;
                        entries.push(OnlineGroupRecord {
                            fingerprint: *fp,
                            age_secs: age,
                            nat_hint: h.nat_hint,
                            ciphertext: disc.ciphertext.clone(),
                        });
                    }
                }
            }
            let reply = SignalMsg::ListGroupReply { entries };
            out.push(OutboundAction {
                target: sender_leg,
                bytes: encode_signal_msg(&caller_token, &reply),
                is_relay_data: false,
            });
        }

        _ => {}
    }

    (out, deferred)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nya_relay_proto::{
        encode_relay_data, encode_signal_msg_with, random_nonce, sign_registration, DiscoveryCard,
        DiscoveryCrypto,
    };

    async fn recv_signal(sock: &UdpSocket, token: &str) -> SignalMsg {
        let mut buf = [0u8; 4096];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
            .await
            .expect("recv timeout")
            .unwrap();
        let WireFrame::AuthRaw {
            unix_sec,
            nonce,
            mac,
            body,
        } = parse_wire_frame(&buf[..n]).unwrap()
        else {
            panic!("expected AuthRaw");
        };
        let (_, msg) =
            verify_and_decode_auth([token], unix_now_secs(), unix_sec, &nonce, &mac, body).unwrap();
        msg
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn registration_zero_knowledge_discovery_punch_and_blind_relay() {
        let relay = spawn_server(ServerOptions {
            listen: "127.0.0.1:0".parse().unwrap(),
            probe_port: Some(0),
            tokens: vec!["tok-main".into(), "tok-friend".into()],
            max_session_kbps: 50_000,
        })
        .await
        .unwrap();
        let relay_addr = relay.listen_addr;

        // Host generates self-signed P-256 identity + encrypted discovery card.
        let ck = rcgen::generate_simple_self_signed(vec!["nya-remote".into()]).unwrap();
        let cert_der = ck.cert.der().to_vec();
        let key_der = ck.key_pair.serialize_der();
        let disc = DiscoveryCrypto::from_passphrase("personal-book-123").unwrap();

        let ts = unix_now_secs();
        let nonce = random_nonce();
        let sig = sign_registration(&cert_der, &key_der, ts, &nonce).unwrap();
        let fp = verify_registration(&cert_der, &sig, ts, &nonce).unwrap();

        let card = DiscoveryCard {
            server_name: "Mac Studio".into(),
            platform: "macos".into(),
            lan_addrs: vec!["192.168.50.10:47100".parse().unwrap()],
            proto_major: 2,
        };
        let enc_card = disc.encrypt_card(&fp, &card).unwrap();

        let host_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reg_pkt = encode_signal_msg_with(
            "tok-main",
            ts,
            nonce,
            &SignalMsg::Register {
                cert_der,
                sig,
                lan_addrs: card.lan_addrs.clone(),
                nat_hint: NatHint::Cone,
                discovery: Some(enc_card),
            },
        );
        host_sock.send_to(&reg_pkt, relay_addr).await.unwrap();
        let SignalMsg::RegisterAck {
            ok,
            host_session_id,
            ..
        } = recv_signal(&host_sock, "tok-main").await
        else {
            panic!("expected RegisterAck");
        };
        assert!(ok && host_session_id != 0);

        // Friend with tok-friend WITHOUT personal discovery_key sees 0 devices!
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let wrong_disc = DiscoveryCrypto::from_passphrase("other-book").unwrap();
        client_sock
            .send_to(
                &encode_signal_msg(
                    "tok-friend",
                    &SignalMsg::ListGroup {
                        group_id: wrong_disc.group_id,
                    },
                ),
                relay_addr,
            )
            .await
            .unwrap();
        let SignalMsg::ListGroupReply { entries } = recv_signal(&client_sock, "tok-friend").await
        else {
            panic!("expected ListGroupReply");
        };
        assert!(entries.is_empty(), "different discovery passphrase must see nothing");

        // Owner with discovery_key lists and decrypts online computer card!
        client_sock
            .send_to(
                &encode_signal_msg(
                    "tok-main",
                    &SignalMsg::ListGroup {
                        group_id: disc.group_id,
                    },
                ),
                relay_addr,
            )
            .await
            .unwrap();
        let SignalMsg::ListGroupReply { entries } = recv_signal(&client_sock, "tok-main").await
        else {
            panic!("expected ListGroupReply");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].fingerprint, fp);
        let decrypted = disc.decrypt_card(&fp, &entries[0].ciphertext).unwrap();
        assert_eq!(decrypted.server_name, "Mac Studio");

        // Hole-punch signaling exchange.
        client_sock
            .send_to(
                &encode_signal_msg(
                    "tok-main",
                    &SignalMsg::PunchRequest {
                        req_id: 777,
                        target_fp: fp,
                        client_fp: [0x99; 32],
                        client_lan_addrs: vec!["192.168.50.99:55000".parse().unwrap()],
                        client_nat_hint: NatHint::Cone,
                    },
                ),
                relay_addr,
            )
            .await
            .unwrap();
        let SignalMsg::PunchReply { found, host_pub_addr, .. } =
            recv_signal(&client_sock, "tok-main").await
        else {
            panic!("expected PunchReply");
        };
        assert!(found);
        assert_eq!(host_pub_addr, Some(host_sock.local_addr().unwrap()));

        let SignalMsg::PunchNotify { req_id, client_pub_addr, .. } =
            recv_signal(&host_sock, "tok-main").await
        else {
            panic!("expected PunchNotify");
        };
        assert_eq!(req_id, 777);
        assert_eq!(client_pub_addr, Some(client_sock.local_addr().unwrap()));

        // Blind 0x1A relay allocation & bidirectional packet forwarding.
        client_sock
            .send_to(
                &encode_signal_msg(
                    "tok-main",
                    &SignalMsg::RelayAllocate {
                        req_id: 888,
                        target_fp: fp,
                        client_fp: [0x99; 32],
                        prefer_tcp: false,
                    },
                ),
                relay_addr,
            )
            .await
            .unwrap();
        let SignalMsg::RelayReady {
            ok, session_id, ..
        } = recv_signal(&client_sock, "tok-main").await
        else {
            panic!("expected RelayReady");
        };
        assert!(ok && session_id != 0);
        let SignalMsg::RelayIncoming {
            session_id: inc_sid,
            ..
        } = recv_signal(&host_sock, "tok-main").await
        else {
            panic!("expected RelayIncoming");
        };
        assert_eq!(inc_sid, session_id);

        // Client -> Relay -> Host 0x1A datagram
        let c2h = encode_relay_data(session_id, b"\x40encrypted-quic-client-hello");
        client_sock.send_to(&c2h, relay_addr).await.unwrap();
        let mut rbuf = [0u8; 512];
        let (n, _) = host_sock.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(decode_relay_data(&rbuf[..n]), Some((session_id, &b"\x40encrypted-quic-client-hello"[..])));

        // Host -> Relay -> Client 0x1A datagram
        let h2c = encode_relay_data(session_id, b"\x40encrypted-quic-server-hello");
        host_sock.send_to(&h2c, relay_addr).await.unwrap();
        let (n, _) = client_sock.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(decode_relay_data(&rbuf[..n]), Some((session_id, &b"\x40encrypted-quic-server-hello"[..])));

        relay.stop();
    }
}
